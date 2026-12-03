//! Codex fallback poller (spec §26.4 / §14.1, bead help_me_clean_my_mac-8im).
//!
//! Codex has NO live session registry — the only signal is rollout
//! transcript files under `$CODEX_HOME/sessions/YYYY/MM/DD/rollout-*.jsonl`.
//! [`CodexPoller`] therefore emits mtime-recency evidence:
//! `last_activity` = file mtime, `cwd` scraped from the first JSONL
//! line (adapter: `dir = "cwd_from_first_line"`), `pid` unknown
//! (PID attribution is the proc-cwd sweep's job).
//!
//! Only files modified within `recent_window` are emitted — rollout
//! files accumulate forever, and a transcript untouched for longer
//! than the max lease TTL cannot back a live lease anyway.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hmcm_core::clock::Timestamp;
use hmcm_core::lease::{AgentSession, RegistryKind};

use super::{PollError, PollReport, SessionPoller};

/// Default codex home (`{env:CODEX_HOME}` or `~/.codex`).
pub const DEFAULT_CODEX_HOME: &str = ".codex";
/// Default recency window: matches `leases.max_ttl_secs` (24h) — a
/// rollout older than that cannot evidence a live session.
pub const DEFAULT_RECENT_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// Rollout filename prefix per spec §14.1/§26.4.
pub const ROLLOUT_PREFIX: &str = "rollout-";
const ROLLOUT_SUFFIX: &str = ".jsonl";
/// Directory-walk depth guard (sessions/YYYY/MM/DD = 3 below `sessions/`).
const MAX_WALK_DEPTH: usize = 8;

/// One discovered rollout file.
#[derive(Clone, Debug)]
pub struct RolloutFile {
    pub path: PathBuf,
    /// file_stem → session_id candidate (`rollout-<ts>-<uuid>`).
    pub session_id: String,
    pub mtime: SystemTime,
    /// cwd scraped from the first JSONL line, if present.
    pub cwd: Option<String>,
}

/// Filesystem scan seam: discover rollout files under the sessions
/// root. Real impl walks the dir; tests fake it (or use tempdirs).
pub trait RolloutSource: Send + Sync {
    fn rollouts(&self) -> Result<Vec<RolloutFile>, PollError>;
}

/// Filesystem-backed scanner rooted at `<codex_home>/sessions`.
pub struct FsRolloutSource {
    /// The `sessions/` dir itself (NOT codex_home).
    pub sessions_dir: PathBuf,
    /// How many leading bytes of each file to read for cwd extraction.
    pub head_bytes: u64,
}

impl FsRolloutSource {
    pub fn new(sessions_dir: impl Into<PathBuf>) -> Self {
        FsRolloutSource {
            sessions_dir: sessions_dir.into(),
            head_bytes: 64 * 1024,
        }
    }
}

fn is_rollout(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    name.starts_with(ROLLOUT_PREFIX) && name.ends_with(ROLLOUT_SUFFIX)
}

impl RolloutSource for FsRolloutSource {
    fn rollouts(&self) -> Result<Vec<RolloutFile>, PollError> {
        let mut out = Vec::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(self.sessions_dir.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_WALK_DEPTH {
                continue;
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                // Vanished/unreadable subdir → skip, not fatal.
                Err(_) => continue,
            };
            for ent in entries.flatten() {
                let path = ent.path();
                let ft = match ent.file_type() {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if ft.is_dir() {
                    stack.push((path, depth + 1));
                } else if ft.is_file() && is_rollout(&path) {
                    let meta = match ent.metadata() {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    let cwd = read_first_line_cwd(&path, self.head_bytes);
                    let session_id = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    out.push(RolloutFile {
                        path,
                        session_id,
                        mtime,
                        cwd,
                    });
                }
            }
        }
        Ok(out)
    }
}

/// Read the first line of a rollout JSONL and extract `cwd`. Codex's
/// first line is a session-meta record; we search the parsed JSON
/// object for a `"cwd"` string key (top level, then `payload`) rather
/// than pinning an exact schema — rollout format evolves.
fn read_first_line_cwd(path: &Path, head_bytes: u64) -> Option<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    // Only the FIRST line matters; cap the read defensively.
    let mut buf = Vec::new();
    (&mut f)
        .take(head_bytes.min(256 * 1024))
        .read_to_end(&mut buf)
        .ok()?;
    let text = String::from_utf8_lossy(&buf);
    let line = text.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    find_cwd(&v, 0)
}

/// Depth-limited search for a `"cwd"` string in the JSON tree.
fn find_cwd(v: &serde_json::Value, depth: u32) -> Option<String> {
    if depth > 6 {
        return None;
    }
    match v {
        serde_json::Value::Object(map) => {
            if let Some(c) = map.get("cwd").and_then(|c| c.as_str()) {
                let t = c.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
            // Check likely-nested spots first, then everything else.
            for key in ["payload", "session_meta", "info"] {
                if let Some(inner) = map.get(key) {
                    if let Some(found) = find_cwd(inner, depth + 1) {
                        return Some(found);
                    }
                }
            }
            for (k, inner) in map {
                if matches!(k.as_str(), "payload" | "session_meta" | "info") {
                    continue;
                }
                if let Some(found) = find_cwd(inner, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Array(arr) => arr.iter().find_map(|x| find_cwd(x, depth + 1)),
        _ => None,
    }
}

/// Codex rollout-mtime poller.
pub struct CodexPoller {
    pub source: Arc<dyn RolloutSource>,
    /// Only files with mtime within this window are emitted.
    pub recent_window: Duration,
}

impl CodexPoller {
    pub fn new(source: Arc<dyn RolloutSource>) -> Self {
        CodexPoller {
            source,
            recent_window: DEFAULT_RECENT_WINDOW,
        }
    }

    pub fn with_recent_window(mut self, window: Duration) -> Self {
        self.recent_window = window;
        self
    }

    /// Production constructor: `$CODEX_HOME` env or `~/.codex`.
    pub fn for_env_or_home(codex_home: Option<&Path>, home: &Path) -> Self {
        let root = codex_home
            .map(Path::to_path_buf)
            .unwrap_or_else(|| home.join(DEFAULT_CODEX_HOME));
        CodexPoller::new(Arc::new(FsRolloutSource::new(root.join("sessions"))))
    }
}

impl SessionPoller for CodexPoller {
    fn name(&self) -> &'static str {
        "codex"
    }

    fn poll(&self) -> PollReport {
        let mut report = PollReport::default();
        let files = match self.source.rollouts() {
            Ok(f) => f,
            Err(e) => {
                report
                    .warnings
                    .push(format!("codex rollouts unreadable: {e}"));
                return report;
            }
        };

        let now = SystemTime::now();
        let mut skipped_stale = 0u32;
        for rf in files {
            // mtime recency is the ONLY liveness signal Codex offers.
            let age = now.duration_since(rf.mtime).unwrap_or(Duration::ZERO);
            if age > self.recent_window {
                skipped_stale += 1;
                continue;
            }
            let Some(cwd) = rf
                .cwd
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
            else {
                // No cwd → nothing leaseable; still counts as a live
                // session signal, so note it rather than drop silently.
                report.warnings.push(format!(
                    "codex rollout {} has no cwd in first line",
                    rf.path.display()
                ));
                continue;
            };
            report.sessions.push(AgentSession {
                agent: "codex".into(),
                session_id: rf.session_id.clone(),
                state: "mtime_only".into(),
                worktree: None,
                cwd: Some(PathBuf::from(cwd)),
                registry: RegistryKind::CodexRollouts,
                pid: None,
                last_activity: Timestamp::from_millis(
                    rf.mtime
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0),
                ),
            });
        }
        if skipped_stale > 0 {
            report.warnings.push(format!(
                "codex: {skipped_stale} rollout files older than {}s skipped",
                self.recent_window.as_secs()
            ));
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::pollers::PollReport;
    use std::sync::Mutex;

    struct FakeSource(Mutex<Result<Vec<RolloutFile>, PollError>>);
    impl RolloutSource for FakeSource {
        fn rollouts(&self) -> Result<Vec<RolloutFile>, PollError> {
            match &*self.0.lock().unwrap() {
                Ok(v) => Ok(v.clone()),
                Err(e) => Err(PollError::new(e.to_string())),
            }
        }
    }

    fn rollout(cwd: Option<&str>, age: Duration) -> RolloutFile {
        RolloutFile {
            path: PathBuf::from("/cx/sessions/2026/12/03/rollout-1.jsonl"),
            session_id: "rollout-1".into(),
            mtime: SystemTime::now() - age,
            cwd: cwd.map(str::to_string),
        }
    }

    fn poller(files: Vec<RolloutFile>) -> CodexPoller {
        CodexPoller::new(Arc::new(FakeSource(Mutex::new(Ok(files)))))
    }

    #[test]
    fn recent_rollout_with_cwd_emits_mtime_only_evidence() {
        let p = poller(vec![rollout(Some("/repo/codex"), Duration::from_secs(60))]);
        let r: PollReport = p.poll();
        assert_eq!(r.sessions.len(), 1);
        let s = &r.sessions[0];
        assert_eq!(s.agent, "codex");
        assert_eq!(s.state, "mtime_only");
        assert_eq!(s.registry, RegistryKind::CodexRollouts);
        assert_eq!(s.cwd.as_deref(), Some(Path::new("/repo/codex")));
        assert!(s.pid.is_none());
        assert!(s.last_activity.as_millis() > 0);
    }

    #[test]
    fn stale_rollouts_filtered_by_recent_window() {
        let p = poller(vec![
            rollout(Some("/new"), Duration::from_secs(60)),
            rollout(Some("/old"), Duration::from_secs(48 * 3600)),
        ]);
        let r = p.poll();
        assert_eq!(r.sessions.len(), 1);
        assert_eq!(r.sessions[0].cwd.as_deref(), Some(Path::new("/new")));
        assert!(r.warnings.iter().any(|w| w.contains("skipped")));
    }

    #[test]
    fn rollout_without_cwd_warns_and_skips() {
        let p = poller(vec![rollout(None, Duration::from_secs(10))]);
        let r = p.poll();
        assert!(r.sessions.is_empty());
        assert_eq!(r.warnings.len(), 1);
    }

    #[test]
    fn source_error_degrades_to_warning() {
        let p = CodexPoller::new(Arc::new(FakeSource(Mutex::new(Err(PollError::new("io"))))));
        let r = p.poll();
        assert!(r.sessions.is_empty());
        assert!(!r.warnings.is_empty());
    }

    #[test]
    fn find_cwd_extracts_from_session_meta_payload() {
        let v = serde_json::json!({
            "timestamp": "2026-12-03T00:00:00Z",
            "type": "session_meta",
            "payload": {"id": "x", "cwd": "/work/proj"}
        });
        assert_eq!(find_cwd(&v, 0).as_deref(), Some("/work/proj"));
        let top = serde_json::json!({"cwd": "/top"});
        assert_eq!(find_cwd(&top, 0).as_deref(), Some("/top"));
        assert!(find_cwd(&serde_json::json!({"a":1}), 0).is_none());
    }

    #[test]
    fn fs_source_walks_nested_rollout_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("2026/12/03");
        std::fs::create_dir_all(&deep).unwrap();
        let f = deep.join("rollout-2026-12-03T00-00-00-abc.jsonl");
        std::fs::write(
            &f,
            "{\"type\":\"session_meta\",\"payload\":{\"cwd\":\"/real/cwd\"}}\n{\"x\":1}\n",
        )
        .unwrap();
        std::fs::write(deep.join("other.txt"), "x").unwrap();
        let src = FsRolloutSource::new(dir.path());
        let files = src.rollouts().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].cwd.as_deref(), Some("/real/cwd"));
        assert!(files[0].session_id.starts_with("rollout-"));
    }
}
