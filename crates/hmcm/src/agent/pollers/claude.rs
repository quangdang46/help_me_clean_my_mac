//! Claude fallback poller (spec §26.4 / §14.1, bead help_me_clean_my_mac-8im).
//!
//! Registry: `~/.claude/sessions/*.json` — one ephemeral JSON file per
//! live session, documented shape `{pid, sessionId, cwd, status}`
//! (adapters/agents/claude.toml `[[session_registry]] kind="json_dir"`).
//! Each poll re-reads the directory (cheap — the dir holds only live
//! session files); an optional FSEvents stream on the dir provides
//! early wake-up between intervals via [`ClaudePoller::start_watcher`].
//!
//! PID liveness is checked per file: a dead `pid` means the session
//! ended without SessionEnd (crash/cloud) — still emitted as evidence
//! with `state="ended"`/`"crashed"` so the agent layer can decide.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hmcm_core::clock::Timestamp;
use hmcm_core::lease::{AgentSession, RegistryKind};
use hmcm_macos::fsevents::{FseStream, FSEVENT_ID_SINCE_NOW, DEFAULT_LATENCY};

use super::{PidLiveness, PidProbe, PollError, PollReport, SessionPoller};

/// Default sessions dir (`{home}/.claude/sessions`).
pub const DEFAULT_CLAUDE_SESSIONS_DIR: &str = ".claude/sessions";

/// One parsed `*.json` session file. All fields optional — Claude's
/// file format is not schema-guaranteed; missing keys degrade.
#[derive(Clone, Debug, Default)]
pub struct ClaudeSessionFile {
    pub session_id: Option<String>,
    pub pid: Option<u32>,
    pub cwd: Option<String>,
    pub status: Option<String>,
    /// File mtime → last_activity (the documented JSON shape carries
    /// no timestamp of its own).
    pub mtime_ms: Option<i64>,
}

/// Directory+parse seam: list `*.json` session files and decode them.
/// Real impl uses `std::fs`; tests fake it (or use tempdirs).
pub trait ClaudeJsonSource: Send + Sync {
    /// Returns `(file_path, parsed)` pairs; unparseable files come back
    /// with `parsed=None` so the poller can warn per-file.
    fn session_files(&self) -> Result<Vec<(PathBuf, Option<ClaudeSessionFile>)>, PollError>;
}

/// Filesystem-backed source rooted at `dir` (`~/.claude/sessions`).
pub struct FsClaudeJsonSource {
    pub dir: PathBuf,
}

impl FsClaudeJsonSource {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FsClaudeJsonSource { dir: dir.into() }
    }
}

impl ClaudeJsonSource for FsClaudeJsonSource {
    fn session_files(
        &self,
    ) -> Result<Vec<(PathBuf, Option<ClaudeSessionFile>)>, PollError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(PollError::new(format!(
                    "claude sessions dir {}: {e}",
                    self.dir.display()
                )))
            }
        };
        let mut out = Vec::new();
        for ent in entries.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let mtime_ms = ent
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64);
            let parsed = std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| parse_session_json(&s, mtime_ms));
            out.push((path, parsed));
        }
        Ok(out)
    }
}

/// Tolerant JSON parse: documented keys `pid`, `sessionId`, `cwd`,
/// `status`; `session_id`/`id` accepted as id fallbacks.
/// Returns `None` only when the file isn't a JSON object at all.
pub fn parse_session_json(text: &str, mtime_ms: Option<i64>) -> Option<ClaudeSessionFile> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let obj = v.as_object()?;
    let get_str = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(|x| x.as_str()))
            .map(str::to_string)
    };
    Some(ClaudeSessionFile {
        session_id: get_str(&["sessionId", "session_id", "id"]),
        pid: obj
            .get("pid")
            .and_then(|p| p.as_u64())
            .and_then(|p| u32::try_from(p).ok()),
        cwd: get_str(&["cwd", "working_directory", "project_dir"]),
        status: get_str(&["status", "state"]),
        mtime_ms,
    })
}

/// Claude session poller: `~/.claude/sessions/*.json` + PID liveness.
///
/// `state` vocabulary:
/// - the file's own `status` string when present and PID is alive
///   ("busy", "idle", … are Claude's own words);
/// - `"ended"`    — file present but `pid` dead (SessionEnd missed);
/// - `"crashed"`  — file present, pid dead, and mtime is stale (>1h);
/// - `"unknown"`  — no pid or liveness undecidable.
pub struct ClaudePoller {
    pub source: Arc<dyn ClaudeJsonSource>,
    pub pid_probe: Arc<dyn PidProbe>,
}

/// Staleness threshold separating "ended" from "crashed" — heuristic:
/// a session file untouched for >1h with a dead pid is a crash remnant,
/// a fresh one is a just-exited session.
const CRASHED_STALE_MS: i64 = 60 * 60 * 1000;

impl ClaudePoller {
    pub fn new(source: Arc<dyn ClaudeJsonSource>, pid_probe: Arc<dyn PidProbe>) -> Self {
        ClaudePoller { source, pid_probe }
    }

    /// Production constructor for `~/.claude/sessions`.
    pub fn for_home(home: &Path) -> Self {
        ClaudePoller::new(
            Arc::new(FsClaudeJsonSource::new(home.join(DEFAULT_CLAUDE_SESSIONS_DIR))),
            Arc::new(super::ProcPidProbe),
        )
    }

    /// Optional FSEvents wake-up on the sessions dir (§26.4 "file
    /// watch"). Each delivered batch invokes `on_change` on the stream's
    /// serial queue — the daemon should treat it as "re-poll soon",
    /// not as evidence itself. Returns `None` when the dir is missing
    /// or FSEvents is unavailable (polling still covers everything).
    pub fn start_watcher(
        &self,
        dir: &Path,
        on_change: Box<dyn FnMut() + Send + 'static>,
    ) -> Option<FseStream> {
        if !dir.is_dir() || !hmcm_macos::fsevents::fsevents_supported(dir) {
            return None;
        }
        let mut cb = on_change;
        FseStream::start(dir, FSEVENT_ID_SINCE_NOW, DEFAULT_LATENCY, Box::new(
            move |_batch| cb(),
        ))
        .ok()
    }
}

impl SessionPoller for ClaudePoller {
    fn name(&self) -> &'static str {
        "claude"
    }

    fn poll(&self) -> PollReport {
        let mut report = PollReport::default();
        let files = match self.source.session_files() {
            Ok(f) => f,
            Err(e) => {
                report
                    .warnings
                    .push(format!("claude sessions unreadable: {e}"));
                return report;
            }
        };

        let now_ms = Timestamp::now_wall().as_millis();
        for (path, parsed) in files {
            let Some(f) = parsed else {
                report.warnings.push(format!(
                    "unparseable claude session file {}",
                    path.display()
                ));
                continue;
            };
            // Session id falls back to the file stem (`<id>.json`).
            let session_id = f.session_id.clone().or_else(|| {
                path.file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::to_string)
            });
            let Some(cwd) = f
                .cwd
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
            else {
                report.warnings.push(format!(
                    "claude session file {} without cwd skipped",
                    path.display()
                ));
                continue;
            };

            let state = match f.pid {
                Some(pid) => match self.pid_probe.liveness_for(pid, "claude") {
                    PidLiveness::Alive => {
                        f.status.clone().unwrap_or_else(|| "active".into())
                    }
                    PidLiveness::Dead => {
                        let stale = f
                            .mtime_ms
                            .map(|m| now_ms.saturating_sub(m) > CRASHED_STALE_MS)
                            .unwrap_or(false);
                        if stale {
                            "crashed".into()
                        } else {
                            "ended".into()
                        }
                    }
                    PidLiveness::Unknown => "unknown".into(),
                },
                None => f.status.clone().unwrap_or_else(|| "unknown".into()),
            };

            report.sessions.push(AgentSession {
                agent: "claude".into(),
                session_id: session_id.unwrap_or_default(),
                state,
                worktree: None,
                cwd: Some(PathBuf::from(cwd)),
                registry: RegistryKind::ClaudeSessionsDir,
                pid: f.pid,
                last_activity: Timestamp::from_millis(f.mtime_ms.unwrap_or(0)),
            });
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::pollers::{PollReport, PidProbe};
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FakeSource(Mutex<Vec<(PathBuf, Option<ClaudeSessionFile>)>>);
    impl ClaudeJsonSource for FakeSource {
        fn session_files(
            &self,
        ) -> Result<Vec<(PathBuf, Option<ClaudeSessionFile>)>, PollError> {
            Ok(self.0.lock().unwrap().clone())
        }
    }

    struct FakePids(HashMap<u32, PidLiveness>);
    impl PidProbe for FakePids {
        fn liveness(&self, pid: u32) -> PidLiveness {
            self.0.get(&pid).copied().unwrap_or(PidLiveness::Unknown)
        }
    }

    fn file(pid: Option<u32>, sid: &str, cwd: &str, status: &str) -> ClaudeSessionFile {
        ClaudeSessionFile {
            session_id: Some(sid.into()),
            pid,
            cwd: Some(cwd.into()),
            status: Some(status.into()),
            mtime_ms: Some(Timestamp::now_wall().as_millis()),
        }
    }

    fn poller(
        files: Vec<(PathBuf, Option<ClaudeSessionFile>)>,
        pids: &[(u32, PidLiveness)],
    ) -> ClaudePoller {
        ClaudePoller::new(
            Arc::new(FakeSource(Mutex::new(files))),
            Arc::new(FakePids(pids.iter().copied().collect())),
        )
    }

    #[test]
    fn live_session_keeps_claude_status() {
        let p = poller(
            vec![(
                PathBuf::from("/s/a.json"),
                Some(file(Some(1), "sess-a", "/repo", "busy")),
            )],
            &[(1, PidLiveness::Alive)],
        );
        let r: PollReport = p.poll();
        assert_eq!(r.sessions.len(), 1);
        let s = &r.sessions[0];
        assert_eq!(s.agent, "claude");
        assert_eq!(s.state, "busy"); // Claude's own status wins when alive
        assert_eq!(s.registry, RegistryKind::ClaudeSessionsDir);
        assert_eq!(s.cwd.as_deref(), Some(Path::new("/repo")));
        assert_eq!(s.pid, Some(1));
    }

    #[test]
    fn dead_pid_fresh_mtime_is_ended() {
        let mut f = file(Some(9), "sess-b", "/repo2", "idle");
        f.mtime_ms = Some(Timestamp::now_wall().as_millis()); // fresh
        let p = poller(
            vec![(PathBuf::from("/s/b.json"), Some(f))],
            &[(9, PidLiveness::Dead)],
        );
        let r = p.poll();
        assert_eq!(r.sessions[0].state, "ended");
    }

    #[test]
    fn dead_pid_stale_mtime_is_crashed() {
        let mut f = file(Some(9), "sess-c", "/repo3", "idle");
        f.mtime_ms = Some(Timestamp::now_wall().as_millis() - CRASHED_STALE_MS - 1);
        let p = poller(
            vec![(PathBuf::from("/s/c.json"), Some(f))],
            &[(9, PidLiveness::Dead)],
        );
        let r = p.poll();
        assert_eq!(r.sessions[0].state, "crashed");
    }

    #[test]
    fn unparseable_and_cwd_less_files_warn_not_crash() {
        let files = vec![
            (PathBuf::from("/s/bad.json"), None),
            (
                PathBuf::from("/s/nocwd.json"),
                Some(ClaudeSessionFile {
                    session_id: Some("x".into()),
                    pid: None,
                    cwd: None,
                    status: None,
                    mtime_ms: None,
                }),
            ),
        ];
        let r: PollReport = poller(files, &[]).poll();
        assert!(r.sessions.is_empty());
        assert_eq!(r.warnings.len(), 2);
    }

    #[test]
    fn parse_session_json_documented_shape() {
        let f = parse_session_json(
            r#"{"pid":1234,"sessionId":"abc-123","cwd":"/work/repo","status":"busy"}"#,
            Some(42),
        )
        .unwrap();
        assert_eq!(f.pid, Some(1234));
        assert_eq!(f.session_id.as_deref(), Some("abc-123"));
        assert_eq!(f.cwd.as_deref(), Some("/work/repo"));
        assert_eq!(f.status.as_deref(), Some("busy"));
        assert_eq!(f.mtime_ms, Some(42));
        // snake_case fallbacks
        let f2 = parse_session_json(r#"{"pid":1,"session_id":"s","cwd":"/x"}"#, None).unwrap();
        assert_eq!(f2.session_id.as_deref(), Some("s"));
        assert!(parse_session_json("not json", None).is_none());
        assert!(parse_session_json("[1,2]", None).is_none());
    }

    #[test]
    fn fs_source_reads_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("sess1.json"),
            r#"{"pid":1,"sessionId":"s1","cwd":"/tmp/x","status":"idle"}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("skip.txt"), "x").unwrap();
        let src = FsClaudeJsonSource::new(dir.path());
        let files = src.session_files().unwrap();
        assert_eq!(files.len(), 1);
        let (_, parsed) = &files[0];
        assert_eq!(parsed.as_ref().unwrap().cwd.as_deref(), Some("/tmp/x"));
    }
}
