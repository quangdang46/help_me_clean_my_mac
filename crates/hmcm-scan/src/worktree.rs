//! Worktree evidence collector — spec §10.3 / S23.7 / S43 (bead yuc).
//!
//! Collects the git-side evidence bundle for every worktree of a repo so the
//! §24 state machine (bead tnj) can drive Active → SuspectedIdle →
//! StaleCandidate → Reclaimable. Uses EXACTLY the verified command set from
//! spec §10.3/§43 — each command was chosen to avoid a known false-positive
//! trap; do not substitute "equivalent-looking" invocations:
//!
//!   * `worktree list --porcelain -z` — NUL-safe parse (paths with
//!     spaces/unicode/newlines survive).
//!   * `status --porcelain --ignored=matching` +
//!     `ls-files --others --ignored --exclude-standard --directory` — the
//!     SECOND command is the authoritative ignored-entry list; EVERY entry
//!     must match [`RegenerablePatterns`] or it lands in
//!     `git.ignored_non_regenerable` → `IgnoredNonRegenerable` veto
//!     (edge case #37: `.env` inside/alongside ignored output is the classic
//!     trap — "ignored" does NOT mean "safe to lose").
//!   * `rev-list --count HEAD --not --remotes` PAIRED WITH
//!     `cherry -v <upstream> HEAD` — rev-list alone produces a FALSE
//!     POSITIVE after a squash-merge (commits "unpushed" by SHA that are
//!     already upstream under a different SHA); `cherry` compares patch-ids
//!     and marks equivalents `-`. When `cherry` succeeds its `+` count is
//!     authoritative for `unpushed_count`.
//!   * `merge-base --is-ancestor HEAD <main>` detects merge/ff merges only;
//!     squash-merges need the tree-equality / simulated-merge checks
//!     (worktrunk 6-condition approach): `HEAD^{tree} == main^{tree}` and
//!     `git merge-tree --write-tree` producing `main^{tree}` unchanged.
//!   * Admin-dir state files `MERGE_HEAD|REBASE_HEAD|CHERRY_PICK_HEAD|
//!     rebase-merge/` (+ `REVERT_HEAD`, `rebase-apply/`, `BISECT_LOG` per
//!     §43) → `git.in_progress_op`.
//!   * `rev-parse --path-format=absolute --git-dir --git-common-dir
//!     --show-toplevel` resolves admin dirs — NEVER hand-construct
//!     `.git/worktrees/<id>` (edge cases #36/#45: `core.worktree`,
//!     `GIT_DIR`/`GIT_WORK_TREE` overrides, relative gitdir files).
//!
//! Hard rules (threat T24, spec §43):
//!   * git binary = absolute `/usr/bin/git`, else `/usr/bin/xcrun git`
//!     fallback — never trust a possibly-trojaned PATH git.
//!   * Every invocation: `--no-pager`, `-c core.fsmonitor=false`,
//!     `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`, inherited
//!     `GIT_DIR`/`GIT_WORK_TREE`/`GIT_COMMON_DIR` scrubbed, 15s timeout,
//!     NO network ops (`ls-remote` is forbidden in the scan path).
//!
//! Known gap (documented, not a deviation): `newest_mtime` /
//! `last_session_activity` are walker/lease-pipeline inputs — this module
//! leaves them `None`; the fd-relative walker owns filesystem mtimes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use hmcm_core::clock::Timestamp;
use hmcm_core::error::HmcmError;
use hmcm_core::skipreason::SkipReason;
use hmcm_core::verdict::GitEvidence;
use hmcm_core::worktree::{WorktreeEvidence, WorktreeState};

#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;

pub type Result<T> = std::result::Result<T, HmcmError>;

/// Spec §43: every git call bounded at 15s.
pub const GIT_TIMEOUT: Duration = Duration::from_secs(15);

const USR_BIN_GIT: &str = "/usr/bin/git";
const USR_BIN_XCRUN: &str = "/usr/bin/xcrun";

// ---------------------------------------------------------------------------
// Git subprocess runner (T24-hardened)
// ---------------------------------------------------------------------------

/// Resolved git executable. `/usr/bin/git` (Xcode CLT shim) preferred;
/// `/usr/bin/xcrun git` fallback. Cached — PATH is NEVER consulted.
fn git_program() -> &'static (PathBuf, bool) {
    static PROG: OnceLock<(PathBuf, bool)> = OnceLock::new();
    PROG.get_or_init(|| {
        let direct = PathBuf::from(USR_BIN_GIT);
        if direct.is_file() {
            (direct, false)
        } else {
            (PathBuf::from(USR_BIN_XCRUN), true)
        }
    })
}

/// Fresh `Command` for git with the mandated global flags. `dir` becomes
/// the `-C` working dir. Callers append the subcommand + args.
fn git_command(dir: &Path) -> Command {
    let (prog, via_xcrun) = git_program();
    let mut cmd = Command::new(prog);
    if *via_xcrun {
        cmd.arg("git");
    }
    cmd.arg("--no-pager")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-C")
        .arg(dir)
        // T24: never prompt, never consult askpass, never inherit a
        // caller's repo-redirect env (edge cases #36/#45).
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/bin/false")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR");
    cmd
}

/// Spawn `cmd`, bound it by `timeout` via a `try_wait` poll loop
/// (macOS has no `timeout(1)`), kill+reap on expiry. Nonzero exit is NOT
/// an error here — callers inspect `status` (many git probes are
/// expected to exit 1, e.g. `merge-base --is-ancestor`).
fn run_bounded(cmd: &mut Command, timeout: Duration) -> Result<Output> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HmcmError::Internal(
                        "git invocation exceeded 15s timeout".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HmcmError::Io(e));
            }
        }
    }
    Ok(child.wait_with_output()?)
}

/// Run `git -C <dir> <args>`; `Ok(Output)` on spawn+wait success regardless
/// of exit code.
fn git_output(dir: &Path, args: &[&str], timeout: Duration) -> Result<Output> {
    let mut cmd = git_command(dir);
    cmd.args(args);
    run_bounded(&mut cmd, timeout)
}

/// Run `git -C <dir> <args>`; `Ok(Some(stdout))` only on exit 0, with
/// trailing whitespace trimmed.
fn git_text(dir: &Path, args: &[&str], timeout: Duration) -> Result<Option<String>> {
    let out = git_output(dir, args, timeout)?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&out.stdout).trim_end().to_string()))
}

/// Run `git -C <dir> <args>` returning RAW stdout bytes (for `-z` output).
fn git_bytes(dir: &Path, args: &[&str], timeout: Duration) -> Result<Option<Vec<u8>>> {
    let out = git_output(dir, args, timeout)?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(Some(out.stdout))
}

// ---------------------------------------------------------------------------
// worktree list --porcelain -z parsing
// ---------------------------------------------------------------------------

/// One parsed record from `git worktree list --porcelain -z`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorktreeEntry {
    pub path: PathBuf,
    pub head_sha: Option<String>,
    /// Full ref e.g. `refs/heads/main`; `None` when detached.
    pub branch: Option<String>,
    pub detached: bool,
    pub bare: bool,
    pub locked: bool,
    pub lock_reason: Option<String>,
    pub prunable_reason: Option<String>,
}

/// Parse `git worktree list --porcelain -z` output.
///
/// With `-z` every attribute line is NUL-terminated (paths are NOT quoted)
/// and an empty token separates worktree blocks. Verified against git
/// 2.54: `worktree <path>\0HEAD <sha>\0branch <ref>\0\0…`.
pub fn parse_worktree_list_z(bytes: &[u8]) -> Vec<WorktreeEntry> {
    let mut out = Vec::new();
    let mut cur: Option<WorktreeEntry> = None;
    for token in bytes.split(|b| *b == 0) {
        if token.is_empty() {
            if let Some(e) = cur.take() {
                out.push(e);
            }
            continue;
        }
        // Field lines are ASCII; the `worktree ` path payload may be
        // arbitrary bytes (unicode/newlines) — split on the first space.
        let sp = token.iter().position(|b| *b == b' ');
        let (key, val) = match sp {
            Some(i) => (&token[..i], &token[i + 1..]),
            None => (token, &[][..]),
        };
        let key = String::from_utf8_lossy(key);
        match key.as_ref() {
            "worktree" => {
                if let Some(e) = cur.take() {
                    out.push(e);
                }
                #[cfg(unix)]
                let path = PathBuf::from(OsString::from_vec(val.to_vec()));
                #[cfg(not(unix))]
                let path = PathBuf::from(String::from_utf8_lossy(val).into_owned());
                cur = Some(WorktreeEntry {
                    path,
                    ..Default::default()
                });
            }
            "HEAD" => {
                if let Some(e) = cur.as_mut() {
                    e.head_sha = Some(String::from_utf8_lossy(val).into_owned());
                }
            }
            "branch" => {
                if let Some(e) = cur.as_mut() {
                    e.branch = Some(String::from_utf8_lossy(val).into_owned());
                    e.detached = false;
                }
            }
            "detached" => {
                if let Some(e) = cur.as_mut() {
                    e.detached = true;
                    e.branch = None;
                }
            }
            "bare" => {
                if let Some(e) = cur.as_mut() {
                    e.bare = true;
                }
            }
            "locked" => {
                if let Some(e) = cur.as_mut() {
                    e.locked = true;
                    if !val.is_empty() {
                        e.lock_reason = Some(String::from_utf8_lossy(val).into_owned());
                    }
                }
            }
            "prunable" => {
                if let Some(e) = cur.as_mut() {
                    e.prunable_reason =
                        Some(String::from_utf8_lossy(val).into_owned());
                }
            }
            _ => {}
        }
    }
    if let Some(e) = cur.take() {
        out.push(e);
    }
    out
}

/// `git -C <repo> worktree list --porcelain -z` — the ONLY inventory
/// command (spec §10.3). A failed listing is `Err` so callers never
/// mistake it for "no worktrees".
pub fn list_worktrees(repo: &Path) -> Result<Vec<WorktreeEntry>> {
    let bytes = git_bytes(
        repo,
        &["worktree", "list", "--porcelain", "-z"],
        GIT_TIMEOUT,
    )?
    .ok_or_else(|| {
        HmcmError::Internal(format!(
            "git worktree list failed for {}",
            repo.display()
        ))
    })?;
    Ok(parse_worktree_list_z(&bytes))
}

/// `git -C <repo> worktree remove <worktree>` — PLAIN, NEVER `--force`
/// in any form (spec §24.2/S51.2, bead e3l, review P0.6). A locked,
/// dirty, or submodule-populated worktree makes git REFUSE; that refusal
/// is the correct outcome — callers abort and preserve, and must never
/// retry with escalated flags. The concurrency guard is the hmcm
/// meta-lock `lock:<canon>`; `git worktree lock` is reserved exclusively
/// for the deferred two-sided quarantine-hold protocol (S10.2) and is
/// NEVER issued on this path.
///
/// `Err` carries git's stderr tail for the ledger; nonzero exit is a
/// refusal, not an infra failure.
pub fn worktree_remove(repo: &Path, worktree: &Path) -> Result<()> {
    let mut cmd = git_command(repo);
    cmd.arg("worktree")
        .arg("remove")
        // OsStr-safe: paths with non-UTF8 bytes survive unmolested.
        .arg(worktree.as_os_str());
    let out = run_bounded(&mut cmd, GIT_TIMEOUT)?;
    if out.status.success() {
        return Ok(());
    }
    Err(HmcmError::Internal(format!(
        "git worktree remove refused for {}: {}",
        worktree.display(),
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

/// One `git worktree prune` candidate (REPORT_ONLY — spec §24.2 v2.2 /
/// edge case 4.3). `git worktree prune` has NO per-path arguments and a
/// dry-run→real-prune sequence is racy, so v1 NEVER auto-prunes: the
/// daemon lists candidates + git's own reasons for user visibility only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneCandidate {
    /// Worktree path as recorded in the repo's admin metadata.
    pub path: PathBuf,
    /// git's porcelain `prunable` reason string.
    pub reason: String,
}

/// REPORT_ONLY prune listing: every porcelain entry carrying a
/// `prunable` attribute, with git's reason. Auto-prune is deferred until
/// a provably atomic mechanism exists — this function mutates NOTHING.
pub fn prune_candidates(repo: &Path) -> Result<Vec<PruneCandidate>> {
    Ok(list_worktrees(repo)?
        .into_iter()
        .filter_map(|e| {
            e.prunable_reason.map(|reason| PruneCandidate {
                path: e.path,
                reason,
            })
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Regenerable-pattern matching (ignored-entry veto, edge case #37)
// ---------------------------------------------------------------------------

/// Glob-ish matcher for ignored worktree entries. Semantics:
///   * a trailing `/` on the PATTERN marks a directory-only pattern;
///     `ls-files --directory` emits ignored dirs WITH a trailing `/`, so
///     `target/` never matches a file named `target`;
///   * pattern core (sans trailing `/`) WITHOUT `/` matches the entry's
///     basename at any depth (gitignore-like);
///   * pattern core WITH `/` matches the repo-relative path;
///   * `*` = any chars except `/`, `**` = any chars incl `/`,
///     `?` = one non-`/` char.
///
/// Conservative default: common regenerable build/tool output ONLY.
/// Anything unrecognized → `IgnoredNonRegenerable` veto (fail-safe).
#[derive(Clone, Debug)]
pub struct RegenerablePatterns {
    pub patterns: Vec<String>,
}

impl Default for RegenerablePatterns {
    fn default() -> Self {
        RegenerablePatterns {
            patterns: vec![
                // rust / go / jvm build output
                "target/".into(),
                "build/".into(),
                "dist/".into(),
                "out/".into(),
                "bin/".into(),
                "obj/".into(),
                "*.o".into(),
                "*.class".into(),
                "*.pyc".into(),
                "*.pyo".into(),
                // js/ts toolchains
                "node_modules/".into(),
                ".next/".into(),
                ".nuxt/".into(),
                ".turbo/".into(),
                ".parcel-cache/".into(),
                ".svelte-kit/".into(),
                "coverage/".into(),
                ".nyc_output/".into(),
                // python
                "__pycache__/".into(),
                ".venv/".into(),
                "venv/".into(),
                ".pytest_cache/".into(),
                ".mypy_cache/".into(),
                ".ruff_cache/".into(),
                ".hypothesis/".into(),
                // swift/xcode
                "DerivedData/".into(),
                ".build/".into(),
                // caches / vendored tool dirs
                ".cache/".into(),
                ".gradle/".into(),
                ".dart_tool/".into(),
                "Pods/".into(),
                ".bundle/".into(),
                // os noise
                ".DS_Store".into(),
                "Thumbs.db".into(),
            ],
        }
    }
}

impl RegenerablePatterns {
    /// `true` iff `entry` (repo-relative; dirs end with `/`) is covered by
    /// at least one regenerable pattern.
    pub fn is_match(&self, entry: &str) -> bool {
        self.patterns.iter().any(|p| match_one(p, entry))
    }
}

/// Match ONE pattern against ONE entry. See [`RegenerablePatterns`] for
/// the semantics.
fn match_one(pattern: &str, entry: &str) -> bool {
    let pat_dir = pattern.ends_with('/');
    let ent_dir = entry.ends_with('/');
    if pat_dir != ent_dir {
        return false;
    }
    let pat_core = pattern.trim_end_matches('/');
    let ent_core = entry.trim_end_matches('/');
    if !pat_core.contains('/') {
        // basename pattern: match last path component at any depth
        let base = ent_core.rsplit('/').next().unwrap_or(ent_core);
        return glob_match(pat_core.as_bytes(), base.as_bytes());
    }
    glob_match(pat_core.as_bytes(), ent_core.as_bytes())
}

/// Glob matcher: `*`/`?` never cross `/`; `**` crosses `/`.
fn glob_match(pat: &[u8], txt: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (usize::MAX, 0usize);
    while t < txt.len() {
        if p < pat.len() {
            match pat[p] {
                b'*' => {
                    let double = pat.get(p..p + 2) == Some(b"**");
                    star_p = p;
                    star_t = t;
                    p += if double { 2 } else { 1 };
                    // "**/" also matches zero directories
                    if double && p < pat.len() && pat[p] == b'/' {
                        p += 1;
                    }
                    continue;
                }
                b'?' if txt[t] != b'/' => {
                    p += 1;
                    t += 1;
                    continue;
                }
                c if c == txt[t] => {
                    p += 1;
                    t += 1;
                    continue;
                }
                _ => {}
            }
        }
        // mismatch → backtrack to most recent '*'
        if star_p == usize::MAX {
            return false;
        }
        let double = pat.get(star_p..star_p + 2) == Some(b"**");
        if !double && txt[star_t] == b'/' {
            return false; // single '*' cannot cross '/'
        }
        star_t += 1;
        t = star_t;
        p = if double {
            let mut q = star_p + 2;
            if q < pat.len() && pat[q] == b'/' {
                q += 1;
            }
            q
        } else {
            star_p + 1
        };
    }
    // consume trailing '*'s
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

/// Undo git's C-style quoting for non-`-z` output (`ls-files`, `status`).
/// Returns the line unchanged when it isn't quoted.
fn unquote_git_path(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() < 2 || b[0] != b'"' || b[b.len() - 1] != b'"' {
        return s.to_string();
    }
    let inner = &b[1..b.len() - 1];
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        if inner[i] == b'\\' && i + 1 < inner.len() {
            i += 1;
            match inner[i] {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'v' => out.push(0x0b),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                c @ b'0'..=b'7' => {
                    let mut val = (c - b'0') as u32;
                    let mut n = 1;
                    while n < 3
                        && i + 1 < inner.len()
                        && (b'0'..=b'7').contains(&inner[i + 1])
                    {
                        i += 1;
                        val = val * 8 + (inner[i] - b'0') as u32;
                        n += 1;
                    }
                    out.push(val as u8);
                }
                other => out.push(other),
            }
            i += 1;
        } else {
            out.push(inner[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// In-progress op detection (admin dir state files)
// ---------------------------------------------------------------------------

/// Canonicalize when possible; fall back to the lexical path (a deleted
/// worktree cannot be canonicalized — callers compare what git recorded).
fn canon_lenient(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Map admin-dir state files → `GitEvidence.in_progress_op` token.
/// Order is deterministic; first hit wins. File-vs-dir agnostic (covers
/// `rebase-merge/` and `rebase-apply/` directories).
fn detect_in_progress_op(git_dir: &Path) -> Option<String> {
    let checks: &[(&str, &str)] = &[
        ("MERGE_HEAD", "merge"),
        ("CHERRY_PICK_HEAD", "cherry-pick"),
        ("REVERT_HEAD", "revert"),
        ("REBASE_HEAD", "rebase"),
        ("rebase-merge", "rebase"),
        ("rebase-apply", "rebase"),
        ("BISECT_LOG", "bisect"),
    ];
    for (name, op) in checks {
        let p = git_dir.join(name);
        if p.exists() {
            return Some((*op).to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------

/// Worktree evidence collector. Stateless apart from the regenerable
/// pattern set; safe to share across repos.
#[derive(Clone, Debug)]
pub struct WorktreeCollector {
    pub regenerable: RegenerablePatterns,
    /// Per-command timeout (spec §43: 15s).
    pub timeout: Duration,
    /// Optional override for the "main" ref used by merged-detection.
    /// `None` → auto-detect `refs/heads/main`, then `refs/heads/master`.
    pub main_ref: Option<String>,
}

impl Default for WorktreeCollector {
    fn default() -> Self {
        WorktreeCollector {
            regenerable: RegenerablePatterns::default(),
            timeout: GIT_TIMEOUT,
            main_ref: None,
        }
    }
}

impl WorktreeCollector {
    /// Collect [`WorktreeEvidence`] for EVERY worktree of `repo`
    /// (including the primary checkout itself — it appears first in
    /// `worktree list`).
    pub fn collect(&self, repo: &Path) -> Result<Vec<WorktreeEvidence>> {
        let entries = list_worktrees(repo)?;
        let main_ref = self.resolve_main_ref(repo);
        let mut out = Vec::with_capacity(entries.len());
        for e in &entries {
            out.push(self.collect_one(repo, e, main_ref.as_deref()));
        }
        Ok(out)
    }

    /// Evidence for ONE worktree — the L4-revalidation path (bead e3l).
    /// `worktree` need not be canonical; it is matched against porcelain
    /// paths by canonical equality. `Err(NotFound)` when the path is not
    /// a registered worktree of `repo` — callers must never mistake that
    /// for "clean".
    pub fn collect_worktree(
        &self,
        repo: &Path,
        worktree: &Path,
    ) -> Result<WorktreeEvidence> {
        let entries = list_worktrees(repo)?;
        let want = canon_lenient(worktree);
        let entry = entries
            .iter()
            .find(|e| canon_lenient(&e.path) == want)
            .ok_or_else(|| {
                HmcmError::NotFound(format!(
                    "not a worktree of {}: {}",
                    repo.display(),
                    worktree.display()
                ))
            })?;
        let main_ref = self.resolve_main_ref(repo);
        Ok(self.collect_one(repo, entry, main_ref.as_deref()))
    }

    /// Resolve the comparison ref for merged-detection: explicit override,
    /// else `refs/heads/main`, then `refs/heads/master`, else `None`.
    fn resolve_main_ref(&self, repo: &Path) -> Option<String> {
        if let Some(m) = &self.main_ref {
            return Some(m.clone());
        }
        for cand in ["refs/heads/main", "refs/heads/master"] {
            let ok = git_text(
                repo,
                &["rev-parse", "--verify", "--quiet", cand],
                self.timeout,
            )
            .ok()
            .flatten()
            .is_some();
            if ok {
                return Some(cand.trim_start_matches("refs/heads/").to_string());
            }
        }
        None
    }

    /// Evidence for ONE worktree. Per-command failures degrade to `None`
    /// fields — a flaky probe must never kill the whole scan; hard vetoes
    /// still accumulate in `vetoes`.
    fn collect_one(
        &self,
        repo: &Path,
        entry: &WorktreeEntry,
        main_ref: Option<&str>,
    ) -> WorktreeEvidence {
        let wt = &entry.path;
        let collected_at = Timestamp::now_wall();
        let mut vetoes: Vec<SkipReason> = Vec::new();
        let mut git = GitEvidence {
            is_worktree: true,
            is_bare: entry.bare,
            locked: entry.locked,
            head_sha: entry.head_sha.clone(),
            branch: entry.branch.clone(),
            ..Default::default()
        };

        if entry.locked {
            vetoes.push(SkipReason::WorktreeLocked);
        }
        if entry.prunable_reason.is_some() || !wt.exists() {
            vetoes.push(SkipReason::PathGone);
        }

        // ---- identity: rev-parse resolves admin dirs — NEVER hand-built
        // (edge cases #36/#45).
        let (git_dir, common_dir) = self.resolve_git_dirs(wt);
        if let Some(gd) = &git_dir {
            if let Some(op) = detect_in_progress_op(gd) {
                git.in_progress_op = Some(op.clone());
                vetoes.push(SkipReason::WorktreeInProgressOp);
            }
        }

        // ---- per-worktree probes only make sense for a live worktree
        if entry.bare || !wt.is_dir() {
            return WorktreeEvidence {
                path: wt.clone(),
                repo: repo.to_path_buf(),
                git_dir,
                common_dir,
                head_sha: entry.head_sha.clone(),
                branch: entry.branch.clone(),
                detached: entry.detached,
                bare: entry.bare,
                locked: entry.locked,
                lock_reason: entry.lock_reason.clone(),
                prunable_reason: entry.prunable_reason.clone(),
                state: WorktreeState::EvidenceGathering,
                git,
                newest_mtime: None, // walker-owned (§10.3 gap, documented)
                last_session_activity: None,
                collected_at,
                vetoes,
            };
        }

        // ---- dirty in one status pass (§10.3). `!!` lines are ignored
        // entries — not dirt; everything else counts.
        if let Some(status) = git_text(
            wt,
            &["status", "--porcelain", "--ignored=matching"],
            self.timeout,
        )
        .ok()
        .flatten()
        {
            git.dirty = Some(status.lines().any(|l| !l.starts_with("!!")));
        }

        // ---- ignored entries: EVERY one must match regenerable_patterns
        // else IgnoredNonRegenerable (edge case #37 — `.env` trap).
        if let Some(listing) = git_text(
            wt,
            &[
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "--directory",
            ],
            self.timeout,
        )
        .ok()
        .flatten()
        {
            for raw in listing.lines() {
                if raw.is_empty() {
                    continue;
                }
                let entry_path = unquote_git_path(raw);
                if !self.regenerable.is_match(&entry_path) {
                    git.ignored_non_regenerable.push(entry_path);
                }
            }
        }
        if !git.ignored_non_regenerable.is_empty() {
            vetoes.push(SkipReason::IgnoredNonRegenerable);
        }

        // ---- submodules: populated submodules veto ALL auto-ops
        // (§10.2/§23.7). `submodule status` is read-only, no network.
        if let Some(subs) =
            git_text(wt, &["submodule", "status", "--recursive"], self.timeout)
                .ok()
                .flatten()
        {
            git.has_submodules = !subs.trim().is_empty();
            if git.has_submodules {
                vetoes.push(SkipReason::WorktreeSubmodules);
            }
        }

        // ---- unpushed commits: rev-list count PAIRED WITH cherry patch-id
        // (edge case #38 — squash-merge false positive).
        self.collect_unpushed(wt, &mut git);
        if git.unpushed_count.unwrap_or(0) > 0 {
            vetoes.push(SkipReason::UnpushedCommits);
        }

        // ---- merged-into-main: merge-base (merge/ff) + tree-equality +
        // simulated merge for squash-merges (worktrunk 6-condition).
        // All probes run with `-C <wt>` so `HEAD` is the WORKTREE's head.
        if let Some(main) = main_ref {
            git.merged_into_main = self.check_merged(wt, main);
        }

        WorktreeEvidence {
            path: wt.clone(),
            repo: repo.to_path_buf(),
            git_dir,
            common_dir,
            head_sha: entry.head_sha.clone(),
            branch: entry.branch.clone(),
            detached: entry.detached,
            bare: entry.bare,
            locked: entry.locked,
            lock_reason: entry.lock_reason.clone(),
            prunable_reason: entry.prunable_reason.clone(),
            state: WorktreeState::EvidenceGathering,
            git,
            newest_mtime: None,
            last_session_activity: None,
            collected_at,
            vetoes,
        }
    }

    /// `rev-parse --path-format=absolute --git-dir --git-common-dir
    /// --show-toplevel` (spec §43). `--show-toplevel` fails on bare repos
    /// and missing worktrees, so fall back to the two-dir form; the
    /// worktree path itself is already known from porcelain.
    fn resolve_git_dirs(&self, wt: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
        let full = git_text(
            wt,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-dir",
                "--git-common-dir",
                "--show-toplevel",
            ],
            self.timeout,
        )
        .ok()
        .flatten();
        let text = match full {
            Some(s) => Some(s),
            None => git_text(
                wt,
                &["rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir"],
                self.timeout,
            )
            .ok()
            .flatten(),
        };
        let Some(text) = text else {
            return (None, None);
        };
        // order: git-dir, common-dir, [toplevel]
        let mut lines = text.lines();
        let git_dir = lines.next().map(PathBuf::from);
        let common_dir = lines.next().map(PathBuf::from);
        (git_dir, common_dir)
    }

    /// Unpushed-commit evidence: `rev-list --count HEAD --not --remotes`
    /// (works detached, no upstream needed) then, when `@{u}` resolves,
    /// `cherry -v <upstream> HEAD` whose `+` lines are the patch-unique
    /// remainder — `-` lines are already upstream under a different SHA
    /// (squash-merge, edge case #38). Cherry success ⇒ its count wins.
    fn collect_unpushed(&self, wt: &Path, git: &mut GitEvidence) {
        let raw = git_text(
            wt,
            &["rev-list", "--count", "HEAD", "--not", "--remotes"],
            self.timeout,
        )
        .ok()
        .flatten()
        .and_then(|s| s.trim().parse::<u64>().ok());
        git.unpushed_count = raw;

        // upstream ref for cherry + reporting
        let upstream = git_text(
            wt,
            &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
            self.timeout,
        )
        .ok()
        .flatten();
        git.upstream = upstream.clone();

        let Some(up) = upstream else { return };
        let Some(listing) = git_text(wt, &["cherry", "-v", &up, "HEAD"], self.timeout)
            .ok()
            .flatten()
        else {
            return;
        };
        let plus = listing.lines().filter(|l| l.starts_with('+')).count() as u64;
        // patch-id authoritative: '+' = truly not upstream
        git.unpushed_count = Some(plus);
    }

    /// merged-into-main detection (spec §10.3 + worktrunk 6-condition):
    ///   1. `merge-base --is-ancestor HEAD <main>` → merge/ff merged.
    ///   2. `HEAD^{tree} == <main>^{tree}` → squash-merge produced an
    ///      identical tree.
    ///   3. `cherry <main> HEAD` with zero `+` lines → every commit is
    ///      patch-equivalent upstream.
    ///   4. simulated merge: `merge-tree --write-tree` of HEAD into main
    ///      reproduces `main^{tree}` unchanged → HEAD adds nothing.
    /// Returns `None` when undeterminable (missing objects, old git).
    fn check_merged(&self, wt: &Path, main: &str) -> Option<bool> {
        // 1. merge-base --is-ancestor: exit 0 = ancestor, 1 = not
        let out = git_output(
            wt,
            &["merge-base", "--is-ancestor", "HEAD", main],
            self.timeout,
        )
        .ok()?;
        if out.status.success() {
            return Some(true);
        }
        match out.status.code() {
            Some(0) | Some(1) => {}
            _ => return None,
        }

        // main's tree (linked worktrees share the object store —
        // `-C <wt>` resolves `main` fine)
        let main_tree = git_text(
            wt,
            &["rev-parse", "--verify", &format!("{main}^{{tree}}")],
            self.timeout,
        )
        .ok()
        .flatten();

        // 2. tree equality (squash-merge landing identical content)
        let head_tree =
            git_text(wt, &["rev-parse", "--verify", "HEAD^{tree}"], self.timeout)
                .ok()
                .flatten();
        if let (Some(h), Some(m)) = (&head_tree, &main_tree) {
            if h == m {
                return Some(true);
            }
        }

        // 3. patch-equivalence vs main (cherry: '-' = already upstream)
        if let Some(listing) = git_text(wt, &["cherry", main, "HEAD"], self.timeout)
            .ok()
            .flatten()
        {
            if !listing.lines().any(|l| l.starts_with('+')) {
                return Some(true);
            }
        }

        // 4. simulated merge (worktrunk 6-condition): merge HEAD into
        //    main; if the resulting tree equals main's tree, HEAD adds
        //    nothing → merged. Needs git ≥ 2.38 (`merge-tree --write-tree`).
        if let (Some(mb), Some(mt)) = (
            git_text(wt, &["merge-base", main, "HEAD"], self.timeout)
                .ok()
                .flatten(),
            main_tree,
        ) {
            let merged_tree = git_text(
                wt,
                &[
                    "merge-tree",
                    "--write-tree",
                    "--merge-base",
                    mb.trim(),
                    main,
                    "HEAD",
                ],
                self.timeout,
            )
            .ok()
            .flatten();
            if let Some(t) = merged_tree {
                // first stdout line is the written tree OID
                let first = t.lines().next().unwrap_or("").trim();
                if !first.is_empty() && mt == first {
                    return Some(true);
                }
            }
        }

        Some(false)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- porcelain -z parsing -------------------------------------------------

    #[test]
    fn parse_z_basic_two_worktrees() {
        let bytes = b"worktree /repo\0HEAD aaa111\0branch refs/heads/main\0\0worktree /wt one\0HEAD bbb222\0detached\0\0";
        let v = parse_worktree_list_z(bytes);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].path, PathBuf::from("/repo"));
        assert_eq!(v[0].head_sha.as_deref(), Some("aaa111"));
        assert_eq!(v[0].branch.as_deref(), Some("refs/heads/main"));
        assert!(!v[0].detached);
        assert_eq!(v[1].path, PathBuf::from("/wt one")); // space survives -z
        assert!(v[1].detached);
        assert_eq!(v[1].branch, None);
    }

    #[test]
    fn parse_z_flags_and_reasons() {
        let bytes = b"worktree /bare\0HEAD ccc\0bare\0\0worktree /locked\0HEAD ddd\0branch refs/heads/x\0locked reason: hmcm hold\0\0worktree /gone\0HEAD eee\0branch refs/heads/y\0prunable gitdir file points to non-existent location\0\0";
        let v = parse_worktree_list_z(bytes);
        assert_eq!(v.len(), 3);
        assert!(v[0].bare);
        assert!(v[1].locked);
        assert_eq!(v[1].lock_reason.as_deref(), Some("reason: hmcm hold"));
        assert_eq!(
            v[2].prunable_reason.as_deref(),
            Some("gitdir file points to non-existent location")
        );
    }

    #[test]
    fn parse_z_empty_and_trailing() {
        assert!(parse_worktree_list_z(b"").is_empty());
        let v = parse_worktree_list_z(b"worktree /r\0HEAD a\0branch refs/heads/m\0\0");
        assert_eq!(v.len(), 1);
    }

    // -- glob matcher ---------------------------------------------------------

    #[test]
    fn glob_dir_vs_file() {
        // pattern "target/" must not match file "target"
        assert!(!match_one("target/", "target"));
        assert!(match_one("target/", "target/"));
        // basename pattern matches at any depth
        assert!(match_one("*.pyc", "a/b/x.pyc"));
        assert!(match_one("target/", "crates/foo/target/"));
        assert!(match_one("**/cache/", "a/b/cache/"));
        assert!(match_one("node_modules/", "node_modules/"));
        assert!(!match_one("node_modules/", "src/node_modules_file/"));
        // full-path pattern
        assert!(match_one("a/b/out/", "a/b/out/"));
        assert!(!match_one("a/b/out/", "x/a/b/out/"));
    }

    #[test]
    fn glob_star_semantics() {
        assert!(glob_match(b"a*b", b"axxb"));
        assert!(!glob_match(b"a*b", b"a/b")); // * doesn't cross /
        assert!(glob_match(b"a**b", b"a/x/y/b"));
        assert!(glob_match(b"**/x", b"a/b/x"));
        assert!(glob_match(b"foo?", b"foox"));
        assert!(!glob_match(b"foo?", b"fooxx"));
    }

    #[test]
    fn regenerable_defaults_cover_build_output() {
        let p = RegenerablePatterns::default();
        for e in [
            "target/",
            "crates/x/node_modules/",
            "pkg/dist/",
            ".venv/",
            "src/__pycache__/",
            "a/b/x.pyc",
            ".DS_Store",
        ] {
            assert!(p.is_match(e), "expected match: {e}");
        }
        for e in [".env", "secrets/", "src/main.rs", "docs/"] {
            assert!(!p.is_match(e), "expected NO match: {e}");
        }
    }

    // -- unquote ----------------------------------------------------------------

    #[test]
    fn unquote_c_style() {
        assert_eq!(unquote_git_path("plain"), "plain");
        assert_eq!(unquote_git_path("\"a\\tb\""), "a\tb");
        assert_eq!(unquote_git_path("\"a\\nb\""), "a\nb");
        assert_eq!(unquote_git_path("\"a\\\\b\""), "a\\b");
        assert_eq!(unquote_git_path("\"\\303\\251\""), "é");
        assert_eq!(unquote_git_path("\"unterminated"), "\"unterminated");
    }

    // -- in-progress detection ---------------------------------------------------

    #[test]
    fn in_progress_ops() {
        let tmp = tempfile::tempdir().unwrap();
        let gd = tmp.path();
        assert_eq!(detect_in_progress_op(gd), None);
        std::fs::write(gd.join("MERGE_HEAD"), "deadbeef").unwrap();
        assert_eq!(detect_in_progress_op(gd).as_deref(), Some("merge"));
        std::fs::remove_file(gd.join("MERGE_HEAD")).unwrap();
        std::fs::create_dir(gd.join("rebase-merge")).unwrap();
        assert_eq!(detect_in_progress_op(gd).as_deref(), Some("rebase"));
        std::fs::remove_dir(gd.join("rebase-merge")).unwrap();
        std::fs::write(gd.join("CHERRY_PICK_HEAD"), "cafe").unwrap();
        assert_eq!(detect_in_progress_op(gd).as_deref(), Some("cherry-pick"));
    }

    // -- integration: real git repos ---------------------------------------------

    /// git canonicalizes worktree paths (e.g. /var → /private/var on
    /// macOS); compare canonically.
    fn canon(p: &Path) -> PathBuf {
        std::fs::canonicalize(p).unwrap()
    }

    fn fixture() -> hmcm_testkit::mockgit::GitFixture {
        hmcm_testkit::mockgit::GitFixture::new().expect("fixture")
    }

    #[test]
    fn collect_finds_all_worktrees() {
        let fx = fixture();
        let wt = fx.add_worktree("wt1", Some("feature")).unwrap();
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        assert_eq!(ev.len(), 2);
        // main worktree first
        assert_eq!(ev[0].path, canon(&fx.repo));
        assert!(ev[0].branch.as_deref().unwrap().contains("main"));
        // linked worktree
        let e1 = ev.iter().find(|e| e.path == canon(&wt)).expect("wt1 evidence");
        assert!(e1.git.is_worktree);
        assert!(!e1.bare);
        assert!(e1.branch.as_deref().unwrap().contains("feature"));
        assert!(e1.git_dir.is_some());
        assert!(e1.common_dir.is_some());
        // git_dir resolved by git under repo/.git — never hand-built
        assert!(e1
            .git_dir
            .as_ref()
            .unwrap()
            .starts_with(canon(&fx.repo).join(".git")));
        assert_eq!(e1.state, WorktreeState::EvidenceGathering);
    }

    #[test]
    fn dirty_and_untracked_detection() {
        let fx = fixture();
        let wt = fx.add_worktree("wt2", Some("dirtybr")).unwrap();
        std::fs::write(wt.join("newfile.txt"), "x").unwrap();
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e = ev.iter().find(|e| e.path == canon(&wt)).unwrap();
        assert_eq!(e.git.dirty, Some(true));
    }

    #[test]
    fn ignored_non_regenerable_env_veto() {
        let fx = fixture();
        // .env ignored → IgnoredNonRegenerable (edge case #37)
        fx.commit_file(".gitignore", ".env\nsecrets/\n", "ignore env").unwrap();
        let wt = fx.add_worktree("wt3", Some("envbr")).unwrap();
        std::fs::write(wt.join(".env"), "TOKEN=1").unwrap();
        std::fs::create_dir_all(wt.join("secrets")).unwrap();
        std::fs::write(wt.join("secrets/key.pem"), "k").unwrap();
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e = ev.iter().find(|e| e.path == canon(&wt)).unwrap();
        assert!(e.git.ignored_non_regenerable.iter().any(|p| p == ".env"));
        assert!(e
            .git
            .ignored_non_regenerable
            .iter()
            .any(|p| p == "secrets/"));
        assert!(e.vetoes.contains(&SkipReason::IgnoredNonRegenerable));
    }

    #[test]
    fn ignored_regenerable_passes() {
        let fx = fixture();
        fx.commit_file(".gitignore", "target/\n", "ignore target").unwrap();
        let wt = fx.add_worktree("wt4", Some("tgtbr")).unwrap();
        std::fs::create_dir_all(wt.join("target")).unwrap();
        std::fs::write(wt.join("target/out.o"), "x").unwrap();
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e = ev.iter().find(|e| e.path == canon(&wt)).unwrap();
        assert!(e.git.ignored_non_regenerable.is_empty());
        assert!(!e.vetoes.contains(&SkipReason::IgnoredNonRegenerable));
    }

    #[test]
    fn unpushed_commits_counted() {
        let fx = fixture();
        let wt = fx.add_worktree("wt5", Some("unpushedbr")).unwrap();
        std::fs::write(wt.join("wip.txt"), "wip").unwrap();
        git_in(&wt, &["add", "-A"]);
        git_in(&wt, &["commit", "-qm", "wip commit"]);
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e = ev.iter().find(|e| e.path == canon(&wt)).unwrap();
        // no remotes → rev-list counts the wip commit (and possibly init)
        assert!(e.git.unpushed_count.unwrap_or(0) >= 1);
        assert!(e.vetoes.contains(&SkipReason::UnpushedCommits));
    }

    #[test]
    fn merge_head_detected() {
        let fx = fixture();
        let wt = fx.add_worktree("wt6", Some("mergebr")).unwrap();
        // simulate in-progress merge by dropping MERGE_HEAD into the
        // RESOLVED admin dir (git-dir for a linked worktree is
        // <repo>/.git/worktrees/<id>)
        let ev0 = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e0 = ev0.iter().find(|e| e.path == canon(&wt)).unwrap();
        let gd = e0.git_dir.clone().expect("git_dir");
        std::fs::write(gd.join("MERGE_HEAD"), "f".repeat(40)).unwrap();
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e = ev.iter().find(|e| e.path == canon(&wt)).unwrap();
        assert_eq!(e.git.in_progress_op.as_deref(), Some("merge"));
        assert!(e.vetoes.contains(&SkipReason::WorktreeInProgressOp));
    }

    #[test]
    fn locked_worktree_veto() {
        let fx = fixture();
        let wt = fx.add_worktree("wt7", Some("lockbr")).unwrap();
        git_in(&fx.repo, &["worktree", "lock", wt.to_str().unwrap()]);
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e = ev.iter().find(|e| e.path == canon(&wt)).unwrap();
        assert!(e.locked);
        assert!(e.vetoes.contains(&SkipReason::WorktreeLocked));
    }

    #[test]
    fn merged_detection_via_merge_base() {
        let fx = fixture();
        // worktree branched off main, merged back → HEAD is ancestor of main
        let wt = fx.add_worktree("wt8", Some("mergedbr")).unwrap();
        std::fs::write(wt.join("m.txt"), "m").unwrap();
        git_in(&wt, &["add", "-A"]);
        git_in(&wt, &["commit", "-qm", "merged work"]);
        git_in(&fx.repo, &["merge", "--no-edit", "mergedbr"]);
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e = ev.iter().find(|e| e.path == canon(&wt)).unwrap();
        assert_eq!(e.git.merged_into_main, Some(true));
    }

    #[test]
    fn unmerged_worktree_not_merged() {
        let fx = fixture();
        let wt = fx.add_worktree("wt9", Some("unmergedbr")).unwrap();
        std::fs::write(wt.join("u.txt"), "u").unwrap();
        git_in(&wt, &["add", "-A"]);
        git_in(&wt, &["commit", "-qm", "unmerged work"]);
        let ev = WorktreeCollector::default().collect(&fx.repo).unwrap();
        let e = ev.iter().find(|e| e.path == canon(&wt)).unwrap();
        assert_eq!(e.git.merged_into_main, Some(false));
    }

    fn git_in(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
