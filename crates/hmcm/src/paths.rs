//! Filesystem/data-root path helpers shared by daemon, CLI and doctor.
//!
//! Layout (spec §13.x, §25.2):
//! ```text
//! <data_root>/                     default: ~/Library/Application Support/hmcm
//!   hmcm.sock                      IPC socket (0600, dir 0700)
//!   daemon.lock                    flock single-instance lock (0600)
//!   journal/journal.jsonl          authoritative journal
//!   ledger/ledger.NNNN.jsonl       authoritative ledger
//!   index.sqlite                   rebuildable index
//!   guardian.yaml                  policy/config (owned by uh1 schema)
//!   notify-throttle.json           notify_dispatch persisted throttle state
//! ```
//! launchd artifacts live outside data_root:
//! `~/Library/LaunchAgents/ai.hmcm.daemon.plist`, logs in `~/Library/Logs/hmcm/`.

use std::path::PathBuf;

/// Resolve the data root: `$HMCM_DATA_ROOT` override, else the spec default.
pub fn data_root() -> PathBuf {
    if let Ok(p) = std::env::var("HMCM_DATA_ROOT") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    default_data_root()
}

/// Spec default: `~/Library/Application Support/hmcm`.
pub fn default_data_root() -> PathBuf {
    let home = home_dir();
    home.join("Library")
        .join("Application Support")
        .join("hmcm")
}

/// `$HOME` (no `dirs` crate in workspace deps — env only, per spec the
/// daemon always runs in a user GUI session).
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// IPC socket path: `<data_root>/hmcm.sock` (§25.2).
pub fn socket_path() -> PathBuf {
    data_root().join("hmcm.sock")
}

/// Single-instance lock path: `<data_root>/daemon.lock` (§13.3).
pub fn lock_path() -> PathBuf {
    data_root().join("daemon.lock")
}

/// Policy/config file: `<data_root>/guardian.yaml`.
/// GAP(uh1): final schema owned by the policy bead; we treat it as opaque
/// YAML here and only hash/parse it for `config`/`doctor` surfaces.
pub fn config_path() -> PathBuf {
    data_root().join("guardian.yaml")
}

/// Persisted notify-throttle state (see notify_dispatch.rs GAP note).
pub fn notify_throttle_path() -> PathBuf {
    data_root().join("notify-throttle.json")
}

/// launchd plist path: `~/Library/LaunchAgents/ai.hmcm.daemon.plist` (§40).
pub fn plist_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join("ai.hmcm.daemon.plist")
}

/// launchd log dir: `~/Library/Logs/hmcm/` (§40).
pub fn log_dir() -> PathBuf {
    home_dir().join("Library").join("Logs").join("hmcm")
}

pub fn stdout_log() -> PathBuf {
    log_dir().join("stdout.log")
}
pub fn stderr_log() -> PathBuf {
    log_dir().join("stderr.log")
}

/// Create `dir` with mode 0700 if missing (best-effort chmod for the
/// socket dir requirement, §25.2).
pub fn ensure_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = std::fs::metadata(dir)?.permissions();
        p.set_mode(0o700);
        std::fs::set_permissions(dir, p)?;
    }
    Ok(())
}
