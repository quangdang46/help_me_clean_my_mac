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

use std::path::{Path, PathBuf};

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

/// True when `p` is the real per-user install root
/// (`~/Library/Application Support/hmcm`) or sits beneath it.
/// Tests must never resolve a data root here (S52.3/E12.1).
pub fn is_real_install_path(p: &Path) -> bool {
    let real = default_data_root();
    if p == real || p.starts_with(&real) {
        return true;
    }
    match (std::fs::canonicalize(p), std::fs::canonicalize(&real)) {
        (Ok(cp), Ok(cr)) => cp == cr || cp.starts_with(&cr),
        _ => false,
    }
}

/// Test guard (S52.3/E12.1): panic unless `data_root()` is redirected
/// away from the real install path. Call at the top of any test that
/// touches the ambient data root; cross-crate equivalent lives in
/// `hmcm_testkit::assert_isolated_test_root`.
pub fn assert_isolated_test_root() {
    let root = data_root();
    assert!(
        !is_real_install_path(&root),
        "test data_root {:?} resolves to the REAL install path — \
         set HMCM_DATA_ROOT to a tempdir; tests never touch real user \
         data (S52.3/E12.1)",
        root
    );
}

/// IPC socket path: `<data_root>/hmcm.sock` (§25.2).
pub fn socket_path() -> PathBuf {
    data_root().join("hmcm.sock")
}

/// Single-instance lock path: `<data_root>/daemon.lock` (§13.3).
pub fn lock_path() -> PathBuf {
    data_root().join("daemon.lock")
}

/// Policy/config file: `~/.config/hmcm/guardian.yaml` — spec §27.1/S27
/// single user-editable policy file. NOT under data_root: the daemon's
/// policy loader (`policy::loader::default_search_paths`) reads this same
/// path, so CLI/doctor surfaces must agree or config silently won't load.
pub fn config_path() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
        .join(".config/hmcm/guardian.yaml")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_install_path_detected() {
        let real = default_data_root();
        assert!(is_real_install_path(&real));
        assert!(is_real_install_path(
            &real.join("ledger").join("ledger.0000.jsonl")
        ));
        let td = tempfile::tempdir().unwrap();
        assert!(!is_real_install_path(td.path()));
        assert!(!is_real_install_path(&home_dir().join("Library/Caches")));
    }
}
