//! Test data-root guard — spec §52.3 / E12.1 / bead e4k.
//!
//! `cargo test` must NEVER operate against the real per-user install
//! root (`~/Library/Application Support/hmcm`). Tests use ONLY
//! FakeFs/tempdirs; canary ops on real caches are a separate opt-in
//! rollout (`mode: canary` + `canary.roots`), never a test activity.
//!
//! These helpers are deliberately crate-agnostic (no `hmcm` dep) so
//! ANY crate's tests can fail loudly when a resolved data root points
//! at real user data.

use std::path::{Path, PathBuf};

/// Path components of the real install root below $HOME.
pub const REAL_INSTALL_SUFFIX: [&str; 3] = ["Library", "Application Support", "hmcm"];

/// The real per-user install root for `home`.
pub fn real_install_root(home: &Path) -> PathBuf {
    REAL_INSTALL_SUFFIX
        .iter()
        .fold(home.to_path_buf(), |p, c| p.join(c))
}

/// True when `path` IS the real install root or sits underneath it.
/// Tries both lexical and canonicalized comparison (canonicalize
/// resolves symlinks such as /var→/private/var on macOS tempdirs).
pub fn is_real_install_path(path: &Path, home: &Path) -> bool {
    let real = real_install_root(home);
    if path == real || path.starts_with(&real) {
        return true;
    }
    match (std::fs::canonicalize(path), std::fs::canonicalize(&real)) {
        (Ok(cp), Ok(cr)) => cp == cr || cp.starts_with(&cr),
        _ => false,
    }
}

/// Resolve the data root the way `hmcm::paths::data_root()` does:
/// `$HMCM_DATA_ROOT` (non-empty) else `~/Library/Application Support/hmcm`.
/// Duplicated here so non-hmcm crates can guard WITHOUT depending on hmcm.
pub fn resolved_data_root() -> PathBuf {
    if let Ok(p) = std::env::var("HMCM_DATA_ROOT") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    real_install_root(&home)
}

/// `Err(reason)` when `path` is (or sits under) the real install root —
/// i.e. when a test would touch real user data. `Ok(())` otherwise.
pub fn check_isolated_test_root(path: &Path) -> Result<(), String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    if is_real_install_path(path, &home) {
        Err(format!(
            "test data root {:?} resolves to the REAL install path {:?} — \
             tests must use tempdirs/FakeFs only; canary on real caches is \
             a separate opt-in rollout, never a test (S52.3/E12.1)",
            path,
            real_install_root(&home)
        ))
    } else {
        Ok(())
    }
}

/// Loud variant: panics with the reason. Call at the top of any test
/// (or test-harness setup) that touches a data root.
pub fn assert_isolated_test_root(path: &Path) {
    if let Err(m) = check_isolated_test_root(path) {
        panic!("{m}");
    }
}

/// Convenience: assert the ambient `$HMCM_DATA_ROOT` resolution is
/// isolated. Fails when the var is unset (⇒ real default) — exactly the
/// dangerous case this guard exists for. Only call from tests that
/// genuinely need the env-resolved root.
pub fn assert_hmcm_env_root_isolated() {
    assert_isolated_test_root(&resolved_data_root());
}

/// Fresh tempdir guaranteed to pass [`check_isolated_test_root`] — the
/// only kind of root tests should hand to code under test.
pub fn isolated_temp_root() -> tempfile::TempDir {
    let td = tempfile::tempdir().expect("isolated_temp_root: tempdir");
    assert_isolated_test_root(td.path());
    td
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_root_detected() {
        let home = Path::new("/Users/test");
        let real = real_install_root(home);
        assert!(is_real_install_path(&real, home));
        assert!(is_real_install_path(&real.join("ledger"), home));
        assert!(!is_real_install_path(Path::new("/tmp/hmcm-test"), home));
        assert!(!is_real_install_path(&home.join("Library/Caches"), home));
    }

    #[test]
    fn check_rejects_real_rejects_nothing_else() {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        assert!(check_isolated_test_root(&real_install_root(&home)).is_err());
        let td = isolated_temp_root();
        assert!(check_isolated_test_root(td.path()).is_ok());
    }
}
