//! Compiled-in protection floor — SI-3/SI-12. These constants CANNOT be
//! weakened by any config file, adapter, or policy (spec §27.2).
//! Floor matching happens AFTER canonicalization, BEFORE scoring.

use globset::{Glob, GlobSet, GlobSetBuilder};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Floor-protected globs, matched against the canonical path.
/// Config `protected_paths` may only ADD; validation rejects configs that
/// reference these patterns.
pub const FLOOR_PROTECTED_GLOBS: &[&str] = &[
    // git internals — dir form; .git FILE (worktree pointer) handled separately
    "**/.git",
    "**/.git/**",
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/.ssh/**",
    "**/.gnupg/**",
    "**/.aws/**",
    "**/Library/Keychains/**",
    "**/*.db",
    "**/*.sqlite",
    "**/*.sqlite3",
    "**/*-wal",
    "**/*-shm",
    "**/memory/**",
    "**/transcripts/**",
    "**/.beads/**",
    "**/.hmcm-quarantine/**",
    "**/.hmcm-protect",
];

/// Floor-protected roots — REPORT_ONLY floor for user dirs (never
/// auto-clean; may be inventoried). `{home}` expands to the user home.
pub const FLOOR_PROTECTED_ROOTS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var/db/dslocal",
    "/Library/Keychains",
    "/private/var/db",
    // user dirs — REPORT_ONLY floor
    "{home}/Documents",
    "{home}/Desktop",
    "{home}/Downloads",
    "{home}/Pictures",
    "{home}/Library/Mail",
    "{home}/Library/Messages",
    "{home}/Library/Safari",
    "{home}/Movies",
    "{home}/Music",
];

static FLOOR_GLOBSET: OnceLock<GlobSet> = OnceLock::new();

fn floor_globset() -> &'static GlobSet {
    FLOOR_GLOBSET.get_or_init(|| {
        let mut b = GlobSetBuilder::new();
        for g in FLOOR_PROTECTED_GLOBS {
            // globset matches on whole path; `**/` prefix covers any depth.
            // A bare `**/x` in globset matches "x" at any depth INCLUDING
            // zero dirs? globset `**/` requires the literal prefix path
            // component semantics: "**/.git" matches "/a/.git" and "a/.git"
            // but NOT ".git" alone — we add both forms to be safe.
            if let Ok(glob) = Glob::new(g) {
                let _ = b.add(glob);
            }
            // also add unanchored variant for basename-level matches
            if let Some(rest) = g.strip_prefix("**/") {
                if let Ok(glob) = Glob::new(&format!("**/{rest}")) {
                    let _ = b.add(glob);
                }
            }
        }
        b.build().expect("floor globs must compile")
    })
}

/// Does the canonical path match any floor glob?
/// Match is on the full path string (case handling per volume caps is the
/// caller's concern; APFS default is case-insensitive-preserving — we match
/// case-insensitively for safety since a case-variant path is the same file).
pub fn floor_glob_match(canonical: &Path) -> bool {
    let s = canonical.to_string_lossy();
    let lower = s.to_lowercase();
    floor_globset().is_match(Path::new(lower.as_str()))
        || floor_globset().is_match(Path::new(s.as_ref()))
}

/// Expand `{home}` in a floor root pattern and compare path prefixes.
/// Returns true when `canonical` equals or is under the protected root.
pub fn floor_root_match(canonical: &Path, home: &Path) -> bool {
    for root in FLOOR_PROTECTED_ROOTS {
        let expanded = root.replace("{home}", &home.to_string_lossy());
        let root_path = PathBuf::from(expanded);
        if canonical == root_path || canonical.starts_with(&root_path) {
            return true;
        }
    }
    false
}

/// Combined floor check: glob OR root. This is the ONLY floor entry point
/// planners/classifiers may call (SI-3).
pub fn floor_match(canonical: &Path, home: &Path) -> bool {
    floor_glob_match(canonical) || floor_root_match(canonical, home)
}

/// `.git` FILE detection for worktrees: a `.git` entry that is a regular
/// file containing `gitdir:` is a worktree pointer — protected differently
/// than a `.git` dir. Callers use this after lstat shows non-dir.
pub fn is_gitfile_candidate(path: &Path) -> bool {
    path.file_name().map(|n| n == ".git").unwrap_or(false)
}
