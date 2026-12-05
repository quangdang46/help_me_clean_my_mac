// Fixtures use spec-shaped structs and explicit field setup.
#![allow(clippy::field_reassign_with_default, clippy::type_complexity)]

//! Real-filesystem walker verification (macOS only): `scan_root` driven by
//! the REAL `MacOsPal` (getattrlistbulk/openat/statfs syscalls) against a
//! synthetic tempdir tree, compared entry-for-entry against an independent
//! naive `std::fs::read_dir` model — the same property the FakeFs
//! walk_model suite checks, but through the actual kernel FFI path.
//!
//! Run: `cargo test -p hmcm-scan --test real_fs_walk`

#![cfg(target_os = "macos")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hmcm_core::clock::SystemClock;
use hmcm_core::types::EntryKind;
use hmcm_macos::pal::MacOsPal;
use hmcm_scan::walker::scan_root;
use hmcm_scan::walkfd::WalkConfig;

/// Naive oracle: recursive std::fs::read_dir walk. Does NOT follow
/// symlinks, does NOT canonicalize entries — pure lexical paths under the
/// (already canonicalized) root.
fn naive_walk(root: &Path) -> BTreeMap<PathBuf, EntryKind> {
    let mut out = BTreeMap::new();
    let meta = fs::symlink_metadata(root).unwrap();
    out.insert(root.to_path_buf(), kind_of(&meta));
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for ent in fs::read_dir(&dir).unwrap() {
            let ent = ent.unwrap();
            let p = ent.path();
            let ft = ent.file_type().unwrap();
            let kind = if ft.is_symlink() {
                EntryKind::Symlink
            } else if ft.is_dir() {
                EntryKind::Dir
            } else if ft.is_file() {
                EntryKind::File
            } else {
                EntryKind::Other
            };
            out.insert(p.clone(), kind);
            if kind == EntryKind::Dir {
                stack.push(p);
            }
        }
    }
    out
}

fn kind_of(meta: &fs::Metadata) -> EntryKind {
    if meta.file_type().is_symlink() {
        EntryKind::Symlink
    } else if meta.is_dir() {
        EntryKind::Dir
    } else if meta.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}

/// Deterministic rich tree: nested dirs, unicode/space/dotfile names,
/// varied file sizes, dir+file symlinks, one broken symlink.
fn build_tree(root: &Path) {
    let dirs = [
        "src",
        "src/nested/deep",
        "target",
        "my proj",
        "café dir",
        ".hidden/nested",
        "a.b.c",
    ];
    for d in dirs {
        fs::create_dir_all(root.join(d)).unwrap();
    }
    for (i, f) in [
        "src/main.rs",
        "src/lib.rs",
        "src/nested/deep/x.o",
        "target/build.o",
        "my proj/readme.txt",
        "café dir/数据.bin",
        ".hidden/nested/secret.txt",
        "a.b.c/config",
        "Cargo.toml",
        "file with spaces.txt",
        ".dotfile",
    ]
    .iter()
    .enumerate()
    {
        let p = root.join(f);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).unwrap();
        }
        fs::write(&p, vec![(i as u8).wrapping_mul(37); 64 + i * 128]).unwrap();
    }
    // empty dir (enumerates, contributes nothing)
    fs::create_dir_all(root.join("empty dir")).unwrap();
    // symlinks: to dir, to file, broken
    std::os::unix::fs::symlink(root.join("src"), root.join("link_to_src")).unwrap();
    std::os::unix::fs::symlink(root.join("Cargo.toml"), root.join("link_to_file")).unwrap();
    std::os::unix::fs::symlink(root.join("does-not-exist"), root.join("broken_link")).unwrap();
}

#[test]
fn real_pal_walk_matches_naive_model() {
    let tmp = tempfile::tempdir().unwrap();
    // macOS tempdirs live under /var → /private/var firmlink; canonicalize
    // so both sides compare canonical paths.
    let root = fs::canonicalize(tmp.path()).unwrap();
    build_tree(&root);

    let pal = MacOsPal::new();
    let mut cfg = WalkConfig::default();
    cfg.collect_proc_refs = false; // walk-correctness only; proc sweep is
                                   // covered by live_macos proc tests
    let res = scan_root(
        pal.fs.as_ref(),
        Some(pal.vol.as_ref()),
        None,
        &root,
        &cfg,
        &SystemClock::new(),
    )
    .expect("scan_root on real PAL");

    let model = naive_walk(&root);
    let actual: BTreeMap<PathBuf, EntryKind> = res
        .candidates
        .iter()
        .map(|c| (c.walk.path.to_path_buf(), c.walk.kind))
        .collect();

    let actual_only: Vec<_> = actual.keys().filter(|k| !model.contains_key(*k)).collect();
    let model_only: Vec<_> = model.keys().filter(|k| !actual.contains_key(*k)).collect();
    assert!(
        actual_only.is_empty() && model_only.is_empty(),
        "path-set mismatch\nactual-only: {actual_only:?}\nmodel-only: {model_only:?}"
    );
    for (p, kind) in &model {
        assert_eq!(
            actual.get(p),
            Some(kind),
            "kind mismatch at {}",
            p.display()
        );
    }

    // file sizes through real ATTR_FILE_TOTALSIZE
    let cargo = res
        .candidates
        .iter()
        .find(|c| c.walk.path.ends_with("Cargo.toml"))
        .expect("Cargo.toml candidate");
    assert_eq!(
        cargo.walk.size_bytes,
        fs::metadata(root.join("Cargo.toml")).unwrap().len()
    );

    // symlink recorded but not descended
    let link = res
        .candidates
        .iter()
        .find(|c| c.walk.path.ends_with("link_to_src"))
        .expect("link_to_src candidate");
    assert_eq!(link.walk.kind, EntryKind::Symlink);
    assert!(link.child_names.is_empty());
    // broken symlink still enumerated as an entry
    assert!(model.contains_key(&root.join("broken_link")));
    assert_eq!(
        actual.get(&root.join("broken_link")),
        Some(&EntryKind::Symlink)
    );
}
