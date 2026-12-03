//! Live smoke test — real macOS syscalls through `MacOsPal`.
//! All tests are `#[ignore]` + gated on `HMCM_LIVE_MACOS=1` (bead 158).
//! Run: `HMCM_LIVE_MACOS=1 cargo test -p hmcm-macos --test live_smoke -- --ignored --nocapture`

#![cfg(target_os = "macos")]

use std::path::Path;

use hmcm_core::traits::{FsOps, ProcOps, VolumeOps};
use hmcm_core::types::EntryKind;
use hmcm_macos::pal::MacOsPal;

fn live() -> bool {
    std::env::var("HMCM_LIVE_MACOS").is_ok()
}

#[test]
#[ignore = "live macOS FFI: HMCM_LIVE_MACOS=1 cargo test -- --ignored"]
fn pal_fs_ops_smoke() {
    if !live() {
        return;
    }
    let pal = MacOsPal::new();
    let fs = pal.fs.as_ref();

    let caps = fs.probe_caps().expect("probe_caps");
    println!("caps: {caps:?}");

    // /tmp is a symlink to /private/tmp — open_dir_pinned requires a
    // canonical path (O_NOFOLLOW_ANY), so canonicalize first.
    let canon_tmp = fs
        .canonicalize(Path::new("/tmp"))
        .expect("canonicalize /tmp");
    let dir = fs
        .open_dir_pinned(&canon_tmp)
        .expect("open_dir_pinned /tmp");
    let entries = fs.bulk_entries(dir.as_ref(), 64).expect("bulk_entries");
    assert!(!entries.is_empty(), "expected entries in /tmp");
    println!("bulk_entries(/tmp): {} entries", entries.len());
    for e in entries.iter().take(5) {
        println!(
            "  {:?} kind={:?} size={}",
            e.name, e.kind_hint, e.logical_data_bytes
        );
    }

    let meta = fs
        .stat_path(Path::new("/etc/hosts"))
        .expect("stat_path")
        .expect("hosts exists");
    assert!(meta.kind != EntryKind::Symlink || meta.logical_data_bytes > 0);
    println!(
        "hosts meta: kind={:?} size={} ino={}",
        meta.kind, meta.logical_data_bytes, meta.ino
    );

    let sfs = fs.statfs(Path::new("/")).expect("statfs /");
    println!(
        "statfs /: bsize={} blocks={} avail={}",
        sfs.f_bsize, sfs.f_blocks, sfs.f_bavail
    );
    assert!(sfs.f_blocks > 0);
}

#[test]
#[ignore = "live macOS FFI: HMCM_LIVE_MACOS=1 cargo test -- --ignored"]
fn pal_volume_ops_smoke() {
    if !live() {
        return;
    }
    let pal = MacOsPal::new();
    let vol = pal.vol.as_ref();

    let mounts = vol.mounts().expect("mounts");
    assert!(!mounts.is_empty());
    println!("mounts: {}", mounts.len());
    for m in mounts.iter().take(8) {
        println!("  {} ({})", m.path.display(), m.fstype);
    }

    let data = mounts
        .iter()
        .find(|m| m.path == Path::new("/System/Volumes/Data"))
        .or_else(|| mounts.iter().nth(1));
    if let Some(m) = data {
        let attrs = vol.volume_attrs(&m.path).expect("volume_attrs");
        println!(
            "volume_attrs {}: uuid={:?} used={:?} quota={:?}",
            m.path.display(),
            attrs.uuid,
            attrs.space_used,
            attrs.quota_size
        );
    }
}

#[test]
#[ignore = "live macOS FFI: HMCM_LIVE_MACOS=1 cargo test -- --ignored"]
fn pal_proc_ops_smoke() {
    if !live() {
        return;
    }
    let pal = MacOsPal::new();
    let proc = pal.proc.as_ref();

    let procs = proc.list_processes().expect("list_processes");
    assert!(!procs.is_empty());
    println!("processes: {}", procs.len());
    let me = procs
        .iter()
        .find(|p| p.pid == std::process::id())
        .expect("self in proc list");
    println!(
        "self: pid={} comm={:?} denied={} zombie={}",
        me.pid, me.comm, me.denied, me.zombie
    );

    let paths = proc
        .proc_paths(std::process::id())
        .expect("proc_paths self");
    println!("self paths: {} refs", paths.len());
    assert!(!paths.is_empty(), "expected cwd/exe refs for self");
    for r in paths.iter().take(6) {
        println!("  {:?} -> {}", r.relation, r.path.display());
    }
}

#[test]
#[ignore = "live macOS FFI: HMCM_LIVE_MACOS=1 cargo test -- --ignored"]
fn pal_canonicalize_and_exists() {
    if !live() {
        return;
    }
    let pal = MacOsPal::new();
    let fs = pal.fs.as_ref();
    let canon = fs
        .canonicalize(Path::new("/tmp"))
        .expect("canonicalize /tmp");
    println!("canon /tmp -> {}", canon.display());
    assert!(fs
        .exists_lstat(Path::new("/etc/hosts"))
        .expect("exists_lstat"));
    assert!(!fs
        .exists_lstat(Path::new("/nonexistent-hmcm-path-xyz"))
        .expect("exists_lstat missing"));
}

#[test]
#[ignore = "live macOS FFI: HMCM_LIVE_MACOS=1 cargo test -- --ignored"]
fn vol_attrs_bisect() {
    if !live() {
        return;
    }
    use hmcm_macos::attrs::{self, AttrSpec};
    let groups: &[(&str, u32)] = &[
        ("FSTYPENAME", attrs::vol::FSTYPENAME),
        ("UUID", attrs::vol::UUID),
        ("CAPABILITIES", attrs::vol::CAPABILITIES),
        ("MOUNTFLAGS", attrs::vol::MOUNTFLAGS),
        ("MOUNTEXTFLAGS", attrs::vol::MOUNTEXTFLAGS),
        ("SPACEUSED", attrs::vol::SPACEUSED),
        ("QUOTA_SIZE", attrs::vol::QUOTA_SIZE),
        ("RESERVED_SIZE", attrs::vol::RESERVED_SIZE),
        ("SIZE", attrs::vol::SIZE),
        ("SPACEFREE", attrs::vol::SPACEFREE),
        ("SPACEAVAIL", attrs::vol::SPACEAVAIL),
        ("NAME", attrs::vol::NAME),
        ("MOUNTPOINT", attrs::vol::MOUNTPOINT),
        ("MOUNTEDDEVICE", attrs::vol::MOUNTEDDEVICE),
        ("ATTRIBUTES", attrs::vol::ATTRIBUTES),
    ];
    for (name, bit) in groups {
        let spec = AttrSpec::new().vol(*bit);
        match attrs::getattrlist(Path::new("/"), &spec, 0) {
            Ok(set) => println!("{name}: OK returned={:?}", set.returned),
            Err(e) => println!("{name}: ERR {e:?}"),
        }
    }
    // cumulative in bit order
    let mut acc = 0u32;
    for (name, bit) in groups {
        acc |= bit;
        let spec = AttrSpec::new().vol(acc);
        match attrs::getattrlist(Path::new("/"), &spec, 0) {
            Ok(_) => println!("cum thru {name}: OK"),
            Err(e) => {
                println!("cum thru {name}: ERR {e:?}");
                break;
            }
        }
    }
}

#[test]
#[ignore = "live macOS FFI: HMCM_LIVE_MACOS=1 cargo test -- --ignored"]
fn vol_attrs_hexdump() {
    if !live() {
        return;
    }
    use hmcm_macos::attrs;
    let raw = attrs::debug_getattrlist_raw(Path::new("/"), &hmcm_macos::vol::VOLUME_ATTR_SPEC, 0)
        .expect("raw");
    println!(
        "record len field: {}",
        u32::from_le_bytes(raw[0..4].try_into().unwrap())
    );
    for (i, chunk) in raw.chunks(16).enumerate() {
        print!("{:04x}: ", i * 16);
        for b in chunk {
            print!("{:02x} ", b);
        }
        print!(" |");
        for b in chunk {
            let c = *b as char;
            print!(
                "{}",
                if c.is_ascii_graphic() || c == ' ' {
                    c
                } else {
                    '.'
                }
            );
        }
        println!("|");
    }
}

#[test]
fn fda_probe_smoke() {
    if !live() {
        return;
    }
    let home = std::env::var("HOME").expect("HOME");
    let r = hmcm_macos::tcc::fda_probe(std::path::Path::new(&home));
    println!("fda_probe -> {r:?}");
    // Whatever the result, it must be a definite tri-state (no panic).
    assert!(matches!(r, Some(true) | Some(false) | None));
}
