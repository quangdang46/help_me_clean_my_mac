// Phase-0 probe (bead help_me_clean_my_mac-n5w):
// TCC Files&Folders prompt behavior per protected root + raw statfs capacity.
//
// SAFETY: this binary performs NON-recursive directory listings only. It never
// writes to any protected root and never retries on failure (edge case #26:
// a "Don't Allow" is permanent — do not spam prompts).
use std::ffi::CStr;
use std::fs;
use std::path::Path;

const PROTECTED_ROOTS: &[&str] = &[
    "~/Documents",
    "~/Desktop",
    "~/Downloads",
    "~/Pictures",
    "~/Library/Mail",
    "~/Library/Messages",
    // Control: a non-protected dir — should always succeed.
    "~/Library/Logs",
];

fn errno_name(e: i32) -> &'static str {
    match e {
        libc::EPERM => "EPERM",
        libc::EACCES => "EACCES",
        libc::ENOENT => "ENOENT",
        libc::ENOTDIR => "ENOTDIR",
        libc::ENOTCAPABLE => "ENOTCAPABLE",
        libc::EIO => "EIO",
        libc::ENAMETOOLONG => "ENAMETOOLONG",
        _ => "OTHER",
    }
}

fn expand_home(p: &str) -> String {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{}/{}", home, rest);
        }
    }
    p.to_string()
}

fn probe_root(path: &str) {
    let p = expand_home(path);
    println!("=== root: {} ===", p);

    // 1) metadata (stat) — usually allowed even under TCC denial
    match fs::metadata(&p) {
        Ok(m) => println!("  stat: ok (is_dir={})", m.is_dir()),
        Err(e) => println!("  stat: ERR kind={:?} raw_os={:?}", e.kind(), e.raw_os_error()),
    }

    // 2) openat-style open (O_RDONLY|O_DIRECTORY) via libc for precise errno
    let cpath = std::ffi::CString::new(p.as_str()).unwrap();
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        println!("  open(O_DIRECTORY): ERR errno={} ({})", e, errno_name(e));
    } else {
        println!("  open(O_DIRECTORY): ok fd={}", fd);
        unsafe { libc::close(fd) };
    }

    // 3) non-recursive listing — first entry only, capped at 64 entries
    match fs::read_dir(&p) {
        Ok(mut it) => {
            let mut n = 0u32;
            let mut first = String::new();
            for ent in it.by_ref().take(64) {
                match ent {
                    Ok(e) => {
                        if n == 0 {
                            first = e.file_name().to_string_lossy().into_owned();
                        }
                        n += 1;
                    }
                    Err(e) => {
                        println!(
                            "  read_dir: entry ERR errno={} ({}) after {} entries",
                            e.raw_os_error().unwrap_or(-1),
                            errno_name(e.raw_os_error().unwrap_or(-1)),
                            n
                        );
                        return;
                    }
                }
            }
            println!("  read_dir: ok entries_sampled={} first={:?}", n, first);
        }
        Err(e) => {
            let raw = e.raw_os_error().unwrap_or(-1);
            println!("  read_dir: ERR errno={} ({})", raw, errno_name(raw));
        }
    }

    // 4) statfs on the root — should succeed regardless of TCC (metadata only)
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let cpath2 = std::ffi::CString::new(p.as_str()).unwrap();
    let rc = unsafe { libc::statfs(cpath2.as_ptr(), &mut st) };
    if rc == 0 {
        let bsize = st.f_bsize as u64;
        let blocks = st.f_blocks as u64;
        let bfree = st.f_bfree as u64;
        let bavail = st.f_bavail as u64;
        let f_fstypename = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr() as *const i8) };
        println!(
            "  statfs: ok type={:?} bsize={} total={}GiB bfree={}GiB bavail={}GiB",
            f_fstypename.to_string_lossy(),
            bsize,
            blocks * bsize / (1 << 30),
            bfree * bsize / (1 << 30),
            bavail * bsize / (1 << 30),
        );
    } else {
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        println!("  statfs: ERR errno={} ({})", e, errno_name(e));
    }
}

fn probe_statfs_root() {
    println!("=== statfs(/) ===");
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let c = std::ffi::CString::new("/").unwrap();
    let rc = unsafe { libc::statfs(c.as_ptr(), &mut st) };
    if rc == 0 {
        let bsize = st.f_bsize as u64;
        println!(
            "  bsize={} f_blocks={} f_bfree={} f_bavail={} f_files={} f_ffree={}",
            bsize, st.f_blocks, st.f_bfree, st.f_bavail, st.f_files, st.f_ffree
        );
        println!(
            "  headroom_bytes(bavail*bsize)={}",
            st.f_bavail as u64 * bsize
        );
    }
}

fn main() {
    let exe = std::env::current_exe().unwrap_or_default();
    println!("probe_tcc pid={} exe={}", std::process::id(), exe.display());
    // codesign info of self (ad-hoc vs stable identity matters for FDA, #27)
    let _ = std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=2"])
        .arg(&exe)
        .output();
    let home = std::env::var("HOME").unwrap_or_default();
    let _ = Path::new(&home); // silence unused import pattern if needed
    probe_statfs_root();
    for r in PROTECTED_ROOTS {
        probe_root(r);
    }
    println!("=== done ===");
}
