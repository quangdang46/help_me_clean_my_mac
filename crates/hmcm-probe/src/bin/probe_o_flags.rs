//! Runtime probe for O_NOFOLLOW_ANY / O_RESOLVE_BENEATH / AT_RESOLVE_BENEATH
//! and the RENAME_* flag family on this real macOS kernel.
//!
//! Spec refs: COMPREHENSIVEPLANFORHMCMM.md S6.2 / S52.4 / S19.1 / S19.2.
//! All constants are declared manually (mirroring the macOS 26 SDK headers
//! found in `xcrun --show-sdk-path`/usr/include) so the probe compiles and
//! runs identically against any installed SDK.

use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

// ---- errno -----------------------------------------------------------------
// ENOTCAPABLE is present in this SDK's <sys/errno.h> (107) but is NOT defined
// by older SDKs; declared manually per spec S6.2.
const ENOTCAPABLE: i32 = 107;

// ---- fcntl.h (SDK MacOSX.sdk/usr/include/sys/fcntl.h) -----------------------
const O_RDONLY: i32 = 0;
const O_NOFOLLOW: i32 = 0x0000_0100;
const O_RESOLVE_BENEATH: i32 = 0x0000_1000; // "only for open(2), same value as FMARK"
const O_DIRECTORY: i32 = 0x0010_0000;
const O_CLOEXEC: i32 = 0x0100_0000;
const O_NOFOLLOW_ANY: i32 = 0x2000_0000; // no symlinks allowed in any path component
// AT_* flags (fcntl.h, __DARWIN_C_FULL). NOTE: AT_RESOLVE_BENEATH == 0x2000
// collides numerically with O_UNIQUE (0x2000) -- it is NOT an oflag.
const AT_RESOLVE_BENEATH: i32 = 0x2000;
const AT_SYMLINK_NOFOLLOW: i32 = 0x0020;

// ---- stdio.h RENAME_* flags (sys/stdio.h) ----------------------------------
const RENAME_SWAP: u32 = 0x0000_0002;
const RENAME_EXCL: u32 = 0x0000_0004;
const RENAME_NOFOLLOW_ANY: u32 = 0x0000_0010;
const RENAME_RESOLVE_BENEATH: u32 = 0x0000_0020;

// ---- attr.h ----------------------------------------------------------------
const ATTR_VOL_CAPABILITIES: u32 = 0x0002_0000;
// VOL_CAP_INT_* bits (sys/attr.h)
const VOL_CAP_INT_RENAME_SWAP: u32 = 0x0004_0000;
const VOL_CAP_INT_RENAME_EXCL: u32 = 0x0008_0000;
const VOL_CAP_INT_RENAME_OPENFAIL: u32 = 0x0010_0000;
const VOL_CAP_INT_RENAME_SECLUDE: u32 = 0x0020_0000;

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}

fn cstr(p: &Path) -> CString {
    CString::new(p.as_os_str().as_encoded_bytes()).expect("path contains NUL")
}

fn openat_raw(dirfd: i32, path: &CStr, flags: i32) -> i32 {
    unsafe { libc::openat(dirfd, path.as_ptr(), flags, 0) }
}

fn report_open(label: &str, fd: i32) {
    if fd >= 0 {
        println!("  {label}: OK (fd={fd}) -- opened where we expected failure");
        unsafe { libc::close(fd) };
    } else {
        let e = errno();
        println!(
            "  {label}: FAIL errno={e} ({})",
            CStr::from_bytes_with_nul(b"\0")
                .map(|_| "")
                .unwrap_or("")
        );
        // friendly errno names
        let name = match e {
            1 => "EPERM", 2 => "ENOENT", 9 => "EBADF", 13 => "EACCES",
            20 => "ENOTDIR", 22 => "EINVAL", 45 => "ENOTSUP",
            62 => "ELOOP", 66 => "ENOTNAM", 107 => "ENOTCAPABLE",
            _ => "?",
        };
        println!("    -> {name}{}", if e == ENOTCAPABLE { " (ENOTCAPABLE=107)" } else { "" });
    }
}

fn main() {
    println!("=== hmcm-probe: O_* / AT_* / RENAME_* flag availability ===\n");

    // ---- environment -------------------------------------------------------
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut uts) == 0 {
            let rel = CStr::from_ptr(uts.release.as_ptr()).to_string_lossy().into_owned();
            let sys = CStr::from_ptr(uts.sysname.as_ptr()).to_string_lossy().into_owned();
            let mach = CStr::from_ptr(uts.machine.as_ptr()).to_string_lossy().into_owned();
            println!("kernel: {sys} {rel} machine={mach}");
        }
    }
    if let Ok(out) = Command::new("sw_vers").output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            println!("sw_vers: {line}");
        }
    }
    if let Ok(out) = Command::new("sysctl").args(["-n", "machdep.cpu.brand_string"]).output() {
        println!(
            "cpu: {}",
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    if let Ok(sdk) = Command::new("xcrun").args(["--show-sdk-path"]).output() {
        println!(
            "sdk: {}",
            String::from_utf8_lossy(&sdk.stdout).trim()
        );
    }
    println!();

    // ---- fixture tree ------------------------------------------------------
    // root/
    //   real/inner.txt
    //   link -> real          (symlink)
    //   file.txt
    let base = std::env::temp_dir().join(format!("hmcm-probe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real = base.join("real");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("inner.txt"), b"x").unwrap();
    fs::write(base.join("file.txt"), b"x").unwrap();
    symlink(&real, base.join("link")).unwrap();
    println!("fixture: {}\n", base.display());

    // ---- control: plain opens work -----------------------------------------
    let root_c = cstr(&base);
    let root_fd = unsafe { libc::open(root_c.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    assert!(root_fd >= 0, "cannot open fixture root: errno {}", errno());
    println!("control: open(root, O_RDONLY|O_DIRECTORY) -> fd={root_fd} OK\n");

    // =======================================================================
    // 1. O_NOFOLLOW_ANY (macOS 11+; older kernels silently ignore the flag)
    // =======================================================================
    println!("--- O_NOFOLLOW_ANY (0x{:08X}) ---", O_NOFOLLOW_ANY);
    // intermediate-component symlink: "link/inner.txt" -- O_NOFOLLOW alone
    // only guards the FINAL component, O_NOFOLLOW_ANY must reject this.
    let p_link_inner = cstr(&base.join("link/inner.txt"));
    let fd = unsafe { libc::open(p_link_inner.as_ptr(), O_RDONLY | O_CLOEXEC) };
    report_open("open(link/inner.txt, O_RDONLY)", fd);
    let fd = unsafe {
        libc::open(p_link_inner.as_ptr(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    };
    report_open("open(link/inner.txt, O_RDONLY|O_NOFOLLOW)", fd);
    let fd = unsafe {
        libc::open(p_link_inner.as_ptr(), O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC)
    };
    report_open("open(link/inner.txt, O_RDONLY|O_NOFOLLOW_ANY)", fd);
    // openat variant
    let p_inner = cstr(Path::new("link/inner.txt"));
    let fd = openat_raw(root_fd, &p_inner, O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC);
    report_open("openat(rootfd, link/inner.txt, O_NOFOLLOW_ANY)", fd);
    // positive control: path with no symlinks must still succeed
    let p_real_inner = cstr(Path::new("real/inner.txt"));
    let fd = openat_raw(root_fd, &p_real_inner, O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC);
    report_open("openat(rootfd, real/inner.txt, O_NOFOLLOW_ANY) [expect OK]", fd);
    println!();

    // =======================================================================
    // 2. O_RESOLVE_BENEATH / AT_RESOLVE_BENEATH (macOS 26 headers)
    //    Bun-pattern: ".." MUST fail ENOTCAPABLE(107)/EACCES. Silent success
    //    => flag not enforced => treat as absent.
    // =======================================================================
    println!("--- O_RESOLVE_BENEATH (0x{:04X}) ---", O_RESOLVE_BENEATH);
    let p_dotdot = cstr(Path::new(".."));
    // control: .. resolves fine without the flag
    let fd = openat_raw(root_fd, &p_dotdot, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    report_open("openat(rootfd, .., O_RDONLY|O_DIRECTORY) [control]", fd);
    // the actual probe
    let fd = openat_raw(
        root_fd,
        &p_dotdot,
        O_RDONLY | O_DIRECTORY | O_RESOLVE_BENEATH | O_CLOEXEC,
    );
    report_open(
        "openat(rootfd, .., O_RDONLY|O_DIRECTORY|O_RESOLVE_BENEATH)",
        fd,
    );
    // deeper escape attempt
    let p_esc = cstr(Path::new("../../etc/passwd"));
    let fd = openat_raw(root_fd, &p_esc, O_RDONLY | O_RESOLVE_BENEATH | O_CLOEXEC);
    report_open("openat(rootfd, ../../etc/passwd, O_RESOLVE_BENEATH)", fd);
    // positive control: a path inside root must still work
    let p_inside = cstr(Path::new("real"));
    let fd = openat_raw(
        root_fd,
        &p_inside,
        O_RDONLY | O_DIRECTORY | O_RESOLVE_BENEATH | O_CLOEXEC,
    );
    report_open("openat(rootfd, real, O_DIRECTORY|O_RESOLVE_BENEATH) [expect OK]", fd);
    // plain open(2) variant (header says "only for open(2)")
    let base_c = cstr(&base);
    let dotdot_abs = base.join("..");
    let dd_c = cstr(&dotdot_abs);
    let fd = unsafe {
        libc::open(dd_c.as_ptr(), O_RDONLY | O_DIRECTORY | O_RESOLVE_BENEATH | O_CLOEXEC)
    };
    report_open("open(root/.., O_RDONLY|O_DIRECTORY|O_RESOLVE_BENEATH)", fd);
    let _ = base_c;
    println!();

    println!("--- AT_RESOLVE_BENEATH (0x{:04X}, fstatat flags) ---", AT_RESOLVE_BENEATH);
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::fstatat(root_fd, p_dotdot.as_ptr(), &mut st, AT_RESOLVE_BENEATH)
    };
    if r == 0 {
        println!("  fstatat(rootfd, .., AT_RESOLVE_BENEATH): OK -- flag ignored?");
    } else {
        let e = errno();
        println!("  fstatat(rootfd, .., AT_RESOLVE_BENEATH): FAIL errno={e}");
        println!(
            "    -> {}",
            match e {
                13 => "EACCES", 45 => "ENOTSUP", 62 => "ELOOP",
                107 => "ENOTCAPABLE", _ => "?",
            }
        );
    }
    // control
    let mut st2: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::fstatat(root_fd, p_dotdot.as_ptr(), &mut st2, 0)
    };
    println!("  fstatat(rootfd, .., 0) [control]: {}", if r == 0 { "OK" } else { "FAIL" });
    // positive control
    let mut st3: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe {
        libc::fstatat(root_fd, p_inside.as_ptr(), &mut st3, AT_RESOLVE_BENEATH)
    };
    println!(
        "  fstatat(rootfd, real, AT_RESOLVE_BENEATH) [expect OK]: {}",
        if r == 0 { "OK" } else { "FAIL" }
    );
    println!();

    // =======================================================================
    // 3. RENAME_* flags: capability comes from ATTR_VOL_CAPABILITIES,
    //    NOT from the kernel version (spec S6.2/S19.x).
    // =======================================================================
    println!("--- RENAME_* volume capabilities (renamex_np flags) ---");
    println!("flags: RENAME_SWAP=0x{RENAME_SWAP:X} RENAME_EXCL=0x{RENAME_EXCL:X} \
            RENAME_NOFOLLOW_ANY=0x{RENAME_NOFOLLOW_ANY:X} RENAME_RESOLVE_BENEATH=0x{RENAME_RESOLVE_BENEATH:X}");
    println!("vol caps: RENAME_SWAP=0x{VOL_CAP_INT_RENAME_SWAP:X} \
            RENAME_EXCL=0x{VOL_CAP_INT_RENAME_EXCL:X} \
            RENAME_OPENFAIL=0x{VOL_CAP_INT_RENAME_OPENFAIL:X} \
            RENAME_SECLUDE=0x{VOL_CAP_INT_RENAME_SECLUDE:X}");

    // Functional smoke test of renamex_np on this volume (tmpfs/dmg may differ).
    let a = base.join("ra.txt");
    let b = base.join("rb.txt");
    fs::write(&a, b"a").unwrap();
    fs::write(&b, b"b").unwrap();
    let (a_c, b_c) = (cstr(&a), cstr(&b));
    let r = unsafe { libc::renamex_np(a_c.as_ptr(), b_c.as_ptr(), RENAME_SWAP) };
    println!(
        "renamex_np(ra,rb,RENAME_SWAP): {}",
        if r == 0 { "OK".into() } else { format!("FAIL errno={}", errno()) }
    );
    // EXCL: destination must not exist
    fs::write(&a, b"a").unwrap();
    fs::remove_file(&b).unwrap();
    let r = unsafe { libc::renamex_np(a_c.as_ptr(), b_c.as_ptr(), RENAME_EXCL) };
    println!(
        "renamex_np(ra,rb,RENAME_EXCL) dst-absent: {}",
        if r == 0 { "OK".into() } else { format!("FAIL errno={}", errno()) }
    );
    fs::write(&b, b"b").unwrap();
    fs::write(&a, b"a").unwrap(); // `a` was consumed by the previous rename
    let r = unsafe { libc::renamex_np(a_c.as_ptr(), b_c.as_ptr(), RENAME_EXCL) };
    println!(
        "renamex_np(ra,rb,RENAME_EXCL) dst-present [expect EEXIST=17]: {}",
        if r == 0 { "OK (unexpected!)".into() } else { format!("FAIL errno={}", errno()) }
    );
    // NOFOLLOW_ANY / RESOLVE_BENEATH are flag bits; kernel may accept-or-ignore
    // them, but the authoritative source is VOL_CAPABILITIES + behavioral test.
    let r = unsafe {
        libc::renamex_np(a_c.as_ptr(), b_c.as_ptr(), RENAME_EXCL | RENAME_NOFOLLOW_ANY)
    };
    println!(
        "renamex_np(ra,rb,RENAME_EXCL|RENAME_NOFOLLOW_ANY) dst-present: {}",
        if r == 0 { "OK".into() } else { format!("FAIL errno={}", errno()) }
    );
    // RENAME_RESOLVE_BENEATH on plain renamex_np (no dirfd anchor): observed
    // ENOTCAPABLE on this kernel -- flag is recognized/enforced, but the
    // operation reports insufficient capability. renameatx_np with pinned
    // dirfds is the intended vehicle (spec S8.1/S23.6).
    let r = unsafe {
        libc::renamex_np(a_c.as_ptr(), b_c.as_ptr(), RENAME_EXCL | RENAME_RESOLVE_BENEATH)
    };
    println!(
        "renamex_np(ra,rb,RENAME_EXCL|RENAME_RESOLVE_BENEATH): {}",
        if r == 0 { "OK".into() } else { format!("FAIL errno={}", errno()) }
    );

    // getattrlist ATTR_VOL_CAPABILITIES on the fixture volume and "/"
    // Buffer layout (verified empirically on this SDK/kernel):
    //   u32 used_len | attribute_set_t (5 x u32) | attrreferences for
    //   variable-length attrs | fixed-size attr data packed inline.
    // With ONLY ATTR_VOL_CAPABILITIES requested there are no attrreferences,
    // so vol_capabilities_attr_t { u32 capabilities[4]; u32 valid[4] }
    // begins at offset 4 + 20 = 24. capabilities[1] is the INTERFACES set
    // holding the VOL_CAP_INT_* bits.
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    for vol in [base.clone(), PathBuf::from("/")] {
        println!("\ngetattrlist(ATTR_VOL_CAPABILITIES) on {}", vol.display());
        // struct attrlist { u16 bitmapcount; u16 reserved; u32 common,vol,dir,file,fork }
        let mut al: [u32; 6] = [0; 6];
        al[0] = 5; // bitmapcount
        al[1] = ATTR_CMN_RETURNED_ATTRS; // commonattr
        al[2] = ATTR_VOL_CAPABILITIES; // volattr group
        let mut buf = vec![0u8; 4096];
        let path = cstr(&vol);
        let r = unsafe {
            libc::getattrlist(
                path.as_ptr(),
                al.as_ptr() as *mut libc::c_void,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if r != 0 {
            println!("  getattrlist failed errno={}", errno());
            continue;
        }
        let u32at = |off: usize| -> u32 {
            u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
        };
        let used = u32at(0);
        let returned_vol = u32at(8); // attribute_set.volattr @ buf+8
        println!("  used_len={used} returned_volattr=0x{returned_vol:08X}");
        if returned_vol & ATTR_VOL_CAPABILITIES == 0 {
            println!("  ATTR_VOL_CAPABILITIES not returned by volume");
            continue;
        }
        const DATA_OFF: usize = 24; // u32 len + attribute_set_t(20)
        if DATA_OFF + 32 > buf.len() || used < (DATA_OFF + 32) as u32 {
            println!("  capability payload truncated (used_len={used})");
            continue;
        }
        let caps: Vec<u32> = (0..4).map(|i| u32at(DATA_OFF + i * 4)).collect();
        let valid: Vec<u32> = (0..4).map(|i| u32at(DATA_OFF + 16 + i * 4)).collect();
        println!("  capabilities = {:08X?}", caps);
        println!("  valid        = {:08X?}", valid);
        // VOL_CAP_INT_* bits live in capabilities[1] (interfaces set)
        let int_caps = caps[1] & valid[1];
        let dec = |bit: u32, name: &str| {
            println!(
                "    {name} (0x{bit:X}): {}",
                if int_caps & bit != 0 { "SUPPORTED" } else { "absent" }
            );
        };
        dec(VOL_CAP_INT_RENAME_SWAP, "VOL_CAP_INT_RENAME_SWAP");
        dec(VOL_CAP_INT_RENAME_EXCL, "VOL_CAP_INT_RENAME_EXCL");
        dec(VOL_CAP_INT_RENAME_OPENFAIL, "VOL_CAP_INT_RENAME_OPENFAIL");
        dec(VOL_CAP_INT_RENAME_SECLUDE, "VOL_CAP_INT_RENAME_SECLUDE");
    }
    println!();

    let _ = fs::remove_dir_all(&base);
    println!("done.");
}
