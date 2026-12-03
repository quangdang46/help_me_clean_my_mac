//! Probe: getattrlistbulk attribute availability for the hmcm-scan walker.
//!
//! Exercises the exact attribute set specified in spec S52.2 / bead
//! help_me_clean_my_mac-00z:
//!   commonattr = ATTR_CMN_NAME | ATTR_CMN_FLAGS | ATTR_CMN_OBJID
//!              | ATTR_CMN_RETURNED_ATTRS
//!   fileattr   = ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH
//!              | ATTR_FILE_TOTALSIZE
//!   forkattr   = ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_CLONEID
//!              | ATTR_CMNEXT_EXT_FLAGS
//!
//! Verifies:
//!   1. getattrlistbulk accepts the set and returns >=1 entry per syscall
//!      batch (buffer-limited, not per-entry).
//!   2. SF_* flag bits in ATTR_CMN_FLAGS are decoded correctly (esp.
//!      SF_DATALESS).
//!
//! Usage: probe_fsflags [dir ...]   (default: current directory, ".")

use std::ffi::CString;
use std::os::unix::io::RawFd;

// SF_* bit values as declared in crates/hmcm-core/src/types.rs (v2.1 fix).
// These MUST match XNU sys/stat.h — the companion #[test] in
// tests/sf_flags.rs asserts them against the live SDK header.
const SF_ARCHIVED: u32 = 0x0001_0000;
const SF_IMMUTABLE: u32 = 0x0002_0000;
const SF_APPEND: u32 = 0x0004_0000;
const SF_RESTRICTED: u32 = 0x0008_0000;
const SF_NOUNLINK: u32 = 0x0010_0000;
const SF_SNAPSHOT: u32 = 0x0020_0000;
const SF_FIRMLINK: u32 = 0x0080_0000;
const SF_DATALESS: u32 = 0x4000_0000;

const SF_NAMES: &[(u32, &str)] = &[
    (SF_ARCHIVED, "SF_ARCHIVED"),
    (SF_IMMUTABLE, "SF_IMMUTABLE"),
    (SF_APPEND, "SF_APPEND"),
    (SF_RESTRICTED, "SF_RESTRICTED"),
    (SF_NOUNLINK, "SF_NOUNLINK"),
    (SF_SNAPSHOT, "SF_SNAPSHOT"),
    (SF_FIRMLINK, "SF_FIRMLINK"),
    (SF_DATALESS, "SF_DATALESS"),
];

fn open_dir(path: &str) -> std::io::Result<RawFd> {
    let c = CString::new(path)?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

#[repr(C)]
struct AttrList {
    bitmapcount: u16,
    reserved: u16,
    commonattr: u32,
    volattr: u32,
    dirattr: u32,
    fileattr: u32,
    forkattr: u32,
}

fn scan_dir(dirfd: RawFd, label: &str) -> std::io::Result<()> {
    let mut al = AttrList {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT as u16,
        reserved: 0,
        // Exact hmcm-scan attr set (S52.2). ATTR_CMN_RETURNED_ATTRS is
        // mandatory for getattrlistbulk (ATTR_BULK_REQUIRED).
        commonattr: libc::ATTR_CMN_NAME
            | libc::ATTR_CMN_FLAGS
            | libc::ATTR_CMN_OBJID
            | libc::ATTR_CMN_RETURNED_ATTRS,
        volattr: 0,
        dirattr: 0,
        fileattr: libc::ATTR_FILE_ALLOCSIZE
            | libc::ATTR_FILE_DATALENGTH
            | libc::ATTR_FILE_TOTALSIZE,
        forkattr: libc::ATTR_CMNEXT_PRIVATESIZE
            | libc::ATTR_CMNEXT_CLONEID
            | libc::ATTR_CMNEXT_EXT_FLAGS,
    };

    let mut buf = vec![0u8; 256 * 1024];
    let mut total_entries = 0u64;
    let mut calls = 0u64;
    let mut dataless_seen = 0u64;

    loop {
        calls += 1;
        let n = unsafe {
            libc::getattrlistbulk(
                dirfd,
                &mut al as *mut _ as *mut libc::c_void,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n == 0 {
            break; // EOF
        }
        // getattrlistbulk returns the NUMBER OF ENTRIES placed in buf
        // (not a byte count). Parse exactly `n` groups sequentially.
        let mut off = 0usize;
        for _ in 0..n {
            if off + 4 > buf.len() {
                println!("  [{}] buffer overrun parsing entry", label);
                break;
            }
            let glen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            if glen < 4 || off + glen > buf.len() {
                println!("  [{}] bad group len {} @{}", label, glen, off);
                break;
            }
            let entry = &buf[off..off + glen];
            if std::env::var("PROBE_DUMP").is_ok() && total_entries < 2 {
                println!("  [{}] group @{} len={} hex:", label, off, glen);
                for (i, chunk) in entry.chunks(16).enumerate() {
                    print!("    {:04x}: ", i * 16);
                    for b in chunk {
                        print!("{:02x} ", b);
                    }
                    println!();
                }
            }
            match parse_entry(entry, off) {
                Ok(info) => {
                    total_entries += 1;
                    if info.flags & SF_DATALESS != 0 {
                        dataless_seen += 1;
                    }
                    if total_entries <= 3 || info.flags & SF_DATALESS != 0 {
                        println!(
                            "  [{}] name={:?} flags=0x{:08x} datalen={:?} alloc={:?} total={:?} privsize={:?} ext_flags={:?} sf={}",
                            label, info.name, info.flags, info.datalen, info.alloc,
                            info.totalsize, info.privsize, info.ext_flags,
                            decode_sf(info.flags)
                        );
                    }
                }
                Err(e) => {
                    println!("  [{}] entry @{} parse error: {} (glen={})", label, off, e, glen);
                    break;
                }
            }
            off += glen;
        }
        // Continue: getattrlistbulk keeps the directory offset across calls
        // and returns 0 only at EOF.
        let _ = off;
    }
    unsafe { libc::close(dirfd) };
    println!(
        "[{}] entries={} syscalls={} dataless={}",
        label, total_entries, calls, dataless_seen
    );
    Ok(())
}

struct EntryInfo {
    name: String,
    flags: u32,
    datalen: Option<u64>,
    alloc: Option<u64>,
    totalsize: Option<u64>,
    privsize: Option<u64>,
    ext_flags: Option<u32>,
}

fn decode_sf(flags: u32) -> String {
    let names: Vec<&str> = SF_NAMES
        .iter()
        .filter(|(b, _)| flags & b != 0)
        .map(|(_, n)| *n)
        .collect();
    if names.is_empty() {
        "(none)".to_string()
    } else {
        names.join("|")
    }
}

/// Parse one getattrlistbulk entry group. Empirically verified layout on
/// macOS 26.4 / APFS (group len includes itself):
///   u32 group_len
///   attribute_set_t returnedattrs            (20 bytes, FIRST — XNU emits
///                                             ATTR_CMN_RETURNED_ATTRS at the
///                                             head of each bulk entry)
///   then each REQUESTED attr whose bit is set in returnedattrs, in
///   ascending-bit order within each group (common, vol, dir, file, fork).
///   CRITICAL: attrs not vended for an entry type are OMITTED entirely —
///   e.g. directories return returned_attrs.fileattr == 0 and carry no
///   file-size fields. The parser MUST be driven by returnedattrs.
///
/// Per-attr wire types (man getattrlist + observed):
///   ATTR_CMN_NAME     attrreference_t {i32 dataoffset (rel. to the
///                    attrreference_t itself), u32 length}; name bytes at
///                    end of group, NUL-terminated within vended length
///   ATTR_CMN_OBJID    fsobj_id_t (u64)
///   ATTR_CMN_FLAGS    u_int32_t (UF_/SF_ bits)
///   ATTR_FILE_*SIZE   off_t u64
///   ATTR_CMNEXT_PRIVATESIZE off_t u64
///   ATTR_CMNEXT_CLONEID     u_int64_t
///   ATTR_CMNEXT_EXT_FLAGS   u_int64_t
fn parse_entry(group: &[u8], base_off: usize) -> Result<EntryInfo, String> {
    if group.len() < 4 {
        return Err("short group".into());
    }
    let mut p = 4usize; // skip group length
    let end = group.len();

    // ---- ATTR_CMN_RETURNED_ATTRS: attribute_set_t = 5 x u32 (first!) ----
    let mut returned = [0u32; 5];
    for f in returned.iter_mut() {
        *f = read_u32(group, &mut p)?;
    }
    if std::env::var("PROBE_VERBOSE").is_ok() {
        println!("    [{}] returned_attrs={:?}", base_off, returned);
    }

    let mut name = String::new();
    let mut flags = 0u32;
    let mut totalsize = None;
    let mut alloc = None;
    let mut datalen = None;
    let mut privsize = None;
    let mut ext_flags = None;

    // (group_idx, bit, kind). Order = canonical serialization order.
    // kind: 0=attrref-name, 1=u64, 2=u32
    const ATTRS: &[(usize, u32, u8)] = &[
        (0, libc::ATTR_CMN_NAME, 0),
        (0, libc::ATTR_CMN_OBJID, 1),
        (0, libc::ATTR_CMN_FLAGS, 2),
        (3, libc::ATTR_FILE_TOTALSIZE, 1),
        (3, libc::ATTR_FILE_ALLOCSIZE, 1),
        (3, libc::ATTR_FILE_DATALENGTH, 1),
        (4, libc::ATTR_CMNEXT_PRIVATESIZE, 1),
        (4, libc::ATTR_CMNEXT_CLONEID, 1),
        (4, libc::ATTR_CMNEXT_EXT_FLAGS, 1),
    ];

    for &(g, bit, kind) in ATTRS {
        if returned[g] & bit == 0 {
            continue; // not vended for this entry — bytes are absent
        }
        match kind {
            0 => {
                // attrreference_t; dataoffset rel. to attrref position
                let ref_pos = p;
                let name_off = read_i32(group, &mut p)?;
                let name_len = read_u32(group, &mut p)? as usize;
                let name_abs = ref_pos as isize + name_off as isize;
                name = if name_abs >= 0
                    && name_abs + name_len as isize <= end as isize
                    && name_len > 0
                {
                    let raw =
                        &group[name_abs as usize..name_abs as usize + name_len];
                    let trimmed = match raw.iter().position(|&b| b == 0) {
                        Some(i) => &raw[..i],
                        None => raw,
                    };
                    String::from_utf8_lossy(trimmed).into_owned()
                } else {
                    format!("<unresolved off={} len={}>", name_off, name_len)
                };
            }
            1 => {
                let v = read_u64(group, &mut p)?;
                // NB: match on (group, bit) — ATTR_FILE_DATALENGTH and
                // ATTR_CMNEXT_EXT_FLAGS share value 0x200 in different groups.
                match (g, bit) {
                    (3, b) if b == libc::ATTR_FILE_TOTALSIZE => totalsize = Some(v),
                    (3, b) if b == libc::ATTR_FILE_ALLOCSIZE => alloc = Some(v),
                    (3, b) if b == libc::ATTR_FILE_DATALENGTH => datalen = Some(v),
                    (4, b) if b == libc::ATTR_CMNEXT_PRIVATESIZE => privsize = Some(v),
                    (4, b) if b == libc::ATTR_CMNEXT_EXT_FLAGS => {
                        ext_flags = Some(v as u32)
                    }
                    _ => {} // CLONEID raw u64 — not surfaced
                }
            }
            2 => flags = read_u32(group, &mut p)?,
            _ => unreachable!(),
        }
    }

    if p > end {
        return Err(format!("overran group: p={} end={}", p, end));
    }
    Ok(EntryInfo {
        name,
        flags,
        datalen,
        alloc,
        totalsize,
        privsize,
        ext_flags,
    })
}

fn read_i32(b: &[u8], p: &mut usize) -> Result<i32, String> {
    if *p + 4 > b.len() {
        return Err("eof i32".into());
    }
    let v = i32::from_ne_bytes(b[*p..*p + 4].try_into().unwrap());
    *p += 4;
    Ok(v)
}

fn read_u32(b: &[u8], p: &mut usize) -> Result<u32, String> {
    if *p + 4 > b.len() {
        return Err("eof u32".into());
    }
    let v = u32::from_ne_bytes(b[*p..*p + 4].try_into().unwrap());
    *p += 4;
    Ok(v)
}

fn read_u64(b: &[u8], p: &mut usize) -> Result<u64, String> {
    if *p + 8 > b.len() {
        return Err("eof u64".into());
    }
    let v = u64::from_ne_bytes(b[*p..*p + 8].try_into().unwrap());
    *p += 8;
    Ok(v)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dirs: Vec<String> = if args.is_empty() {
        vec![".".to_string()]
    } else {
        args
    };

    println!("== getattrlistbulk probe (bead help_me_clean_my_mac-00z) ==");
    println!("attrset: common=NAME|FLAGS|OBJID|RETURNED_ATTRS file=ALLOCSIZE|DATALENGTH|TOTALSIZE fork=PRIVATESIZE|CLONEID|EXT_FLAGS");
    println!("SF_* declared (hmcm-core types.rs):");
    for (bit, name) in SF_NAMES {
        println!("  {:<14} 0x{:08x}", name, bit);
    }

    for d in &dirs {
        match open_dir(d) {
            Ok(fd) => {
                if let Err(e) = scan_dir(fd, d) {
                    println!("[{}] ERROR: {}", d, e);
                }
            }
            Err(e) => println!("[{}] open ERROR: {}", d, e),
        }
    }
}

// ---------------------------------------------------------------------------
// Part B — automated FsFlags-vs-SDK assertion (bead help_me_clean_my_mac-00z,
// spec S52.4 / S52.2 P0.1). Lives inside this bin so `cargo test --bin
// probe_fsflags` runs it WITHOUT building sibling probe bins owned by other
// agents. PERMANENT HOME should be crates/hmcm-core/tests/fsflags_sdk.rs
// asserting `hmcm_core::types::FsFlags` directly — see
// docs/probes/fsflags-getattrlistbulk.md.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod sdk_flags_test {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::process::Command;

    /// Mirrors `FsFlags` in crates/hmcm-core/src/types.rs (v2.1 fix).
    const DECLARED: &[(&str, u32)] = &[
        ("UF_NODUMP", 0x0000_0001),
        ("UF_IMMUTABLE", 0x0000_0002),
        ("UF_APPEND", 0x0000_0004),
        ("UF_OPAQUE", 0x0000_0008),
        ("UF_COMPRESSED", 0x0000_0020),
        ("UF_TRACKED", 0x0000_0040),
        ("UF_DATAVAULT", 0x0000_0080),
        ("UF_HIDDEN", 0x0000_8000),
        ("SF_ARCHIVED", 0x0001_0000),
        ("SF_IMMUTABLE", 0x0002_0000),
        ("SF_APPEND", 0x0004_0000),
        ("SF_RESTRICTED", 0x0008_0000),
        ("SF_NOUNLINK", 0x0010_0000),
        ("SF_SNAPSHOT", 0x0020_0000),
        ("SF_FIRMLINK", 0x0080_0000),
        ("SF_DATALESS", 0x4000_0000),
    ];

    fn sdk_stat_h() -> PathBuf {
        if let Ok(out) = Command::new("xcrun").args(["--show-sdk-path"]).output() {
            if out.status.success() {
                let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
                    .join("usr/include/sys/stat.h");
                if p.exists() {
                    return p;
                }
            }
        }
        for c in [
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/stat.h",
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/sys/stat.h",
        ] {
            let p = PathBuf::from(c);
            if p.exists() {
                return p;
            }
        }
        panic!("could not locate SDK sys/stat.h");
    }

    /// Parse `#define NAME 0x...` from sys/stat.h, including defines that
    /// XNU ships commented out (e.g. `/* #define SF_SNAPSHOT 0x00200000 */`).
    fn parse_stat_defines(header: &str) -> HashMap<String, u32> {
        let mut map = HashMap::new();
        for line in header.lines() {
            let uncommented = match (line.find("/*"), line.find("*/")) {
                (Some(a), Some(b)) if b > a => &line[a + 2..b],
                _ => line,
            };
            for v in [line.split("/*").next().unwrap_or(""), uncommented] {
                let v = v.trim();
                if let Some(rest) = v.strip_prefix("#define") {
                    let mut it = rest.split_whitespace();
                    if let (Some(name), Some(val)) = (it.next(), it.next()) {
                        let val = val.trim_end_matches(';');
                        if val.starts_with("0x") || val.starts_with("0X") {
                            if let Ok(n) =
                                u32::from_str_radix(val[2..].trim(), 16)
                            {
                                map.insert(name.to_string(), n);
                            }
                        }
                    }
                }
            }
        }
        map
    }

    #[test]
    fn fsflags_bits_match_sdk_stat_h() {
        let header_path = sdk_stat_h();
        let header = std::fs::read_to_string(&header_path)
            .unwrap_or_else(|e| panic!("cannot read {}: {}", header_path.display(), e));
        let defines = parse_stat_defines(&header);
        assert!(!defines.is_empty(), "parsed zero defines — parser broken?");

        let mut failures = Vec::new();
        for &(name, declared) in DECLARED {
            match defines.get(name) {
                Some(&sdk) if sdk == declared => {}
                Some(&sdk) => failures.push(format!(
                    "{name}: declared=0x{declared:08x} sdk=0x{sdk:08x}"
                )),
                None => failures.push(format!(
                    "{name}: NOT FOUND in {}",
                    header_path.display()
                )),
            }
        }
        eprintln!("asserted {} FsFlags/UF_* bits vs {}", DECLARED.len(), header_path.display());
        assert!(
            failures.is_empty(),
            "FsFlags bit mismatch vs SDK sys/stat.h:\n{}",
            failures.join("\n")
        );
    }
}
