//! Scratch: dump raw getattrlist buffers, one attribute at a time.
#![cfg(target_os = "macos")]

use std::ffi::CString;
use std::fs::File;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;

#[repr(C)]
struct AttrListRaw {
    bitmapcount: u16,
    reserved: u16,
    commonattr: u32,
    volattr: u32,
    dirattr: u32,
    fileattr: u32,
    forkattr: u32,
}

fn dump(label: &str, common: u32, vol: u32, dir: u32, file: u32, fork: u32, path: &std::path::Path) {
    let al = AttrListRaw { bitmapcount: 5, reserved: 0, commonattr: common, volattr: vol, dirattr: dir, fileattr: file, forkattr: fork };
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut buf = vec![0u8; 8192];
    let ret = unsafe {
        libc::getattrlist(c.as_ptr(), &al as *const AttrListRaw as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
    };
    if ret < 0 {
        println!("{label}: errno {}", std::io::Error::last_os_error());
        return;
    }
    let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    println!("{label}: record_len={len}");
    for (i, chunk) in buf[..len].chunks(16).enumerate() {
        print!("  {:04x}: ", i * 16);
        for b in chunk { print!("{b:02x} "); }
        print!(" |");
        for b in chunk {
            let ch = if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' };
            print!("{ch}");
        }
        println!("|");
    }
}

#[test]
fn dump_all() {
    let d = tempfile::tempdir().unwrap();
    let fpath = d.path().join("meta.txt");
    let mut f = File::create(&fpath).unwrap();
    f.write_all(b"hello").unwrap();
    drop(f);
    let p = fpath.as_path();

    const RET: u32 = 0x8000_0000;
    // common attrs one at a time (with RETURNED_ATTRS)
    for (name, bit) in [
        ("NAME", 0x1u32), ("DEVID", 0x2), ("FSID", 0x4), ("OBJTYPE", 0x8),
        ("OBJID", 0x20), ("MODTIME", 0x400), ("FLAGS", 0x40000), ("FILEID", 0x2000000),
    ] {
        dump(&format!("cmn {name}"), RET | bit, 0, 0, 0, 0, p);
    }
    // vol attrs one at a time
    for (name, bit) in [
        ("FSTYPE", 0x1u32), ("MOUNTPOINT", 0x1000), ("NAME", 0x2000),
        ("MOUNTFLAGS", 0x4000), ("MOUNTEDDEVICE", 0x8000), ("FSTYPENAME", 0x100000),
        ("SIZE", 0x4), ("SPACEAVAIL", 0x10),
    ] {
        dump(&format!("vol {name}"), RET, bit, 0, 0, 0, p);
    }
    // combined like the failing test
    dump("combined", RET | 0x1 | 0x8 | 0x400 | 0x40000, 0x1000 | 0x1, 0, 0, 0, p);
}

#[test]
fn dump_pairs() {
    let d = tempfile::tempdir().unwrap();
    let fpath = d.path().join("meta.txt");
    let mut f = File::create(&fpath).unwrap();
    f.write_all(b"hello").unwrap();
    drop(f);
    let p = fpath.as_path();
    const RET: u32 = 0x8000_0000;
    const NAME: u32 = 0x1;
    const MODTIME: u32 = 0x400;
    const FLAGS: u32 = 0x40000;
    const OBJTYPE: u32 = 0x8;
    const FSTYPE: u32 = 0x1;
    const MOUNTPOINT: u32 = 0x1000;

    dump("NAME only", RET | NAME, 0, 0, 0, 0, p);
    dump("NAME+MODTIME", RET | NAME | MODTIME, 0, 0, 0, 0, p);
    dump("NAME+MODTIME+FLAGS", RET | NAME | MODTIME | FLAGS, 0, 0, 0, 0, p);
    dump("NAME+MODTIME+FLAGS+OBJTYPE", RET | NAME | MODTIME | FLAGS | OBJTYPE, 0, 0, 0, 0, p);
    dump("NAME + vol FSTYPE", RET | NAME, FSTYPE, 0, 0, 0, p);
    dump("NAME + vol MOUNTPOINT", RET | NAME, MOUNTPOINT, 0, 0, 0, p);
    dump("NAME+MODTIME+FLAGS + vol FSTYPE", RET | NAME | MODTIME | FLAGS, FSTYPE, 0, 0, 0, p);
    dump("NAME+MODTIME+FLAGS + vol MOUNTPOINT", RET | NAME | MODTIME | FLAGS, MOUNTPOINT, 0, 0, 0, p);
    dump("all four + both vol", RET | NAME | MODTIME | FLAGS | OBJTYPE, FSTYPE | MOUNTPOINT, 0, 0, 0, p);
}
