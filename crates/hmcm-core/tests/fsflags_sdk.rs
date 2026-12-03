//! Permanent CI guard: every FsFlags bit must match the live macOS SDK
//! `sys/stat.h` (probe bead 00z found the v2.1 SF_*-as-UF_* mis-declaration;
//! this test makes that class of bug impossible to reintroduce).
//!
//! Parses `#define NAME 0xVALUE` lines out of the SDK header via
//! `xcrun --show-sdk-path`. Skips (not fails) when the SDK/header is absent
//! so the suite still runs on non-macOS or CI without Xcode.

use hmcm_core::FsFlags;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

fn sdk_stat_h() -> Option<PathBuf> {
    let out = Command::new("xcrun")
        .args(["--show-sdk-path"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sdk = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = PathBuf::from(sdk).join("usr/include/sys/stat.h");
    p.exists().then_some(p)
}

fn parse_defines(header: &str) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    for line in header.lines() {
        let line = line.trim();
        // SF_SNAPSHOT is a commented-out define in the SDK — accept defines
        // appearing anywhere in the line (code or comment).
        let Some(pos) = line.find("#define ") else {
            continue;
        };
        let rest = &line[pos + "#define ".len()..];
        // NAME value — value may be hex or dec
        let mut it = rest.split_whitespace();
        let name = match it.next() {
            Some(n) => n,
            None => continue,
        };
        let val = match it.next() {
            Some(v) => v.trim_end_matches('/').trim_end_matches(';'),
            None => continue,
        };
        // skip function-like or expression defines
        if name.contains('(')
            || val.contains(|c: char| !(c.is_ascii_hexdigit() || c == 'x' || c.is_ascii_digit()))
        {
            continue;
        }
        let v = if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()
        } else {
            val.parse::<u32>().ok()
        };
        if let Some(v) = v {
            map.insert(name.to_string(), v);
        }
    }
    map
}

#[test]
fn fsflags_match_sdk_stat_h() {
    let Some(header_path) = sdk_stat_h() else {
        eprintln!("skip: no macOS SDK found");
        return;
    };
    let header = std::fs::read_to_string(&header_path).expect("read stat.h");
    let defs = parse_defines(&header);

    // (Rust flag, SDK macro name)
    let cases: &[(FsFlags, &str)] = &[
        (FsFlags::UF_NODUMP, "UF_NODUMP"),
        (FsFlags::UF_IMMUTABLE, "UF_IMMUTABLE"),
        (FsFlags::UF_APPEND, "UF_APPEND"),
        (FsFlags::UF_OPAQUE, "UF_OPAQUE"),
        (FsFlags::UF_COMPRESSED, "UF_COMPRESSED"),
        (FsFlags::UF_TRACKED, "UF_TRACKED"),
        (FsFlags::UF_DATAVAULT, "UF_DATAVAULT"),
        (FsFlags::UF_HIDDEN, "UF_HIDDEN"),
        (FsFlags::SF_ARCHIVED, "SF_ARCHIVED"),
        (FsFlags::SF_IMMUTABLE, "SF_IMMUTABLE"),
        (FsFlags::SF_APPEND, "SF_APPEND"),
        (FsFlags::SF_RESTRICTED, "SF_RESTRICTED"),
        (FsFlags::SF_NOUNLINK, "SF_NOUNLINK"),
        (FsFlags::SF_SNAPSHOT, "SF_SNAPSHOT"),
        (FsFlags::SF_FIRMLINK, "SF_FIRMLINK"),
        (FsFlags::SF_DATALESS, "SF_DATALESS"),
    ];

    let mut failures = Vec::new();
    for (flag, name) in cases {
        match defs.get(*name) {
            Some(&sdk_val) => {
                if flag.bits() != sdk_val {
                    failures.push(format!(
                        "{name}: FsFlags=0x{:08x} SDK=0x{sdk_val:08x}",
                        flag.bits()
                    ));
                }
            }
            None => failures.push(format!("{name}: not defined in {}", header_path.display())),
        }
    }
    assert!(
        failures.is_empty(),
        "FsFlags/SDK mismatch:\n{}",
        failures.join("\n")
    );
}
