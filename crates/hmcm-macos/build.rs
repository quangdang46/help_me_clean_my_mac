//! Compile the os_log C shim (bead yrl) with the system clang.
//!
//! Deliberately no `cc` dependency: one file, one command. If clang is
//! missing or fails, the build still succeeds but emits `cfg
//! hmcm_oslog_unavailable`; notify.rs then mirrors to tracing only and
//! the limitation stays visible via `os_log_bridge_available()`.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(hmcm_oslog_unavailable)");
    println!("cargo:rerun-if-changed=src/oslog_shim.c");
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        println!("cargo:rustc-cfg=hmcm_oslog_unavailable");
        return;
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let obj = out_dir.join("oslog_shim.o");
    let lib = out_dir.join("libhmcm_oslog.a");
    let src = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("src/oslog_shim.c");

    let clang = env::var("CC").unwrap_or_else(|_| "clang".into());
    let ok = Command::new(&clang)
        .args(["-c", "-O2", "-Wall", "-Wextra"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        && Command::new("ar")
            .args(["crus", lib.to_str().unwrap(), obj.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

    if ok {
        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=hmcm_oslog");
        println!("cargo:rustc-link-lib=framework=oslog");
    } else {
        eprintln!(
            "warning: hmcm-macos: oslog_shim.c did not build; \
             os_log will mirror to tracing only (bead yrl)"
        );
        println!("cargo:rustc-cfg=hmcm_oslog_unavailable");
    }
}
