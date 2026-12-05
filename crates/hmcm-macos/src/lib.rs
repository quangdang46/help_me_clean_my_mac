// Module maps and spec notes use hand-formatted bullet continuations.
#![allow(clippy::doc_lazy_continuation, clippy::doc_overindented_list_items)]

//! hmcm-macos — the ONLY crate allowed `unsafe` FFI (spec S6).
//!
//! Layering rule (S4.1/S29): this crate implements the platform traits
//! declared in `hmcm-core`; it never contains policy. All modules here
//! are safe wrappers over libc/CoreServices calls. Raw C structs are
//! converted to plain Rust types at this boundary so upper crates never
//! see `libc` types.
//!
//! Module map (bead -> module):
//! - caps.rs    : runtime feature probes (O_NOFOLLOW_ANY, O_RESOLVE_BENEATH,
//!                RENAME_*, getattrlistbulk attrs, F_FULLFSYNC, ENOTCAPABLE)
//! - vol.rs     : volume sampling (statfs/getmntinfo/getattrlist ATTR_VOL_*)
//! - bulk.rs    : getattrlistbulk directory enumeration
//! - attrs.rs   : getattrlist/fgetattrlist/getattrlistat attribute reads
//! - fdops.rs   : fd-relative mutation primitives (openat/unlinkat/renameatx_np)
//! - fullfsync.rs: fcntl(F_FULLFSYNC) on files AND directory fds
//! - proc.rs    : process evidence (sysctl + proc_pidinfo flavors)
//! - fsevents.rs: FSEvents stream wrapper (per-root, drop detection, resume)
//! - tcc.rs     : TCC Files&Folders read-probe per protected root
//! - notify.rs  : os_log + osascript best-effort notifications
//! - launchd.rs : launchctl bootstrap/bootout/print/kickstart wrapper
//! - lsof.rs    : lsof subprocess fallback/parser (same-uid, 10s timeout)
//! - tmutil.rs  : read-only snapshot/backup inventory (listlocalsnapshots)

pub mod attrs;
pub mod bulk;
pub mod caps;
pub mod error;
pub mod fdops;
pub mod fsevents;
pub mod fullfsync;
pub mod launchd;
pub mod lsof;
pub mod notify;
pub mod pal;
pub mod proc;
pub mod sys;
pub mod tcc;
pub mod timeout_fs;
pub mod timeout_proc;
pub mod tmutil;
pub mod vol;

pub use error::{MacOsError, Result};
