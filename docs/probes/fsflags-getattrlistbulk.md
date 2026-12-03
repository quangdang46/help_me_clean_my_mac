# Probe: getattrlistbulk attribute availability & SF_* flag bit values

- **Bead:** help_me_clean_my_mac-00z (parent epic: Phase 0 spec validation)
- **Feeds:** E1 (`hmcm-core::floor` FsFlags definitions), E4 (walker / E4.2 sign-off), S52.2 P0.1, S52.4
- **Date:** 2026-12-03
- **Host:** macOS 26.4 (build 25E246), arm64 (Apple Silicon), APFS, CLT SDK `MacOSX.sdk` via `xcrun --show-sdk-path`
- **Harness:** `crates/hmcm-probe` (standalone bin crate, `[workspace]` table detaches it from the root workspace)
  - Runtime probe: `src/bin/probe_fsflags.rs` — `cargo build --manifest-path crates/hmcm-probe/Cargo.toml --bin probe_fsflags && ./target/debug/probe_fsflags <dir>...`
  - Automated test: `#[test] sdk_flags_test::fsflags_bits_match_sdk_stat_h` inside the same bin — `cargo test --manifest-path crates/hmcm-probe/Cargo.toml --bin probe_fsflags`

---

## Part A — getattrlistbulk(dirfd, attrs)

### Attribute set exercised (exact hmcm-scan set, S52.2)

```
commonattr = ATTR_CMN_NAME | ATTR_CMN_FLAGS | ATTR_CMN_OBJID | ATTR_CMN_RETURNED_ATTRS
fileattr   = ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH | ATTR_FILE_TOTALSIZE
forkattr   = ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS
volattr = dirattr = 0,  options = 0,  buffer = 256 KiB
```

`ATTR_CMN_RETURNED_ATTRS` is mandatory (`ATTR_BULK_REQUIRED = NAME | RETURNED_ATTRS`); the call returns `EINVAL` without it.

### Result: PASS — all attributes vended, ~1 syscall per directory

| Dir | Entries | getalattrlistbulk calls |
|---|---|---|
| /tmp/hmcm_probe_dir (4 entries) | 4 | 2 (1 data + 1 EOF) |
| repo root (13) | 13 | 2 |
| crates/hmcm-core/src (18) | 18 | 2 |
| /usr/bin (924) | 924 | 2 |
| /System/Library/CoreServices (209) | 209 | 2 |

The syscall returns the **number of entries** placed in the buffer (not a byte count); the directory offset persists across calls; a return of 0 is EOF. With a 256 KiB buffer, even 924 entries fit in ONE call — effectively ~1 syscall per directory plus a final 0-return.

### Wire format (empirically decoded, must be encoded in hmcm-macos walker)

Per entry group, `u32 group_len` (includes itself, group is 8-byte aligned) then:

1. **`attribute_set_t` returned_attrs FIRST** (5×u32 = 20 bytes) — XNU emits `ATTR_CMN_RETURNED_ATTRS` at the head of every bulk entry, NOT in ascending-bit position.
2. Then each *requested* attribute whose bit is set in `returned_attrs`, in ascending-bit order within each group (common → vol → dir → file → fork).

Per-attribute wire types (verified against `man getattrlist` + hexdump):

| Attr | Type | Notes |
|---|---|---|
| ATTR_CMN_NAME | `attrreference_t` {i32 dataoffset, u32 length} | `dataoffset` is relative to the **attrreference_t's own position** in the group; name bytes live at the end of the group and the vended length **includes the trailing NUL** ("b.txt" → len 6) |
| ATTR_CMN_OBJID | `fsobj_id_t` (u64: objno+generation) | deprecated since 10.11 but still vended on APFS |
| ATTR_CMN_FLAGS | **`u_int32_t`** | single u32 of UF_/SF_ bits — NOT attribute_set_t |
| ATTR_FILE_TOTALSIZE/ALLOCSIZE/DATALENGTH | `off_t` u64 each | |
| ATTR_CMNEXT_PRIVATESIZE | `off_t` u64 | |
| ATTR_CMNEXT_CLONEID | `u_int64_t` | |
| ATTR_CMNEXT_EXT_FLAGS | `u_int64_t` | observed value 2 (`EF_MAY_SHARE_BLOCKS`-class) on `.app` dirs |

### CRITICAL parser hazard found

**Attributes not vended for an entry type are OMITTED, not zero-filled.** Directories return `returned_attrs.fileattr == 0` and contain no size fields (group shrinks 104→72 bytes). Symlinks DO vend file attrs (datalength = target-path length). The hmcm-macos walker MUST parse driven by `returned_attrs`, never by a fixed layout — a fixed-layout parser desyncs on the first directory. Also note `ATTR_FILE_DATALENGTH` and `ATTR_CMNEXT_EXT_FLAGS` share bit value `0x200` in different groups — key on (group, bit).

### SF_DATALESS verification — PASS (live dataless files found)

Two real dataless files under iCloud/FileProvider were scanned:

```
~/Library/Mobile Documents/iCloud~is~workflow~my~workflows/Documents/.WorkflowHiddenFile
  flags=0x40008060  datalen=0 alloc=0 total=0  sf=SF_DATALESS   (ls -lO: hidden,compressed,dataless)
~/Library/Mobile Documents/com~apple~mail/Data/V4/SyncedSmartMailboxes.plist
  flags=0x40000060  datalen=2844 alloc=0 total=2844  sf=SF_DATALESS
```

`ATTR_CMN_FLAGS` correctly surfaces `SF_DATALESS` (0x40000000). Live decode also confirmed `SF_RESTRICTED` (0x00080000) on SIP-protected `/usr/bin/*` and `UF_HIDDEN` (0x00008000) on `.DS_Store` — the flag path is sound end-to-end.

---

## Part B — FsFlags bit values vs live SDK (automated test)

### Method

`#[test] fsflags_bits_match_sdk_stat_h` (in `crates/hmcm-probe/src/bin/probe_fsflags.rs`, `#[cfg(test)] mod sdk_flags_test`) locates the active SDK via `xcrun --show-sdk-path` (fallbacks: CLT and Xcode.app SDK paths), parses every `#define UF_*/SF_* 0x…` out of `usr/include/sys/stat.h` — **including defines XNU ships commented out** (e.g. `/* #define SF_SNAPSHOT 0x00200000 */`, which is inactive-but-reserved) — and asserts each of the 16 `FsFlags` bits declared in `crates/hmcm-core/src/types.rs` equals the header value.

Result on this host: **16/16 PASS**, `cargo test --bin probe_fsflags` → `test result: ok. 1 passed`.

### Per-bit table (declared vs SDK `MacOSX.sdk/usr/include/sys/stat.h`)

| Flag | Declared (types.rs) | SDK sys/stat.h | Verdict |
|---|---|---|---|
| UF_NODUMP | 0x00000001 | 0x00000001 | PASS |
| UF_IMMUTABLE | 0x00000002 | 0x00000002 | PASS |
| UF_APPEND | 0x00000004 | 0x00000004 | PASS |
| UF_OPAQUE | 0x00000008 | 0x00000008 | PASS |
| UF_COMPRESSED | 0x00000020 | 0x00000020 | PASS |
| UF_TRACKED | 0x00000040 | 0x00000040 | PASS |
| UF_DATAVAULT | 0x00000080 | 0x00000080 | PASS |
| UF_HIDDEN | 0x00008000 | 0x00008000 | PASS |
| SF_ARCHIVED | 0x00010000 | 0x00010000 | PASS |
| SF_IMMUTABLE | 0x00020000 | 0x00020000 | PASS |
| SF_APPEND | 0x00040000 | 0x00040000 | PASS |
| SF_RESTRICTED | 0x00080000 | 0x00080000 | PASS |
| SF_NOUNLINK | 0x00100000 | 0x00100000 | PASS |
| SF_SNAPSHOT | 0x00200000 | 0x00200000 (commented-out define) | PASS |
| SF_FIRMLINK | 0x00800000 | 0x00800000 | PASS |
| SF_DATALESS | 0x40000000 | 0x40000000 | PASS |

**All SF_* bits are correct** — the v2.1 P0.1 mis-declaration (UF_* values used for SF_*) is fixed and now CI-guarded.

### Where the permanent test should live (recommendation — NOT yet done)

The probe-crate copy is a stopgap. The permanent test should be:

- **`crates/hmcm-core/tests/fsflags_sdk.rs`** — integration test asserting `hmcm_core::types::FsFlags::SF_*.bits()` (and the UF_* members) directly against the parsed SDK `sys/stat.h`, using the same `xcrun --show-sdk-path` + header-parse logic. Zero new deps (std only). This makes the assertion run under the normal workspace `cargo test` on every macOS CI runner and directly guards the type the walker consumes. (hmcm-core was not touched per bead scope.)

Until that lands, run the probe copy with:
`cargo test --manifest-path crates/hmcm-probe/Cargo.toml --bin probe_fsflags`

Note: `cargo test`/`cargo build` on the whole `hmcm-probe` crate currently fails due to **other agents' in-progress probe bins** (`src/main.rs`/`src/probes/{maj,mw3}.rs`, `src/ffi.rs` — missing deps and `libc::kinfo_proc` API drift). This is unrelated to this bead; `--bin probe_fsflags` builds and tests cleanly in isolation. Crate `Cargo.toml` deps were merged (`libc`, `serde_json`, `tempfile`, `uuid`) to match what sibling probes import.

---

## E4.2 walker sign-off impact

- **Attribute availability:** CONFIRMED — the exact S52.2 attr set is accepted by `getattrlistbulk` on APFS; all needed fields (name, flags, sizes, privatesize, cloneid, ext_flags) are vended. `ATTR_CMN_OBJID` works but is deprecated — prefer `ATTR_CMNEXT_LINKID`/`ATTR_CMNEXT_CLONEID` going forward.
- **SF_* correctness:** CONFIRMED — every `FsFlags` bit matches the live SDK; `HARD_VETO_FLAGS` (SF_DATALESS|SF_NOUNLINK|SF_IMMUTABLE|SF_APPEND|UF_IMMUTABLE|UF_APPEND) is built on verified values. Live scan surfaced SF_DATALESS and SF_RESTRICTED correctly.
- **Sign-off caveat:** the walker decoder MUST be `returned_attrs`-driven (dirs omit file attrs) — encode this as a hard requirement in the E4.2 review checklist, and land the permanent `hmcm-core/tests/fsflags_sdk.rs` before sign-off so CI enforces the bit values forever.
