# Probe Report: O_NOFOLLOW_ANY / O_RESOLVE_BENEATH / AT_RESOLVE_BENEATH / RENAME_* flag availability

- **Bead:** `help_me_clean_my_mac-u5e`
- **Spec refs:** COMPREHENSIVEPLANFORHMCMM.md S6.2 (runtime feature probes), S52.4 (path-safety flags), open questions **S19.1 / S19.2**
- **Harness:** `crates/hmcm-probe/src/bin/probe_o_flags.rs` (standalone bin crate, `libc = "0.2"` only; empty `[workspace]` table detaches it from the parent workspace)
- **Run:** `cargo build --manifest-path crates/hmcm-probe/Cargo.toml --bin probe_o_flags && ./crates/hmcm-probe/target/debug/probe_o_flags`

## Environment

| Item | Value |
|---|---|
| macOS | **26.4** (Build 25E246) |
| Kernel | Darwin **25.4.0** (`xnu-12377.101.15~1/RELEASE_ARM64_T8132`) |
| Chip | Apple M4 (arm64) |
| SDK | `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk` (headers contain all probed constants) |

All constants below were declared manually in the probe, mirroring the SDK headers
(`usr/include/sys/fcntl.h`, `sys/stdio.h`, `sys/attr.h`, `sys/errno.h`).
`ENOTCAPABLE = 107` is declared manually per spec (absent from older SDKs).

## Constants used

| Name | Value | Header |
|---|---|---|
| `O_NOFOLLOW` | `0x00000100` | fcntl.h |
| `O_RESOLVE_BENEATH` | `0x00001000` | fcntl.h ("only for open(2), same value as FMARK") |
| `O_DIRECTORY` | `0x00100000` | fcntl.h |
| `O_CLOEXEC` | `0x01000000` | fcntl.h |
| `O_NOFOLLOW_ANY` | `0x20000000` | fcntl.h (`__DARWIN_C_FULL`) |
| `AT_RESOLVE_BENEATH` | `0x2000` | fcntl.h — **collides with `O_UNIQUE`; NOT an oflag**, it is an at-function flags arg (e.g. `fstatat`) |
| `RENAME_SWAP` / `RENAME_EXCL` / `RENAME_NOFOLLOW_ANY` / `RENAME_RESOLVE_BENEATH` | `0x2` / `0x4` / `0x10` / `0x20` | sys/stdio.h (`renamex_np`/`renameatx_np` flags) |
| `VOL_CAP_INT_RENAME_SWAP` / `_EXCL` / `_OPENFAIL` / `_SECLUDE` | `0x40000` / `0x80000` / `0x100000` / `0x200000` | sys/attr.h |
| `ATTR_VOL_CAPABILITIES` | `0x00020000` (volattr group) | sys/attr.h |
| `ENOTCAPABLE` | `107` | sys/errno.h (declared manually) |

## Results — flag × verdict

### 1. O_NOFOLLOW_ANY — **PRESENT and ENFORCED**

Fixture: `root/{real/inner.txt, file.txt, link -> real}` (symlink to a directory).

| Call | Result |
|---|---|
| `open("link/inner.txt", O_RDONLY)` | OK (control — intermediate symlink followed) |
| `open("link/inner.txt", O_RDONLY\|O_NOFOLLOW)` | **OK** — `O_NOFOLLOW` only guards the final component |
| `open("link/inner.txt", O_RDONLY\|O_NOFOLLOW_ANY)` | **FAIL errno=62 (ELOOP)** |
| `openat(rootfd, "link/inner.txt", O_NOFOLLOW_ANY)` | **FAIL errno=62 (ELOOP)** |
| `openat(rootfd, "real/inner.txt", O_NOFOLLOW_ANY)` | OK (positive control) |

**Verdict:** enforced on macOS 26.4. On pre-11 kernels the flag bit is silently
ignored (the `O_RDONLY` opens above succeed), so `hmcm-macos::caps` must keep the
runtime check: attempt `openat(dirfd, name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY)`
against a known symlink fixture and require ELOOP; otherwise fall back to
per-component `O_NOFOLLOW` descent (open each component with `O_NOFOLLOW`,
`openat` into each dirfd — the documented degrade path, spec S6.2/S52.4).

### 2. O_RESOLVE_BENEATH (oflag `0x1000`) — **PRESENT and ENFORCED**

Bun-pattern probe: `openat(rootfd, "..", O_RDONLY|O_DIRECTORY|O_RESOLVE_BENEATH)`.

| Call | Result |
|---|---|
| `openat(rootfd, "..", O_RDONLY\|O_DIRECTORY)` (control) | OK |
| `openat(rootfd, "..", O_RDONLY\|O_DIRECTORY\|O_RESOLVE_BENEATH)` | **FAIL errno=107 (ENOTCAPABLE)** |
| `openat(rootfd, "../../etc/passwd", O_RESOLVE_BENEATH)` | **FAIL errno=107 (ENOTCAPABLE)** |
| `openat(rootfd, "real", O_DIRECTORY\|O_RESOLVE_BENEATH)` | OK (in-root path unaffected) |
| `open("root/..", O_RDONLY\|O_DIRECTORY\|O_RESOLVE_BENEATH)` | **FAIL errno=107 (ENOTCAPABLE)** — works via plain `open(2)` too |

**Verdict:** ENFORCED (not silently ignored). This matches the gnulib
expectation that honoring kernels return `ENOTCAPABLE` (macOS) rather than
`EACCES` (Linux `RESOLVE_BENEATH`). On kernels where the flag is absent the
`..` open would succeed — that is the detection signal for `caps.rs`.

### 3. AT_RESOLVE_BENEATH (`0x2000`, `fstatat` flags arg) — **PRESENT and ENFORCED**

| Call | Result |
|---|---|
| `fstatat(rootfd, "..", AT_RESOLVE_BENEATH)` | **FAIL errno=107 (ENOTCAPABLE)** |
| `fstatat(rootfd, "..", 0)` (control) | OK |
| `fstatat(rootfd, "real", AT_RESOLVE_BENEATH)` | OK |

**Verdict:** enforced. Note the constant equals `O_UNIQUE` (`0x2000`) — it must
only ever be passed in the *flags* argument of at-functions (`fstatat`,
`unlinkat`-family per spec §5.2 list), never OR-ed into an oflag.

### 4. RENAME_* flags — capability is **per-volume**, verified via `ATTR_VOL_CAPABILITIES`

Functional smoke tests on the fixture volume (APFS, `/var/folders/...`):

| Call | Result |
|---|---|
| `renamex_np(a, b, RENAME_SWAP)` | OK |
| `renamex_np(a, b, RENAME_EXCL)` dst absent | OK |
| `renamex_np(a, b, RENAME_EXCL)` dst present | FAIL errno=17 (**EEXIST**) — no-replace honored |
| `renamex_np(a, b, RENAME_EXCL\|RENAME_NOFOLLOW_ANY)` dst present | FAIL errno=62 (ELOOP path) |
| `renamex_np(a, b, RENAME_EXCL\|RENAME_RESOLVE_BENEATH)` | FAIL errno=107 (**ENOTCAPABLE**) |

`getattrlist(path, volattr=ATTR_VOL_CAPABILITIES)` on both the fixture dir and
`/` returned identical capability sets (`capabilities[1]` = interfaces set,
masked by `valid[1] = 0x01FFFFFF`):

| Capability | Bit | Fixture vol | `/` |
|---|---|---|---|
| `VOL_CAP_INT_RENAME_SWAP` | `0x00040000` | SUPPORTED | SUPPORTED |
| `VOL_CAP_INT_RENAME_EXCL` | `0x00080000` | SUPPORTED | SUPPORTED |
| `VOL_CAP_INT_RENAME_OPENFAIL` | `0x00100000` | **absent** | **absent** |
| `VOL_CAP_INT_RENAME_SECLUDE` | `0x00200000` | SUPPORTED | SUPPORTED |

There are **no** `VOL_CAP_INT_*` bits for `RENAME_NOFOLLOW_ANY` /
`RENAME_RESOLVE_BENEATH` — their availability signal is behavioral:
`renamex_np(..., RENAME_NOFOLLOW_ANY)` on a symlinked path → ELOOP, and
`RENAME_RESOLVE_BENEATH` → ENOTCAPABLE when unenforceable (both observed above,
i.e. the flags are recognized and enforced, not ignored). `renamex_np` with
`RENAME_RESOLVE_BENEATH` has no dirfd anchor, so it reports ENOTCAPABLE; the
spec's `renameatx_np` on pinned parent dirfds (§8.1, §23.6) is the intended
vehicle and should be probed again inside `hmcm-macos::probe` with real dirfds.

`getattrlist` buffer layout note (for `caps.rs` implementers): with
`commonattr = ATTR_CMN_RETURNED_ATTRS` the buffer is
`u32 used_len | attribute_set_t (5×u32) | attrreferences (variable-length attrs
only) | fixed-size attr data inline`. With only `ATTR_VOL_CAPABILITIES`
requested, `vol_capabilities_attr_t` (2×`u32[4]`) starts at offset **24**;
`capabilities[1]`/`valid[1]` hold the `VOL_CAP_INT_*` bits.

## Flag × macOS-version matrix (this probe + spec expectations)

| Flag | macOS ≤14 (expected) | macOS 15.x (expected) | **macOS 26.4 (measured)** |
|---|---|---|---|
| `O_NOFOLLOW_ANY` | ignored (pre-11 n/a; 11+ enforced) | enforced (ELOOP) | **enforced — ELOOP** |
| `O_RESOLVE_BENEATH` | absent → `..` open succeeds | 26-header flag; on 15.x kernel likely **silently ignored** → must probe | **enforced — ENOTCAPABLE(107)** |
| `AT_RESOLVE_BENEATH` | absent | likely ignored on 15.x | **enforced — ENOTCAPABLE(107)** |
| `RENAME_EXCL`/`RENAME_SWAP` | per-volume caps | per-volume caps | **APFS: both SUPPORTED** |
| `RENAME_NOFOLLOW_ANY` / `RENAME_RESOLVE_BENEATH` | n/a | likely ignored | **recognized+enforced** (ELOOP / ENOTCAPABLE observed) |
| `VOL_CAP_INT_RENAME_OPENFAIL` | — | — | **absent on APFS** |

## Degrade-path decision for the E5 executor

1. `caps` must perform these probes **at runtime**, never by `sw_vers`/SDK
   check — the flags exist in headers before the kernel enforces them.
2. **macOS 26.4 result:** all probed flags are live. The E5 executor may use
   `O_NOFOLLOW_ANY` on every `openat`, `O_RESOLVE_BENEATH` on root opens, and
   `renameatx_np(RENAME_EXCL|RENAME_NOFOLLOW_ANY)` (with
   `RENAME_RESOLVE_BENEATH` where the pinned-dirfd semantics are confirmed).
3. **Degrade ladder** (for older kernels / other volumes):
   - `O_NOFOLLOW_ANY` probe fails (symlink fixture opens OK) → per-component
     `O_NOFOLLOW` descent: `openat(dirfd, comp, O_RDONLY|O_NOFOLLOW|O_DIRECTORY)`
     per path component; this is weaker (TOCTOU between components) but is the
     documented fallback, not an error.
   - `O_RESOLVE_BENEATH`/`AT_RESOLVE_BENEATH` probe fails (`..` opens OK) →
     drop the flag; rely on `O_NOFOLLOW_ANY` + `F_GETPATH` canonicalization
     verify + post-open `fstat` checks (spec §23 residual-race note).
   - `ATTR_VOL_CAPABILITIES` lacks `VOL_CAP_INT_RENAME_EXCL` → refuse the
     atomic no-replace path entirely (do **not** fall back to `rename(2)` —
     spec §8.1/§23.6: collision → abort, never silent replace).
   - `VOL_CAP_INT_RENAME_OPENFAIL` absent (observed on APFS) → executor must
     not assume open-file rename failures; use its own fd-leak/open-file
     tracking instead.
4. **S19.1/S19.2 resolution:** `O_RESOLVE_BENEATH`/`AT_RESOLVE_BENEATH` are
   real and enforced on macOS 26 (ENOTCAPABLE, matching the "gnulib saw
   ENOTCAPABLE" branch of the open question, not EACCES). Runtime probe
   remains mandatory for 15.x targets since enforcement there is unverified.
