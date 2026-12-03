# Supply-chain dependency audit (bead `help_me_clean_my_mac-baz.2`, spec §37)

> Infra files (rust-toolchain.toml, deny.toml, .github/workflows/ci.yml,
> install.sh) were first landed in commit 8e31e57; this pass added
> `--dry-run` + `set -euo pipefail` to install.sh, fixed deny.toml for
> cargo-deny 0.19 (`[licenses] deny` removed upstream; advisory ignores
> documented), and added compile-time flag-value asserts in
> `hmcm-macos/src/fdops.rs`. MSRV is now **1.89** (e168239).

Audit of every dependency declared in the workspace against the S37
allowlist. **Report only — no `Cargo.toml` was edited** (peer crates are
in flux; fixes below need owner coordination).

S37 allowlist (verbatim from spec §37):

- Runtime: `tokio` (rt-multi-thread, net, time, sync, fs), `rusqlite`
  {bundled, backup+hooks}, `serde`+derive / `serde_json` / `serde_yaml` /
  `toml`, `clap`{derive} **bin only**, `tracing`+`tracing-subscriber`,
  `thiserror`, `anyhow` **bin only**, `libc` **direct FFI ONLY inside
  hmcm-macos** (no `nix`), `walkdir`/`ignore` **forbidden**, `globset` +
  `regex-lite` for non-fd paths, `sha2`+`crc32c`+`hex`, `uuid` (hand-rolled
  or v7-ish; **no chrono/time wall-clock deps in core**), `smallvec` ok.
- Dev-deps: `proptest`, `tempfile`, `assert_cmd`, `predicates`, `similar`.
- Runner: `cargo-nextest`; `cargo audit` + `cargo deny` in CI.

## Per-crate inventory

### Root `Cargo.toml` (workspace deps)

| Dep | S37 status | Notes |
|---|---|---|
| serde (derive) | allowed | |
| serde_json | allowed | |
| serde_yaml 0.9 | allowed | |
| toml 0.8 | allowed | |
| thiserror 2 | allowed | |
| bitflags 2 (serde) | **not listed** | ubiquitous, serde-gated; likely fine — confirm |
| sha2 0.10 | allowed | |
| crc32c 0.6 | allowed | journal checksums |
| hex 0.4 | allowed | |
| globset 0.4 | allowed | non-fd paths only |
| clap 4 (derive) | allowed, **bin only** | only `hmcm` uses it — OK |
| tokio 1 | allowed w/ features | features = rt-multi-thread, net, time, sync, fs **+ io-util, macros, process, signal** — extra features beyond S37 list; needed by daemon/ipc/hooks? confirm |
| rusqlite 0.32 | **feature gap** | `bundled` only — S37 requires `backup` + `hooks` features |
| tracing 0.1 | allowed | |
| tracing-subscriber 0.3 (env-filter) | allowed | only `hmcm` uses it — OK |
| libc 0.2 | allowed **hmcm-macos only** | see violations below |
| uuid 1 (v7, serde) | allowed (v7-ish) | |
| tempfile 3 | dev-dep per S37 | present as workspace dep; must only appear in `[dev-dependencies]`/testkit — see hmcm violation |
| proptest 1 | dev-dep | |
| assert_cmd 2 | dev-dep | declared, currently unused by any crate — fine |
| predicates 3 | dev-dep | declared, unused so far — fine |
| similar 2 | dev-dep | declared, unused so far — fine |

`rust-version = "1.89"` in `[workspace.package]` (bumped from 1.85
in e168239: globset 0.4.22 needs 1.88, uuid 1.29.3 needs 1.89) — MSRV
pinned by `rust-toolchain.toml` (channel `1.89.0`).

### crates/hmcm-core

serde, serde_json, serde_yaml, thiserror, rusqlite, bitflags, sha2, hex,
globset, uuid — **all allowed**. Dev: proptest, serde_yaml (dup, harmless).

**Notes:**
- `rusqlite` in *core* is questionable architecturally (store owns the DB),
  but it is on the allowlist — not a supply-chain violation.
- `serde_yaml` listed under both `[dependencies]` and `[dev-dependencies]`
  — harmless dup.
- No chrono/time/nix/walkdir/ignore — clean.

### crates/hmcm-store

hmcm-core, serde, serde_json, thiserror, crc32c, hex, sha2, rusqlite,
uuid, tracing, **libc** — deps allowed except:

- **VIOLATION: `libc` FFI outside hmcm-macos.**
  `src/fsync.rs:48-80` does raw `unsafe { libc::fcntl(fd, F_FULLFSYNC) }`,
  `libc::__error()`, `libc::ENOTSUP/EINVAL/ENOTTY`, and `O_DIRECTORY|
  O_CLOEXEC` custom_flags. This duplicates `hmcm-macos::fullfsync` —
  should be re-exported through the PAL instead.

### crates/hmcm-scan

hmcm-core, hmcm-store, serde, serde_json, thiserror, toml, sha2, hex,
uuid, tracing, **libc** — all allowed except:

- `libc` declared but **no `libc::` usage found in src/** — dead dep;
  remove (or it anticipates walker FFI that belongs in hmcm-macos).

### crates/hmcm-exec

hmcm-core, hmcm-store, hmcm-scan, serde, serde_json, thiserror, sha2,
hex, uuid, tracing, **libc**, tokio — tokio allowed; violations:

- **VIOLATION: `libc` FFI outside hmcm-macos.**
  `src/toolprune.rs:699` `unsafe { libc::kill(pid, SIGKILL) }`,
  `:883` `S_IWOTH`, `:887` `unsafe { libc::geteuid() }`. Process-kill /
  euid checks belong behind `hmcm-macos` PAL traits.

### crates/hmcm-macos

hmcm-core, serde, serde_json, thiserror, tracing, libc, uuid — **all
allowed; this is the designated FFI crate.** Clean.

### crates/hmcm-quarantine

hmcm-core, hmcm-store, hmcm-macos, serde, serde_json, thiserror, sha2,
hex, uuid, tracing, **libc**, rusqlite — deps allowed except:

- **VIOLATION: `libc` outside hmcm-macos (milder).**
  `src/root.rs:276` `unsafe { libc::geteuid() }`, `:291`
  `unsafe { libc::access(path, W_OK) }` — raw FFI in a non-platform
  crate. `src/txn.rs` uses only errno constants (ENOENT/EEXIST/ENOTDIR).
  Access checks should go through `hmcm-macos`.

### crates/hmcm (bin)

All S37-allowed crate deps present (clap, tokio, tracing-subscriber, …)
plus:

- **VIOLATION: `tempfile` in `[dependencies]`.** S37 lists tempfile as a
  dev-dep. `crates/hmcm` is a binary crate — if tempfile is used only by
  tests/hooks-shim scaffolding it should move to `[dev-dependencies]`;
  if genuinely needed at runtime (e.g. atomic-write scratch), document the
  exception or swap to a std-only temp path.
- **VIOLATION: `libc` FFI outside hmcm-macos.**
  `src/ipc.rs:382-423` raw `getpeereid`/`getsockopt(LOCAL_PEERPID)`/
  `getuid`/`getegid`; `src/monitor.rs:286-292` `proc_pid_rusage`
  (RUSAGE_INFO_V4). IPC peer-cred checks and rusage should be PAL calls
  in hmcm-macos.
- `anyhow` — spec allows it bin-only; currently unused. Not a violation;
  adopt or leave.

### crates/hmcm-testkit

hmcm-core, hmcm-store, serde, serde_json, thiserror, tempfile, uuid,
**libc** — publish=false dev-only crate, deps acceptable **except**:

- `src/benchutil.rs:406-411` `unsafe { libc::proc_pid_rusage(...) }` —
  FFI outside hmcm-macos; route through hmcm-macos PAL (testkit already
  depends on core/store; adding hmcm-macos dep is consistent with
  hmcm-scan's dev-deps pattern).

### crates/hmcm-probe (standalone, own `[workspace]`)

`libc`, `serde_json`, `tempfile`, `uuid{v7}` — probe tooling, not shipped;
acceptable. `tempfile` ideally a dev-dep. Note: sibling probe bins
(`maj.rs`, `mw3.rs`, `ffi.rs`) are in flux and break `cargo build` of the
whole crate — pre-existing, unrelated.

## Summary of violations (action list for owners)

1. **libc FFI outside hmcm-macos** — the big one. Affected call sites:
   - `hmcm-exec/src/toolprune.rs` (kill, geteuid, S_IWOTH)
   - `hmcm-store/src/fsync.rs` (fcntl F_FULLFSYNC — dup of hmcm-macos::fullfsync)
   - `hmcm/src/ipc.rs` (getpeereid, getsockopt LOCAL_PEERPID, getuid/getegid)
   - `hmcm/src/monitor.rs` (proc_pid_rusage)
   - `hmcm-quarantine/src/root.rs` (geteuid, access)
   - `hmcm-testkit/src/benchutil.rs` (proc_pid_rusage)
   - Dead `libc` dep: `hmcm-scan` (no usage).
   → Route all through `hmcm-macos` PAL traits; drop `libc` from those
   crates' Cargo.tomls.
2. **`tempfile` in `hmcm` `[dependencies]`** — move to dev-deps or
   justify.
3. **`rusqlite` features** — add `backup` + `hooks` per S37
   (`features = ["bundled", "backup", "hooks"]` in workspace deps).
   Note: rusqlite 0.41 (needed for RUSTSEC-2026-0459, bundled-SQLite
   CVE-2026-119375) requires Rust 1.89 — now satisfied by the MSRV bump.
4. **tokio feature surface** — confirm `io-util, macros, process, signal`
   beyond the S37 list are required (likely yes for daemon IPC/hooks;
   document).
5. **`bitflags`** — not on S37 list; serde-gated, low risk; confirm.
6. **`anyhow`** — allowed bin-only, currently unused; adopt for CLI error
   paths or leave absent.
7. Clean: no `walkdir`, `ignore`, `nix`, `chrono`, `time`, `parking_lot`,
   `regex-lite`, `smallvec` anywhere. `uuid` v7 + serde used as spec'd.

---

## Resolution status (post-audit fixes, commits 4da1168 / 6803b91 / 1b4b156)

- **libc outside hmcm-macos**: RESOLVED — `hmcm_macos::sys` now owns all raw
  FFI call sites (ipc peer creds, quarantine euid, pollers kill(0), exec
  toolprune, monitor/benchutil rusage, instance flock, doctor statfs, store
  F_FULLFSYNC). `libc` remains only in `hmcm-macos` (allowed) and
  `hmcm-probe` (standalone Phase-0 probe crate, not shipped).
- **tempfile in hmcm deps**: RESOLVED — moved to `[dev-dependencies]`.
- **rusqlite CVE**: RESOLVED — upgraded 0.32→0.41.1 (RUSTSEC-2026-0459
  cleared; `deny.toml`/`ci.yml` ignore flags can be dropped on next pass).
- **rusqlite `backup`+`hooks` features**: OPEN — not yet enabled; no code
  uses them. Add to workspace dep when backup/restore lands (Phase 3+).
- **tokio extra features / bitflags / anyhow**: documented accepted —
  tokio io-util/macros/process/signal required by daemon IPC/hooks;
  bitflags serde-gated low-risk; anyhow allowed-but-unused (bin-only).
