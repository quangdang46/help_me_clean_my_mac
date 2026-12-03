# Probe Report: F_FULLFSYNC on files and directory fds

- **Bead:** `help_me_clean_my_mac-maj`
- **Spec refs:** COMPREHENSIVEPLANFORHMCMM.md §12.3 (durable-write pattern), §52.4, open question S33.4; research correction #16 (plain `fsync(2)` ≠ `F_FULLFSYNC`)
- **Harness:** `crates/hmcm-probe` bin `hmcm-probe`, subcommand `maj` (`src/probes/maj.rs`, `src/ffi.rs` — all unsafe confined to ffi.rs)
- **Run:** `cargo run --manifest-path crates/hmcm-probe/Cargo.toml --bin hmcm-probe -- maj`
- **Raw JSON:** captured 2026-02 (macOS 26.4, build 25E246, arm64)

## Environment

| Item | Value |
|---|---|
| macOS | 26.4 (25E246), arm64 (Apple Silicon) |
| Probe uid | 501 (admin user, GUI session) |

## Results

### Per-target matrix

| Target (dir / file) | file `F_FULLFSYNC` | file `fsync` | dir `F_FULLFSYNC` | dir `fsync` |
|---|---|---|---|---|
| `$TMPDIR` (APFS Data) | **OK** ~3.5 ms | OK ~5 µs | **OK** ~5 µs | OK ~2 µs |
| `/tmp` (APFS Data) | **OK** ~3.7 ms | OK | **OK** ~4 µs | OK |
| `$HOME` (APFS Data) | **OK** ~2.7 ms | OK | **OK** ~2 µs | OK |
| `/Volumes/Macintosh HD` (firmlink → read-only system volume) | n/a — file create fails `EROFS` | — | **OK** | OK |
| `/dev` (devfs) | file create fails `EPERM` | — | **FAIL errno=45 ENOTSUP** | OK |

### Throughput

- 100 sequential `F_FULLFSYNC` on one open file: **100/100 ok, ~35 µs/op** after warm cache (first-call latency ~2.7–3.7 ms — cold flush dominates; subsequent calls are cheap when nothing is dirty).

## Verdicts for spec §12.3

1. **`F_FULLFSYNC` works on regular files on APFS** — required for journal INTENT/COMMIT and ledger authoritative records. No fallback needed on the data volume.
2. **`F_FULLFSYNC` works on directory fds on APFS** (open `O_RDONLY|O_DIRECTORY|O_CLOEXEC`) — the spec §12.3 "fsync the containing directory" step is implementable as written. Latency negligible (~µs) when clean.
3. **devfs returns ENOTSUP(45) for `F_FULLFSYNC` on dirs** — confirms the degrade contract: `DurableKind::Authoritative` must propagate `Unsupported` as an error (abort before mutation); `DurableKind::Telemetry` may degrade to plain `fsync`.
4. **`/Volumes/Macintosh HD` is the read-only system volume** — file creation fails `EROFS`; dir fsync still OK. Quarantine/data dirs must live on the Data volume (`~/Library/Application Support/hmcm`), never on `/`.
5. Plain `fsync(2)` is ~1000× cheaper than `F_FULLFSYNC` on files — correct to reserve fullfsync for authoritative records only; telemetry can use it too but must tolerate ENOTSUP.

## Implementation notes for hmcm-macos / hmcm-store

- `fcntl(fd, F_FULLFSYNC)` with `F_FULLFSYNC = 51` — implemented in `hmcm-store/src/fsync.rs` and duplicated (probe-verified constants) in `hmcm-probe/src/ffi.rs`.
- ENOTSUP/EINVAL/ENOTTY ⇒ `FsError::Unsupported` → authoritative writes abort (SI-10).
- Dir durability: open dir fd once per txn, `fcntl(F_FULLFSYNC)` — verified OK on APFS.
