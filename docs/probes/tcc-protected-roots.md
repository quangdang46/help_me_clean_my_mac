# Probe: TCC Files&Folders prompt behavior per protected root

- **Bead:** `help_me_clean_my_mac-n5w` (Phase 0, feeds E1 Coverage.tcc / E3 TCC probe FFI / E9 `hmcm doctor tcc`)
- **Date:** 2026-12-03 ~21:00–21:05 +07
- **Host:** macOS 26.4 (25E246), arm64 (Apple Silicon), Xcode CLT installed (`xcrun --find swiftc` → `/Library/Developer/CommandLineTools/usr/bin/swiftc`)
- **Probe harness:** `crates/hmcm-probe/` — `src/bin/probe_tcc.rs` (Rust/libc: stat + open(O_DIRECTORY) + capped read_dir + statfs) and `src/bin/probe_tcc.swift` (NSURL volume-capacity keys). Built via `cargo build --manifest-path crates/hmcm-probe/Cargo.toml --bin probe_tcc` and `xcrun swiftc -O`.
- **Responsible TCC process:** the probe binaries are **ad-hoc / linker-signed** (`codesign -dv`: `flags=0x20002(adhoc,linker-signed)`, no TeamIdentifier). TCC attributes them to the responsible GUI app: **WezTerm** (`com.github.wez.wezterm`, pid 682, `/Applications/WezTerm.app`), ancestor of the shell chain `wezterm-gui → zsh → herdr → devin → bash → probe_tcc`.

## 1. Per-root read results (single pass, no retries)

| Root | `stat` | `open(O_RDONLY\|O_DIRECTORY)` | `read_dir` (≤64 entries) | `statfs` | errno | Prompt observed? |
|---|---|---|---|---|---|---|
| `~/Documents` | ok | ok fd=3 | **ok** (12 sampled, first `.DS_Store`) | ok apfs | — | No |
| `~/Desktop` | ok | ok fd=3 | **ok** (2 sampled) | ok apfs | — | No |
| `~/Downloads` | ok | ok fd=3 | **ok** (15 sampled) | ok apfs | — | No |
| `~/Pictures` | ok | ok fd=3 | **ok** (4 sampled) | ok apfs | — | No |
| `~/Library/Mail` | ok | **EPERM** | **EPERM** | ok apfs | **1 (EPERM)** | **No — silent deny** |
| `~/Library/Messages` | ok | **EPERM** | **EPERM** | ok apfs | **1 (EPERM)** | **No — silent deny** |
| `~/Library/Logs` (control) | ok | ok fd=3 | ok (17 sampled) | ok apfs | — | No |

Key observations:

- **TCC denial surfaces as `EPERM` (errno 1), not `EACCES` (13).** `stat`/`statfs` on the denied roots still succeed — metadata is not gated; only directory *content* enumeration/open-for-read is. The probe must therefore test `open`+`read_dir`, not `stat`.
- **Mail/Messages are FDA-gated, not Files&Folders-prompt-gated.** They returned EPERM with **no GUI prompt and no tccd AUTHREQ for a folder service** in `log show`. Full Disk Access cannot be requested via a per-access prompt — the user must toggle it in System Settings → Privacy & Security. Treat `~/Library/Mail`, `~/Library/Messages` (and `~/Library/Safari`, other FDA-only data) as **prompt-incapable denials**: on this machine the responsible app (WezTerm) has no FDA (`sqlite3` on `~/Library/Application Support/com.apple.TCC/TCC.db` → `authorization denied`, itself an FDA-gated read).
- **Documents/Desktop/Downloads/Pictures succeeded because WezTerm already holds Files&Folders grants** for them (granted in a prior session; TCC caches per responsible-process). No `kTCCServiceSystemPolicy*Folder` AUTHREQ appears in the tccd log for the probe window — allowed accesses did not re-prompt. **The prompt-triggered path was therefore NOT exercised on this machine**; on a fresh install/first run, the first `read_dir` on each of these roots is expected to raise a GUI prompt attributed to the *responsible app*, not to `hmcm` itself.
- **tccd log evidence:** `log show --last 10m --predicate 'process == "tccd"'` during the probe window shows no `kTCCServiceSystemPolicy{Documents,Desktop,Downloads,Pictures,Mail}Folder` or `kTCCServiceSystemPolicyAllFiles` AUTHREQ for `probe_tcc`/WezTerm; only unrelated noise (afplay mic prompts attributed to WezTerm, an `sbh`/`kTCCServiceDeveloperTool` deny via syspolicyd). Absence of AUTHREQ + successful reads ⇒ grant already cached/allowed.

### Prompt behavior contract (for `hmcm doctor tcc` / E3)

1. `read_dir` (or `open`+`getdirentries`) once per protected root; classify: `Ok` → granted; `EPERM` → denied (map to `coverage.tcc_folders_denied` for folder services; `tcc_fda=Some(false)` when the root is FDA-only like Mail/Messages — see §3).
2. **Never retry on failure** (edge case #26): a user "Don't Allow" is permanent until manually reset in System Settings; repeated probes re-surface or silently re-deny. Cache the result; re-probe only on daemon restart or explicit `hmcm doctor` invocation.
3. A first-run probe **may itself trigger the GUI prompt** — it is attributed to the responsible app (for a launchd `gui/<uid>` agent, that is `hmcm` itself once properly bundled/signed; for ad-hoc dev binaries run from a terminal, it is the terminal app). Document in onboarding UX: run the TCC probe once during `hmcm doctor`/setup, not on every scan.
4. `stat` succeeding proves nothing — always attempt content enumeration.

## 2. FDA / codesign-identity finding (edge case #27, correction #27)

- `codesign -dv` on the probe binary: `Identifier=probe_tcc`, `flags=0x20002(adhoc,linker-signed)`, `CandidateCDHash sha256=f2b6b440…`. **Every rebuild changes the CDHash**; ad-hoc signatures carry no certificate chain and no stable designated requirement.
- TCC keys grants to the code's *designated requirement* / signing identity. An ad-hoc binary has no stable identity across rebuilds ⇒ **any FDA or per-folder grant is silently lost on the next build** (the grant row remains in TCC.db but no longer matches the binary; access returns EPERM with no prompt for FDA, or re-prompts for folder services). Confirmed by inspection of this probe binary; the loss mechanism is documented Apple behavior (research correction #27) and is consistent with what we observed: WezTerm's grants attach to `com.github.wez.wezterm`'s stable signature, which is why our adhoc child inherits them via *responsibility*, not via its own signature.
- **Daemon signing requirement (feeds E3/E9):**
  - The shipped `hmcm` daemon **must be signed with a stable identity** — Developer ID Application cert (or, for dev builds, a consistent self-signed cert with a fixed designated requirement) — and that identity must be frozen before requesting FDA. Never rely on ad-hoc/`linker-signed` output for anything that will hold TCC grants.
  - Keep the installed path stable too (`~/Library/Application Support/hmcm/bin/hmcm` or `/Library/...`); TCC also keys on code identity, but path churn during dev causes confusing re-prompts.
  - `hmcm doctor tcc` should: (a) `codesign -dv` self and WARN on `adhoc`/`linker-signed` (spec already has `{"id":"codesign","warn":true,"detail":"ad-hoc signature — FDA grant may not persist across rebuilds"}` at §doctor checks ~line 2891); (b) run the per-root read probe once and cache; (c) on `EPERM` at `~/Library/Mail` while folder roots pass, report "FDA missing — grant may have been lost to a rebuild; re-grant in System Settings" rather than generic denial.

## 3. Volume-capacity API comparison (S6.1 / §6.1)

Measured on `/` (APFS, Data volume of the boot container), `probe_tcc.swift` + `statfs`:

| API | Value (run 1) | Value (run 2, ~2 min later) | Notes |
|---|---|---|---|
| `statfs.f_bavail * f_bsize` | 35,900,837,888 B (33.44 GiB) | 35,667,136,512 B (33.22 GiB) | Live headroom; changed as system wrote ~230 MB |
| `statfs.f_bfree * f_bsize` | = `f_bavail` here | = `f_bavail` here | Diagnostic only (correction #13) |
| `FileManager.attributesOfFileSystem .systemFreeSize` | 35,667,125,504 B | 35,667,136,512 B | ≈ `f_bavail` (±4 KiB block rounding) |
| `NSURLVolumeAvailableCapacityKey` (`volumeAvailableCapacity`) | 35,667,140,608 B | 35,667,140,608 B | ≈ `f_bavail`; Δ vs systemFree = +4096 B (one block) |
| `NSURLVolumeAvailableCapacityForImportantUsageKey` | 37,353,501,760 B | 37,353,501,760 B | **Purgeable-inclusive estimate** |
| `NSURLVolumeAvailableCapacityForOpportunisticUsageKey` | 23,683,465,280 B | 23,683,465,280 B | Lower bound (no purge) — NOT headroom |
| `NSURLVolumeTotalCapacityKey` | 245,107,195,904 B | same | == `systemSize`/`f_blocks*f_bsize` |
| **`purgeable_est = importantUsage − availableCapacity`** | **1,686,361,152 B (1.57 GiB)** | **1,686,361,152 B — byte-identical** | See caching note |

- `volumeAvailableCapacity` == `f_bavail` headroom (matches spec §6.1: "the forecast input"). Use `statfs` in pure-Rust paths; no need for NSURL to get headroom.
- `purgeable_est_bytes` requires the NSURL keys — **not reachable via statfs**. Identical value across two runs minutes apart is consistent with the spec's "cached 60–300 s" claim (the estimate is quantized/cached by `nsurlsessiond`/diskmanagementd); within-process repeat calls measured ~0.0 ms.
- **Recommendation:** implement `purgeable_est_bytes` in `hmcm-macos` via FFI to Foundation (`NSURL fileURLWithPath:` + `resourceValuesForKeys:`) or `NSURLVolumeAvailableCapacityForImportantUsageKey` on the mount-point URL; cache 60–300 s per S6.1; treat as `Option<u64>` — `None` on non-Darwin/non-APFS. Never derive purgeable from `f_bfree − f_bavail` (equal on this volume) or from `total − used`.
- Opportunistic-usage key exists but is a *conservative floor*, not the spec's estimate source — ignore for `purgeable_est_bytes`.

## 4. Recommendations

- **E1 (`Coverage.tcc_folders_denied`, SI-6):** populate per-root from the probe table above. `~/Library/Mail` + `~/Library/Messages` EPERM ⇒ `coverage.tcc_fda = Some(false)` (FDA-only services, prompt-incapable) **and/or** entries in `tcc_folders_denied` — either way `tier_ceiling()` must return UNCERTAIN (no SAFE) for scopes intersecting those roots, per edge-case catalog #1 and §3.2 H8. `~/Documents|Desktop|Downloads|Pictures` may flip between granted/denied per *responsible app* — always probe as the daemon binary, never inherit a dev-shell terminal's grants.
- **E3 (TCC probe FFI):** probe = `open(O_RDONLY|O_DIRECTORY)` + one `getdirentries`/`read_dir` capped at N entries; classify `Ok`/`EPERM`/`EACCES`/other. Map `EPERM`→denied. No retries, no prompt-spam; result cached for process lifetime + persisted.
- **E9 (`hmcm doctor tcc`):** report per-root status table, FDA status via the Mail probe (cheap, prompt-incapable), codesign-identity warning (adhoc ⇒ grant-loss risk, #27), and remediation hint (System Settings → Privacy & Security → Files & Folders / Full Disk Access). One-shot probe only.
- **FLOOR_PROTECTED_GLOBS/ROOTS verification:** all six probed roots are already in `FLOOR_PROTECTED_ROOTS` (spec §27.2, lines ~2075–2080: `{home}/Documents`, `Desktop`, `Downloads`, `Pictures`, `Library/Mail`, `Library/Messages`) — floor coverage confirmed; REPORT_ONLY floor means inventory allowed *if* TCC grants exist, otherwise the subtree simply lands in `tcc_folders_denied`/`subtrees_scan_error` and downgrades coverage.
- **Open residual:** the Files&Folders *prompt* path is unverified on this machine (grants pre-exist). If sign-off requires it, run the probe once from a freshly-installed, never-granted context (e.g., a new adhoc binary under a different responsible app, or a VM) and have a human click Allow once — do NOT automate retries.

## Appendix — raw outputs

`probe_tcc` (abridged):

```
probe_tcc pid=50064 exe=.../target/debug/probe_tcc
=== statfs(/) === bsize=4096 f_blocks=59840624 f_bfree=8764853 f_bavail=8764853
=== root: ~/Documents === stat:ok open:ok read_dir:ok(12) statfs:ok apfs
=== root: ~/Desktop   === stat:ok open:ok read_dir:ok(2)  statfs:ok apfs
=== root: ~/Downloads === stat:ok open:ok read_dir:ok(15) statfs:ok apfs
=== root: ~/Pictures  === stat:ok open:ok read_dir:ok(4)  statfs:ok apfs
=== root: ~/Library/Mail      === stat:ok open:ERR EPERM read_dir:ERR EPERM statfs:ok
=== root: ~/Library/Messages  === stat:ok open:ERR EPERM read_dir:ERR EPERM statfs:ok
=== root: ~/Library/Logs      === stat:ok open:ok read_dir:ok(17) statfs:ok
```

`probe_tcc.swift /` (run 2):

```
totalCapacity: 228.27 GiB (245107195904 B)
availableCapacity: 33.22 GiB (35667140608 B)
importantUsage: 34.79 GiB (37353501760 B)
opportunisticUsage: 22.06 GiB (23683465280 B)
purgeable_est (imp - avail): 1.57 GiB (1686361152 B)
systemSize: 228.27 GiB / systemFree: 33.22 GiB
timing: importantUsage call1=0.0ms call2=0.0ms
```
