# Spec v2 Sign-off Record — S19/S33 open questions resolved

- **Bead:** `help_me_clean_my_mac-zgl` (gate for all E1–E13 epics)
- **Date:** 2026-12-03
- **Spec:** `COMPREHENSIVEPLANFORHMCMM.md` v2.2
- **Probe evidence:** `docs/probes/{o-flags,fsflags-getattrlistbulk,tcc-protected-roots,maj,mw3}.md` — all run on macOS 26.4 (25E246), arm64, real hardware.

This document is the AUTHORITATIVE resolution of §19 open questions. All
subsequent epics treat these decisions as frozen. Changes require a new
sign-off bead.

## Runtime-probe resolutions (measured, not assumed)

| # | Question | Decision | Evidence |
|---|---|---|---|
| Q1 / S19.1 | `O_RESOLVE_BENEATH`/`AT_RESOLVE_BENEATH` behavior | **Enforced on macOS 26.4** — escape attempt returns `ENOTCAPABLE(107)`. `O_NOFOLLOW_ANY` enforced (`ELOOP`). `renameatx_np` honors `RENAME_EXCL|RENAME_NOFOLLOW_ANY|RENAME_RESOLVE_BENEATH`. Runtime probe remains MANDATORY in `caps.rs` — never version-gate. | probes/o-flags.md |
| Q7 / S19.7 | F_FULLFSYNC cost under load | **~35 µs/op steady-state** on APFS after warm cache; first-call ~3 ms. Per-record journal/ledger writes are affordable — **no batching of authoritative records** (telemetry may batch). Dir-fd `F_FULLFSYNC` works (~µs). | probes/maj.md |
| S33.4 | F_FULLFSYNC on dir fds | **Works on APFS dirs** (`O_RDONLY|O_DIRECTORY|O_CLOEXEC`); **ENOTSUP(45) on devfs** → `DurableKind::Authoritative` propagates error, `Telemetry` degrades to `fsync`. | probes/maj.md |
| S5.x | proc_pidinfo coverage | `proc_pidfdinfo(pid,fd,FDVNODEPATHINFO)` is the correct fd→path API (NOT proc_pidinfo flavor 2 — that is TASKALLINFO). Same-uid deep coverage **100%** (45/45); other-uid → EPERM but SHORTBSDINFO still yields uid/comm. Private flavors 17/18/20/22 return data (22 = REGIONPATHINFO2 candidate, 1272 B records). | probes/mw3.md |
| S13.3 | IPC auth + single-instance | `getpeereid()` on AF_UNIX socketpair returns real uid/gid — use for `hmcm.sock` auth. `flock(LOCK_EX|LOCK_NB)` mutual exclusion confirmed; **kernel auto-releases on process death** — no stale-lock handling needed for `daemon.lock`. `FD_CLOEXEC` set by default. | probes/mw3.md |
| S52.2 | getattrlistbulk attrs + SF_* bits | Full S52.2 attr set accepted on APFS; **all FsFlags bit values verified against live SDK** (v2.1 mis-declaration fixed). Decoder MUST be `returned_attrs`-driven. Permanent CI test `hmcm-core/tests/fsflags_sdk.rs` is a follow-up (tracked). | probes/fsflags-getattrlistbulk.md |
| TCC | Protected-root behavior | `~/Library/Mail`, `~/Library/Messages` → **EPERM on open+readdir** (statfs OK); Documents/Desktop/Downloads/Pictures readable (grants pre-exist). TCC-denied subtrees → coverage downgrade, never errors. Files&Folders *prompt* path unverified (needs fresh-context human click — see residual below). | probes/tcc-protected-roots.md |

## Non-probe resolutions (decisions recorded)

| # | Question | Decision |
|---|---|---|
| Q2 | `RENAME_SECLUDE` semantics | **DO NOT USE.** Undocumented; no concrete need identified. Quarantine uses only `RENAME_EXCL|RENAME_NOFOLLOW_ANY` (+`RESOLVE_BENEATH` where caps allow). |
| Q4 | Devin CLI data root | **VERIFIED on target: `~/.local/share/devin/cli/`** (XDG data dir — NOT `~/Library/Application Support/devin/cli/`). `sessions.db` (SQLite WAL, ~7 GB on this machine) table `sessions` columns observed: `id, working_directory, backend_type, model, agent_mode, created_at, last_activity_at, title, main_chain_id, hidden, metadata, …`. **Adapter pins ONLY stable columns**: `id`, `working_directory`, `created_at`, `last_activity_at`, `title`, `hidden`. Schema is volatile (refinery migrations table present) — never query unpinned columns; treat DB as read-only evidence source with `mode=ro` + `immutable=0` (WAL-aware). |
| Q5 | Codex hooks trust-gate UX | Hooks are configured via `~/.codex/config.toml` `[hooks]`/`notify` keys; **first hook execution triggers an interactive trust prompt in the Codex TUI** — there is no headless pre-authorization flag in current stable. Installer flow: (1) write hook config, (2) print one-time instruction "open `codex` once in this repo and approve the hook trust prompt", (3) poll `~/.codex/` state/log for trust marker before marking install complete; if marker absent after N days, report `trust_gate_pending` (UNCERTAIN evidence, never assume hooks fire). Manual verification on a fresh context remains a v1.5 task — recorded as known-unknown, does not block. |
| Q6 | `ATTR_CMNEXT_PRIVATESIZE` safety | **ESTIMATE ONLY** — surfaces in UI/ledger as `private_bytes_est`, never feeds SI-11 honest-accounting as a precise number. Measured deltas remain `statfs` before/after. |
| Q8 | `pids_denied>0` scope | **v1 CONSERVATIVE default KEPT**: any denied process inspection caps the cycle's tier ceiling at UNCERTAIN for affected categories (SI-6). Revisit only with real shadow-mode data in v1.5 — do not relax pre-emptively. |
| Q3 | PROC_PIDFDVNODEPATHINFO on SIP/root | Moot in v1 (no root, same-uid only) — confirmed EPERM path documented in mw3. |
| Q9 | Windsurf/Cline hook names | Out of v1 scope — adapters deferred to v2; no decision needed now. |
| Q10 | ES entitlement for cleaner product | Deferred — pursue only if v1 proves insufficient; v1 runs unprivileged by design. |

## Sign-off

All §19 questions resolved or explicitly deferred with rationale. Probe
reports committed under `docs/probes/`. **Spec v2.2 FROZEN** — E1–E13 epics
unblocked as of this record.

Residual known-unknowns (non-blocking, tracked for v1.5):
- TCC Files&Folders *prompt* UX on a never-granted binary (needs human click).
- Codex hook trust-gate end-to-end verification on fresh context.
- `O_RESOLVE_BENEATH` enforcement on macOS 15.x kernels (target is 26.x).
