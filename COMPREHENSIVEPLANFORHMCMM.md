# COMPREHENSIVE IMPLEMENTATION PLAN — `help_me_clean_my_mac` (HMCMM)

> **Autonomous macOS Storage & Developer-Environment Guardian**
> Language: **Rust** · Platform: **macOS** (user-scope LaunchAgent) · Mode: **fully autonomous, zero prompts**
>
> This document is the complete design + implementation specification. It assumes no prior context. Every algorithm, schema, protocol and task below is specified deeply enough to implement directly.
>
> Sibling project (out of scope, do not depend on): a RAM-pressure daemon. HMCMM shares only *design patterns*, never code.

---

## Table of Contents

- [PART I — Product & Architecture](#part-i--product--architecture)
  1. [Product Definition](#1-product-definition)
  2. [Safety Model](#2-safety-model)
  3. [System Architecture](#3-system-architecture)
  4. [Workspace & Crate Layout](#4-workspace--crate-layout)
- [PART II — Implementation Specification](#part-ii--implementation-specification)
  5. [Core Types (`hmcm-core`)](#5-core-types-hmcm-core)
  6. [Data Storage (`hmcm-store`)](#6-data-storage-hmcm-store)
  7. [Algorithms](#7-algorithms)
  8. [macOS Platform Layer (`hmcm-macos`)](#8-macos-platform-layer-hmcm-macos)
  9. [Agent Integration (`hmcm-agent`)](#9-agent-integration-hmcm-agent)
  10. [Dual-Agent Review (`hmcm-review`)](#10-dual-agent-review-hmcm-review)
  11. [Policy Engine (`hmcm-policy`)](#11-policy-engine-hmcm-policy)
  12. [Executor & Quarantine (`hmcm-exec`)](#12-executor--quarantine-hmcm-exec)
  13. [Daemon & IPC (`hmcm-daemon`, `hmcm-cli`)](#13-daemon--ipc-hmcm-daemon-hmcm-cli)
  14. [Verifier & Regret (`hmcm-verify`)](#14-verifier--regret-hmcm-verify)
- [PART III — Operations](#part-iii--operations)
  15. [Configuration Reference](#15-configuration-reference)
  16. [CLI Reference](#16-cli-reference)
  17. [Edge Cases & Failure Modes](#17-edge-cases--failure-modes)
  18. [Threat Model](#18-threat-model)
  19. [Performance Budget](#19-performance-budget)
  20. [Testing Strategy & Catalog](#20-testing-strategy--catalog)
  21. [Implementation Roadmap](#21-implementation-roadmap)
  22. [Conventions & Repo Hygiene](#22-conventions--repo-hygiene)
  23. [Open Questions](#23-open-questions)

---

# PART I — PRODUCT & ARCHITECTURE

## 1. Product Definition

### 1.1 Problem

The user runs many AI coding agents (Claude Code, Codex, Cursor, Windsurf, Gemini CLI, OpenCode, etc.) concurrently on a Mac. Over weeks the machine accumulates:

- Rust `target/` directories (tens of GB each)
- `node_modules`, `.venv`, `dist`, build outputs
- Hundreds of stale Git worktrees created by agents and forgotten
- Temp files, logs, agent session artifacts, checkpoints, transcripts
- SQLite databases (`*.db`, `*.sqlite`, `*-wal`, `*-shm`)
- Docker images/build cache/volumes, Xcode `DerivedData`, simulator runtimes
- Package-manager caches (npm/pnpm/yarn/pip/uv/cargo/brew/go)
- App caches, Downloads clutter, APFS local snapshots, purgeable space

**Current pain:** when disk fills, the user must open a coding agent, run a cleanup command, wait for a scan, answer interactive prompts, pick options, wait again. Manual, slow, requires presence.

### 1.2 Product goal

> **One user-level background daemon that continuously observes the Mac, predicts disk pressure, autonomously deletes everything provably safe, quarantines uncertain data with a 7-day restore window, protects important data absolutely, verifies every action, and never asks the user anything during normal operation.**

### 1.3 Non-goals (v1)

- RAM/memory-pressure management (sibling daemon's job).
- GUI (CLI + optional TUI later).
- Linux/Windows ports (design for portability but macOS only).
- Root/system-scope cleanup (`/Library`, other users' data) — v2 via a dedicated helper.
- File *content* analysis — metadata only.
- Deleting anything not authorized by policy.

### 1.4 Naming

- Repo: `help_me_clean_my_mac`
- Daemon binary: `hmcmd` · CLI binary: `hmcm`
- Data root: `~/Library/Application Support/hmcm/` (mode 0700)
- Config: `~/.config/hmcm/guardian.yaml` (user override) + repo `policies/guardian.yaml` (defaults)
- Marker file: `.hmcm-protect` (protects its containing directory tree)
- Quarantine dir (per-volume): `<volume-root>/.hmcm-quarantine/` for same-volume moves; fallback `~/Library/Application Support/hmcm/quarantine/`
- LaunchAgent label: `ai.hmcm.daemon` (or `com.hmcm.daemon`)
- IPC socket: `<dataRoot>/hmcm.sock`
- Ledger: `<dataRoot>/ledger/ledger.NNNN.jsonl` + `<dataRoot>/hmcm.db` (SQLite index)

---

## 2. Safety Model

This is the heart of the product. Everything else serves it.

### 2.1 Classification tiers

Every filesystem candidate receives exactly one tier:

| Tier | Meaning | Action |
|------|---------|--------|
| `SAFE` | Provably regenerable or system-owned temp; full evidence; all checks pass | Direct delete via tool-native command or bounded `DeleteTree`; verify; audit |
| `UNCERTAIN` | Possibly valuable but probably stale; cannot prove safe | `QuarantineMove` → 7-day restore window → revalidate → `PurgeQuarantineEntry` |
| `PROTECTED` | Source, credentials, `.env`, databases, agent memory/transcripts, uncommitted/unpushed work, user documents | Never delete, never quarantine-move |
| `UNKNOWN` | Insufficient evidence, errors, contradictions | Preserve in place; retry next cycle |
| `REPORT_ONLY` | Interesting but out of policy scope (e.g. `~/Downloads`) | Inventory + report only |

### 2.2 Safety axioms (invariants SI-1 … SI-12)

| ID | Invariant | Enforcement |
|----|-----------|-------------|
| SI-1 | **Sealed action set** — deletions only via `CleanOp` enum, only in `hmcm-exec` | Compile-time enum + build gate test + grep gate |
| SI-2 | **Analysis cannot act** — scanner/classifier/policy produce candidates; only pipeline executes | Module dependency rules; executor re-validates at execute time |
| SI-3 | **Containment** — all mutations confined to declared roots; symlink-aware canonicalization; `..` rejected | `store::resolve` + `exec::path_safety` |
| SI-4 | **Evidence floor** — candidate without minimum evidence bundle ⇒ `UNKNOWN` | Classifier contract |
| SI-5 | **Uncertainty visible** — every verdict carries `basis` + `alternatives` + `confidence`; rendered text passes forbidden-phrase check | `classify` module |
| SI-6 | **Degrade before host** — daemon self-monitors RSS/CPU; monotone degradation; self-exit on sustained breach | `selfmonitor` |
| SI-7 | **Fail-closed on internal fault** — any pipeline stage error ⇒ no deletions that cycle | Explicit tested gate in pipeline |
| SI-8 | **Single writer** — flock singleton; journal-per-move; atomic state writes | `supervisor`, quarantine journal |
| SI-9 | **Identity binding** — fs objects = `(dev, ino, kind)` + `(path, mtime, size)` fingerprint; re-checked at mutation boundary | `FsIdentity`, `PathFingerprint` |
| SI-10 | **Open-file evidence** — batch-level sweep before delete; incomplete sweep aborts whole batch | `OpenScanIncomplete` veto |
| SI-11 | **No prompt, ever** — daemon path has zero interactive confirmation | Architecture; CLI review commands are manual-only |
| SI-12 | **Immutable protected floor** — hardcoded minimum protections cannot be disabled/weakened by config | `policy::floor` compiled constants; config validation rejects attempts |

### 2.3 The veto stack (defense in depth)

```
L0 IMMUTABLE FLOOR     hardcoded protected roots/patterns; .git internals; source trees.
                       NOT configurable-off. Applies to resolved canonical paths.
L1 SCAN-TIME VETOES    SkipReason checks during scan/classify (see §12.4 enum).
L2 PROTECTION REGISTRY .hmcm-protect markers + protected_paths globs + adapter
                       class=protected + sacred catalog + immutable floor.
L3 STOWAWAY CONTAINMENT bounded descendant walk before any dir-delete looking for
                       .env/*.db/protect-markers/secrets; budget exhausted ⇒ FAIL CLOSED.
L4 MUTATION RE-CHECK   fresh lstat → canonicalize → resolved-path .git/protect check →
                       ancestor marker walk → identity+fingerprint match → open-file
                       re-check for THIS path → lease check → policy re-eval.
L5 LIVE AUTHORIZATION  policy/mode/pressure re-evaluated after every queue wait;
                       stale permission ⇒ PolicyChanged abort.
L6 POST-ACTION VERIFY  measure reclaimed bytes (statfs delta); schedule regret watch;
                       ledger outcome = confirmed|refuted|unknown|no_effect.
```

### 2.4 SkipReason enum (veto reasons — every skip is explainable)

```
PathGone, FileOpen, MmapActive, ExecutableRunning, ProcessUsing,
ContainsGit, ContainsProtectedMarker, SacredStowaway, StowawayBudgetExhausted,
ActiveLease, LeaseExpiring, IdentityUnavailable, IdentityMismatch,
FingerprintChanged, SymlinkEscape, CrossDevice, BelowThreshold,
CategorySuspended, SourceRootDenied, PolicyChanged, ModeObserve,
OpenScanIncomplete, QuarantineUnsupported, FdaMissing, TccDenied,
WorktreeDirty, WorktreeLocked, WorktreePrunable, WorktreeOrphan,
UnpushedCommits, UnreachableHead, AgentSessionActive, EditorActive,
IgnoredNonRegenerable, DetachedHeadUnproven, RepoUnreachable,
VolumeUnmounted, SnapshotPinnedOnly, DatavailUncertain, BudgetExceeded,
RateLimited, CircuitOpen, ShuttingDown, UnknownEvidence, InternalError
```

Each variant implements `as_str() -> &'static str` (snake_case, stable for ledger) and `explanation() -> String`.

### 2.5 Worktree state machine

```
                    ┌─────────────────────────────────────────┐
                    │              ACTIVE                      │
   lease | process  │  (agent lease, process cwd/exe/mmap,     │  NEVER DELETE
   cwd/exe/mmap |   │   FSEvents<7d, editor, git lock,         │
   fs-activity |    │   agent heartbeat)                       │
   editor open     └───────┬───────────────────┬──────────────┘
                           │ all signals gone  │
                           ▼                   │
                    ┌─────────────┐            │
                    │SUSPECTED_   │ grace 24h,  │
                    │  IDLE       │ re-check    │
                    └──────┬──────┘ each cycle │
                           │ idle thresholds   │
                           ▼                   │
                    ┌─────────────┐            │
                    │STALE_       │            │
                    │ CANDIDATE   │            │
                    └──────┬──────┘            │
                           │ Tier-2 → dual-    │
                           │ agent review      │
                           ▼                   │
                    ┌─────────────┐            │
                    │RECLAIMABLE  │            │
                    └──────┬──────┘            │
                           │ cleanup lock +    │
                           │ final revalidation│
                           ▼                   │
                    ┌─────────────┐            │
                    │DELETED +    │            │
                    │  VERIFIED   │            │
                    └─────────────┘            │
                                               │
        ANY new signal at ANY stage ───────────┘ (abort → back to ACTIVE/SUSPECTED)
```

**STALE_CANDIDATE requires ALL of:**
- no lease for ≥ `lease_grace_hours` (default 24)
- no FSEvents activity in tree ≥ `fs_idle_days` (default 7)
- newest *file* mtime (ignoring disposable outputs: `node_modules`, `target`, `.venv`, `dist`, `.next`, `__pycache__`, `.git`) ≥ `worktree_min_idle_days` (default 30)
- zero processes with cwd/exe/mmap inside (incomplete sweep ⇒ veto)
- `git status --porcelain --untracked-files=all` empty
- every ignored path regenerable (eco-dir names or known-disposable patterns; `.env`, `secrets`, `settings.local.json` ⇒ veto)
- `git rev-list --count HEAD --not --remotes` == 0 (no unpushed) — rescue ref `refs/hmcm/rescue/<name>-<sha>` created regardless before removal
- HEAD reachable: named branch kept, or `git for-each-ref --contains HEAD` non-empty for detached
- not locked (`git worktree list --porcelain` shows no `locked`), not main worktree, not `prunable`-only, repo reachable, volume mounted
- branch merged OR squash-merge detected via `git merge-tree --write-tree` OR policy `allow_unmerged_with_rescue: true`
- dual-agent review approves (Tier-2)

### 2.6 Quarantine lifecycle

```
UNCERTAIN candidate
   │ preflight: same-volume? entry-name safe? journal writable?
   ▼
quarantine_move ── journal entry written AFTER rename ──► state=quarantined
   │                                                          │
   │ user: hmcm quarantine restore <id>                        │ expires_at = +7d
   ▼                                                          ▼
purge sweep: revalidate (path valid, state=quarantined,        │
no restore, no new protection, original intent unchanged)      │
   │ still safe?                                               │
   ├─yes──► purge (delete + measure freed bytes)               │
   └─no───► extend retention + audit reason                    │
```

- Same-volume `rename(2)` preferred (instant, atomic). Cross-volume fallback: copy→fsync→verify size→rename original to `.hmcm-quarantine-tmp`→delete→journal each step.
- Quarantine consumes disk until purge — **report `quarantined_bytes` separately from `reclaimed_bytes`**.

### 2.7 Mode ladder

```
observe ──(M clean shadow days + forecast calibrated + FP audit)──► canary
canary  ──(K verified cycles + regret<α + no incidents)──────────► enforce
ANY mode ──(guardrail drift | calibration breach | N consecutive
            executor failures | internal fault | ledger unhealthy)──► fallback_safe
fallback_safe ──(N clean windows + manual or auto policy)─────────► previous mode
```

- `observe`: scan+classify+ledger only; executor hard-disabled (SI-7 test).
- `canary`: SAFE tier only; `max_bytes_per_cycle_gb`, `max_items_per_cycle` tight; no Tier-2 auto-execute; quarantine allowed.
- `enforce`: full policy incl. Tier-2 approved cleans + purge sweeps.
- `fallback_safe`: observe-equivalent; requires explicit promotion.

---

## 3. System Architecture

### 3.1 Component diagram

```
┌──────────────────────────── macOS ──────────────────────────────┐
│ statfs/APFS · FSEvents · proc_pidinfo · lsof · launchctl       │
│ git CLI · agent CLIs/hooks · tmutil · osascript                │
└──────────────────────────────┬──────────────────────────────────┘
                               ▼
┌──────────────────────────────────────────────────────────────────┐
│ hmcmd — single daemon binary, user LaunchAgent                  │
│                                                                  │
│  ┌─ OBSERVE ─────────────────────────────────────────────────┐  │
│  │ hmcm-macos (PAL) · hmcm-disk (volume monitor+forecast)    │  │
│  │ hmcm-process (proc intel) · hmcm-agent (leases/hooks)     │  │
│  │ hmcm-worktree (git state)                                  │  │
│  └──────────────────────────┬─────────────────────────────────┘  │
│                             ▼                                    │
│  ┌─ INTELLIGENCE ────────────────────────────────────────────┐  │
│  │ hmcm-scan (walker+classifier+vetoes) · hmcm-policy        │  │
│  │ (rules→tier) · predictor triggers                          │  │
│  └──────────────────────────┬─────────────────────────────────┘  │
│                             ▼                                    │
│  ┌─ DECISION ────────────────────────────────────────────────┐  │
│  │ Tier-2 → hmcm-review (dual-LLM advisory)                   │  │
│  │ verdict: SAFE | UNCERTAIN | PROTECTED | UNKNOWN | REPORT   │  │
│  └──────────────────────────┬─────────────────────────────────┘  │
│                             ▼                                    │
│  ┌─ EXECUTE ─────────────────────────────────────────────────┐  │
│  │ hmcm-exec (CleanOp executor + quarantine + tool-prune)    │  │
│  └──────────────────────────┬─────────────────────────────────┘  │
│                             ▼                                    │
│  ┌─ GOVERNANCE ──────────────────────────────────────────────┐  │
│  │ hmcm-verify (post-action) · hmcm-store (ledger/state/db)  │  │
│  │ selfmonitor · notifier · hmcm-cli (IPC client)            │  │
│  └───────────────────────────────────────────────────────────┘  │
└──────────────────────────────┬───────────────────────────────────┘
                               ▼ Unix socket, JSON lines, peer-uid checked
                        hmcm CLI · agent hooks · (optional MCP)
```

### 3.2 The pipeline (only orchestrator)

`hmcm-daemon/src/pipeline.rs` is the ONLY module allowed to depend on all analysis crates. Per cycle:

```
1. OBSERVE    collect bounded evidence: volume stats, proc snapshot (delta),
              lease states, git states for known worktrees, FSEvents dirty roots
2. CLOSE      finalize evidence window → per-root deltas, coverage report
3. PREDICT    update forecast per volume; compute trigger decisions
              (Clear|EarlyWarning|DeepScan|Preemptive|Emergency)
4. ADMIT      decide which roots get scanned this cycle (VOI scheduler +
              pressure + trigger); build ScanRequest with authority scopes
5. SCAN       parallel bounded walk of admitted roots → raw entries
6. CLASSIFY   pattern match → certainty + category + structural signals
7. VETO       L1-L3 checks per candidate → SkipReason or evidence bundle
8. POLICY     deterministic rules → tier + required review level + CleanOp draft
9. REVIEW     Tier-2 candidates → hmcm-review (async bounded); merge verdicts
10. PLAN      partition: SAFE ops | UNCERTAIN quarantine ops | deferred
11. EXECUTE   per-op: L4/L5 revalidation → CleanOp → measure effect
12. VERIFY    freed-bytes delta; schedule regret watch; record outcome
13. LEDGER    every stage outcome recorded — including refusals & heartbeats
```

Any stage returning `Err` ⇒ record `error` ledger record + set `fallback_safe` for the cycle (SI-7). Stages are pure where possible; side effects confined to steps 11-13.

### 3.3 Two-loop design

- **Loop A — continuous monitor** (always): volume stats every `volume_sample_every` (5s), process table every `process_sample_every` (15s), FSEvents stream, lease heartbeats. No LLM, no scans unless triggered.
- **Loop B — cleanup cycle** (triggered): steps 1-13 above. Triggers: `min_free_percent`, forecast TTE horizon, growth anomaly, maintenance interval, full-scan interval, agent hook debounce, manual `scan_now`.
- LLM reviewers invoked ONLY inside Loop B for Tier-2 candidates, with daily/ token budgets.

### 3.4 Threading model

```
main
 ├─ ipc thread          (Unix socket server, closed op set)
 ├─ tick thread         (Loop A samplers → channels)
 ├─ pipeline thread     (Loop B orchestrator, single)
 │   ├─ scan workers    (N bounded, CPU-budgeted, scoped per ScanRequest)
 │   ├─ review workers  (bounded, async verdict collection)
 │   └─ exec worker     (single, serialized mutations + journal)
 ├─ quarantine worker   (single retained owner of quarantine I/O)
 ├─ state writer        (single retained publisher, coalesced slot)
 ├─ self-monitor        (own cadence)
 └─ signal handler      (SIGTERM/SIGINT shutdown, SIGHUP reload, SIGUSR1 scan-now, SIGINFO status)
```

Channels between stages; `try_send` non-blocking at dispatch points; full channel ⇒ requeue locally or defer (never block Loop A). All worker threads check `shutdown_token`.

---

## 4. Workspace & Crate Layout

One Cargo workspace; all packages under `crates/`; binaries are crates.

```
help_me_clean_my_mac/
├── Cargo.toml                     # [workspace] resolver="2"; members=["crates/*"]
├── Cargo.lock
├── rust-toolchain.toml            # pin stable
├── AGENTS.md                      # repo rules for agents (see §22)
├── policies/
│   └── guardian.yaml              # THE policy file (rules + prompts)
├── adapters/
│   ├── agents/                    # one TOML per coding agent
│   │   ├── claude-code.toml
│   │   ├── codex.toml
│   │   ├── cursor.toml
│   │   ├── windsurf.toml
│   │   ├── gemini-cli.toml
│   │   └── opencode.toml
│   ├── ecosystems/                # build-artifact sources
│   │   ├── rust.toml
│   │   ├── node.toml
│   │   ├── python.toml
│   │   ├── go.toml
│   │   ├── docker.toml
│   │   ├── xcode.toml
│   │   ├── brew.toml
│   │   └── editors.toml
│   └── builtin.toml               # fallback rules compiled-in equivalent
├── schemas/                       # JSON schemas: ledger records, IPC, CleanOp, review verdict
├── launchd/
│   └── hmcm.daemon.plist.template
├── tests/
│   ├── fixtures/                  # synthetic home trees, git repos, settings.json
│   ├── traces/                    # replay corpus (generated)
│   └── (integration tests live in crates/*/tests)
└── crates/
    ├── hmcm-core/                 # types, traits, CleanOp, errors — NO I/O
    ├── hmcm-macos/                # PAL: all platform access; ONLY crate with unsafe
    ├── hmcm-store/                # ledger JSONL + SQLite + state + plans + quarantine index
    ├── hmcm-disk/                 # volume monitor + forecast + growth tracker
    ├── hmcm-process/              # process table, identity, open-file evidence, protections
    ├── hmcm-scan/                 # walker, patterns, adapters, classifier, veto engine
    ├── hmcm-worktree/             # git wrappers + worktree state machine + leases(registry-side)
    ├── hmcm-agent/                # agent adapters runtime, lease manager, hook installer
    ├── hmcm-policy/               # guardian.yaml load/validate + rule engine + modes
    ├── hmcm-review/               # reviewer trait + claude/codex adapters + quorum
    ├── hmcm-exec/                 # CleanOp executor + quarantine + tool-prune adapters
    ├── hmcm-verify/               # post-action verification + regret calibration
    ├── hmcm-daemon/               # BINARY hmcmd: pipeline, loops, IPC server, launchd svc
    └── hmcm-cli/                  # BINARY hmcm: IPC client + doctor + service cmds
```

### Dependency rules (enforced by tests)

```
hmcm-core      → (external only)
hmcm-macos     → hmcm-core
hmcm-store     → hmcm-core
hmcm-disk      → hmcm-core, hmcm-macos(trait), hmcm-store
hmcm-process   → hmcm-core, hmcm-macos
hmcm-scan      → hmcm-core, hmcm-macos, hmcm-process(evidence), hmcm-store
hmcm-worktree  → hmcm-core, (git CLI via std::process)
hmcm-agent     → hmcm-core, hmcm-store, hmcm-worktree
hmcm-policy    → hmcm-core, hmcm-store
hmcm-review    → hmcm-core, hmcm-store, (external CLI calls)
hmcm-exec      → hmcm-core, hmcm-store, hmcm-policy, hmcm-macos   ← ONLY deleter
hmcm-verify    → hmcm-core, hmcm-store
hmcm-daemon    → ALL of the above (the only crate allowed to wire them)
hmcm-cli       → hmcm-core, (IPC client impl inside daemon? NO — see §13.4)
```

Rules:
- `hmcm-cli` does NOT link daemon internals; IPC protocol types live in `hmcm-core::ipc`.
- `hmcm-exec` is the only crate permitted to call deletion APIs (`remove_dir_all`, `remove_file`, `rename` into quarantine, tool-prune commands, `git worktree remove`). Gate test greps for forbidden calls elsewhere.
- `hmcm-macos` is the only crate with `unsafe` (`#![forbid(unsafe_code)]` on all others).
- No cyclic deps; `hmcm-store` never depends on analysis crates.

### Per-crate file trees (implementation map)

```
hmcm-core/src/
  lib.rs  model.rs  fingerprint.rs  cleanop.rs  evidence.rs
  verdict.rs  pressure.rs  forecast.rs  lease.rs  worktree.rs
  agent.rs  quarantine.rs  ledger.rs  ipc.rs  error.rs  clock.rs  ids.rs

hmcm-macos/src/
  lib.rs  pal.rs  volume.rs  fs_events.rs  process.rs  openfiles.rs
  launchd.rs  notify.rs  tcc.rs  firmlink.rs  mach.rs(sys)  libproc.rs(sys)

hmcm-store/src/
  lib.rs  ledger.rs(jsonl)  ledger_db.rs(sqlite)  state.rs  plan.rs
  quarantine_index.rs  migration.rs  paths.rs

hmcm-disk/src/
  lib.rs  volume_monitor.rs  ewma.rs  burst.rs  tte.rs  conformal.rs
  eprocess.rs  predictor.rs  growth.rs  trigger.rs  scorecard.rs

hmcm-process/src/
  lib.rs  collect.rs  identity.rs  classify.rs  protect.rs  supervision.rs
  openfiles.rs  deep.rs

hmcm-scan/src/
  lib.rs  walk.rs  measure.rs  patterns.rs  adapters.rs  classify.rs
  veto.rs  stowaway.rs  coverage.rs  index.rs  prescan.rs  voi.rs

hmcm-worktree/src/
  lib.rs  git.rs  worktrees.rs  state.rs  checks.rs  merge.rs  rescue.rs

hmcm-agent/src/
  lib.rs  registry.rs  lease.rs  hooks.rs  transcripts.rs  advise.rs

hmcm-policy/src/
  lib.rs  config.rs  rules.rs  floor.rs  mode.rs  validate.rs

hmcm-review/src/
  lib.rs  bundle.rs  reviewer.rs  claude.rs  codex.rs  quorum.rs  cache.rs

hmcm-exec/src/
  lib.rs  executor.rs  revalidate.rs  ops.rs  quarantine.rs  prune.rs
  journal.rs  rate.rs  breaker.rs

hmcm-verify/src/
  lib.rs  verify.rs  regret.rs  stats.rs

hmcm-daemon/src/
  main.rs  run.rs  pipeline.rs  loop_a.rs  loop_b.rs  ipc.rs
  scheduler.rs  selfmonitor.rs  signals.rs  service.rs

hmcm-cli/src/
  main.rs  client.rs  commands/  (status,report,scan,explain,candidates,
            quarantine,review,policy,forecast,worktrees,leases,hooks,
            advise,doctor,service,replay)
```

---

# PART II — IMPLEMENTATION SPECIFICATION

## 5. Core Types (`hmcm-core`)

`hmcm-core` contains **only** types, traits, and pure helpers. No I/O, no `std::fs`, no `std::process`, no `std::time::Instant::now()` (time comes through `Clock` trait). Goal: every other crate is testable against fakes.

### 5.1 Identity & fingerprints

```rust
/// Physical filesystem identity — a name is not an identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FsIdentity {
    pub dev: u64,
    pub ino: u64,
    pub kind: FsKind,           // File | Dir | Symlink | Other
}

/// Mutable-state fingerprint — cheap re-check at mutation boundary.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathFingerprint {
    pub canonical_path: PathBuf,
    pub identity: Option<FsIdentity>,
    pub size_bytes: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub computed_at: Timestamp,
}

impl PathFingerprint {
    /// Returns true if the live fs object still matches (lstat only, no content read).
    pub fn still_matches(&self, meta: &FsMeta) -> bool;
    /// Stable 12-hex id for ledger/plan references.
    pub fn short_id(&self) -> String; // sha256(canonical|dev|ino|size|mtime)[..12]
}
```

### 5.2 Evidence & verdicts

```rust
/// Everything the classifier is allowed to know. Missing fields = missing evidence.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub path: PathBuf,
    pub fingerprint: Option<PathFingerprint>,
    pub category: ArtifactCategory,
    pub size_bytes: u64,
    pub allocated_bytes: u64,
    pub reclaimable_bytes: u64,        // hardlink/clone-aware
    pub newest_file_mtime: Option<Timestamp>,
    pub oldest_file_mtime: Option<Timestamp>,
    pub file_count: u64,
    pub dir_count: u64,
    pub structural: StructuralSignals, // has_git, has_cargo_toml, has_package_json…
    pub git: Option<GitEvidence>,
    pub processes: Vec<ProcessRef>,    // pids with cwd/exe/mmap inside
    pub leases: Vec<LeaseRef>,
    pub open_files_complete: bool,     // false ⇒ OpenScanIncomplete path
    pub adapter_class: Option<AdapterClass>,
    pub coverage: Coverage,
    pub collected_at: Timestamp,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub tier: Tier,                    // Safe | Uncertain | Protected | Unknown | ReportOnly
    pub confidence: f32,               // 0..1
    pub certainty: Certainty,          // Definite | Likely | Unclear
    pub basis: String,                 // mandatory human-readable justification
    pub alternatives: Vec<String>,     // what else was considered
    pub factors: Vec<FactorContribution>, // {name, weight, value, contribution}
    pub vetoes: Vec<SkipReason>,       // non-empty ⇒ tier forced down
    pub requires_review: ReviewLevel,  // None | Single | Dual
    pub policy_rule_id: Option<String>,
}

/// Forbidden-phrase gate: rendered verdict text must never contain these.
pub const FORBIDDEN_PHRASES: &[&str] = &[
    "is junk", "safe to delete", "definitely unused", "100% safe",
    "guaranteed unused", "no longer needed",
];
pub fn phrase_test(text: &str) -> Result<(), ForbiddenPhrase>;
```

### 5.3 Sealed action set (`CleanOp`)

```rust
/// THE only vocabulary of mutation. Sealed: adding a variant requires
/// updating executor + safety review + schema. Never a raw path+flag struct.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CleanOp {
    /// Bounded directory tree delete. Preconditions re-verified in exec.
    DeleteTree {
        path: PathBuf,
        fingerprint: PathFingerprint,
        max_entries: u32,              // hard cap, e.g. 2_000_000
        expected_min_bytes: u64,
    },
    /// Empty-dir sweep (post-order, depth-limited).
    DeleteEmptyDirs { root: PathBuf, max_depth: u8 },
    /// Rotate/truncate a log file (copy-truncate or rename+create).
    TruncateLog { path: PathBuf, keep_bytes: u64 },
    /// Package-manager native prune — never rm -rf for these.
    PruneToolCache {
        tool: ToolKind,               // Brew | Npm | Pnpm | Yarn | Pip | Uv | Cargo | Go | Bun
        args: Vec<String>,            // fixed per tool, from adapter — no user input
        cwd: Option<PathBuf>,
    },
    /// Git-aware worktree removal (NEVER --force).
    GitWorktreeRemove {
        repo: PathBuf,
        worktree: PathBuf,
        fingerprint: PathFingerprint,
    },
    /// Prune stale git worktree admin entries (dry-run validated first).
    GitWorktreePrune { repo: PathBuf },
    /// Move into quarantine (same-volume rename preferred).
    QuarantineMove {
        path: PathBuf,
        fingerprint: PathFingerprint,
        reason: String,
        tier_at_scan: Tier,
        evidence_hash: String,
    },
    /// Permanently delete a quarantined entry (revalidated at purge time).
    PurgeQuarantineEntry { entry_id: String },
    /// Restore a quarantined entry to its original path.
    QuarantineRestore { entry_id: String },
}
```

```rust
pub enum ToolKind { Brew, Npm, Pnpm, Yarn, Pip, Uv, Cargo, Go, Bun, Composer, Gem }

/// Fixed command table — adapters declare WHICH tool+args, exec owns HOW.
/// Examples (verified at impl time):
///   Brew  → ["brew","cleanup","--prune=all"]
///   Npm   → ["npm","cache","clean","--force"]
///   Pnpm  → ["pnpm","store","prune"]
///   Uv    → ["uv","cache","clean"]
///   Cargo → ["cargo","cache","--autoclean"] (or manual target rules)
///   Go    → ["go","clean","-cache","-testcache","-modcache"] (modcache optional)
///   Bun   → ["bun","pm","cache","rm"]
/// Commands run with scrubbed env (no shell), timeout, captured output parsed
/// for reclaimed-bytes where possible.
```

### 5.4 Pressure & forecast types

```rust
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PressureLevel { Green, Yellow, Orange, Red, Critical, Unknown }

#[derive(Clone, Serialize, Deserialize)]
pub struct VolumeSample {
    pub volume: VolumeId,             // mount point canonicalized
    pub ts: Timestamp,
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub avail_to_user_bytes: u64,     // statfs f_bavail*f_bsize
    pub purgeable_est_bytes: u64,     // estimate only — NEVER counted as free
    pub snapshot_pinned_est_bytes: u64,
    pub fs_kind: FsKind,              // Apfs | Other
    pub read_only: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Forecast {
    pub volume: VolumeId,
    pub rate_bps: f64,                // EWMA d(free)/dt (negative = consuming)
    pub accel_bps2: f64,
    pub tte_point_secs: f64,          // -1 = no crossing
    pub tte_lower_bound_secs: f64,    // conformal lower bound — the only actionable value
    pub calibrated: bool,
    pub confidence: f64,              // 0..1
    pub burst_state: BurstState,      // Calm | Elevated | Burst
    pub actionable: bool,             // !fallback && !guard_alarm && tte>=0 && conf>=0.5 …
    pub guard_alarm: bool,            // e-process under-prediction alarm
    pub sample_count: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trigger {
    Clear, EarlyWarning, DeepScan, PreemptiveCleanup, EmergencyReclaim,
}
```

### 5.5 Leases, sessions, worktrees

```rust
#[derive(Clone, Serialize, Deserialize)]
pub struct Lease {
    pub path: PathBuf,                // canonicalized target (file or dir)
    pub owner: String,                // "claude" | "codex" | "cursor" | "user" | "hmcm"
    pub session_id: Option<String>,
    pub kind: LeaseKind,              // AgentSession | Editor | Process | Manual
    pub acquired_at: Timestamp,
    pub expires_at: Timestamp,        // heartbeat-driven TTL
    pub heartbeat_at: Timestamp,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorktreeInfo {
    pub path: PathBuf,
    pub repo: PathBuf,
    pub head: String,
    pub branch: Option<String>,       // None = detached
    pub is_main: bool,
    pub locked: bool,
    pub prunable: bool,
    pub bare: bool,
    pub dirty_files: u32,
    pub untracked: u32,
    pub unpushed_commits: u64,
    pub head_reachable: bool,
    pub merged: MergeState,           // Merged | SquashMerged | Unmerged | Unknown
    pub newest_file_mtime: Option<Timestamp>,
    pub size_bytes: u64,
    pub state: WorktreeState,         // state machine §2.5
    pub evidence: Vec<String>,        // human-readable signal list
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorktreeState {
    Active, SuspectedIdle, StaleCandidate, Reclaimable,
    Deleted, Protected, Unknown,
}
```

### 5.6 Quarantine & plans

```rust
#[derive(Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,                   // "20261203-a1b2c3" style
    pub plan_id: String,
    pub seq: u32,                     // NNN within plan dir
    pub original_path: PathBuf,
    pub quarantine_path: PathBuf,
    pub bytes: u64,
    pub reason: String,
    pub tier_at_scan: Tier,
    pub evidence_hash: String,
    pub state: QState,                // Pending | Quarantined | Restored | Purged | Failed
    pub quarantined_at: Timestamp,
    pub expires_at: Timestamp,
    pub restored_at: Option<Timestamp>,
    pub purged_at: Option<Timestamp>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Plan {
    pub plan_id: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub policy_version: String,       // sha256 of guardian.yaml
    pub mode: Mode,
    pub items: Vec<PlanItem>,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<String>,
    pub fingerprint: String,          // hash over items — approval binding
}

pub struct PlanItem {
    pub candidate_id: String,
    pub op: CleanOp,
    pub tier: Tier,
    pub size_bytes: u64,
    pub evidence_hash: String,
}
```

### 5.7 Errors & clock

```rust
/// Namespace-coded errors: HMCMM-1000 config, -2xxx scan, -3xxx exec,
/// -4xxx store, -5xxx ipc, -6xxx platform. Display includes code + context.
pub struct HmcmError { pub code: u32, pub kind: ErrorKind, pub context: String }

/// The ONLY way time enters the system — enables deterministic replay.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
    fn mono(&self) -> Duration;      // monotonic, for intervals
}
pub struct RealClock;
pub struct FakeClock;                // test/replay
```

### 5.8 Traits (contracts other crates implement)

```rust
pub trait VolumeSource: Send + Sync {
    fn volumes(&self) -> Result<Vec<VolumeSample>, HmcmError>;
    fn capacity(&self, mount: &Path) -> Result<VolumeCapacity, HmcmError>;
}
pub trait ProcessSource: Send + Sync {
    fn snapshot(&self) -> Result<ProcessSnapshot, HmcmError>;
    fn cwd_of(&self, pid: u32) -> Result<Option<PathBuf>, HmcmError>;
    fn open_files_under(&self, root: &Path, budget: ScanBudget)
        -> Result<OpenFileIndex, HmcmError>;   // Err/partial ⇒ incomplete
    fn mmap_regions_under(&self, root: &Path, budget: ScanBudget)
        -> Result<RegionIndex, HmcmError>;
}
pub trait FsObserver: Send + Sync {
    fn subscribe(&self, roots: Vec<PathBuf>) -> Result<Box<dyn FsEventStream>, HmcmError>;
}
pub trait GitOps: Send + Sync {
    fn worktrees(&self, repo: &Path) -> Result<Vec<WorktreeInfo>, HmcmError>;
    fn status_porcelain(&self, wt: &Path) -> Result<GitStatus, HmcmError>;
    fn unpushed_count(&self, wt: &Path) -> Result<u64, HmcmError>;
    fn merge_state(&self, repo: &Path, wt: &Path) -> Result<MergeState, HmcmError>;
}
pub trait Reviewer: Send + Sync {
    fn name(&self) -> &'static str;
    fn review(&self, bundle: &EvidenceBundleJson, prompt: &str,
              deadline: Duration) -> Result<ReviewVerdict, HmcmError>;
}
pub trait Notifier: Send + Sync {
    fn notify(&self, level: NotifyLevel, title: &str, body: &str) -> Result<(), HmcmError>;
}
```

---

## 6. Data Storage (`hmcm-store`)

### 6.1 Storage layout

```
~/Library/Application Support/hmcm/          (0700)
├── hmcm.db                # SQLite (WAL) — queryable index + authoritative small state
├── ledger/
│   ├── ledger.0001.jsonl  # append-only, fsync per record, rotate @64MB keep 8
│   └── ...
├── state.json             # atomic-write daemon state (heartbeat, mode, cursors)
├── quarantine/
│   ├── journal.jsonl      # per-move journal (crash-safe)
│   ├── entries/           # fallback quarantine store (cross-volume)
│   └── index.json         # mirror of quarantine_entries table
├── plans/<plan-id>.json   # saved plans (24h TTL)
├── candidates/index.db    # scanner candidate index (checkpointed)
├── reviews/<evidence-hash>.json   # cached review verdicts
├── leases.json            # active lease snapshot (SQLite is authoritative)
├── launchd.{out,err}.log
└── hmcm.sock              # IPC socket (0600)
```

Per-volume quarantine (preferred): `<mount>/.hmcm-quarantine/<plan-id>/<NNN>-<name>` — hidden dir at volume root requires write access; fallback when root not writable → data-root quarantine with copy semantics.

### 6.2 SQLite schema (full DDL)

```sql
PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;

CREATE TABLE meta (
  key TEXT PRIMARY KEY,          -- schema_version, policy_hash, mode, last_cycle_id…
  value TEXT NOT NULL
);

-- Current scan candidates (rebuilt each cycle; history lives in ledger)
CREATE TABLE candidates (
  id            TEXT PRIMARY KEY,         -- fingerprint.short_id()
  path          TEXT NOT NULL,
  canonical     TEXT NOT NULL,
  fingerprint   TEXT NOT NULL,            -- JSON PathFingerprint
  category      TEXT NOT NULL,
  tier          TEXT NOT NULL,            -- safe|uncertain|protected|unknown|report_only
  certainty     TEXT NOT NULL,            -- definite|likely|unclear
  size_bytes    INTEGER NOT NULL,
  reclaimable   INTEGER NOT NULL,
  verdict_json  TEXT NOT NULL,            -- full Verdict
  evidence_hash TEXT NOT NULL,
  first_seen    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL,
  cycle_id      INTEGER NOT NULL
);
CREATE INDEX idx_cand_tier   ON candidates(tier);
CREATE INDEX idx_cand_cycle  ON candidates(cycle_id);
CREATE INDEX idx_cand_path   ON candidates(canonical);

-- Decision log (append-only)
CREATE TABLE decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  cycle_id INTEGER NOT NULL,
  candidate_id TEXT NOT NULL,
  tier TEXT NOT NULL,
  action TEXT NOT NULL,                   -- delete_tree|quarantine|defer|skip|…
  op_kind TEXT,
  policy_version TEXT NOT NULL,
  mode TEXT NOT NULL,
  reason_codes TEXT NOT NULL               -- JSON array of SkipReason/notes
);
CREATE INDEX idx_dec_ts ON decisions(ts);
CREATE INDEX idx_dec_cand ON decisions(candidate_id);

-- Review requests & verdicts
CREATE TABLE review_requests (
  id TEXT PRIMARY KEY,                     -- evidence-hash-derived
  ts INTEGER NOT NULL,
  evidence_hash TEXT NOT NULL,
  candidate_ids TEXT NOT NULL,             -- JSON array
  bundle_json TEXT NOT NULL,
  status TEXT NOT NULL,                    -- pending|approved|rejected|expired|partial
  quorum_needed INTEGER NOT NULL DEFAULT 2,
  expires_at INTEGER NOT NULL
);
CREATE TABLE review_verdicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL REFERENCES review_requests(id),
  reviewer TEXT NOT NULL,                  -- claude|codex
  session_id TEXT,
  model_label TEXT,                        -- self-reported, low assurance
  decision TEXT NOT NULL,                  -- approve|reject|abstain
  confidence REAL,
  reasons TEXT,                            -- JSON array
  missing_evidence TEXT,                   -- JSON array
  latency_ms INTEGER,
  ts INTEGER NOT NULL,
  UNIQUE(request_id, reviewer)
);

-- Quarantine index (authoritative mirror of journal)
CREATE TABLE quarantine_entries (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  original_path TEXT NOT NULL,
  quarantine_path TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  reason TEXT NOT NULL,
  tier_at_scan TEXT NOT NULL,
  evidence_hash TEXT NOT NULL,
  state TEXT NOT NULL,                     -- pending|quarantined|restored|purged|failed
  quarantined_at INTEGER,
  expires_at INTEGER,
  restored_at INTEGER,
  purged_at INTEGER,
  UNIQUE(plan_id, seq)
);
CREATE INDEX idx_q_state ON quarantine_entries(state, expires_at);

-- Leases (authoritative)
CREATE TABLE leases (
  path TEXT NOT NULL,
  owner TEXT NOT NULL,
  session_id TEXT,
  kind TEXT NOT NULL,
  acquired_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  heartbeat_at INTEGER NOT NULL,
  PRIMARY KEY (path, owner, COALESCE(session_id,''))
);
CREATE INDEX idx_lease_exp ON leases(expires_at);

-- Agent sessions
CREATE TABLE agent_sessions (
  agent TEXT NOT NULL,
  session_id TEXT NOT NULL,
  state TEXT NOT NULL,                     -- starting|running|idle|ended|crashed|unknown
  worktree TEXT,
  started_at INTEGER NOT NULL,
  last_event_at INTEGER NOT NULL,
  PRIMARY KEY (agent, session_id)
);

-- Executed ops
CREATE TABLE clean_ops (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  cycle_id INTEGER NOT NULL,
  op_kind TEXT NOT NULL,
  target TEXT NOT NULL,
  status TEXT NOT NULL,                    -- executed|failed|skipped|no_effect
  bytes_freed INTEGER,
  duration_ms INTEGER,
  detail_json TEXT NOT NULL
);
CREATE INDEX idx_ops_ts ON clean_ops(ts);

-- Regret / category calibration
CREATE TABLE regret_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  category TEXT NOT NULL,
  kind TEXT NOT NULL,                      -- recreated_in_use|clean|unknown
  candidate_id TEXT,
  detail_json TEXT NOT NULL
);
CREATE TABLE category_stats (
  category TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  successes INTEGER NOT NULL DEFAULT 0,
  suspensions INTEGER NOT NULL DEFAULT 0,
  last_suspension INTEGER
);

-- Plans (mirror of plans/*.json for query)
CREATE TABLE plans (
  plan_id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  mode TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  item_count INTEGER NOT NULL,
  total_bytes INTEGER NOT NULL
);
```

### 6.3 Ledger JSONL record schemas

Every line: `{"v":1,"kind":"<kind>","ts":<rfc3339>,"mono_ms":<u64>, ...fields}`. fsync per record. Rotating segments `ledger.NNNN.jsonl` @64MB, keep last 8. Crash-tail salvage truncates partial last line on open. `OnError`/`Health` callbacks report first-failure and first-recovery of each episode.

Record kinds (field-level contract — also mirrored as JSON schemas in `schemas/`):

| kind | required fields | notes |
|------|----------------|-------|
| `daemon_started` | version, config_hash, policy_hash, mode | |
| `heartbeat` | mode, uptime_s, ledger_health, last_cycle_id, pending_reviews, quarantine_expiring_24h | the "why nothing happened" record — emitted every cycle even when idle |
| `volume_sample` | volume, free_bytes, total_bytes, avail_to_user, purgeable_est, snapshot_pinned_est, fs_kind, read_only | per tick per volume |
| `process_sample` | count, coverage{attempted,visible,denied,foreign}, sample_ms | |
| `scan_cycle` | cycle_id, trigger, roots[], entries_seen, candidates, vetoes_histogram, coverage, cpu_ms, wall_ms | |
| `candidate` | id, path, canonical, category, size_bytes, reclaimable, certainty, tier, confidence, basis, factors[], vetoes[], evidence_hash | |
| `decision` | candidate_id, tier, action, op_kind, policy_version, mode, reason_codes[] | |
| `review_request` | request_id, evidence_hash, candidate_ids[], reviewers[], quorum, expires_at | |
| `review_verdict` | request_id, reviewer, session_id, model_label, decision, confidence, reasons[], missing_evidence[], latency_ms | |
| `clean_op` | op_id, op (full CleanOp JSON), preflight{checks[]}, result, bytes_freed_measured, duration_ms, status | |
| `quarantine_move` | entry_id, original, quarantine_path, bytes, reason, expires_at | journal also written |
| `quarantine_restore` | entry_id, restored_to, by(user|daemon) | |
| `quarantine_purge` | entry_id, bytes_freed_measured, revalidation{...} | |
| `verification` | op_id, before_free, after_free, verdict: confirmed|refuted|unknown|no_effect | |
| `regret_event` | category, kind, candidate_id, posterior, detail | |
| `policy_transition` | from, to, reason, evidence | |
| `lease_event` | op: acquire|release|expire|heartbeat, path, owner, session_id | |
| `agent_session` | agent, session_id, state, worktree, event | |
| `error` | stage, code, context | never fatal to ledger |
| `self_monitor` | rss_bytes, cpu_pct, degradation_level, ledger_bytes | |
| `notify` | channel, level, title, delivered|reason | |

### 6.4 Store API surface

```rust
pub struct Store { /* db: Connection, ledger: Ledger, clock: Arc<dyn Clock> */ }
impl Store {
    // lifecycle
    pub fn open(data_root: &Path, clock: Arc<dyn Clock>) -> Result<Store, HmcmError>;
    pub fn health(&self) -> LedgerHealth;
    // ledger
    pub fn append(&self, rec: LedgerRecord) -> Result<(), HmcmError>;
    pub fn read_range(&self, from: Timestamp, to: Timestamp, kinds: &[&str])
        -> Result<Vec<LedgerRecord>, HmcmError>;
    // candidates/decisions
    pub fn upsert_candidates(&self, cycle: u64, cands: &[CandidateRow]) -> Result<(), _>;
    pub fn record_decision(&self, d: &DecisionRow) -> Result<(), _>;
    // quarantine
    pub fn quarantine_insert(&self, e: &QuarantineEntry) -> Result<(), _>;
    pub fn quarantine_transition(&self, id: &str, to: QState, at: Timestamp) -> Result<(), _>;
    pub fn quarantine_due_for_purge(&self, now: Timestamp) -> Result<Vec<QuarantineEntry>, _>;
    // leases & sessions
    pub fn lease_upsert(&self, l: &Lease) -> Result<(), _>;
    pub fn leases_for_path(&self, path: &Path) -> Result<Vec<Lease>, _>;
    pub fn session_upsert(&self, s: &AgentSession) -> Result<(), _>;
    // reviews
    pub fn review_request_create(&self, r: &ReviewRequest) -> Result<(), _>;
    pub fn review_verdict_insert(&self, v: &ReviewVerdict) -> Result<(), _>;
    pub fn review_request_status(&self, id: &str) -> Result<ReviewStatus, _>;
    // plans
    pub fn plan_save(&self, p: &Plan) -> Result<(), _>;
    pub fn plan_load(&self, id: &str) -> Result<Plan, _>;
    // ops
    pub fn op_record(&self, op: &CleanOpRecord) -> Result<(), _>;
    // meta
    pub fn meta_get(&self, key: &str) -> Result<Option<String>, _>;
    pub fn meta_set(&self, key: &str, value: &str) -> Result<(), _>;
}
```

Writes are serialized through a single `Mutex<Connection>` + WAL; ledger appends are lock-free-ish (single writer thread owns JSONL; SQLite writes go through the same worker to keep ordering — **decision: all persistence through one `store-worker` thread, callers send records over channel**; matches the retained-single-worker discipline).

---

## 7. Algorithms

All algorithms are pure functions over evidence where possible; side effects only at executor boundaries. Pseudocode uses the types from §5.

### 7.1 Volume sampling & pressure classification

```
fn sample_volumes(pal) -> Vec<VolumeSample>:
    for each mount in pal.mounts():
        st = statfs(mount)
        sample.free_bytes      = st.f_bfree * st.f_bsize        # unprivileged free
        sample.avail_to_user   = st.f_bavail * st.f_bsize       # what THIS user can use
        sample.total_bytes     = st.f_blocks * st.f_bsize
        sample.purgeable_est   = pal.estimate_purgeable(mount)  # heuristic, never added to free
        sample.snapshot_pinned = pal.local_snapshot_bytes(mount) # tmutil listlocalsnapshots parse
        headroom = sample.avail_to_user   # purgeable EXCLUDED — honest headroom
    store.append(volume_sample)

fn pressure_level(headroom, total, cfg) -> PressureLevel:
    pct = headroom / total * 100
    # hysteresis per level: require N consecutive ticks to escalate,
    # M consecutive to de-escalate (behavior_hysteresis_secs)
    apply cfg.pressure.{green,yellow,orange,red}_min_free_pct thresholds
    # absolute floors: min_free_bytes per level = "less severe of pct vs floor"
    return level
```

### 7.2 Disk forecast (per volume, per sample)

```
struct Forecaster {
    ewma_rate: f64, ewma_accel: f64,
    rate_hist: VecDeque<(ts, rate)>,          // 30min window for MAD burst
    conformal: ConformalState,                // scores, alpha(ACI), k,n
    eprocess: f64,                            // log-evidence, clamp [-5, 3.5]
    scorecard: ForecastScorecard,
}

fn update(sample, now, cfg) -> Forecast:
    # 1. instantaneous rate
    inst = (prev.free - sample.free) / dt          # positive = consuming
    burstiness = |inst - ewma_rate| / (|ewma_rate| + 1.0)
    alpha = clamp(0.30 / (2*burstiness + 1), 0.10, 0.75)
    ewma_rate  = alpha*inst  + (1-alpha)*ewma_rate
    ewma_accel = alpha*(inst - prev_inst)/dt_smooth + (1-alpha)*ewma_accel

    # 2. burst detection: median + 3*MAD*1.4826 over rate_hist (time-based 30min)
    burst = detect_burst(rate_hist) → Calm|Elevated|Burst

    # 3. quadratic TTE: solve free(t)=0 → d = v*t + 0.5*a*t²
    tte_point = solve_tte(ewma_rate, ewma_accel, headroom)
        # returns -1 for non-consuming/decaying/unphysical

    # 4. conformal lower bound (the ONLY actionable number)
    if pending_prediction resolves (threshold crossed or horizon expired):
        score = relative_overestimate(predicted_tte, actual_tte)  # censored→0
        conformal.observe(score); ACI: alpha += 0.01*(0.90 - err)
    tte_lo = tte_point * (1 - quantile(conformal.scores, alpha))
    calibrated = conformal.resolved >= 30

    # 5. e-process guardrail (under-prediction only)
    if actual_fill_rate > predicted:  elog += ln(1.5)
    else:                             elog += ln(2/3)
    elog = clamp(elog, -5, 3.5); guard_alarm = exp(elog) >= 20

    # 6. actionable gate — EVERY failure defaults to do-nothing
    conf = 0.3*stability + 0.2*residual + 0.5*sample_coverage
    if calibrated: conf *= empirical_coverage_factor
    actionable = (!fallback_active && !guard_alarm && tte_point >= 0
                  && (!calibrated || tte_lo > 0) && conf >= 0.5
                  && sample_count >= 5 && !recovering_trend)
    if burst == Burst && adjusted_conf < 0.85: actionable = false
```

Trigger decision:

```
fn trigger(f: &Forecast, cfg) -> Trigger:
    if !f.actionable: return Clear
    tte_h = f.tte_lower_bound_secs / 3600
    if tte_h < 1/12:   EmergencyReclaim     # <5min — SAFE tier only, smallest-first
    if tte_h < 3:      PreemptiveCleanup
    if tte_h < 24:     DeepScan
    if free_pct < red: EmergencyReclaim
    if free_pct < orange: PreemptiveCleanup
    if free_pct < yellow: DeepScan
    else:              Clear (maintenance schedule may still fire)
```

### 7.3 Walker & size measurement

```
struct WalkConfig {
    roots: Vec<PathBuf>, max_depth: usize, parallelism: usize,
    follow_symlinks: false,               // NEVER true
    cross_devices: false,                 // stay on same st_dev unless allowed
    excluded: Vec<Glob>,                  // protected_paths resolved
    max_entries_per_dir: usize,           // e.g. 50_000
    max_walk_entries: usize,              // e.g. 2_000_000 per pass
    cpu_budget: CpuBudget,                // token bucket in CPU-seconds
}

fn walk(root, cfg) -> WalkResult:
    # iterative DFS, work-stealing queue, result channel cap 10_000 batches
    # per entry: symlink_metadata (lstat — never follow)
    #   dir  → push children (sorted? no — priority by prescan cursor)
    #   file → record FsMeta{size=st_size, alloc=st_blocks*512, ino, mtime_ns}
    # skip dirs: .git(internal objects handled separately), .Trash,
    #   quarantine dirs, .hmcm-protect dirs are STILL WALKED (markers protect contents)
    # hardlinks: HashMap<(dev,ino), first_path> — count alloc ONCE per tree;
    #   reclaimable accounting: shared file counts only if ALL links inside tree
    # newest_file_mtime for dir-age = max over files (dir mtimes ignored —
    #   a fresh parent dir mtime must not mask old contents)
    # FsIdentity recorded per candidate dir
    # coverage: {attempted_dirs, succeeded, permission_denied, io_error,
    #            excluded, foreign_fs} — reported, never normalized away
```

### 7.4 Pattern matching & classification

```
fn classify(entry, ctx) -> ArtifactClassification:
    # order matters — first match wins, most-specific first
    1. exact protected globs (L2) → Protected
    2. adapter rules (adapters/**/*.toml): name + required marker sibling +
       platform + class → category + AdapterClass
    3. builtin name patterns → category + certainty hint
    4. structural signals collected during descent boost confidence:
       has_git, has_cargo_toml, has_package_json, has_pyproject,
       has_go_mod, has_pom, has_godot, has_unity…
    5. agent-harness dirs (~/.claude, ~/.codex/…) → UNKNOWN (never artifacts)
    6. cargo/uv registry internals → UNKNOWN
    → ArtifactClassification{pattern_name, category, name_confidence,
                             structural_confidence, combined_confidence,
                             opaque_disposition}

fn certainty(class, ctx) -> Certainty:
    Definite requires HARD structural proof:
      - CACHEDIR.TAG present (cargo target)
      - ≥2 ecosystem markers agreeing (Cargo.toml+.rustc_info.json)
      - DerivedData under ~/Library/Developer/Xcode
      - node_modules under temp root with package.json
      - venv with pyvenv.cfg
      - pnpm store structure
    Likely = name+location+age heuristics only
    Unclear = everything else
```

### 7.5 Scoring → tier (two independent gates)

```
fn score(cand, ctx) -> Score:
    factors = {
      location_prior:   f(location)   # table below
      name_match:       pattern strength
      age_idle:         f(newest_mtime, now)
      size:             log-scaled reclaimable_bytes
      structural:       structural_confidence
    }
    score = Σ w_i·f_i × pressure_multiplier(level)   # clamp 0..3

fn decide(score, certainty, evidence, ctx) -> Verdict:
    # GATE 1 — reclaimability posterior (Beta-Binomial over history +
    #   category_stats regret rate as prior)
    posterior = beta_posterior(category_stats[category],
                               prior_strength=10)
    # GATE 2 — delete advantage (expected loss keep vs delete)
    advantage = expected_loss(delete) - expected_loss(keep)

    floors scale with calibration & uncertainty:
      min_posterior = clamp(0.60 + 0.35*(1-calibration), 0.60, 0.95)
      min_advantage = 1.2 + 2.8*(1-calibration)*uncertainty

    if vetoes.non_empty(): tier = force_down(vetoes)      # veto ALWAYS wins
    elif certainty == Definite && posterior >= min_posterior
         && advantage >= min_advantage && all_l1_l3_pass:
        tier = Safe;  requires_review = per policy (usually None)
    elif certainty == Likely && no hard vetoes:
        tier = Uncertain; requires_review = Dual if worktree-ish else None
    elif certainty == Unclear || evidence_incomplete:
        tier = Unknown
    protected_match → tier = Protected (before scoring)
```

Location priors (initial values — tune during shadow week):

| location | prior |
|----------|-------|
| `$TMPDIR`, `/private/tmp`, `/var/tmp`, `/dev/shm` | 0.95 |
| `~/Library/Caches/**/{Cache,Code Cache,GPUCache}` | 0.82 |
| `~/Library/Developer/Xcode/DerivedData` | 0.90 |
| `~/.cache`, `~/Library/Caches` (generic) | 0.60 |
| `~/Projects/**/{target,node_modules,.venv,dist}` | 0.40 |
| `~/Documents`, `~/Desktop`, `~/Pictures`, `~/Downloads` | 0.10 |
| `/System`, `/usr`, `/bin`, `/sbin`, `/Library` (system) | 0.00 |
| elsewhere | 0.30 |

### 7.6 Veto evaluation order (L1 scan-time)

```
fn evaluate_vetoes(cand, ctx) -> Vec<SkipReason>:
    reasons = []
    # cheap checks first
    if !exists(lstat)                        → PathGone
    if fingerprint.identity.is_none()        → IdentityUnavailable
    if symlink_escape(canonical, allowed)    → SymlinkEscape
    if mount(cand) != mount(root_scope) && !cross_devices → CrossDevice
    if protected_glob_match(resolved)        → ContainsProtectedMarker
    if ancestor_has(.hmcm-protect)           → ContainsProtectedMarker
    if lease_active(cand)                    → ActiveLease
    if git_dir_inside(cand) && !is_ecosystem_root → ContainsGit
    # expensive checks last, batched:
    if category_suspended(category)          → CategorySuspended
    if mode == Observe                       → ModeObserve (record would-be action)
    if open_file_sweep.incomplete            → OpenScanIncomplete
    if process_cwd_exe_mmap_inside(cand)     → ProcessUsing/ExecutableRunning
    if stowaway_walk.finds_protected(cand)   → SacredStowaway
       (budget exhausted ⇒ StowawayBudgetExhausted ⇒ fail closed)
    return reasons
```

### 7.7 Stowaway containment walk (L3)

```
fn stowaway_check(dir, budget) -> StowawayResult:
    # bounded DFS looking for protected content INSIDE a delete candidate
    needles = {.env, .env.*, *.pem, *.key, id_rsa*, id_ed25519*,
               *.db, *.sqlite*, *-wal, *-shm, secrets/, credentials*,
               .hmcm-protect, .git/(non-eco), memory/, transcripts/}
    walk descendants up to budget.entries (e.g. 20_000) & budget.depth (e.g. 12)
    if needle found → Protected content ⇒ SacredStowaway veto
    if budget exhausted → StowawayBudgetExhausted ⇒ FAIL CLOSED (treat as stowaway)
    symlinks never followed; errors ⇒ count as suspicious (fail closed)
```

### 7.8 Mutation-boundary revalidation (L4) — run per op, immediately before execute

```
fn revalidate(op, ctx) -> Result<(), SkipReason>:
    match op:
      DeleteTree{path, fingerprint,..} |
      QuarantineMove{path, fingerprint,..} |
      GitWorktreeRemove{worktree: path, fingerprint,..}:
        meta = lstat(path)?                       # PathGone if missing
        if meta.is_symlink → check allowlist else SymlinkEscape
        canon = canonicalize(path)                # failure ⇒ SacredStowaway-ish → Unknown
        if !canon.starts_with(any_admitted_root) → SourceRootDenied
        if canon != fingerprint.canonical_path    → FingerprintChanged
        id = identity(meta); if id != fingerprint.identity → IdentityMismatch
        if size/mtime changed beyond epsilon     → FingerprintChanged
        if ancestor_protect_marker(canon)        → ContainsProtectedMarker
        if git_internal_path(canon)              → ContainsGit
        if stowaway_check(canon, small_budget).found → SacredStowaway
        if lease_active(canon)                   → ActiveLease
        if open_files_under(canon, tight_budget).incomplete → OpenScanIncomplete
        if process_refs_inside(canon)            → ProcessUsing
        policy.recheck(op, mode, pressure)       → PolicyChanged if tightened
    QuarantineRestore/PurgeQuarantineEntry:
        check_in_quarantine(entry) — see §12.3
    PruneToolCache:
        binary exists & owned-by-user-or-root & not world-writable
        no active process with cwd inside target cache root
```

### 7.9 Worktree evidence collection

```
fn collect_worktree(repo, wt_path) -> WorktreeInfo:
    git -C repo worktree list --porcelain -z        → parse HEAD/branch/locked/prunable/bare
    git -C wt status --porcelain --untracked-files=all → dirty/untracked counts
    git -C wt ls-files --others --ignored --exclude-standard --directory
        → every ignored entry must match regenerable_patterns
          (.log .pyc .tsbuildinfo __pycache__ dist out coverage .cache
           .eslintcache .DS_Store Thumbs.db .pnpm-store <eco-dir-names>)
          else → IgnoredNonRegenerable veto
    git -C wt rev-list --count HEAD --not --remotes  → unpushed_commits
    git -C wt for-each-ref --contains HEAD           → head_reachable (detached only)
    merge detection:
      branch upstream exists?
        yes → git merge-base --is-ancestor HEAD upstream → Merged|Unmerged
        squash/rebase → git merge-tree --write-tree <merge-base> HEAD upstream
                       tree-equal ⇒ SquashMerged
      detached → head_reachable decides
    reflog: git reflog show --date=unix → branch creation age
    newest_file_mtime via bounded walk ignoring disposable dirs
    size via measure()
    processes/leases/ft-events evidence merged from ctx
```

### 7.10 Quarantine apply (per item)

```
fn quarantine_apply(item, journal) -> Result<EntryId>:
    plan_id = today + "-" + rand6
    qroot = choose_quarantine_root(src_volume)   # <mount>/.hmcm-quarantine or fallback
    qpath = qroot/<plan_id>/<NNN>-<sanitized-name>
    # 1. preflight: dest parent created 0700; name single-component; no symlink in path
    # 2. fs::rename(src, qpath) — same volume only
    #    cross-volume → copy+fsync+size-verify+rename-src-to-.tmp+delete (journaled)
    # 3. journal.append({op:move, original, quarantine, bytes, ts}) — AFTER move
    # 4. store.quarantine_insert(state=quarantined, expires=now+7d)
    # 5. for worktrees: remove <repo>/.git/worktrees/<name> admin dir
    #    (surgical — NEVER global git worktree prune while others quarantined)
```

### 7.11 Quarantine purge (per expired entry)

```
fn quarantine_purge(entry, ctx) -> Result<u64>:
    # 1. path validation (check_in_quarantine):
    canon = canonicalize(entry.quarantine_path)
    assert canon.starts_with(quarantine_root_for(entry.volume))
    assert filename matches <plan-id>/<NNN>-*
    assert journal state == quarantined (not restored/purged)
    # 2. revalidation — state may have changed:
    if user restored manually (original_path exists again) → mark restored, skip
    if new .hmcm-protect appeared at original → extend retention, skip
    if entry bytes changed vs manifest → investigate, skip+alert
    # 3. delete qpath (bounded DeleteTree semantics)
    # 4. journal.append(purge) + store transition + bytes_freed measured via
    #    statfs delta on that volume (NOT file size — clones/snapshots lie)
```

### 7.12 Regret calibration

```
fn on_delete_complete(op_result):
    watch = RegretWatch {
        key: (dev, ino_of_parent, parent_path),
        window: 30min,
        category,
    }
    store.watch_insert(watch)

fn regret_sweep(now):
    for watch in due():
        if path_recreated(parent) && process_using(parent):
            kind = recreated_in_use
            beta_posterior.update(category, failure)
            if clopper_pearson_upper(category, δ=0.05) > α(category):
                suspend category 1h; category_stats.suspensions++
                ledger(regret_event{kind:suspended})
        elif !recreated: kind = clean; beta.update(success)
        else: kind = unknown
        ledger(regret_event)
```

α per certainty: Definite 0.02, else 0.005. E-process per category: H0 rate≤α, threshold 20.

### 7.13 Review quorum

```
fn review_cycle(candidates, ctx):
    bundle = build_evidence_bundle(candidates)   # §10.2 schema
    evidence_hash = sha256(canonical_json(bundle))
    if cached_verdict_fresh(evidence_hash, ttl): reuse
    req = ReviewRequest{id, evidence_hash, candidate_ids, quorum:2,
                        expires_at: now+30min}
    store.review_request_create(req)
    spawn reviewer tasks (bounded, deadline 120s each):
        claude.review(bundle, forensic_prompt)
        codex.review(bundle, risk_prompt)
    collect verdicts until quorum decided or all returned/timeout:
        approve_count, reject_count, abstain_count
    status =
        approve==2 && reject==0 && abstain==0 → Approved
        any reject → Rejected
        any abstain or missing/timeout → Partial → treat as Rejected(defer)
    store.review_verdict_insert(each); update request status
    # ONE-WAY RATCHET: approval can only downgrade UNCERTAIN→(proceed to plan);
    # it can NEVER upgrade a vetoed/PROTECTED/UNKNOWN candidate.
```

### 7.14 Executor per-op flow

```
fn execute(op, ctx) -> CleanOpRecord:
    # serialized on exec worker; per-op:
    t0 = now
    pre = revalidate(op, ctx)               # §7.8 — L4+L5
    if pre.is_err(): record skipped(reason); return
    before_free = volume.free_bytes(op.target_volume)
    result = dispatch(op):                  # the ONLY place syscalls happen
        DeleteTree → bounded remove_dir_all with entry cap + per-entry
                     fingerprint spot-checks + progress cancel checks
        DeleteEmptyDirs → post-order rmdir sweep
        TruncateLog → rename+create or ftruncate (keep_bytes tail preserved)
        PruneToolCache → run fixed argv (no shell), timeout 10min,
                         scrubbed env, parse output for freed estimate
        GitWorktreeRemove → git -C repo worktree remove <wt>  (NO --force)
                         + admin-dir cleanup
        GitWorktreePrune → git worktree prune (dry-run list first, filter)
        QuarantineMove → §7.10
        PurgeQuarantineEntry → §7.11
        QuarantineRestore → §7.10 inverse + check_in_quarantine
    after_free = volume.free_bytes(...)     # settle 500ms
    bytes_freed = before_free - after_free  # may be ≤0 (snapshots/clones) — honest
    status = if result.ok && bytes_freed>0 → executed
             if result.ok && bytes_freed<=0 → no_effect
             else → failed
    record clean_op + decision + ledger
    verify.schedule(op_id, before_score=pressure, window=60s)
```

Rate limiting: per-op-kind hourly caps + per-cycle budgets (`max_bytes_per_cycle_gb`, `max_items_per_cycle`) + circuit breaker (3 consecutive failures of same kind ⇒ suspend 1h + evaluate fallback_safe).

---

## 8. macOS Platform Layer (`hmcm-macos`)

The ONLY crate containing `unsafe`. Everything else talks to traits in `hmcm-core`. Internal split: safe wrappers in `hmcm-macos`, raw FFI in `hmcm-macos/src/sys/` (could become `hmcm-macos-sys` if it grows).

### 8.1 Capability map

| Capability | Mechanism | Implementation notes |
|---|---|---|
| Mount list | `getmntinfo`/`statfs` loop | canonicalize firmlinks first |
| Volume bytes | `statfs(2)` | `f_bfree/f_bavail/f_blocks × f_bsize` |
| APFS container totals | `diskutil apfs list -plist` (parse) OR Foundation `NSURLVolumeAvailableCapacityForImportantUsage` | evaluate objc2 crate vs subprocess; cache per cycle |
| Purgeable estimate | `NSURLVolumeAvailableCapacityForImportantUsage` delta vs `f_bavail` + `tmutil listlocalsnapshots` parse | estimate ONLY — never added to free |
| Snapshot bytes | `tmutil listlocalsnapshots /` + `diskutil apfs listsnapshots` | pinned estimate; thinning = v2 |
| FS events | FSEvents C API (`FSEventStreamCreate`) | coalesced latency ~1-5s; paths→dirty-root marks; overflow ⇒ mark all roots dirty |
| Process table | `sysctl(KERN_PROC_ALL)` or `proc_listpids`+`proc_pidinfo(PROC_PIDTBSDINFO)` | pid,ppid,uid,pgid,sess,state,%cpu,rss,vsz,tty,start_sec,start_usec,comm,args |
| Process birth fence | `kern.bootsessionuuid` sysctl + `PROC_PIDTBSDINFO.pbi_start_tvsec/usec` | identity = (pid, start_usec, boot_uuid) — PID-reuse safe |
| Process cwd | `proc_pidinfo(PROC_PIDVNODEPATHINFO)` per pid → `pvi_cdir.vip_path` | fast; fallback `lsof -a -p PID -d cwd -Fn` |
| Open files under root | `lsof -nP +D <root>` (bounded: timeout, pid cap) OR sweep `proc_pidinfo(PROC_PIDREGIONPATHINFO2)` per pid | incomplete ⇒ `OpenScanIncomplete`; SIP/other-user ⇒ partial coverage flag |
| Mmap/vnode regions | `proc_pidinfo(PROC_PIDREGIONPATHINFO2)` walk per pid | vnode-backed only; fast vs regionpathinfo |
| Process exe | `proc_pidpath(pid)` | unreadable ⇒ skip candidate protection (fail-safe) |
| launchd jobs | `launchctl list` parse + `launchctl print gui/<uid>/<label>` | orphan-vs-service disambiguation |
| SIP | `csrutil status` | informational |
| TCC/FDA | heuristic: try `lsof` on other-user proc / `~/Library/Mail` read test | report `fda_missing` coverage flag |
| Notifications | `osascript -e 'display notification "…" with title "…"'` in console-user session via `SCDynamicStoreCopyConsoleUser` | works from user agent; sound optional |
| Trash (optional v2) | `NSFileManager trashItemAtURL` via objc2 OR osascript Finder | quarantine preferred |
| Time | `std::time` + mach_continuous_time for mono | behind `Clock` trait |

### 8.2 FFI inventory (what must be bound)

```
libc/statfs:          statfs, statfs64, getmntinfo
libc/proc:            proc_listpids, proc_pidinfo, proc_pidpath,
                      proc_pid_rusage, proc_name
libc/sysctl:          sysctlbyname (kern.bootsessionuuid,
                      kern.memorystatus_vm_pressure_level optional),
                      sysctl(KERN_PROC*)
libc/mach:            host_statistics64 (HOST_VM_INFO64 — pin REV0 layout,
                      struct width changed across libc versions),
                      mach_absolute_time, mach_timebase_info
libSystem/FSEvents:   FSEventStreamCreate/SetDispatchQueue/Start/Stop,
                      FSEventStreamEventGetPaths
CoreServices:         SCDynamicStoreCopyConsoleUser (notify session)
Foundation (optional):NSURLVolume* capacity APIs (objc2-foundation)
```

Binding strategy: prefer `libc` crate where symbols exist; hand-roll `extern "C"` for proc_*/mach traps with `#[repr(C)]` structs copied from SDK headers; isolate ALL in `sys/`; add a compile-time `cfg(target_os = "macos")` so the crate documents non-macOS as `ErrUnsupported`.

### 8.3 launchd plist (generated by `hmcm service install`)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.hmcm.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/USER/.local/bin/hmcmd</string>
    <string>--config</string><string>/Users/USER/.config/hmcm/guardian.yaml</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>60</integer>
  <key>ProcessType</key><string>Standard</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>   <!-- benchmark Nice 10 vs 19; starvation incidents at extreme nice observed in prior art -->
  <key>StandardOutPath</key><string>/Users/USER/Library/Application Support/hmcm/launchd.out.log</string>
  <key>StandardErrorPath</key><string>/Users/USER/Library/Application Support/hmcm/launchd.err.log</string>
  <key>EnvironmentVariables</key>
  <dict><key>HMCM_DATA_ROOT</key><string>/Users/USER/Library/Application Support/hmcm</string></dict>
</dict>
</plist>
```

Install: write plist → `plutil -lint` → `launchctl bootstrap gui/$(id -u) <plist>`; uninstall: `launchctl bootout gui/$(id -u)/ai.hmcm.daemon` + remove plist. `service status` parses `launchctl print gui/<uid>/ai.hmcm.daemon`.

### 8.4 Firmlink & case handling

- Canonicalization MUST resolve firmlinks: `/tmp`→`/private/tmp`, `/var`→`/private/var`, `/etc`→`/private/etc`. Use `realpath(3)`/`std::fs::canonicalize` which resolves them; verify on device root too.
- APFS default is case-insensitive: compare paths case-insensitively for matching/protection, but preserve original case for display and operations. Normalize unicode (NFD/NFC) before compare — APFS stores NFD-ish.

---

## 9. Agent Integration (`hmcm-agent`)

### 9.1 The lease protocol — answering "how does it know a worktree is unused?"

**Never from message content.** From five independent signal classes:

| Signal | Source | Protects when |
|--------|--------|---------------|
| Agent lease | `hmcm lease acquire` via hooks/CLI | unexpired |
| Process evidence | cwd/exe/mmap inside path | any live process |
| FS activity | FSEvents in tree | < `fs_idle_days` |
| Editor/IDE | editor process + workspace records | open |
| Git state | locks, MERGE_HEAD, index lock | present |

An agent that supports hooks registers a lease at session start, heartbeats on tool activity (debounced), releases at session end. Crash ⇒ TTL expiry ⇒ SUSPECTED_IDLE grace — never instant delete.

### 9.2 Adapter TOML schema (`adapters/**/*.toml`)

```toml
# adapters/agents/claude-code.toml
id = "claude-code"
kind = "agent"                     # agent | ecosystem | editor
platforms = ["macos"]

[[paths]]                          # data dirs this agent owns
path = "{home}/.claude"
class = "mixed"                    # regenerable | user-data | protected | model | download | mixed
note = "transcripts+memory are protected subtrees"

[[paths]]
path = "{home}/.claude/projects"
class = "user-data"                # transcripts — PROTECTED, report only

[[paths]]
path = "{home}/.claude/{debug,file-history,shell-snapshots,paste-cache,statsig,telemetry}"
class = "regenerable"
min_idle_days = 7
retention_hint = "cleanupPeriodDays"

[[worktree_roots]]                 # where this agent creates worktrees
path = "{home}/.claude/worktrees/*"
path = "{repo}/.claude/worktrees/*"
path = "{repo}/.worktrees/*"

[[hooks]]                          # how to integrate lifecycle
agent = "claude-code"
settings_file = "{home}/.claude/settings.json"
format = "claude-hooks-v1"         # per-agent settings schema

[[processes]]                      # names that indicate this agent is running
names = ["claude", "claude-code"]
protect = true                     # agent CLIs are force-review/protected
```

```toml
# adapters/ecosystems/rust.toml
id = "rust"
kind = "ecosystem"

[[artifact]]
name = "target"
markers = ["Cargo.toml", "Cargo.lock", "CACHEDIR.TAG", ".rustc_info.json"]
required_markers = 1               # at least one must exist as sibling/parent
class = "regenerable"
certainty = "definite_if"          # definite when CACHEDIR.TAG or >=2 markers
subdirs_prefer_tool = true         # incremental/ deletable independently
active_process_names = ["cargo", "rustc", "cargo-watch", "clippy-driver", "rust-analyzer"]
notes = "shared CARGO_TARGET_DIR handled via .cargo/config.toml parse"

[[artifact]]
name = ".cargo/registry/{cache,src}"
markers = [".package-cache", "config.json"]
class = "regenerable"
action = "tool_prune"
tool = "cargo"
```

```toml
# adapters/ecosystems/docker.toml
id = "docker"
kind = "ecosystem"

[[artifact]]
name = "Docker.raw"
under = ["{home}/Library/Containers/com.docker.docker"]
class = "report_only"              # VM disk image — never delete; reclaim via docker prune only

[[tool_prune]]
tool = "docker"
commands = [
  { args = ["docker","builder","prune","-f"], when = "build_cache" },
  { args = ["docker","image","prune","-f"],     when = "dangling_images" },
]
never = ["system prune -a", "--volumes"]       # volumes always protected
```

Adapter semantics:
- `class`: `regenerable` (SAFE-eligible), `user-data`/`protected`/`model`/`download` (never auto-clean), `mixed` (per-subpath rules), `report_only`.
- `markers`: file names that must exist in the dir or its parent/grandparent (bounded upward search ≤3) for the artifact to count — kills false positives.
- `required_markers`: how many must match.
- `min_idle_days`, `active_process_names`, `editor_names` feed veto checks.
- Built-in adapters embedded via `include_str!`; user adapters in `<config>/adapters/*.toml` override by `id`.
- Path templates: `{home}`, `{env:VAR|fallback}`, `{repo}`, `{xdg_config}` etc.; `*` glob = enumerate children.

### 9.3 Lease manager (`hmcm-agent/src/lease.rs` + store table)

```
CLI:  hmcm lease acquire --path <p> --owner <agent> --session <id> [--ttl 15m]
      hmcm lease release --path <p> --owner <agent> --session <id>
      hmcm lease heartbeat --session <id>
      hmcm lease list [--path <p>] [--json]
IPC:  lease_acquire | lease_release | lease_heartbeat | lease_list

Daemon side:
  acquire → canonicalize path → upsert lease {expires=now+ttl}
            if path inside quarantine-in-progress → deny (cleanup lock)
  heartbeat → extend expires_at (bounded: max 24h total)
  release → delete row + ledger lease_event
  sweeper (each cycle): expired leases → delete + ledger expire
            → path state may transition SUSPECTED_IDLE→(grace)→STALE_CANDIDATE

Cleanup lock: during a CleanOp transaction on path P, daemon sets
  meta key "lock:<canon(P)>" = {op_id, expires}; lease_acquire for P or
  descendants returns Denied while lock live. Released on op end/crash
  (TTL 10min).
```

### 9.4 Hook installer (`hmcm-agent/src/hooks.rs`)

Per-agent settings merge — the proven pattern: tiny hook command + atomic settings edit + idempotent dedup + backup.

**Claude Code** (`~/.claude/settings.json`):

```json
{
  "hooks": {
    "SessionStart": [{"matcher": "*", "hooks": [{"type": "command",
      "command": "$HOME/.local/bin/hmcm hook claude session_start"}]}],
    "SessionEnd":   [{"matcher": "*", "hooks": [{"type": "command",
      "command": "$HOME/.local/bin/hmcm hook claude session_end"}]}],
    "PreToolUse":   [{"matcher": "*", "hooks": [{"type": "command",
      "command": "$HOME/.local/bin/hmcm hook claude activity"}]}]
  }
}
```

Merge algorithm: read JSON → ensure `hooks.<Event>` array → dedup by substring `hmcm hook` → append missing → write to temp + rename (atomic) → `.bak` first → `--dry-run` shows diff → `--doctor` verifies.

**Event mapping (all agents):**

| Agent event | hmcm action |
|---|---|
| session_start | `lease_scan` (find worktrees under cwd, acquire leases) + debounced `scan_hint` |
| activity (pre/post tool, debounced ≥60s) | `lease_heartbeat` for session's worktree(s) |
| session_end | `lease_release_candidate` (release only if no other evidence) |
| compact (Claude `SessionStart` matcher `compact`) | inject reminder to re-read policy (stdout text) |
| subagent_start/stop | track child sessions |

Hook handler contract: read JSON stdin → extract `session_id`, `cwd`, `source` → call `hmcm hook <agent> <event>` → print optional reminder to stdout → **always exit 0, never block** (hooks must not break the agent; all work is best-effort + daemon-side verification).

**Codex/Cursor/Windsurf/Gemini/OpenCode**: each has own config format (`~/.codex/config.toml` hooks/notify, Cursor `hooks.json`, Windsurf `hooks`, Gemini `settings.json`, OpenCode plugin). Implement per-agent adapter in `hmcm-agent/src/hooks/`; where an agent lacks hooks, rely on process+FS evidence (fail-safe by design).

### 9.5 Transcript metadata (privacy-preserving)

- Claude transcripts: `~/.claude/projects/<slug>/*.jsonl` — read ONLY first line's `cwd` field to attribute orphaned project dirs (slug is cwd-derived; if target dir deleted ⇒ orphan candidate). Never parse message content.
- Codex sessions: `$CODEX_HOME/sessions/YYYY/MM/DD/*.jsonl` — mtime + size only.
- Per-agent retention settings surfaced in `hmcm advise` (e.g. Claude `cleanupPeriodDays`, session retention) — "stop the pile-up at the source" recommendations.

---

## 10. Dual-Agent Review (`hmcm-review`)

### 10.1 When review is required

| Candidate profile | Review level |
|---|---|
| SAFE tier, Definite certainty, all gates pass | None (deterministic) |
| UNCERTAIN tier (Likely, no hard veto) | Single reviewer OR quarantine-only path |
| Worktrees, large dep dirs, ambiguous agent artifacts, anything `requires_review=Dual` | **Dual** (Claude + Codex) |
| PROTECTED / UNKNOWN / vetoed | Never (review cannot resurrect) |

### 10.2 Evidence bundle schema (sent to reviewers)

```json
{
  "bundle_version": 1,
  "evidence_hash": "sha256:...",
  "generated_at": "...",
  "candidate": {
    "path": "...", "canonical": "...", "category": "git_worktree",
    "size_bytes": 8400000000, "reclaimable_bytes": 8400000000,
    "newest_file_mtime": "...", "file_count": 12345,
    "fingerprint": {...}
  },
  "git": { "repo": "...", "branch": "...", "dirty": false,
           "untracked": 0, "unpushed_commits": 0,
           "head_reachable": true, "merged": "squash_merged",
           "locked": false, "ignored_nonregenerable": [] },
  "activity": {
    "lease": null, "processes_inside": [], "open_files_complete": true,
    "fs_events_7d": 0, "editor_open": false,
    "agent_sessions": []
  },
  "classification": { "certainty": "likely", "confidence": 0.71,
                      "factors": [...], "vetoes": [] },
  "policy_excerpt": { "rule_id": "git_worktree", "tier": "review" },
  "similar_history": [ {"category": "git_worktree", "outcome": "clean", "count": 14} ],
  "constraints": "You are advisory only. Deterministic vetoes already applied."
}
```

Bounded: paths truncated at 4KB total, file lists capped, no file contents ever.

### 10.3 Reviewer invocation

```rust
pub trait Reviewer {
    fn name(&self) -> &'static str;                 // "claude" | "codex"
    fn review(&self, bundle: &BundleJson, prompt: &ReviewerPrompt,
              deadline: Duration) -> Result<ReviewVerdict, HmcmError>;
}
```

- `ClaudeReviewer`: invoke installed `claude` CLI headless (exact flags verified at impl: e.g. `claude -p --output-format json "<prompt+bundle>"`) OR Anthropic API if key configured. Parse strict JSON verdict; retry once on parse failure.
- `CodexReviewer`: `codex exec` non-interactive equivalent.
- Both: scrubbed env (no secrets passed), timeout 120s, output capped, verdict schema-validated, `model_label` recorded as self-reported (low assurance — documented).
- Fallback if CLI missing/unauthed: reviewer returns `Unavailable` ⇒ quorum fails ⇒ defer (never auto-approve).

### 10.4 Verdict schema & quorum

```json
{"decision":"approve|reject|abstain","confidence":0.0-1.0,
 "reasons":["..."],"missing_evidence":["..."]}
```

Quorum (per request, `quorum_needed=2`):
- `approve==2 && reject==0 && abstain==0 && !timeout` → **Approved** → candidate may proceed to plan (still subject to L4/L5 revalidation).
- any `reject` → **Rejected** → preserve, audit.
- any `abstain`, timeout, unavailable, parse-fail → **Partial** → treated as defer (preserve); retried next cycle with fresh evidence (evidence_hash changes invalidate cache anyway).
- Late verdicts after expiry discarded.
- Review approval TTL 30min; stale approval invalid at execute.

**One-way ratchet (critical):** a review verdict can only move a candidate from `UNCERTAIN→proceed` or `proceed→preserve`. It can NEVER: override a veto, upgrade PROTECTED/UNKNOWN, bypass L4 revalidation, or execute anything itself. Reviewers are advisory evidence producers, not authorities.

### 10.5 Budget & caching

- `max_review_cycles_per_day` (default 50), `max_review_tokens_per_day` cap, per-request deadline.
- Verdict cache keyed by `evidence_hash` + `policy_version` + prompt-version; TTL = approval_ttl.
- Review prompts live in `guardian.yaml` (`reviewers.prompts.forensic`, `.risk`) — versioned, length-capped, validated.

---

## 11. Policy Engine (`hmcm-policy`)

### 11.1 Loading & validation

```
fn load(path) -> Policy:
    read guardian.yaml → serde_yaml → PolicyConfig
    merge order: compiled DEFAULTS < repo policies/guardian.yaml < ~/.config/hmcm/guardian.yaml
    validate:
      - schema strict (deny_unknown_fields in strict mode; warn otherwise)
      - every tier ∈ {safe,uncertain,protected,report_only}
      - protected globs compile + non-empty after floor merge
      - NO config key may reference/disable floor patterns (rejected at validate)
      - reviewer prompts present & ≤32KB each
      - retention/thresholds within sane bounds
    on invalid: keep last-good; if none → observe-only + alert
    policy_version = "sha256:" + sha256(canonical_yaml)
    recorded in EVERY decision record
```

### 11.2 Immutable floor (SI-12) — compiled constants, NOT config

```rust
// hmcm-policy/src/floor.rs — cannot be weakened by any config file
pub const FLOOR_PROTECTED_GLOBS: &[&str] = &[
    "**/.git/**", "**/.git",                  // git internals (worktree .git FILE ok)
    "**/.env", "**/.env.*",
    "**/*.pem", "**/*.key", "**/id_rsa*", "**/id_ed25519*",
    "**/.ssh/**", "**/.gnupg/**", "**/.aws/**",
    "**/Library/Keychains/**",
    "**/*.db", "**/*.sqlite", "**/*.sqlite3", "**/*-wal", "**/*-shm",
    "**/memory/**", "**/transcripts/**",     // agent memory
    "**/.beads/**",
    "**/.hmcm-quarantine/**",                // quarantine itself
    "**/.hmcm-protect",                      // marker protects parent dir
];
pub const FLOOR_PROTECTED_ROOTS: &[&str] = &[
    "/System", "/usr", "/bin", "/sbin", "/etc", "/var/db/dslocal",
    "/Library/Keychains", "/private/var/db",
];
pub const FLOOR_SOURCE_TREES: &[&str] = &[
    // dirs that look like source checkouts get ContainsGit protection
    // handled structurally, not by path
];
```

Floor application: AFTER canonicalization (resolved path), BEFORE scoring. A candidate matching floor ⇒ `Protected`, period. Config `protected_paths` can only ADD.

### 11.3 Rule engine

```
fn evaluate(cand: &Candidate, ctx: &Ctx) -> Verdict:
    # 1. floor (resolved path) → Protected
    # 2. adapter class protected/report_only → map tier
    # 3. cleanup_rules match (ordered; first match wins):
    #    match{names,markers,under,kind,adapter_class} all-of
    #    → base tier + conditions evaluated against evidence
    # 4. worktree special path → WorktreeState machine verdict
    # 5. scoring gates (§7.5) → Safe | Uncertain | Unknown
    # 6. vetoes applied LAST as force-down (any SkipReason ⇒ not Safe)
    # 7. requires_review assigned: Dual for worktrees/ambiguous/Tier-2;
    #    Single optional; None for clear SAFE
    # basis/alternatives/confidence/factors always populated (SI-5)
    # phrase_test(rendered) must pass
```

### 11.4 Mode state machine

```
state: observe|canary|enforce|fallback_safe  (persisted in meta + state.json)
transitions:
  observe→canary:   cfg.min_shadow_days elapsed && forecast.calibrated
                    && shadow_fp_rate <= threshold && manual OR auto flag
  canary→enforce:   cfg.min_canary_cycles verified && regret_rate < α
                    && zero safety incidents && (manual OR auto flag)
  *→fallback_safe:  guardrail_drift | calibration_breach |
                    consecutive_exec_failures>=3 | internal_fault |
                    ledger_unhealthy | policy_invalid_with_no_good
  fallback_safe→prev: N clean windows (default 3) && (manual promote OR
                    auto_recover_to configured) — NEVER auto to enforce
mode recorded in every decision + clean_op + heartbeat
```

---

## 12. Executor (`hmcm-exec`)

The only crate allowed to mutate the filesystem. Everything else produces `CleanOp`s.

### 12.1 Design rules

1. Single `exec-worker` thread processes ops serially (SI-10) — no parallel deletes.
2. Every op: `revalidate()` (§7.8) immediately before dispatch — evidence is always stale by execution time.
3. Revalidation happens on the resolved/canonical path; symlink components resolved at each step.
4. Journal entry written BEFORE mutation where possible (intent), AFTER (result); quarantine journal is per-move.
5. `bytes_freed` measured by `statfs` delta on the affected volume, settle 500ms, honest about negatives.
6. Per-op progress + cancellation token; daemon shutdown waits ≤`shutdown_timeout_secs` then SIGKILL-safe (ops are crash-resumable via journal + quarantine state).

### 12.2 Op dispatch table

| CleanOp | Mechanism | Never |
|---|---|---|
| DeleteTree | bounded `remove_dir_all` (own impl: iterative, entry cap, lstat per entry, skip symlinks' targets) | follow symlinks, cross-device, exceed `max_entries` |
| DeleteEmptyDirs | post-order `read_dir`+`rmdir` to `max_depth` | remove non-empty (rmdir fails naturally) |
| TruncateLog | `rename(path, path.rotated)` + create new, or `ftruncate` if policy says copy-truncate; keep `keep_bytes` tail via copy if needed | delete in-use log (revalidate handles) |
| PruneToolCache | fixed argv table (§5.3), `Command` no-shell, env scrubbed, timeout, output→parsed | user-supplied args, `system prune -a`, `--volumes` |
| GitWorktreeRemove | `git -C repo worktree remove <path>` (plain, never `--force`) | `--force`, rm -rf on worktree |
| GitWorktreePrune | `git worktree list --porcelain` → filter → `git worktree prune -v -n` dry then real | blind prune while foreign quarantined entries exist for same repo |
| QuarantineMove | §7.10 rename | cross-volume without copy-verify |
| PurgeQuarantineEntry | §7.11 revalidated delete | delete outside quarantine root |
| QuarantineRestore | rename back + collision check (dest exists ⇒ rename w/ suffix + notify) | overwrite existing |

### 12.3 Quarantine root safety (`check_in_quarantine`)

```
fn check_in_quarantine(entry) -> bool:
    canon = canonicalize(entry.quarantine_path)
    root  = quarantine_root_for(volume_of(canon))
    # must be strictly INSIDE root, matching <plan-id>/<NNN>-* layout
    ok = canon.starts_with(root)
         && rel_path has exactly ≥2 components
         && first component == valid plan-id format
         && state == Quarantined && !expires_extended
         && journal agrees (last op for entry == move)
    # ALSO: no symlinks allowed inside quarantine tree — if any component
    # of canon is a symlink → reject (defeats escape)
```

### 12.4 DeleteTree bounded implementation

```
fn delete_tree_bounded(root, fingerprint, max_entries, budget) -> Result<Stats>:
    stack = [root]; seen = 0; freed = 0; errors = []
    while let Some(p) = stack.pop():
        if cancelled: break
        meta = lstat(p)?
        if meta.is_symlink:               # symlink itself is removed, not target
            remove_file(p); continue
        if meta.is_dir:
            for child in read_dir(p)? (cap max_entries_per_dir):
                # spot re-check: if child changed identity vs scan → record,
                # still proceed (it's inside approved tree) but count anomaly
                stack.push(child)
        else:
            # hardlink accounting: (dev,ino) seen before → don't double-free
            remove_file(p)
        seen += 1; if seen > max_entries → abort + alert + partial cleanup
        every 4096 entries: check cancel + refresh cancellation deadline
    # after loop: root itself rmdir; parent chain empty-dir sweep if configured
```

Volume budget check before op: `min(avail_to_user_after_estimate)` stays ≥ `volume_min_free_bytes` reserve (default 20GB) — an op that would breach reserve is deferred, never partial-deleted mid-way silently (deferral is pre-op decision).

### 12.5 Failure taxonomy

| Failure | Response |
|---|---|
| PathGone at revalidate | skip, record `path_gone` (already cleaned — fine) |
| IdentityMismatch/FingerprintChanged | skip + audit + ledger (someone touched it — correct behavior) |
| Partial delete (I/O error mid-tree) | keep remainder, record partial, retry next cycle with fresh evidence |
| Tool cache prune fails | record stderr tail, circuit-breaker count |
| Quarantine move fails | entry stays Original; alert if space-critical |
| Journal write fails | **abort op before mutation** (journal-first ordering) |
| Store write fails | op still completes but flagged `unrecorded` → reconcile sweep compares fs vs db |

---

## 13. Daemon (`hmcm` binary: `hmcmd` daemon + `hmcm` CLI)

### 13.1 Process model

```
hmcmd daemon (single process, launchd-managed)
├── main thread: tokio runtime
│   ├── scheduler task: trigger engine (§7.2) → cycle planner
│   ├── pressure tick task: every pressure.sample_interval_secs (default 15s)
│   ├── fs-event task: FSEvents → dirty-root marks (no scan on event alone)
│   ├── worker pool (bounded 4):
│   │   ├── scan-worker: incremental directory scan (one root at a time)
│   │   ├── classify-worker: evidence→verdict batching
│   │   ├── review-dispatcher: reviewer calls (deadline-bounded)
│   │   └── regret-sweep: every 60s
│   ├── exec-worker: SINGLE thread — all mutations serialized (SI-10)
│   ├── store-worker: SINGLE thread — all persistence serialized
│   ├── lease-sweeper: every 30s
│   ├── quarantine-maintainer: expiry/purge scheduling (min interval 10min)
│   ├── ipc-server: Unix socket hmcm.sock (0600)
│   └── self-monitor: RSS/CPU sampling → degrade mode
└── shutdown: drain exec queue (≤timeout) → flush ledger → close socket
```

Backpressure: every worker channel bounded (e.g. 10k); `try_send` on full → drop low-priority work + metric `backpressure_events` + ledger note. Scan results carry a `cycle_id`; stale cycle results discarded.

### 13.2 IPC protocol (Unix socket, NDJSON — one JSON object per line)

```json
→ {"v":1,"id":"req-7","cmd":"status","args":{}}
← {"v":1,"id":"req-7","ok":true,"data":{...}}
← {"v":1,"id":"req-7","ok":false,"error":{"code":"HMCMM-5003","message":"..."}}
```

No notifications in v1 except `--watch` mode = client re-polls every 2s. If we add push later: `{"v":1,"event":"candidate","data":{...}}` lines interleaved.

Commands (complete list):

| cmd | args | returns |
|---|---|---|
| `status` | — | mode, pressure per volume, forecast summary, last cycle, uptime, ledger health, pending reviews, quarantine expiring |
| `scan_now` | `{roots?:[], full?:bool, depth?}` | `{cycle_id, candidates:[], summary}` — observe mode never mutates |
| `plan` | `{cycle_id?|candidate_ids?}` | Plan object (saved, fingerprinted) |
| `approve` | `{plan_id}` | `{executed:[], skipped:[{id,reason}]}` — executes approved plan items |
| `reject` | `{plan_id, reason?}` | ack |
| `cancel` | `{plan_id|op_id}` | ack |
| `verify` | `{op_id?}` | verification records |
| `quarantine_list` | `{state?,expiring?}` | entries |
| `quarantine_restore` | `{entry_id}` | result |
| `quarantine_purge_now` | `{entry_id}` | result (revalidated) |
| `lease_acquire` | `{path,owner,session_id,ttl_secs?}` | `{ok,expires_at}` |
| `lease_release` | `{path,owner,session_id}` | ack |
| `lease_heartbeat` | `{session_id}` | ack |
| `lease_list` | `{path?}` | leases |
| `review_request` | `{candidate_ids[]}` | request id + status (manual trigger) |
| `review_status` | `{request_id}` | verdicts |
| `policy_get` | — | effective policy + version + floor note |
| `policy_set_mode` | `{mode, reason}` | transition result |
| `doctor` | — | capability checks (§13.4) |
| `regret_report` | `{days?}` | per-category outcomes, suspensions |
| `ledger_tail` | `{n?, kinds?}` | recent records (sanitized) |
| `replay` | `{from,to,fixture?}` | deterministic replay report |
| `shutdown` | `{drain_secs?}` | ack + exit |

Auth: socket file `0600` owned by user; peer credential check via `getpeereid`/`LOCAL_PEERCRED` equivalent (`getpeereid` exists on macOS) — only same-UID accepted. No network listener ever.

### 13.3 CLI surface (`hmcm` subcommands → IPC or direct)

```
hmcm daemon install|uninstall|status|logs        # launchd management
hmcm scan [--full] [--root P]... [--json] [--no-daemon]
hmcm status [--json] [--watch]
hmcm plan [--approve-safe]                        # build + optionally auto-approve SAFE-only
hmcm approve <plan-id> [--only ID...] [--dry-run]
hmcm reject <plan-id>
hmcm verify [op-id]
hmcm quarantine list|restore <id>|purge <id>|stats
hmcm lease acquire|release|heartbeat|list
hmcm review request|status
hmcm advise [--category X]                        # recommendations, no mutation
hmcm doctor [--fix]
hmcm service status|install|uninstall
hmcm config show|validate|path
hmcm policy get|mode <observe|canary|enforce>
hmcm ledger tail|stats|replay
hmcm hook <agent> <event>                         # hook entrypoint (stdin JSON)
hmcm completion <shell>
```

Global flags: `--config <path>`, `--data-root <path>`, `--json`, `--quiet`, `--no-color`. Errors: exit codes 0 ok / 1 generic / 2 usage / 3 daemon-unreachable / 4 policy-invalid / 5 permission.

### 13.4 Doctor checks (`hmcm doctor`)

- macOS version ≥13, arch arm64/x86_64
- launchd job loaded? plist valid? (`plutil -lint`)
- data root perms 0700, disk writable, SQLite opens, ledger writable+fsync ok
- socket exists 0600, peer-cred works
- capabilities probe: statfs ok, proc_pidinfo sample ok, FSEvents stream starts,
  lsof present, git present, reviewer CLIs present+authed (claude/codex)
- TCC/FDA estimate: can we read another user's proc dir? can we statfs all mounts?
- config validate + policy hash + floor intact
- quarantine root writable per volume; disk reserve check
- report: `{ok, warnings[], failures[], capabilities{...}, recommendations[]}`

### 13.5 Notifications

`Notifier` impl = osascript display notification in console-user session (via `SCDynamicStoreCopyConsoleUser`); fallback `terminal-notifier` if installed; ledger always records intent+delivery. Rate-limited: max 1 notification per category per hour unless severity=critical (volume<5% free).

---

## 14. Verification, Regret & Self-Monitoring

### 14.1 Post-op verification (`hmcm-verify`)

```
After each executed op:
  t+0s:   record before_free (volume), pressure snapshot
  t+30s:  statfs delta → bytes_freed_measured
  t+60s:  if op was DeleteTree → assert path absent & parent stable
          if QuarantineMove → assert entry in quarantine index
          if PruneToolCache → re-run tool's status cmd if exists
          if TruncateLog → assert size ≤ keep_bytes + slack
  verdict:
    confirmed  — path gone AND free delta ≥ expected*0.5 (or no_effect for
                 snapshot-pinned cases where delta≈0 but path gone)
    no_effect  — op ok, path gone, but free delta ≤0 (APFS snapshots/clones —
                 honest: report "space not yet reclaimed, pending snapshot)
    refuted    — path still exists / op claims success but target present
    unknown    — couldn't measure (volume unmounted, perm)
  ledger(verification{...})
  if refuted → circuit-breaker count++ → possible fallback_safe
```

### 14.2 Regret watch (§7.12 continued)

Watch window 30min per deleted dir key `(dev,ino,parent_canon)`:
- recreate detected (same parent, similar name OR inode-adjacent activity) + process using ⇒ `recreated_in_use`.
- nothing recreated ⇒ `clean`.
- recreated but idle ⇒ `unknown` (no penalty, no credit).
- Beta posterior per category; Clopper-Pearson upper bound vs α ⇒ suspend 1h.
- E-process (H0: rate ≤ α, α=0.02 definite/0.005 else) threshold 20 ⇒ sustained-bad ⇒ suspend + alert.
- Suspended categories auto-unsuspend after window if no new events; manual unsuspend via `hmcm config`.

### 14.3 Self-monitoring (`hmcm-monitor`)

Sampled each cycle: RSS, CPU%, open FDs, ledger bytes, queue depths.
- RSS > `max_rss_mb` (default 1024) sustained 3 cycles ⇒ degrade: raise scan intervals, reduce parallelism, drop caches.
- RSS > 2× ⇒ critical degrade: pause non-essential workers, alert.
- Ledger write latency p99 > 500ms ⇒ store-worker alarm.
- `ledger_health`: ok | degraded | failed — surfaced in heartbeat + doctor.
- Loop-lag detector: if scheduler tick drifts >10% ⇒ record `self_monitor` event.

### 14.4 Reconciliation sweep (hourly)

- DB `clean_ops` status=executed but fs shows target still present ⇒ mark `refuted`, count toward breaker.
- Quarantine dir vs `quarantine_entries` table drift ⇒ rebuild index from journal.
- Lease table vs live processes (dead session ids) ⇒ expire early.
- Candidate table stale cycle_id ⇒ purge old rows (>7d).

---

## 15. Config Reference (`guardian.yaml` — complete)

```yaml
# ~/.config/hmcm/guardian.yaml  (merge: defaults < repo < user)
version: 1
mode: observe                    # observe|canary|enforce|fallback_safe

roots:                           # scan roots (default shown)
  - "~/Library/Caches"
  - "~/Library/Developer/Xcode/DerivedData"
  - "~/Library/Containers"
  - "~/Library/Logs"
  - "~/Downloads"
  - "~/Projects"
  - "{tmpdir}"                    # $TMPDIR, /private/tmp, /var/tmp
  - "~/.cache"
  - "~/.npm", "~/.pnpm-store", "~/.yarn", "~/.cargo", "~/.rustup", "~/.gradle", "~/.m2"
  - "~/Library/pnpm", "~/Library/Caches/pnpm", "~/Library/Caches/Yarn"
  - "~/Library/Android", "~/.android", "~/.gradle/caches"
  - "~/.ollama", "~/.cache/huggingface", "~/.cache/whisper", "~/.cache/modelscope"
  - "~/.codex", "~/.gemini", "~/.cursor", "~/.windsurf", "~/.cline", "~/.continue"
  - "~/.claude"                  # only regenerable subpaths classified; rest UNKNOWN/protected
  - "~/.docker"                  # Desktop VM dir report_only
  - "~/Library/Application Support/Claude", "~/Library/Application Support/Cursor"
exclude_roots:                   # never descend (in addition to floor)
  - "~/Library/Mail"
  - "~/Library/Messages"
  - "~/Library/Safari"
  - "~/Library/Application Support/com.apple.TCC"
  - "{quarantine_root}"          # auto-added anyway

pressure:
  sample_interval_secs: 15
  hysteresis_secs: 120
  levels:
    green_min_free_pct: 20
    yellow_min_free_pct: 15
    orange_min_free_pct: 10
    red_min_free_pct: 5
    critical_min_free_pct: 3
    min_free_bytes: 20GB          # absolute floor per level
  forecast:
    horizon_hours: 24
    min_samples: 5
    coverage_target: 0.90
    conformal_alpha: 0.10         # ACI-adapted
    burst_window_secs: 1800
    eprocess_threshold: 20
    min_confidence: 0.50
    burst_min_confidence: 0.85

scan:
  max_parallel_walkers: 3
  max_depth: 64
  cpu_budget_pct: 25              # of one core
  io_nice: 19
  max_entries_per_dir: 50000
  max_walk_entries_per_pass: 2000000
  incremental: true               # cursor + FSEvents dirty marks
  rescan_interval_hours: 24       # full pass cadence even if incremental
  stowaway_budget_entries: 20000
  stowaway_max_depth: 12

classify:
  min_idle_days_default: 14
  location_priors: { ... }        # §7.5 table, overridable
  suspensions:                    # per-category auto-suspend rules
    regret_window: 30m
    cp_upper_alpha: 0.05

worktrees:
  idle_threshold_days: 14
  fs_idle_days: 7
  session_idle_days: 30
  grace_after_lease_expiry_days: 7
  require_clean: true
  require_no_unpushed: true
  merged_policy: allow_squash      # merged|squash_merged|allow_squash
  check_locks: true
  check_ignored_regenerable: true
  default_action: quarantine       # quarantine|delete_tree|report_only
  dual_review: true

leases:
  default_ttl_secs: 900
  max_ttl_secs: 86400
  sweep_interval_secs: 30

quarantine:
  retention_days: 7
  min_purge_interval_secs: 600
  max_bytes_per_cycle_gb: 50
  restore_collision: suffix        # suffix|fail|replace_never
  journal_fsync: true

exec:
  max_bytes_per_cycle_gb: 100
  max_items_per_cycle: 500
  per_kind_hourly_cap:
    delete_tree: 20
    quarantine_move: 200
    prune_tool_cache: 10
    truncate_log: 50
    git_worktree_remove: 20
    purge_quarantine_entry: 500
  circuit_breaker_failures: 3
  circuit_breaker_suspend_secs: 3600
  volume_reserve_bytes: 20GB
  shutdown_timeout_secs: 30

review:
  enabled: true
  quorum: 2
  reviewers: [claude, codex]
  approval_ttl_secs: 1800
  request_ttl_secs: 1800
  max_cycles_per_day: 50
  max_tokens_per_day: 2000000
  max_concurrency: 2
  prompts:
    forensic: "..."                # ≤32KB each
    risk: "..."

regret:
  watch_window_secs: 1800
  alpha_definite: 0.02
  alpha_other: 0.005
  eprocess_threshold: 20

modes:
  min_shadow_days: 7
  min_canary_cycles: 3
  auto_promote: false              # require manual mode transitions by default
  fallback_safe: true              # auto-enter on guardrail breach
  auto_recover_to: observe         # never auto to enforce

notify:
  enabled: true
  min_interval_per_category_secs: 3600
  critical_free_pct: 5

self_monitor:
  max_rss_mb: 1024
  critical_rss_mb: 2048
  ledger_max_bytes: 536870912       # 512MB → rotate+compress older
  degrade_after_cycles: 3

adapters_dir: "<data_root>/adapters"   # + built-ins compiled in
policy_file: "~/.config/hmcm/guardian.yaml"
data_root: "~/Library/Application Support/hmcm"
socket_path: "<data_root>/hmcm.sock"
log_level: "info"                   # trace|debug|info|warn|error
```

Unknown keys: warn (strict mode: reject). All paths canonicalized at load; `~`, env vars, `{tmpdir}`, `{home}` expanded.

---

## 16. Edge Cases & Failure Modes (extended catalog)

Beyond §12.5:

1. **TCC denial** — `lsof`/proc_pidinfo returns EPERM for other-user/SIP procs ⇒ `coverage.denied>0` ⇒ `OpenScanIncomplete` ⇒ affected candidates can never be SAFE, only UNCERTAIN/UNKNOWN. Report `fda_missing` in doctor.
2. **APFS clone/snapshot** — delete reports success, `f_bfree` unchanged ⇒ `no_effect` verdict; do NOT retry-loop; note "pending snapshot thinning" (v2 feature).
3. **Sparse files** — `st_size`≠allocated; always use `st_blocks*512` for `allocated_bytes`; reclaimable = allocated minus shared-hardlink portion.
4. **Hardlinks across trees** — file linked into protected location ⇒ `reclaimable_bytes` excludes it (shared inode counted once globally via `(dev,ino)` map spanning all roots).
5. **Firmlink aliases** — `/tmp` vs `/private/tmp` same file ⇒ canonicalize before ALL comparisons, dedup candidates by `(dev,ino)` of root.
6. **Case-insensitive collisions** — `Target/` vs `target/` ⇒ compare lowercased for matching, preserve case for ops.
7. **Unicode normalization** — NFD/NFC path variants ⇒ normalize before compare.
8. **Unicode/emoji/special chars in names** — quarantine rename sanitizes to `[planid]/[seq]-[basename-safe]`; basename >200 bytes ⇒ hash-suffix.
9. **Path length limits** — quarantine path = root + plan + seq + name; if >1024 ⇒ truncate name component with hash.
10. **`.git` file (worktree gitdir pointer)** — `git worktree remove` handles; never treat `.git` FILE same as `.git` DIR (dir = real repo internals ⇒ ContainsGit veto).
11. **Bare repos / submodules** — `core.bare=true` ⇒ never a delete candidate; submodule `.git` file ⇒ git-aware ops only.
12. **Repo with `core.worktree` / `GIT_DIR` env** — env overrides ⇒ respect via `git rev-parse --git-dir` resolution, not path guessing.
13. **Locked worktrees** (`git worktree lock`) ⇒ `locked` flag ⇒ Protected until unlocked + reason recorded.
14. **Worktree inside another worktree's tree** — nested ⇒ parent stowaway check catches `.git` file? `.git` file is allowed for worktrees — stowaway needles only flag `.git/` DIR and protected files.
15. **Agent session mid-write** — heartbeat recent (<60s) ⇒ lease alive; FSEvents burst ⇒ extend idle timer.
16. **Agent crash** — lease TTL expiry ⇒ SUSPECTED_IDLE; grace period before STALE_CANDIDATE; never instant.
17. **Two agents same worktree** — leases keyed `(path,owner,session)` — multiple allowed; all must expire.
18. **User manually editing inside candidate during scan** — mtime/identity change ⇒ FingerprintChanged at revalidate ⇒ skip.
19. **Daemon crash mid-delete** — journal has intent; on restart: reconcile fs vs journal ⇒ mark partial/unknown; never auto-resume delete without fresh scan+verdict.
20. **Daemon crash mid-quarantine-move** — journal distinguishes: rename done? dest exists? src exists? ⇒ resolve to one of {moved, partial-copy, not-started} deterministically.
21. **Quarantine dest same name collision** — seq prefix guarantees uniqueness per plan; cross-plan collision impossible (plan-id dir).
22. **Restore when original path re-occupied** — collision policy `suffix` ⇒ restore to `name.hmcm-restored-<ts>` + notify; never overwrite.
23. **Volume unmounted between scan and exec** — revalidate statfs fails ⇒ skip + `volume_gone`.
24. **External drive disconnect** — candidates on that volume auto-skipped; leases unaffected.
25. **Read-only filesystem** — `statfs` flag ⇒ all ops skip; report-only mode for that volume.
26. **Low disk during quarantine move** — cross-volume copy needs dest space; check `dest_free > bytes*1.1` else defer; same-volume rename needs ~0.
27. **Time skew / clock changes** — all TTLs use monotonic `Clock::mono()` for intervals, wall clock only for display; expiry compares monotonic where possible.
28. **NTP backward jump** — monotonic unaffected; wall-clock timestamps may go backward ⇒ ledger uses both, ordering by mono.
29. **PID reuse** — process identity `(pid, start_usec, boot_uuid)`; boot_uuid changes on reboot ⇒ all process evidence resets (conservative: treat unknown as alive? NO — treat as no-evidence, rely on other signals; document).
30. **Zombie/defunct processes** — exclude state Z from "using" evidence.
31. **Kernel_task / system procs with cwd=/** — exclude pid 0, kernel_task; cwd "/" never matches user roots anyway.
32. **lsof hangs on network mounts** — timeout 10s per invocation; partial ⇒ incomplete.
33. **FSEvents overflow (must_scan_subdirs)** — mark ALL roots dirty, schedule full rescan.
34. **FSEvents latency vs scan race** — events only mark dirty; scan re-lstats everything anyway.
35. **Scan while user builds** — `cargo`/`rustc`/`node`/`python` active ⇒ process veto on their target dirs; mtime churn ⇒ Likely not Definite.
36. **node_modules symlinked (pnpm)** — pnpm store uses hardlinks/symlinks into `~/Library/pnpm` ⇒ deleting project node_modules doesn't free store space; store prune is separate op; walker must not follow symlinks (would double-count).
37. **pnpm store prune while project uses it** — store files are content-addressed hardlinks; `pnpm store prune` removes unreferenced — safe by tool semantics; still gate on no active pnpm processes.
38. **Docker.raw sparse** — report_only always; `docker system df` for estimate only.
39. **Xcode DerivedData while Xcode indexing** — `Xcode`/`swift-frontend`/`indexbuild` procs ⇒ veto.
40. **Simulators runtimes** — huge; classify `~/Library/Developer/CoreSimulator` as user-data (report only) unless adapter says otherwise — NEVER auto-delete (devices contain app data).
41. **`~/Library/Caches` subdirs belonging to running apps** — process+mmap evidence ⇒ veto; age alone insufficient for Likely→Safe? Age+Definite markers needed.
42. **Mail/Messages/photos libraries** — floor + exclude_roots; never scanned.
43. **`.Trash`** — report size only; emptying Trash = user action (v2 optional with explicit policy).
44. **iOS backups** `~/Library/Application Support/MobileSync` — user-data, report only.
45. **Multiple macOS users** — daemon runs per-user (gui domain); other users' homes not in roots; Shared dir read-only classification.
46. **FileVault locked / pre-boot** — daemon only runs in gui session; launchd gui domain handles.
47. **Sleep/wake** — FSEvents may gap; on wake: mark all roots dirty + rescan; monotonic clock handles intervals.
48. **Low Power Mode** — defer non-urgent scans; pressure triggers still honored.
49. **Memory pressure on host** — self-monitor degrade; scanner yields via cpu_budget.
50. **Config file corrupted** — keep last-good; alert; observe-only fallback.
51. **Policy update mid-cycle** — policy_version stamped per decision; ops in-flight carry their version; revalidate checks `policy.recheck` ⇒ PolicyChanged skip.
52. **Two hmcm instances** — socket lockfile + `flock` on data_root/daemon.lock; second instance exits with error.
53. **CLI while daemon down** — `--no-daemon` mode runs scan-only inline (no mutation ever); mutating commands require daemon.
54. **Hook storm** (agent fires 100 events/s) — debounce 60s per session; daemon-side rate limit on lease ops.
55. **Reviewer CLI prompts injection** — bundle is data, prompt is fixed template; bundle JSON sanitized (no raw newlines in strings? JSON-encoded anyway); reviewer output schema-validated; reviewers can't affect deterministic path.
56. **Reviewer both-unavailable** — quorum impossible ⇒ all dual-review candidates defer; SAFE deterministic path unaffected.
57. **Evidence hash collision / stale cache** — sha256 over canonical JSON; include policy_version + prompt_version in cache key.
58. **Plan expiry during review** — plan TTL 24h; approve checks `expires_at` + fingerprint unchanged (items haven't been rescanned-modified).
59. **Approve plan after mode downgrade** — approve re-checks current mode; enforce-required ops skipped in observe.
60. **Emergency trigger during review pending** — emergency path uses SAFE-tier cached candidates only, bypasses pending reviews (they're for UNCERTAIN anyway).

---

## 17. Threat Model

| Threat | Mitigation |
|---|---|
| Delete user's only copy of work | multi-signal inactivity (lease+process+FS+git), quarantine default for UNCERTAIN, NEVER auto-delete UNCERTAIN |
| Symlink escape deletes outside root | canonicalize + `starts_with(root)` + lstat-not-follow + floor on resolved path |
| Race: file swapped between scan & delete | fingerprint (dev,ino,size,mtime) revalidation at exec; identity mismatch ⇒ skip |
| Protected content hidden inside candidate | stowaway walk (fail-closed on budget), floor globs on descendants |
| Agent deletes its own evidence/traces | agent harness dirs = UNKNOWN/protected; leases are advisory-only for protection, never required for safety |
| LLM reviewer hallucinates approval | advisory only; quorum=2 diverse models; deterministic vetoes can't be overridden; verdict schema-validated |
| Prompt injection via filenames/paths in bundle | bundle fields JSON-encoded; prompt template fixed; reviewer output parsed strictly; injection can at worst cause reject (safe direction) |
| Malicious adapter TOML (user-installed) | adapters can't weaken floor; can only ADD protection or propose ops subject to same vetoes; signature optional v2 |
| Config tampering to disable safety | floor is compiled-in; last-good policy fallback; observe-only on invalid; mode transitions audited in ledger |
| Journal corruption | fsync per record; crash-tail truncate; reconcile sweep; quarantine index rebuildable |
| SQLite corruption | WAL + `PRAGMA integrity_check` on open; rebuild candidates table from ledger if needed |
| Disk full during quarantine copy | pre-check dest free; defer; never partial-copy-then-delete-src (copy-verify-then-delete ordering) |
| Privilege escalation | daemon runs as user, no sudo ever; launchd gui domain; socket 0600 + peer-cred |
| DoS via huge dir (10M files) | entry caps, cpu budget, depth limits, per-dir caps, time-slice yields |
| Reparse point / firmlink tricks | canonicalize resolves; dev/ino identity prevents alias confusion |
| Time-of-check races inside DeleteTree | bounded walker re-lstats each entry at delete time; symlink entries unlinked not followed |
| `.hmcm-protect` marker abuse by malware | marker only PROTECTS (can't cause deletion); worst case = space not reclaimed |
| Accidental `rm -rf /` class bug | CleanOp sealed enum has no such op; DeleteTree requires fingerprint+root-allowlist; floor roots deny |

---

## 18. Performance Budget

| Resource | Budget | Enforcement |
|---|---|---|
| Idle CPU | <0.5% avg | pressure tick 15s is trivial; FSEvents callback cheap |
| Scan CPU | ≤25% of 1 core | cpu_budget token bucket; nice 19; LowPriorityIO |
| Scan wall (incremental) | <60s typical | dirty-root marks; cursor resume |
| Scan wall (full) | <30min for ~2M entries | parallel walkers ≤3, early termination on budget |
| RSS | <1GB typical, degrade >1GB, critical >2GB | self-monitor |
| Ledger growth | ~50MB/day typical | rotate 64MB×8 + compress >30d |
| SQLite size | <500MB | candidates table pruned per cycle; decisions partitioned monthly (v2) |
| Review tokens | ≤2M/day cap | counter in meta; hard stop |
| IPC latency | p99 <50ms | socket local, small payloads |
| Exec op latency | small ops <5s; DeleteTree proportional w/ cancel checks | progress events |

Hot-path rules: no allocations in FSEvents callback (queue paths, process later); walker uses `SmallVec`/arena where hot; serde only at boundaries; avoid `canonicalize` in inner loop (cache per-dir).

---

## 19. Testing Strategy

### 19.1 Test pyramid

```
unit (hmcm-core):        property tests for fingerprint, scoring gates,
                         conformal math, burst detection, quarantine path math
integration (store):     tempdir SQLite+ledger; crash-injection mid-write;
                         journal replay; rotation; corruption recovery
platform (hmcm-macos):   #[ignore] live tests on real macOS: statfs, proc_*,
                         FSEvents smoke, lsof parse fixtures
walker:                  synthetic trees (10k-1M files), symlink farms,
                         hardlink webs, permission-denied dirs, deep nesting
classifier:              golden corpus of dir shapes → expected tier/vetoes
worktrees:               real git repos in tempdir — clean/dirty/unpushed/
                         locked/squash-merged/detached/.git-file cases
exec:                    FAKE FS LAYER — exec ops run against an in-memory
                         or overlay fs implementing same trait; NEVER real rm
quarantine:              full lifecycle incl. crash between move/journal/purge
daemon:                  IPC end-to-end; mode transitions; fallback triggers
hooks:                   per-agent settings merge idempotency; stdin fixtures
review:                  mock reviewers (approve/reject/timeout/garbage);
                         quorum matrix; ratchet property tests
policy:                  floor-merge attempts (config tries to unprotect →
                         must fail); invalid yaml → last-good
forecast:                replayed volume_sample fixtures → expected triggers;
                         synthetic fill/drain/burst scenarios
replay:                  record real cycle → replay deterministically
```

### 19.2 Property tests (proptest/quickcheck)

- `delete_tree` never touches path outside root (model-based vs naive impl).
- quarantine roundtrip: move→restore yields identical tree (hash compare).
- fingerprint: any metadata change ⇒ `still_matches` false.
- scoring: vetoes non-empty ⇒ tier != Safe (exhaustive over SkipReason).
- conformal: coverage ≥ 1-α asymptotically on synthetic streams.
- lease: expired ⇒ not active; heartbeat extends monotonically.
- mode machine: no path from observe→enforce without canary; fallback never auto→enforce.

### 19.3 Shadow/canary validation (pre-enforce, on real machine)

- Week 1-2 `observe`: run full pipeline, log would-be actions, ZERO mutations except quarantine-restore-test on synthetic dirs.
- Week 3 `canary`: enable exec ONLY for `tool_prune` ops on synthetic+real caches with tight caps; verify regret=0.
- Week 4+: `enforce` for SAFE tier; UNCERTAIN still quarantine-only.
- Regression harness: `hmcm replay` on recorded cycles after any classifier/policy change — diff verdicts, require no Safe→Protected regressions unexplained.

### 19.4 Benchmarks

- Walker throughput entries/sec on synthetic 1M-file tree.
- Scan RSS profile over 24h soak.
- Forecast accuracy vs naive baselines on recorded `volume_sample` data.

---

## 20. Build & Release

### 20.1 Crate layout (final)

```
Cargo.toml (workspace)
crates/
  hmcm-core/          types, traits, pure logic — zero unsafe, zero I/O
  hmcm-store/         SQLite+JSONL ledger+plans+state
  hmcm-scan/          walker, classifiers, worktree analysis, stowaway
  hmcm-forecast/      pressure, forecaster, triggers, scorecard
  hmcm-quarantine/    quarantine ops, journal, retention
  hmcm-review/        reviewer trait + claude/codex impls + quorum
  hmcm-policy/        config load/validate/merge, floor, mode machine
  hmcm-exec/          CleanOp dispatch, revalidation, rate limits, breaker
  hmcm-agent/         adapters, leases, hooks, transcript-meta
  hmcm-monitor/       self-monitor, regret watch, reconcile, verify
  hmcm-macos/         ALL platform FFI (unsafe contained)
  hmcm/               binary: daemon loop, IPC server, CLI, hooks entry
  hmcm-testkit/       fakes, fixtures, synthetic fs, mock reviewers (dev-dep)
adapters/             built-in TOML adapters (embedded via include_str!)
policies/             guardian.yaml default
schemas/              JSON schemas for ledger records, IPC, bundles
install.sh            curl installer (macOS arm64/x86_64)
```

### 20.2 Dependencies (minimal, pinned, ≥7d old)

```
serde, serde_json, serde_yaml, thiserror, anyhow (bin only),
clap (derive), tokio (rt-multi-thread, fs, process, net-unix, sync, time),
rusqlite (bundled), sha2, globset, regex-lite or regex,
proptest/quickcheck (dev), tempfile (dev), similar (diff, dev)
libc, mach2 or hand-rolled, core-foundation (optional),
objc2-foundation (optional for NSURLVolume*)
NO: async-std, reqwest (no network in v1), tonic, diesel, tokio-postgres
```

### 20.3 Release

- `cargo build --release` single binary `hmcm` (+ `hmcmd` hardlink/alias or subcommand `daemon`).
- install.sh: detect arch → download → verify sha256 → install to `~/.local/bin` → `hmcm doctor` → optional `service install`.
- Versioning semver; `policy_version` + `schema_version` in ledger for forward-compat.

---

## 21. Implementation Roadmap (task-level)

### Phase 0 — Foundations (wk 1-2)
- [ ] workspace + all crates skeletons + CI (fmt/clippy/test on macOS runner)
- [ ] `hmcm-core` types (§5) + error codes + Clock trait + FakeClock
- [ ] `hmcm-store`: SQLite schema (§6.2), JSONL ledger w/ rotation+fsync+salvage, Store API
- [ ] `hmcm-testkit`: FakeFs, FakeClock, MockVolumeSource, MockProcessSource, MockReviewer
- **Accept**: store roundtrip tests green; crash-injection test passes

### Phase 1 — Observe pipeline (wk 3-5)
- [ ] `hmcm-macos`: statfs/getmntinfo, proc table snapshot, proc_pidinfo cwd/exe, FSEvents stream, lsof parser, launchctl parse, tmutil parse — each behind trait + live smoke test
- [ ] `hmcm-forecast`: volume sampler + forecaster + triggers + scorecard (pure, fixture-tested)
- [ ] `hmcm-scan`: walker + size measure + hardlink map + coverage accounting
- [ ] `hmcm-scan`: builtin patterns + adapters TOML loader + classifier + certainty
- [ ] `hmcm-policy`: guardian.yaml load/validate/floor/mode machine
- [ ] `hmcm` daemon loop: scheduler + IPC `status`/`scan_now` + heartbeat + ledger
- **Accept**: `hmcm scan` on real machine produces candidates+verdicts; zero mutations; ledger complete

### Phase 2 — Evidence depth (wk 6-8)
- [ ] process evidence integration (cwd/exe/mmap → ProcessRef)
- [ ] open-file sweep (`lsof +D` bounded + regionpathinfo) + incomplete flag
- [ ] FSEvents→dirty-root wiring + rescan cadence
- [ ] `hmcm-agent`: adapter TOML for claude-code/codex/cursor + process name tables
- [ ] lease manager + IPC commands + sweeper
- [ ] worktree collector (§7.9) + state machine (§2.5) + IgnoredNonRegenerable check
- [ ] stowaway walk + veto stack L1-L3 complete
- **Accept**: worktree fixture suite green; veto matrix exhaustive test

### Phase 3 — Quarantine & exec SAFE path (wk 9-11)
- [ ] `hmcm-quarantine`: move/restore/purge + journal + index + retention sweeper
- [ ] `hmcm-exec`: DeleteTree/DeleteEmptyDirs/TruncateLog/PruneToolCache dispatch + §7.8 revalidation + rate limits + breaker
- [ ] `hmcm-monitor`: post-op verify + regret watch + self-monitor + reconcile
- [ ] IPC: plan/approve/reject/cancel/verify/quarantine_* commands
- [ ] CLI wiring for all commands
- [ ] launchd plist gen + service install/uninstall/status
- **Accept**: synthetic-tree end-to-end: scan→verdict→plan→approve→exec→verify→ledger; crash tests pass

### Phase 4 — Review + worktrees (wk 12-14)
- [ ] `hmcm-review`: bundle builder + ClaudeReviewer + CodexReviewer + quorum + cache
- [ ] worktree CleanOps (GitWorktreeRemove/Prune) + dual-review gate
- [ ] hooks installers for claude-code (+codex if format known) + `hmcm hook` handler
- [ ] notifications (osascript)
- [ ] `hmcm advise` + `hmcm doctor` full check suite
- **Accept**: dual-review quorum matrix tests; hook idempotency tests; doctor report sane on test machine

### Phase 5 — Hardening (wk 15-17)
- [ ] property tests + model-based delete tests
- [ ] shadow-mode soak on real machine (7d observe) → tune priors/thresholds
- [ ] canary: tool_prune-only enforce with tight caps
- [ ] replay harness + regression diff tooling
- [ ] perf: walker throughput, RSS soak, ledger growth
- [ ] docs: README, adapter-authoring guide, policy reference
- **Accept**: 7d zero safety incidents in canary; regret rate < α; RSS stable

### Phase 6 — Enforce rollout (wk 18+)
- [ ] mode transitions documented + manual promote flow
- [ ] SAFE-tier enforce; UNCERTAIN quarantine-only
- [ ] v2 candidates: snapshot thinning report, Trash integration, more adapters, menubar app

---

## 22. Open Questions (resolve during impl)

1. `NSURLVolumeAvailableCapacityForImportantUsage` via objc2 vs `diskutil` subprocess — benchmark both; pick faster/safer.
2. Exact headless flags for `claude`/`codex` CLIs (verify at impl; may need API keys instead).
3. `PROC_PIDREGIONPATHINFO2` struct layout stability across macOS versions — pin SDK headers, add runtime version gate.
4. Whether `lsof +D` or region-sweep is faster for open-file detection at our tree sizes — benchmark both.
5. Node/pnpm monorepo: store hardlink accounting across worktrees — decide reclaimable attribution rule.
6. Should `.claude/projects` transcript dirs be report-only forever, or retention-policy-driven? (lean: report-only v1).
7. Multi-user Macs: confirm gui-domain launchd per-user is acceptable (yes for v1).
8. APFS snapshot thinning: report-only v1; evaluate `tmutil thinlocalsnapshots` safety v2.
9. Codex/Cursor hook formats — verify current config schemas at impl time; degrade gracefully to process-evidence-only.
10. Whether to embed adapters via include_str! or load from install dir — start include_str! + user override dir.

---

## 23. Quick Reference — Invariants Checklist (SI-1..SI-12)

| # | Invariant | Enforcement point |
|---|---|---|
| SI-1 | No mutation outside approved CleanOp | sealed enum; exec-only crate |
| SI-2 | Evidence→action binding | fingerprint+evidence_hash in op; revalidate §7.8 |
| SI-3 | Protected floor unbypassable | compiled floor §11.2 applied post-canonicalize |
| SI-4 | UNCERTAIN never auto-deleted | mode machine + tier gates; quarantine default |
| SI-5 | Verdicts always justified | basis/alternatives/factors mandatory; phrase_test |
| SI-6 | Unknown ≠ Safe | certainty gate; incomplete coverage ⇒ downgrade |
| SI-7 | Purge revalidates quarantine membership | check_in_quarantine §12.3 |
| SI-8 | Review is advisory-only | ratchet §10.4; reviewers can't execute |
| SI-9 | Serialized mutations | single exec-worker |
| SI-10 | Journal-before-mutate | §12.1 rule 4; abort on journal failure |
| SI-11 | Honest accounting | statfs deltas; no_effect verdict; purgeable excluded |
| SI-12 | Floor survives config errors | compiled constants; last-good policy; observe fallback |

---

*End of plan. Part I = product/architecture rationale; Part II = implementation specification. Both intended to be sufficient to start Phase 0 without further design decisions.*






