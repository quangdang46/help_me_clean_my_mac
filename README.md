# hmcm — Help Me Clean My Mac

An autonomous, safety-first storage lifecycle manager for macOS. It continuously discovers, evaluates, and reclaims unnecessary storage across the entire Mac environment while preserving valuable user data, active work, and recoverability — without requiring routine human intervention.

**Why this exists.** Whenever the disk filled up, the manual ritual was: open `claude`, run the self-made `clean-storage` skill, wait for agents to scan the whole machine, answer a round of questions about what to delete, and only then did anything get removed. That ritual is exactly what HMCM replaces: a background daemon watches storage continuously, applies the same evidence-first judgement by itself, and removes only what is provably regenerable — so the disk-full day no longer costs an afternoon of prompting and babysitting agents.

<div align="center">
  <img src="docs/assets/hmcm_illustration.webp" alt="hmcm keeping regenerable data separate from protected work" width="800">
</div>

<div align="center">

![Platform](https://img.shields.io/badge/platform-macOS-black)
![Language](https://img.shields.io/badge/language-Rust-orange)
![Status](https://img.shields.io/badge/status-in%20development-yellow)

</div>

**Whole-Mac storage, not a coding-agent cleaner.** Coding agents are one source HMCM manages — alongside app caches, package-manager caches, toolchains, containers, logs, and temp files. Rust workspace, launchd daemon, deterministic safety tiers.

> **Status today: read-only.** The daemon runs in `observe` mode by default — it inventories and classifies, and mutates nothing. Cleanup execution exists behind explicit opt-in modes (`canary`, then `enforce`) that are not the default and have empty scope unless you configure them. See [What exists today](#what-exists-today).

## Product goal

> Help Me Clean My Mac is an autonomous, safety-first storage lifecycle manager for macOS. It continuously discovers, evaluates, and reclaims unnecessary storage across the entire Mac environment while preserving valuable user data, active work, and recoverability — without requiring routine human intervention.

The core problem is not just low disk space. It is space consumed by data accumulated across many places, where you cannot be sure what is safe to remove. A file that looks like junk may be a database with uncheckpointed transactions, a worktree with uncommitted changes, or agent memory needed to resume work. HMCM's job is to make that distinction with evidence, not file names or age alone.

HMCM is deliberately **not** defined as a cache cleaner, a Claude Code cleaner, or a developer-only tool. Those are sources it manages, not the product.

## What exists today

| Area | State |
|---|---|
| **Read-only inventory daemon (`observe` mode)** | Implemented. Scans configured roots, classifies candidates, records verdicts and coverage, and performs zero mutations. This is the current default and the Phase 1 exit gate. |
| **Classifier** | Implemented. Five tiers — `SAFE`, `UNCERTAIN`, `PROTECTED`, `UNKNOWN`, `REPORT_ONLY` — from deterministic evidence (see [Safety invariants](#safety-invariants)). |
| **Generic sized inventory** | Implemented. Any sized consumer found under a scan root is inventoried; entries that match no known artifact class classify as `REPORT_ONLY` rather than being guessed at. |
| **Pressure monitoring and forecast** | Implemented (simplified v1). APFS free-space sampling with hysteresis and a rolling trend forecast. Forecasts affect *when* to scan, never whether an item is safe to remove. |
| **Ledger / audit store** | Implemented. Append-only JSONL journal is authoritative; the SQLite database is a rebuildable index. |
| **Quarantine (7-day, same-volume)** | Designed and partially implemented (txn, restore, purge crates exist). Not yet live in the default path — `observe` mode never quarantines. Quarantined bytes are not counted as reclaimed. |
| **Cleanup execution** | Implemented behind mode gates, **not enabled by default**. `canary` is an explicit opt-in with an empty root allowlist by default (mutates nothing until you add real-cache roots). `enforce` (automatic `SAFE` cleanup) is a later phase. |
| **Agent integrations** | Designed; hooks/leases for Devin, Claude Code, and Codex are planned as activity evidence, not permission to delete. |
| **Worktrees** | Inventory and report only in the current scope. Generic move/delete is forbidden (it can break Git's links); a Git-aware path is deferred. |

Do not read the roadmap below as shipped behavior. Cleanup does not execute by default.

## Scan scope

Roots come from your policy file (`policies/guardian.example.yaml` is the annotated reference). In generic terms, the default scan roots cover:

- **System and app caches and logs** — user cache directories, application containers, logs.
- **Developer artifacts** — Xcode DerivedData, a projects root, Android SDK/Gradle caches.
- **Package-manager and toolchain caches** — npm, Yarn, pnpm, Bun, Cargo registry/git checkouts, Rust toolchains (policy-scoped, via rustup only).
- **Local model caches** — Ollama models, Hugging Face and Whisper caches.
- **Coding-agent state directories** — inventoried; agent memory and transcripts are protected (see the floor below).
- **Temp directories** — `$TMPDIR`, `/private/tmp`, `/var/tmp`.
- **Containers tooling state** — Docker's home directory, as a report-only class.

**Report-only areas** (measured and reported, never candidates for mutation): Downloads (a compiled floor root — see below), Docker state, simulator runtimes, device backups (`~/Library/MobileSync/Backup`), and generic sized consumers that match no recognized class. Documents, Desktop, and Pictures are likewise floor-protected user directories. `hmcm doctor` also inventories local APFS snapshots / backup destinations (`tmutil`, read-only), and with `scan.observe_external_volumes: true` it also reports direct non-network mounts under `/Volumes` with their per-volume used bytes; external volumes are **observed only** — never added to scan roots or mutation scope, and an unreadable volume is reported as unknown-sized rather than zero.

**Never touched — the compiled floor.** A set of Rust constants, matched on the canonical path before any scoring, that no YAML config, adapter, or AI review can weaken. It protects, among other things: Git internals (`.git`), secrets and keys (`.env*`, `*.pem`, `*.key`, SSH/GPG/AWS credential stores, Keychains), databases (`*.db`, `*.sqlite*`, WAL/SHM sidecars), agent memory and transcripts, the quarantine directory itself, and system roots (`/System`, `/usr`, `/bin`, `/sbin`, `/etc`, `/private/var/db`). User files in Documents, Desktop, Downloads, Pictures, Movies, Music, Mail, Messages, and Safari are floor report-only roots.

## Safety invariants

Short version; the full model is in [COMPREHENSIVEPLANFORHMCMM.md](COMPREHENSIVEPLANFORHMCMM.md).

- **Evidence-first.** Names, age, size, and AI opinion never make an item `SAFE`. `SAFE` means a known regenerable class, a deterministic allowlist match, and every hard check passing — revalidated immediately before any action.
- **Fail-closed.** Incomplete evidence lowers the tier. Unknown, unparseable, or partially scanned items stay in place and are reported. An invalid policy file falls back to observe-only.
- **The floor is not overridable.** Compiled-in protections cannot be weakened by `guardian.yaml`, adapters, or reviewers. Config can only add protections.
- **AI is advisory only.** Reviewer approval can move `UNCERTAIN` toward a plan; it can never promote `PROTECTED`, `UNKNOWN`, or vetoed items, and never overrides the floor.
- **Quarantine ≠ reclaimed.** Quarantine is a same-volume move with a 7-day retention and a restore path — space is only counted as reclaimed after purge, verified against actual free space.

### Classifier tiers

| Tier | Meaning | Action |
|---|---|---|
| `SAFE` | Known regenerable class, deterministic allowlist match, every hard condition passes | Eligible for the approved cleanup operation (only in `canary`/`enforce` modes, never in `observe`) |
| `UNCERTAIN` | Identified candidate with incomplete evidence | Quarantine only if a same-volume move is proven safe; otherwise preserve and report |
| `PROTECTED` | User data, floor-protected path, secret, database, agent memory/transcripts, or explicit veto | Never move or delete |
| `UNKNOWN` | Cannot classify, or evidence is insufficient | Leave in place and report |
| `REPORT_ONLY` | Known/sized item HMCM may measure but not manage automatically | Measure and report only |

## Status and roadmap

Work proceeds in gated phases (spec §31). A phase does not unlock the next until its exit criteria pass on a real machine.

| Phase | What | Exit criteria | State |
|---|---|---|---|
| **1 — Read-only inventory daemon** | Sampler/forecast, fd-relative walker, classifier + floor, IPC, `doctor`; **`observe` mode, zero mutations** | `hmcm scan` produces candidates + verdicts + coverage with zero mutations; 7-day soak, ledger complete, RSS < 1 GB | **In progress (Gate 1)** |
| **2 — Deterministic SAFE cleanup, narrow** | Exec (delete-tree / empty-dirs / truncate-log) with revalidation, journaled transactions, verify, rate limits. V1 SAFE scope = temp dirs + tool-native prune caches only | Canary on real caches (explicit opt-in, e.g. npm/pip caches); ≥50 verified ops; restore roundtrip; zero unexplained partial outcomes | Next, after Gate 1 |
| **3 — Quarantine & recovery** | Quarantine transaction, restore, retention sweeper, purge chain; UNCERTAIN-quarantinable classes live | Lifecycle e2e incl. crash matrix; hash-equal restore roundtrip | Designed/partial |
| **4 — Advanced intelligence** | Worktree collector/state machine, agent hooks + leases, tool-prune table, advisory review quorum | Worktree fixture suite green; hooks live-verified on Devin/Claude Code/Codex | Planned |
| **5 — Autonomous operation** | Mode transitions, SAFE enforce, UNCERTAIN quarantine-only, `fallback_safe` | 30-day incident-free enforce soak | Planned |

Mode progression is conservative and mostly manual: `observe → canary` requires a clean shadow period (minimum 7 days); `canary → enforce` requires verified canary cycles with no incidents. The system never auto-promotes past the canary→enforce gate, and on any guardrail breach it falls back to observe-only recovery — never automatically to enforce.

## Build and run

Requires Rust (see `rust-toolchain.toml`; the workspace targets Rust 1.89+) and macOS 13+.

```bash
cargo build --release -p hmcm
```

**Config.** Copy the annotated example to your policy file:

```bash
mkdir -p ~/.config/hmcm
cp policies/guardian.example.yaml ~/.config/hmcm/guardian.yaml
```

The daemon reads only `~/.config/hmcm/guardian.yaml` (plus anything explicitly allowlisted). The example ships with `mode: observe` and an empty `canary.roots` allowlist — as shipped, nothing mutates.

**Run the daemon** (foreground; this is what launchd invokes):

```bash
hmcm daemon
```

**Install as a launchd service** (label `ai.hmcm.daemon`, plist at `~/Library/LaunchAgents/ai.hmcm.daemon.plist`):

```bash
./install.sh               # build + install binary + register service
hmcm service install       # or register an already-built binary
hmcm service status
```

**Day-to-day commands:**

```bash
hmcm status                # daemon status (mode, pressure, last scan)
hmcm scan                  # scan now via the daemon
hmcm scan --no-daemon      # observe-only local scan; never mutates
hmcm doctor                # capability report (permissions, probes, service)
```

With the default `observe` policy, `hmcm scan` inventories and reports only. There is no supported command that cleans files until you explicitly opt into `canary` (with roots you choose) or a later phase enables `enforce`.

## Architecture

One `hmcm` binary over a Rust workspace. macOS-specific `unsafe` code lives behind the platform crate; the JSONL journal/ledger is authoritative and SQLite is a rebuildable index.

```mermaid
flowchart TB
    subgraph SOURCES["1. Data sources — the whole Mac"]
        A["APFS volumes · snapshots · free space"]
        B["Applications · browser profiles"]
        C["Developer tools · package managers"]
        D["Coding agents · git worktrees"]
        E["Docker · VMs · containers"]
        F["Processes · files · databases"]
    end

    subgraph OBS["2. Observation and discovery"]
        G["Filesystem observer — FSEvents"]
        H["Disk and pressure monitor"]
        I["Process observer — libproc"]
        J["Artifact scanner — fd-relative walker"]
        K["macOS probes — statfs · getattrlist"]
    end

    subgraph INTEL["3. Intelligence"]
        L["Ownership and attribution"]
        M["Lifecycle and usage analysis"]
        N["Growth forecast — TTE / headroom"]
        O["Classifier — deterministic adapters + floor"]
    end

    subgraph DECISION["4. Safety and decision"]
        P["Compiled protection floor"]
        Q["Deterministic safety rules"]
        R["Dual-agent review — advisory quorum"]
        S{"Policy decision"}
        T["SAFE · UNCERTAIN · PROTECTED · UNKNOWN · REPORT_ONLY"]
    end

    subgraph EXEC["5. Execution — mode-gated, observe-only today"]
        U["Direct cleanup (SAFE, canary/enforce)"]
        V["Quarantine manager (UNCERTAIN, 7-day retention)"]
        W["Protected-data guard (never mutates)"]
    end

    subgraph RECOVERY["6. Recovery and governance"]
        X["Journal-before-mutate ledger (JSONL authority)"]
        Y["SQLite index — rebuildable"]
        Z["Restore · revalidation · audit · verify"]
    end

    subgraph INTERFACE["7. Interface"]
        AB["launchd daemon ai.hmcm.daemon"]
        AC["CLI — status · scan · plan · review · quarantine"]
    end

    SOURCES --> OBS --> INTEL --> DECISION
    P --> S
    Q --> S
    R --> S
    S --> T
    T -->|SAFE| U
    T -->|UNCERTAIN| V
    T -->|PROTECTED / UNKNOWN / REPORT_ONLY| W
    U --> Z
    V --> X
    W --> X
    Z --> X --> Y
    AB --> AC
    OBS -.-> AB
    INTEL -.-> AB
    DECISION -.-> AB
```

```text
crates/
  hmcm            binary: daemon loop, CLI, IPC, scheduler, launchd service
  hmcm-core       types, tiers, verdicts, compiled floor, leases, forecast types
  hmcm-store      JSONL journal/ledger + SQLite index + recovery
  hmcm-scan       walker, classifier, adapters, vetoes, pressure, evidence, review quorum
  hmcm-exec       serialized executor: delete-tree, tool-prune, verify, breaker
  hmcm-quarantine quarantine transactions, restore, purge, revalidation
  hmcm-macos      platform probes (statfs/getattrlist/proc/FSEvents/launchctl)
  hmcm-probe      capability probes
  hmcm-testkit    test support (fake filesystem, fixtures)
```

### Agent confirmation (dual review) — what exists, what doesn't

The Tier-2 confirmation path is designed as: daemon builds an evidence bundle for a candidate →
two independent reviewer agents vote → quorum decides; disagreement or timeout preserves the data.

- **Implemented:** the quorum engine (`hmcm-scan/src/review.rs` — Single = quorum 1,
  Dual = quorum 2, any reject blocks, expiry defaults to 30 minutes), verdict/request storage
  (`review_requests` / `review_verdicts`), the `hmcm review` CLI, decide-time gating so
  review-gated classes require a Dual request instead of auto-planning, AND the autonomous
  transport: the daemon redacts the evidence bundle, dispatches it to the two reviewer CLIs
  (Claude Code + Codex) concurrently, binds each vote to a signed candidate/evidence hash,
  and persists request + verdicts (`CliDispatcher`, beads 54y steps 1–2).
- **Implemented (bead `xir`):** scheduler auto-dispatch — a completed scan hands its
  review-gated candidates to the same budgeted dispatch batch (daily cycle cap hard,
  token cap best-effort, daemon-wide concurrency bound); stable candidate identity
  across scans; gate re-pass with the real class assessment. `hmcm review request`
  remains available for manual runs.
- **Implemented (bead `0ho`):** `review.quorum` is the approval threshold (the class
  level is a floor config can only raise), reviewer ids are validated unique +
  whitelisted at load, the daily token read fails closed, and review is opt-in
  OFF by default — enabling it sends redacted evidence to external CLIs.
- **Not finished yet:** dispatch still runs synchronously at the tail of the scan
  cycle (bounded queue/worker pool is planned), and ToolPrune preconditions and
  blast-radius contracts are being hardened (Gate A beads `adj`/`a1w`/`40s`).
- **Hard limit (unchanged):** reviewers are advisory. A dual approval can allow a Tier-2 item
  to proceed to quarantine; it can never promote `PROTECTED`/`UNKNOWN` to `SAFE`, override the
  compiled floor, or authorize a mutation in `observe` mode.

## Scope and limitations

- **macOS only**, Rust 1.89+. No supported release/installer beyond building from source and `./install.sh`.
- **Default mode is `observe`: no mutation.** Cleanup requires explicit opt-in (`canary` with configured roots, later `enforce`).
- **Incomplete coverage lowers safety.** Process inspection is limited by macOS permissions (TCC); a fresh install has no historical inactivity data, so nothing is treated as idle until coverage is continuous. Filesystem-event gaps demote candidates rather than letting them through.
- **Report-only in v1 scope:** Downloads/Documents/Desktop/Pictures and other user dirs, Docker volumes, Xcode archives and simulator runtimes, device backups, local APFS snapshots and external volumes. APFS snapshot/backup names and `/Volumes` inventory are surfaced by `hmcm doctor`, not by a cleanup plan. Network volumes and snapshot thinning are out of scope.
- **Worktrees are inventory-only.** No generic move/delete; Git-aware quarantine/removal is deferred and requires its own tested protocol.
- **Out of automatic scope:** cross-volume quarantine, Trash emptying, snapshot thinning, system directories (`/System`, `/Library` system areas).
- No system can prove every file is unneeded. When evidence is incomplete, HMCM preserves the file.

## FAQ

### Does HMCM clean files today?

Not by default. The daemon ships in `observe` mode: it scans, classifies, and reports, with zero mutations — that restraint is the Gate 1 exit criteria. Cleanup execution exists behind the `canary` mode, which is an explicit opt-in with an empty root allowlist by default, so as configured it mutates nothing.

### Will it remove files without asking me?

That is the end goal for candidates that pass the deterministic `SAFE` policy — after the narrow canary phase and a 30-day incident-free enforce soak. Until then, no.

### Is this just a coding-agent / developer cleaner?

No. Coding-agent artifacts are one of ten storage sources HMCM manages (system junk, developer environment, applications, databases, containers/VMs, package managers, media/large files, macOS storage such as snapshots, and external drives are the others). It is designed as a general macOS storage lifecycle manager with deep developer-environment support, not a tool that only cleans up after agents.

### Will it delete a large SQLite database?

No — size or age alone never qualifies a database. `*.db`/`*.sqlite*` files (and their WAL/SHM sidecars) are floor-protected by compiled constants that no config can weaken.

### Can it automatically remove an old worktree?

Not in the current scope. HMCM inventories and reports worktrees, combining leases, process/filesystem activity, Git state, locks, and grace periods as evidence. Generic moving is unsafe for worktrees (it can break Git's administrative links), so Git-aware removal is deferred.

### Does it read coding-agent conversations?

No. Planned integrations use lifecycle metadata — session identifiers, working directories, short-lived activity leases, process state, and filesystem activity. Conversation content is not part of the safety model, and agent memory/transcripts are floor-protected.

### What if a scan cannot see every process or file?

Coverage gaps lower the candidate's tier (to `UNCERTAIN`, `UNKNOWN`, or `REPORT_ONLY`). HMCM quarantines only when a move is independently proven safe; otherwise it preserves the item and reports the evidence gap.

## Development

The workspace manifest is at `Cargo.toml`. The authoritative design — safety model, quarantine protocol, phases and gates — is [COMPREHENSIVEPLANFORHMCMM.md](COMPREHENSIVEPLANFORHMCMM.md). Treat the spec as the source for intended behavior, and the phase table above for what has actually shipped.
