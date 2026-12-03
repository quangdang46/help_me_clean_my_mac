# hmcm — Help Me Clean My Mac

A background storage guardian for developer Macs: it watches disk pressure from coding agents, safely reclaims regenerable junk (`target/`, `node_modules`, caches, temp files), and never touches your real data.

<div align="center">
  <img src="docs/assets/hmcm_illustration.webp" alt="hmcm keeping regenerable developer files separate from protected work" width="800">
</div>

<div align="center">

![Platform](https://img.shields.io/badge/platform-macOS-black)
![Language](https://img.shields.io/badge/language-Rust-orange)
![Status](https://img.shields.io/badge/status-in%20development-yellow)

</div>

**macOS disk cleaner for agent-driven development.** Rust workspace, launchd daemon, deterministic safety tiers — cleans only what it can prove is regenerable.

> This repository is under active development. The daemon, CLI, cleanup engine, agent hooks, and installer are not ready to use. The README describes the intended product, not shipped behavior.

## TL;DR

| | |
|---|---|
| **Problem** | Many coding agents working in parallel leave tmp files, SQLite DBs, Git worktrees, Rust `target/` dirs, and caches piling up. When the disk fills, the fix today is: open Claude Code, run `/clean-storage`, wait for the scan, answer `AskUserQuestion` prompts, wait for the clean — every single time. |
| **Solution** | HMCM runs as a background macOS service. It watches APFS disk pressure, inventories cleanup candidates, and automatically removes only items that pass strict deterministic safety checks — no agent session, no prompts, no waiting. |
| **Why not just `/clean-storage`?** | That skill is interactive and on-demand: you must notice the disk is full, start a session, and babysit every decision. HMCM is continuous, autonomous, and conservative — anything it cannot prove safe is preserved and reported, never deleted. |

## The problem

When several coding agents and development tasks run over time, temporary files, Rust `target/` directories, package caches, SQLite files, and Git worktrees can accumulate. Once storage gets tight, the current workflow can mean opening an agent, running a cleanup command, waiting for a scan, reviewing options, and waiting again while it cleans.

HMCM is being designed to handle routine storage maintenance in the background. It should remove only items that pass deterministic safety checks. If it cannot establish that an item is safe, it should leave it alone and report why.

## Intended behavior

| Area | Planned behavior |
|---|---|
| Disk pressure | Track available space per APFS container and use a simple, hysteresis-based forecast to decide when to scan or attempt cleanup. Forecasts affect timing only, never safety eligibility. |
| Candidate discovery | Inspect configured roots for known build outputs, caches, temporary files, and other declared artifact classes. |
| Automatic cleanup | Remove only deterministic, allowlisted regenerable artifacts after all safety gates pass again immediately before execution. |
| Uncertain files | Move to quarantine only when a same-volume rename is proven safe. Otherwise preserve the files and report them. |
| Protected data | Never move or delete protected paths, unknown files, agent memory, or files that fail hard safety checks. |
| Audit | Record decisions and mutations in an append-only ledger. The SQLite database is a rebuildable index, not the source of truth. |
| Agent activity | Use lifecycle hooks, leases, process evidence, and filesystem events as activity signals. An expired lease alone does not mean a worktree is unused. |

## What happens to common disk users?

The names of files and folders are not enough to prove that they are disposable. HMCM's intended policy is deliberately different for each category.

| Candidate | Intended treatment |
|---|---|
| Rust `target/`, `node_modules/`, `.venv`, `dist/`, `build/` | Eligible only when the artifact is structurally identified, allowlisted by policy, inactive, within an admitted root, and all other checks pass. |
| Temporary files | Clean only when an adapter can identify a regenerable class and the full safety gate passes. Unclassified temporary files stay in place. |
| SQLite databases | Never delete a database just because it is large or old. Unknown or persistent databases stay in place. A future adapter would need to establish that a specific database is disposable. |
| Package and tool caches | Use the package manager's supported prune operation where the policy allows it. Some caches remain opt-in or report-only because pruning can remove offline data or installed versions. |
| Git worktrees | Inventory and report only in the initial implementation scope. Do not generically move or delete a worktree. Git-aware quarantine is deferred. |
| Agent state and transcripts | Protected by default. Session completion, inactivity, or an agent's message is not sufficient reason to delete them. |
| Docker volumes, Xcode archives, device backups, and other persistent data | Outside automatic cleanup scope or report-only, as specified by policy. |

### Worktrees need stronger evidence

A worktree can look idle while still containing uncommitted changes, ignored files, an in-progress rebase, or work another agent will resume. HMCM is designed to combine agent leases, process and filesystem activity, Git state, locks, and grace periods. None of those signals alone proves that a worktree can be removed.

The current specification keeps worktrees in inventory-and-report mode. It forbids generic quarantine because moving a worktree can break Git's links to its administrative directory. A Git-aware removal or quarantine path requires a separately tested protocol before it can be enabled.

## Safety policy

| Tier | Meaning | Intended action |
|---|---|---|
| `SAFE` | Known regenerable class, deterministic allowlist match, and every hard condition passes | May run the approved cleanup operation automatically. |
| `UNCERTAIN` | Identified candidate with incomplete evidence | Same-volume quarantine only if moving is proven safe; otherwise preserve and report. |
| `PROTECTED` | User data, protected path, secret, agent state, or explicit veto | Never move or delete. |
| `UNKNOWN` | HMCM cannot classify the item or verify enough evidence | Leave in place and report. |
| `REPORT_ONLY` | Known large item that HMCM is not allowed to manage automatically | Measure and report only. |

`SAFE` is not a confidence score. Forecasts, statistical ranking, and AI review cannot promote an item into `SAFE`. Cleanup must revalidate the candidate immediately before acting, use bounded operations, and stop when the journal or evidence is unhealthy.

Quarantine is not deletion. The specification requires same-volume atomic rename, durable transaction records, a restore path, and a fresh validation chain before eventual purge. If those guarantees are unavailable, HMCM must preserve the candidate in place.

## How it differs from a manual cleanup run

This table compares workflows, not benchmarked products.

| Workflow | When it runs | Who decides what to remove? | Intended role |
|---|---|---|---|
| `du` and manual shell commands | When a person notices disk pressure | The person | Inspect and clean selected paths by hand. |
| Agent cleanup command | When a person starts a cleanup session | The person reviews the scan and confirms actions | One-time, interactive cleanup. |
| HMCM | As a macOS background service | Deterministic policy for eligible files; preserve and report everything else | Ongoing observation and bounded automatic maintenance. |

## Agent integrations

The specification prioritizes Devin, Claude Code, and Codex. Their hooks are intended to register and refresh short-lived activity leases, so the daemon can avoid cleaning paths an agent is using. Polling session registries, process inspection, and filesystem events are planned fallbacks when hooks are missing.

Hooks provide activity evidence, not permission to delete. A session-end event does not prove that a worktree, database, or project directory is disposable. The initial implementation and integrations are not available yet.

## Architecture

The workspace is organized around one `hmcm` binary and Rust crates for core types, storage, scanning, execution, macOS APIs, and test support.

```text
macOS launchd agent
        |
        +-- pressure sampler and forecast
        +-- filesystem scanner and artifact adapters
        +-- deterministic classifier and planner
        +-- serialized cleanup executor
        +-- JSONL journal and ledger
        +-- SQLite query index
        +-- local CLI and agent hook shims
```

The specification puts macOS-specific `unsafe` code behind the platform crate. The JSONL journal and ledger are authoritative. SQLite can be rebuilt from them.

## Project status

The authoritative design is in [COMPREHENSIVEPLANFORHMCMM.md](COMPREHENSIVEPLANFORHMCMM.md). It defines the safety model, filesystem evidence, quarantine protocol, agent leases, and implementation phases.

The implementation is not yet usable as a product. There is no supported install command, release, runnable CLI, or background service in this checkout. The README intentionally omits install and cleanup commands rather than suggesting commands that do not work.

The planned work proceeds from capability probes and read-only inventory to deterministic cleanup, quarantine and recovery, agent activity tracking, and finally autonomous operation after extended validation.

## Scope and limitations

- macOS only. The workspace targets Rust 1.85 or newer.
- No cleanup runs until the implementation, tests, and staged rollout support it.
- A fresh installation cannot infer days of historical inactivity. Filesystem event coverage must be continuous for the required observation period.
- Process inspection is limited by macOS permissions and system protections. Incomplete coverage must lower the safety tier.
- Network volumes are report-only for mutation in the initial scope.
- Worktrees are report-only in the initial scope. Git-aware quarantine is deferred.
- Cross-volume quarantine, APFS snapshot thinning, Trash emptying, Docker volumes, Xcode archives, device backups, and system directories are outside automatic cleanup scope.
- No cleanup system can prove that every file is unneeded. When evidence is incomplete, HMCM is designed to preserve the file.

## FAQ

### Does HMCM clean files today?

No. The repository contains the specification and an early Rust workspace scaffold. It does not yet provide a supported daemon or cleanup command.

### Will it remove files without asking me?

That is the goal for candidates that meet the deterministic `SAFE` policy. The implementation must first pass the staged validation and rollout defined in the specification.

### Will it delete a large SQLite database?

Not based on size alone. Persistent or unclassified databases must stay in place. Only a specifically identified, policy-approved disposable database could be considered by a future adapter.

### Can it automatically remove an old worktree?

Not in the initial implementation scope. HMCM will inventory and report worktrees. Generic moving is unsafe for Git worktrees, and the Git-aware protocol is deferred.

### Does it read coding-agent conversations?

No conversation-content analysis is part of the safety model. Planned integrations use lifecycle metadata, session identifiers, working directories, leases, process state, and filesystem activity.

### What if a scan cannot see every process or file?

Incomplete coverage lowers the candidate's tier. HMCM should quarantine only when a move is independently proven safe; otherwise it preserves the item and reports the evidence gap.

## Development

The workspace manifest is at `Cargo.toml`. The crates are being assembled against the design specification, so there is no stable development or release workflow yet. Treat the specification as the source for intended behavior, not proof that a feature has shipped.
