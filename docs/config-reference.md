# HMCM `guardian.yaml` config reference

User-facing summary of the HMCM daemon policy file. The authoritative,
fully-commented spec is `COMPREHENSIVEPLANFORHMCMM.md` **§28** (config
reference) with compiled-in defaults and validation rules in **§44**.
A copy-paste starting point lives at `policies/guardian.example.yaml`.

## Where it lives

- **Single user policy file:** `~/.config/hmcm/guardian.yaml` (v2.2).
- The compiled floor is Rust consts — **not** a file. Adapters under
  `adapters_dir` are a technical registry, not policy.
- A repo-local `guardian.yaml` is **not** auto-loaded; it is honored only if
  explicitly allowlisted via `policy.extra_files` (spec §28 header).
- Unknown keys → warn (strict mode: reject). All paths are canonicalized at
  load; `~`, `{env:VAR|fallback}`, `{home}`, `{tmpdir}`, and
  `{quarantine_root}` are expanded (§28).
- YAML lists use one-item-per-line syntax (v2.2-corrected).

## Top-level keys

| Key | Type | Default / example | Notes |
|---|---|---|---|
| `version` | int | `2` | policy schema version |
| `mode` | enum | `observe` | `observe` \| `canary` \| `enforce` \| `fallback_safe`; observe is the floor default (§44) |
| `roots` | list[str] | see §28 / example | scan roots; `~/Downloads` and `~/.docker` are REPORT_ONLY floor. `/Volumes/*` is never a root: external volumes are observed only in `hmcm doctor`, never admitted for management |
| `exclude_roots` | list[str] | see §28 / example | never-touch roots; `{quarantine_root}` auto-added |
| `adapters_dir` | path | `<data_root>/adapters` | plus built-ins compiled in |
| `policy_file` | path | `~/.config/hmcm/guardian.yaml` | self-reference |
| `data_root` | path | `~/Library/Application Support/hmcm` | ledger, socket, adapters live here |
| `socket_path` | path | `<data_root>/hmcm.sock` | keep <104B for `sun_path` (§34 #91) |
| `log_level` | enum | `"info"` | trace\|debug\|info\|warn\|error |

## `pressure`

| Key | Default | Range/constraint (§44) |
|---|---|---|
| `sample_interval_secs` | 15 | 5–60 |
| `hysteresis.up_ticks` / `down_ticks` | 4 / 8 | up < down required (~1min/2min @15s) |
| `levels.green_min_free_pct` … `critical_min_free_pct` | 20/15/10/5/3 % | strictly decreasing |
| `levels.min_free_bytes` | 20GB | 1GB–1TB |
| `forecast.horizon_hours` | 24 | 6–72 |
| `forecast.early_warn_hours` | 6 | 1–24 |
| `forecast.rate_window_samples` | 40 | 10–200 |
| `forecast.min_rate_samples` | 5 | — |

## `scan`

| Key | Default | Range/constraint |
|---|---|---|
| `max_parallel_walkers` | 3 | 1–8 |
| `max_depth` | 64 | 8–256 |
| `cpu_budget_pct` | 25 | 5–80 |
| `io_nice` | 19 | — |
| `max_entries_per_dir` | 50000 | 1k–500k |
| `max_walk_entries_per_pass` | 2,000,000 | 100k–20M |
| `incremental` | true | bool |
| `rescan_interval_hours` | 24 | 1–720 |
| `stowaway_budget_entries` | 20000 | 0–200k |
| `stowaway_max_depth` | 12 | — |
| `fd_budget` | 256 | 64–1024 |
| `observe_external_volumes` | `false` | opt-in report-only /Volumes inventory; external mounts are never scan roots or cleanup targets |

## `classify`

| Key | Default | Notes |
|---|---|---|
| `min_idle_days_default` | 14 | range 0–365 |
| `fs_idle_days` | 7 | range 1–90 |
| `descendant_audit_max_entries` | 50000 | v2.2 audit budget — over → UNCERTAIN |
| `location_priors` | `{}` | ranking only — **never** creates SAFE |

> v2.2: regret calibration keys were **removed** from `classify`; the single
> source is the `regret:` block (Beta posterior, §23.9/§48).

## `worktrees`

| Key | Default | Range/constraint |
|---|---|---|
| `idle_threshold_days` | 14 | 1–365 |
| `session_idle_days` | 30 | 1–365 |
| `grace_after_lease_expiry_days` | 7 | 0–90 |
| `require_clean` / `require_no_unpushed` | true | — |
| `merged_policy` | `allow_squash` | — |
| `check_locks` / `check_ignored_regenerable` / `exclude_submodules` | true | — |
| `safe_action` | `git_worktree_remove` | only fully-verified stale worktrees |
| `uncertain_action` | `preserve_report` | v1: **no** quarantine for worktrees |
| `dual_review` | true | — |

## `leases`

| Key | Default | Range/constraint |
|---|---|---|
| `default_ttl_secs` | 900 | 60–86400 |
| `max_ttl_secs` | 86400 | ≤7d |
| `sweep_interval_secs` | 30 | — |
| `heartbeat_debounce_secs` | 60 | 10–600 |

## `agents`

| Key | Default | Notes |
|---|---|---|
| `enabled` | `[devin, claude, codex]` | v1 scope |
| `hooks_install` | true | — |
| `poll_fallback` | true | — |
| `session_poll_interval_secs` | 30 | — |

## `quarantine`

| Key | Default | Range/constraint |
|---|---|---|
| `retention_days` | 7 | 1–90 |
| `min_purge_interval_secs` | 600 | 60–86400 |
| `max_bytes_per_cycle_gb` | 50 | 1–500 |
| `max_total_bytes_per_volume_gb` | 100 | v2.2 capacity gate (§8.3 rule 0) |
| `max_total_pct_of_volume` | 20 | — |
| `suspend_on_critical_pressure` | true | defers under red/critical |
| `restore_collision` | `suffix` | `suffix`\|`fail` — never replace |
| `journal_fsync` | true | always F_FULLFSYNC — **not configurable** |

## `exec`

| Key | Default | Range/constraint |
|---|---|---|
| `max_bytes_per_cycle_gb` | 100 | 1–1000 |
| `max_items_per_cycle` | 500 | 10–10000 |
| `per_kind_hourly_cap` | see §21.9 table | each ≥1: `delete_tree` 20, `quarantine_move` 200, `prune_tool_cache` 10, `truncate_log` 50, `git_worktree_remove` 20, `purge_quarantine_entry` 500 |
| `circuit_breaker_failures` | 3 | 1–10 |
| `circuit_breaker_suspend_secs` | 3600 | — |
| `volume_reserve_bytes` | 20GB | 1GB–500GB |
| `shutdown_timeout_secs` | 30 | must be < launchd `ExitTimeOut` (35) |
| `require_healthy_journal` | true | no mutate-before-audit |

## `review`

| Key | Default | Range/constraint |
|---|---|---|
| `enabled` | false | opt-in OFF by default (privacy: bundles go to external CLIs) — bead `0ho` |
| `quorum` | 2 | 1–3; approval THRESHOLD. The class level (`classes.review`) is a floor config can only raise: threshold = `max(quorum_for(level), quorum)`, clamped to distinct valid reviewers. Changing it invalidates previously issued approvals (binding) |
| `reviewers` | `[claude, codex]` | unique ids from `{claude, codex}` (validated at load when enabled) |
| `approval_ttl_secs` | 1800 | — |
| `request_ttl_secs` | 1800 | 300–7200 |
| `max_cycles_per_day` | 50 | 1–500 |
| `max_tokens_per_day` | 2000000 | 100k–50M; cycles are the HARD cap, tokens best-effort (only when a CLI reports usage) with a fail-closed store read |
| `max_concurrency` | 2 | — |
| `prompts` | `{forensic, risk}` | each ≤32KB |

## `regret` (v2.2 single calibration mechanism)

Beta(1,1) posterior per cell; suspend iff `P(rate>alpha|data) > 0.95` **and**
`n >= 10`; manual re-enable only.

| Key | Default | Range/constraint |
|---|---|---|
| `watch_window_secs` | 1800 | 300–86400 |
| `window_days` | 30 | — |
| `min_samples` | 10 | — |
| `suspend_confidence` | 0.95 | — |
| `alpha_definite` | 0.02 | — |
| `alpha_other` | 0.005 | — |
| `re_enable` | `manual` | no auto-unsuspend |

## `modes`

| Key | Default | Notes |
|---|---|---|
| `min_shadow_days` | 7 | range 1–90 |
| `min_canary_cycles` | 3 | range 1–30 |
| `auto_promote` | false | — |
| `fallback_safe` | true | — |
| `auto_recover_to` | `observe` | fallback_safe → observe only; **never** auto to enforce |

## `canary`

`mode: canary` is a separate explicit opt-in rollout on real caches —
never a test activity (tests use tempdirs/FakeFs only). Canary ops may
mutate ONLY paths under `canary.roots`; an empty list is fail-closed
(canary mutates nothing).

| Key | Default | Notes |
|---|---|---|
| `roots` | `[]` | allowlist of real-cache roots canary ops may touch; templates expanded + canonicalized like `roots` |

## `notify`

| Key | Default | Range/constraint |
|---|---|---|
| `enabled` | true | — |
| `min_interval_per_category_secs` | 3600 | 300–86400 |
| `critical_free_pct` | 5 | — |

Notification categories, triggers, channels, and per-category throttles are
cataloged in spec **§45** (`critical_free`, `forecast_warn`, `plan_ready`,
`exec_summary`, `regret_detected`, `mode_change`, `degraded`,
`self_fault`).

## `self_monitor`

| Key | Default | Range/constraint |
|---|---|---|
| `max_rss_mb` | 1024 | 256–8192 |
| `critical_rss_mb` | 2048 | — |
| `ledger_max_bytes` | 536870912 (512MB) | 64MB–10GB |
| `degrade_after_cycles` | 3 | — |

## Validation (spec §44)

Load-time checks: monotonic pressure levels, `up < down` hysteresis,
`quorum ≤ reviewers count`, `ttl ≤ max`, caps ≥ 1. Invalid → reject load →
fall back to last-good config; if none, run **observe-only** and alert
(failure mode #67).

## Mode machine (context, spec §27)

`observe → canary → enforce` promotion requires shadow days / canary cycles
and low regret; any guardrail/calibration breach drops to `fallback_safe`,
which recovers only to `observe` after N clean windows (manual or
`auto_recover_to=observe`). Every decision, clean_op, and heartbeat is
stamped with the mode at decision time.
