# HMCMM — Architecture & Safety Specification v2

> Status: **authoritative spec** (supersedes COMPREHENSIVEPLANFORHMCMM.md, kept as research draft).
> Every load-bearing decision below carries: **claim → evidence → trade-off → test that proves it**.
> v1 assumptions that failed verification are marked `[CORRECTED]` with the research finding.

---

## 0. Decisions locked (per review, confirmed by research)

| Decision | v2 ruling | Evidence |
|---|---|---|
| Language / platform | Rust, macOS user-level daemon (launchd gui agent) | unchanged |
| Tiers | SAFE auto-exec / UNCERTAIN quarantine-7d-if-move-safe / PROTECTED never / UNKNOWN stay / REPORT_ONLY stats | unchanged |
| **SAFE basis** | **Deterministic allowlist + hard conditions ONLY.** No scoring posterior, no AI, no forecast may promote anything to SAFE | review P1-6; scoring demoted to ranking/discovery only |
| UNCERTAIN | quarantine ONLY via same-volume atomic rename; if move unsafe → leave in place + report | review P0-2; fd/copyfile research |
| PROTECTED | never delete, never move | unchanged |
| Cross-volume quarantine | **NOT in v1** | review P0-2; copyfile fidelity research (xattrs/ACLs/resource forks/sparse/hardlinks/dataless all lossy or dangerous) |
| Worktree quarantine | **NOT via generic QuarantineMove.** v1: UNCERTAIN worktrees stay + report. Git-aware two-sided quarantine is specified (§10) for v2+ | review P0-3; git worktree research confirms bidirectional absolute pointers |
| AI dual review | advisory only; can downgrade UNCERTAIN→proceed-to-plan or →preserve; **can never upgrade** PROTECTED/UNKNOWN/vetoed | unchanged ratchet |
| Forecast complexity | **simplified v1**: rolling median/MAD trend + hysteresis thresholds. Conformal/e-process/ACI deferred until shadow data justifies | review P1-8 |
| Statistical scoring | discovery/ranking only; **zero influence on destructive actions** | review P1-6 |
| Crate count | **deferred** — v1 ships fewer crates; boundaries proven by requirements, not upfront (§14) | review §5 |
| DB authority | **JSONL journal/ledger = sole authority; SQLite = rebuildable index** (synchronous=NORMAL acceptable under this demotion; FULL if we keep SQLite authoritative — decided: JSONL authoritative) | durability research §4 |
| Process evidence | same-uid only; coverage object mandatory; any gap ⇒ tier ≤ UNCERTAIN | file-usage research |
| Hooks/leases | keep; v1 agents = **devin, claude, codex** (user directive) | hooks research |

---

## 1. What changed vs v1 and why

### P0 fixes (executor blockers)

1. **Journal ordering contradiction** — v1 wrote quarantine journal AFTER rename (§7.10) while §12 demanded journal-before-mutate. → v2: explicit transaction state machine with durable INTENT before mutation, COMMIT after, recovery reconciliation on restart (§8).
2. **Cross-volume quarantine** — v1 proposed copy+fsync+size-verify+delete. Size-verify is insufficient: resource forks, xattrs, ACLs, sparse files, hardlinks, symlinks, dataless files, files changing mid-copy all break fidelity. → v2: same-volume rename only; cross-volume → `QUARANTINE_UNAVAILABLE` skip reason, item stays.
3. **Worktree quarantine** — v1 treated worktrees as generic dirs. Plain rename breaks the admin-dir `gitdir` back-pointer (absolute path) → `git worktree list` shows `prunable` → `git worktree prune` destroys admin metadata (index, HEAD, locks, in-progress merge state). → v2: excluded from generic quarantine; dedicated git-aware protocol specified but gated behind tests (§10).
4. **DeleteTree TOCTOU** — v1 lstat-then-unlink has check-then-act races. → v2: fd-relative deletion (`openat`/`getattrlistbulk`/`unlinkat`), which makes symlink-swap attacks collapse (unlinkat on symlink removes the link, never the target). Honest ceiling: best-effort, not race-atomic (§9).
5. **Partial deletion semantics** — v1 allowed blind partial-tree retry. → v2: deletion units are per-artifact-class; abort boundary defined per class; trees with unverifiable entries stop at safe boundary (§9.4).

### P1 fixes (design corrections)

6. **SAFE ≠ score** — v1 let posterior/advantage/confidence produce SAFE. → v2: SAFE requires (a) artifact class on deterministic allowlist, (b) all hard conditions verified at exec time, (c) Definite-or-policy certainty. Scoring only ranks scan order.
7. **Process scan honesty** — v1 implied open_files_complete=true was meaningful. → v2: `coverage` object; same-uid-only reality documented; EPERM/other-user/root/SIP/open-unlinked gaps all downgrade (§6).
8. **Forecast simplification + field fix** — v1 mixed `free_bytes`/`f_bavail`; conformal stack unvalidated. → v2: forecast the **APFS container pool** on `f_bavail` (non-privileged headroom), rolling median/MAD + hysteresis; heavy machinery deferred to post-shadow-data (§7).
9. **Native prune commands** — v1 treated tool prunes as uniformly safe. → v2: per-tool classification table from research; several commands are POLICY-SCOPED or NEVER (§11).
10. **Quarantine purge conditions** — v1 implied TTL-expiry ⇒ purge. → v2: purge requires full revalidation chain (§8.5).
11. **SQLite bugs** — invalid `PRIMARY KEY(...COALESCE...)` syntax; `synchronous` decision resolved via authority demotion (§12).
12. **Naming/authority inconsistencies** — `hmcm` vs `hmcmd` unified: **one binary `hmcm`**, subcommand `daemon` (§13).

### Technical corrections from platform research

13. `f_bavail` ≠ `f_bfree`; neither includes purgeable; APFS volumes in a container share one free pool → forecast per-container (§7.1).
14. `st_blocks` overcounts APFS clones → reclaimable uses `ATTR_CMNEXT_PRIVATESIZE` where trustworthy, allocated-bytes as upper bound (§7.3).
15. `/tmp`,`/var`,`/etc` are symlinks, NOT firmlinks; real firmlinks per `/usr/share/firmlinks`; `st_dev` unreliable across APFS volume groups → identity via mount/UUID (§15).
16. `fsync` ≠ `F_FULLFSYNC` on macOS. Rust `File::sync_all()` calls `fsync()` — **it does NOT issue `fcntl(F_FULLFSYNC)`**. v2.1: dedicated `fullfsync(fd)` helper via `fcntl`; journal INTENT/COMMIT and quarantine txn **require** it (abort op on ENOTSUP); degraded `fsync()` fallback permitted ONLY for non-authoritative telemetry records, never for journal/txn records (§12).
17. `KeepAlive={SuccessfulExit:false}` does NOT mean always-run → corrected plist (§13.4).
18. `UNUserNotificationCenter` impossible from non-bundled CLI → os_log + osascript + optional terminal-notifier (§13.5).
19. Dataless files (`SF_DATALESS`): walker must detect via getattrlist/stat flags; reading materializes → skip reads, count ~0 reclaimable (§7.3).
20. Agent hooks verified for devin/claude/codex with concrete paths/payloads (§16).

---

## 2. Product definition (unchanged core)

Autonomous macOS storage guardian daemon. Continuously observes disk pressure and filesystem state, cleans provably-regenerable artifacts without asking, quarantines uncertain items for 7 days, protects user data absolutely, and keeps a complete audit trail. "Safe" means: **when in doubt, do nothing** — every failure mode defaults to preservation.

Non-goals v1: system dirs (`/System`,`/usr`,`/Library` system), other users' homes, network volumes mutation, APFS snapshot thinning, Trash emptying, Docker volumes, Xcode Archives, iOS backups, Mail/Messages/Photos.

---

## 3. Safety model v2

### 3.1 Tiers (unchanged)

| Tier | Meaning | Action |
|---|---|---|
| SAFE | deterministic allowlist class + all hard conditions pass at exec | auto-execute CleanOp |
| UNCERTAIN | identified artifact, evidence incomplete or class not allowlisted, move provably safe | quarantine (same-volume rename) OR preserve+report |
| PROTECTED | floor match, user data, secrets, agent memory/transcripts | never touch |
| UNKNOWN | cannot classify / evidence insufficient | stay in place, report |
| REPORT_ONLY | known-large but never auto-managed (Docker.raw, Archives, simulators) | stats only |

### 3.2 SAFE allowlist (deterministic — the ONLY path to auto-delete)

An artifact class is SAFE-eligible **only if** its adapter declares `class = "regenerable"` AND `deterministic = true` AND all of:

| # | Hard condition (checked at scan AND re-checked at exec) |
|---|---|
| H1 | Path canonicalizes inside admitted roots; no symlink in any component (`O_NOFOLLOW_ANY` open) |
| H2 | Not floor-protected (post-canonicalization glob match) |
| H3 | No active lease on path or ancestor |
| H4 | Process evidence: no same-uid process with cwd/exe/mmap/vnode inside (coverage permitting) |
| H5 | No FSEvents activity in subtree within `fs_idle_days` AND `coverage.root_windows[root].observed_days >= fs_idle_days` with `gap_detected==false` (v2.1: fresh install has NO retroactive history — a 2h-old daemon cannot claim 7d idle) |
| H6 | Git state clean where applicable (no `.git` internals touched; worktrees → separate path) |
| H7 | `st_flags` clean: `(fs_flags & HARD_VETO_FLAGS) == 0` — single const in hmcm-core: `SF_DATALESS|SF_NOUNLINK|SF_IMMUTABLE|SF_APPEND|UF_IMMUTABLE|UF_APPEND` (v2.2: one list, reused by walker/classifier/planner/L4/quarantine/audit — no per-section copies) |
| H8 | Coverage sufficient: `pids_denied == 0` for scanned scope OR class explicitly tolerant |
| H9 | Category not suspended by regret calibration |
| H10 | Volume has headroom ≥ reserve after op estimate |
| H11 | Exec-time fingerprint revalidation passes (identity+mtime+size) |
| H12 | Policy mode permits this op kind |

**Explicitly NOT SAFE-eligible regardless of evidence:** anything under `~/Documents`,`~/Desktop`,`~/Downloads`,`~/Pictures`,`~/Library/Mail`,`~/Library/Messages`, agent transcript/memory dirs, `.git` internals, dataless files, anything matched by floor, anything on read-only or non-APFS volumes without capability check.

### 3.3 Invariants (SI-1..SI-12 retained, 3 amended)

- **SI-3** (floor unbypassable) — unchanged, compiled constants.
- **SI-8** (review advisory-only) — unchanged.
- **SI-10** (journal-before-mutate) — **amended**: durable INTENT record fsynced before mutation; COMMIT after; recovery reconciles (§8).
- **SI-11** (honest accounting) — amended: `reclaimed_bytes` = measured `f_bavail` delta (signed, confounded-flagged); `quarantined_bytes` reported separately; estimated ≠ measured never conflated.
- New **SI-13**: SAFE eligibility derives only from deterministic rules; statistical/AI outputs may reorder work but never create eligibility.
- New **SI-14**: mutation only via fd-relative or journaled-transaction paths; no path-based recursive delete outside the pinned-root walker.

---

## 4. Architecture v2

```
┌────────────────────────── hmcm (single binary) ──────────────────────────┐
│ daemon (launchd gui agent)      CLI (same binary, subcommands)           │
│ ┌─────────┐ ┌──────────┐ ┌───────────┐ ┌─────────┐ ┌──────────────────┐ │
│ │ sampler │ │ scanner  │ │ classifier│ │ planner │ │ executor         │ │
│ │(pressure│ │(walker,  │ │(rules+    │ │(tiers,  │ │(fd-delete,       │ │
│ │ forecast│ │ adapters,│ │ adapters, │ │ veto,   │ │ quarantine txn,  │ │
│ │ simple) │ │ worktrees│ │ coverage) │ │ review) │ │ tool-prune, git) │ │
│ └────┬────┘ └────┬─────┘ └─────┬─────┘ └────┬────┘ └────────┬─────────┘ │
│      └───────────┴──────┬──────┴────────────┘               │           │
│                    evidence store                            │           │
│        ┌───────────────┴───────────────┐                      │           │
│        │ store-worker (single thread)  │◄─────────────────────┘           │
│        │ JSONL journal/ledger (AUTH)   │                                │
│        │ SQLite index (rebuildable)    │                                │
│        └───────────────────────────────┘                                │
│   exec-worker (single thread — all mutations serialized)                │
│   lease-sweeper · quarantine-maintainer · regret-sweep · self-monitor    │
│   ipc-server (unix socket, getpeereid) · notifier (os_log+osascript)     │
└──────────────────────────────────────────────────────────────────────────┘
        │ traits only            │ traits only           │ FFI (unsafe contained)
   hmcm-macos (PAL)         hmcm-store             hmcm-core (types)
```

### 4.1 Crate strategy (deferred split — review §5)

**v1 ships 5 crates + binary**, merging modules that share lifecycle:

```
crates/
  hmcm-core/      types, traits, pure logic, CleanOp, Verdict, errors, Clock
  hmcm-store/     JSONL journal+ledger (authoritative), SQLite index, plans, state
  hmcm-scan/      walker (fd-relative), classifiers, adapters, worktree collector,
                  stowaway walk, veto evaluation, evidence assembly
  hmcm-exec/      CleanOp dispatch, revalidation, quarantine txn, tool-prune,
                  git-worktree ops, rate limits, circuit breaker
  hmcm-macos/     ALL unsafe FFI: statfs/getattrlist/getattrlistbulk/proc_*/
                  FSEvents/launchctl/lsof/osascript/os_log
  hmcm/           binary: daemon loop, scheduler, IPC server+client, CLI, hooks
  hmcm-testkit/   dev-dep: FakeFs, FakeClock, mocks, fixtures
```

Modules that were separate crates in v1 become **modules inside these crates**: forecast→`hmcm-scan::forecast` (or `hmcm::forecast`), quarantine→`hmcm-exec::quarantine`, review→`hmcm-scan::review` initially (extract when it grows), monitor→`hmcm::monitor`, agent/lease/hooks→`hmcm::agent` + `hmcm-scan::adapters`. Split later only when a module proves independent lifecycle/ownership.

Dependency rule (unchanged): `core ← store ← {scan, exec} ← macos(traits impl) ← hmcm(bin)`. `exec` depends on `scan` types but scan never depends on exec. No crate except `hmcm-macos` contains `unsafe`.

---

## 5. Evidence model v2 (corrected)

### 5.1 `EvidenceBundle` additions

```rust
pub struct EvidenceBundle {
    // ... v1 fields retained ...
    pub coverage: Coverage,           // REQUIRED, see below
    pub fs_flags: FsFlags,            // SF_DATALESS|SF_IMMUTABLE|SF_APPEND|SF_FIRMLINK|UF_*
    pub clone_info: Option<CloneInfo>,// ATTR_CMNEXT_CLONEID/REFCNT if clone-suspect
    pub dataless: bool,
    pub volume_id: VolumeId,          // mount/UUID-based, NOT st_dev
}

pub struct Coverage {
    pub pids_seen: u32,
    pub pids_denied: u32,             // EPERM on proc_pidinfo — OTHER USERS/ROOT/SIP
    pub fd_sweep_completed: bool,
    pub region_sweep_completed: bool,
    pub fsevents_dropped: bool,       // MustScanSubDirs/KernelDropped/UserDropped
    pub tcc: TccCoverage,             // {fda: Option<bool>, folders_denied: Vec<PathBuf>}
    pub scan_completed_at: Timestamp,
    pub roots_covered: Vec<PathBuf>,
}
```

**Rule (SI-6 amendment):** `coverage.pids_denied > 0 || fsevents_dropped || !fd_sweep_completed` ⇒ candidate tier ceiling = UNCERTAIN. SAFE additionally requires the artifact class be in the "tolerant" list OR `pids_denied == 0`. In practice v1: **`pids_denied > 0` anywhere in scope ⇒ no SAFE at all that cycle** (conservative; revisit with data).

### 5.2 What evidence can and cannot prove (verified)

| Signal | Proves | Does NOT prove |
|---|---|---|
| same-uid fd sweep empty | no same-uid process holds open fd/mmap in tree | other users, root daemons, SIP procs, open-then-unlinked, TOCTOU gap |
| FSEvents quiet 7d | no writes/renames/deletes recently | no reads! a file can be open-read-only forever with zero events |
| git clean + merged | no uncommitted/unpushed work | ignored files (.env inside!) — checked separately |
| lease absent/expired | no agent session registered | agent without hooks, crashed-without-cleanup (TTL handles) |
| process cwd elsewhere | process not rooted in tree | process may still have files open inside |

Conclusion baked into design: **evidence accumulates toward UNCERTAIN; only deterministic class rules + clean coverage produce SAFE.** "No sign of use" is never alone sufficient.

### 5.3 Process identity

`(pid, pbi_start_tvsec/usec, boot_session_uuid)` — PID-reuse safe. `PROC_PIDUNIQIDENTIFIERINFO` available cross-uid for identity (though fd data is same-uid only). Zombie/defunct excluded. `kernel_task`/pid 0 excluded.

---

## 6. Platform layer corrections (`hmcm-macos`)

### 6.1 Capability map v2 (verified)

| Capability | Mechanism | Notes |
|---|---|---|
| Mount list | `getmntinfo`/`statfs` | firmlinks resolve to Data volume — dedupe by volume UUID |
| Headroom | `statfs.f_bavail * f_bsize` | **the** forecast input; excludes purgeable |
| Raw free | `f_bfree * f_bsize` | diagnostic only |
| Per-volume used | `getattrlist ATTR_VOL_SPACEUSED` | not `size-free` on space-sharing vols |
| Purgeable est | `NSURLVolumeAvailableCapacityForImportantUsage - volumeAvailableCapacity` | estimate only, cached 60-300s |
| Volume caps | `getattrlist ATTR_VOL_CAPABILITIES` | case sensitivity, clone, snapshot, sparse, RENAME_SWAP/EXCL support — **check caps not OS version** |
| Dir enumeration | `getattrlistbulk(dirfd, ATTR_CMN_FLAGS|NAME|...)` | 1 syscall/dir, lstat-equivalent, returns SF_DATALESS etc. |
| File attrs | `getattrlist/fgetattrlist/getattrlistat` | `ATTR_FILE_ALLOCSIZE/DATALENGTH/TOTALSIZE`, `ATTR_CMNEXT_PRIVATESIZE/CLONEID/EXT_FLAGS` |
| Exact extents | `fcntl(F_LOG2PHYS_EXT)` | only for clone-suspect/large verification — expensive |
| Process table | `sysctl(KERN_PROC_ALL)` + `PROC_PIDT_SHORTBSDINFO` (cross-uid) | pid/ppid/uid/comm only cross-uid |
| Same-uid deep | `PROC_PIDLISTFDS`+`PROC_PIDFDVNODEPATHINFO`+`PROC_PIDVNODEPATHINFO`+`PROC_PIDREGIONPATHINFO2` | ~sub-ms/pid measured; region walk is the cost — bound it |
| FSEvents | `FSEventStreamCreate` per root, FileEvents flag | latency ~0.5-1s; drops→MustScanSubDirs→coverage.degraded; **no network volumes** |
| lsof | subprocess fallback/parser | same-uid only; `+D` skips mounts w/o `-x f`; mmap shown as txt/mem |
| launchd | plist gen + `launchctl bootstrap/bootout/print/kickstart` | gui domain |
| TCC probe | attempt-read test per protected root, cache result | FDA needs stable codesign — document requirement |
| Notify | `os_log` (subsystem `ai.hmcm.daemon`) + `osascript display notification` best-effort | UNUserNotificationCenter needs bundle — NOT usable |
| Time | `std::time` + `mach_continuous_time`; monotonic for all TTLs | clock-skew safe |

### 6.2 FFI additions vs v1

`openat, unlinkat(AT_REMOVEDIR|AT_SYMLINK_NOFOLLOW_ANY|AT_RESOLVE_BENEATH), renameatx_np(RENAME_SWAP|RENAME_EXCL|RENAME_NOFOLLOW_ANY|RENAME_RESOLVE_BENEATH), fstatat(AT_*), getattrlist, fgetattrlist, getattrlistat, getattrlistbulk, getattrlistbulkattr, proc_*(as v1 + FDVNODEPATHINFO + LISTFDS), sysctlbyname(kern.bootsessionuuid), FSEvents, os_log_*, SCDynamicStoreCopyConsoleUser, clonefileat? (not needed v1), fcntl(F_FULLFSYNC|F_LOG2PHYS_EXT)`.

**Runtime feature probes** (Bun-pattern): `O_NOFOLLOW_ANY` needs macOS 11+; `O_RESOLVE_BENEATH`/`AT_RESOLVE_BENEATH`/`RENAME_*` new flags exist in macOS 26 headers — **probe at runtime** (unknown flags are silently ignored on older kernels!): e.g. `openat(dirfd,"..",O_RDONLY|O_RESOLVE_BENEATH)` must fail `ENOTCAPABLE`/`EACCES`. Declare missing constants manually; `ENOTCAPABLE=107`.

---

## 7. Scanner, classifier, forecast v2

### 7.1 Volume sampling (corrected)

```rust
pub struct VolumeSample {
    pub volume_key: VolumeKey,        // (fstypename, mount_uuid or container_id)
    pub mount_point: PathBuf,
    pub ts: Timestamp,
    pub container_total_bytes: u64,   // f_blocks*f_bsize (shared pool on APFS)
    pub container_free_bytes: u64,    // f_bfree*f_bsize — diagnostic
    pub container_avail_bytes: u64,   // f_bavail*f_bsize — HEADROOM (forecast input)
    pub volume_used_bytes: Option<u64>,// ATTR_VOL_SPACEUSED
    pub quota_bytes: Option<u64>,     // ATTR_VOL_QUOTA_SIZE
    pub reserve_bytes: Option<u64>,   // ATTR_VOL_RESERVED_SIZE
    pub purgeable_est_bytes: Option<u64>, // importantUsage - available (cached)
    pub fs_kind: FsKind,
    pub fs_capabilities: FsCaps,      // case-sensitivity, clone, sparse, snapshots
    pub read_only: bool,
    pub coverage: SampleCoverage,
}
```

Dedupe: all mounts in one APFS container report identical `(f_blocks,f_bfree,f_bavail)` → forecast once per container pool; effective headroom = `min(container_avail, volume_quota_remaining)` when quota exists.

### 7.2 Forecast v1 — deliberately simple

```
state per container: ring buffer of (ts, avail_bytes) last 24h, tick 15s
per tick:
  delta = prev.avail - cur.avail            # positive = consumption
  # robust trend: median of last N=40 deltas (10min), MAD for spread
  rate = median(deltas) / median_dt
  # hysteresis pressure levels (v1 config):
  level = thresholds on avail_pct + absolute floors, N-up/M-down consecutive
  # trigger (v1):
  if avail_pct < red          → EmergencyReclaim (SAFE-allowlist only, smallest-first)
  elif avail_pct < orange     → PreemptiveCleanup
  elif avail_pct < yellow     → DeepScan
  elif trend predicts <red within horizon_hrs (linear extrapolation of median rate,
       only if rate>0 and r² sane) → EarlyWarning
  else                        → Clear
```

**Deferred (need shadow data first):** conformal TTE bounds, e-process guard, ACI alpha, burst detection, EWMA/acceleration. Rationale: unvalidated parameters are worse than a dumb robust trend; the forecast only decides *when* to scan/clean — it can never relax safety (SI-13). Collect `volume_sample` ledger data from day 1; revisit at v1.5 with real distributions.

### 7.3 Walker v2 (fd-relative)

```
root_fd = openat(AT_FDCWD, canon_root, O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC)
         # macOS11+; pre-11: per-component O_NOFOLLOW walk
         # macOS26+: +O_RESOLVE_BENEATH after runtime probe
verify fcntl(root_fd, F_GETPATH) == canon_root  (detection layer)
walk(dirfd):
  getattrlistbulk(dirfd, attrs={NAME,FLAGS,OBJID/LINKID,SIZE fields,MTIME})
  for each entry (name is relative — immune to path races):
    if dir && !symlink && depth<max && entries<cap:
        child_fd = openat(dirfd, name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY)
        verify via fstat no-symlink; recurse; close
    else record FsMeta{...} — NO per-entry lstat needed for safety;
         unlinkat semantics handle symlinks at delete time
FsMeta adds: fs_flags(SF_DATALESS|SF_IMMUTABLE|SF_FIRMLINK|UF_*),
             alloc_bytes(ATTR_FILE_ALLOCSIZE or st_blocks*512),
             private_bytes_est(ATTR_CMNEXT_PRIVATESIZE — Option, clone caveats),
             clone_id/refcnt(Option), dataless, sparse(EF_IS_SPARSE),
             purgeable(EF_IS_PURGEABLE), volume_id, dev, ino
hardlink dedup key: (volume_id, file_id) — NOT (st_dev,st_ino): st_dev shared
         across APFS volume groups; ATTR_CMNEXT_LINKID preferred over st_ino
DATALESS: record, count reclaimable≈0, NEVER open/read (materializes)
FIRMLINK flag: record; treat path aliases via canonicalization
cross-volume boundary: compare volume_id per subtree, not st_dev
```

### 7.4 Classification v2

Order (first match wins):
1. Floor globs on canonical path → PROTECTED.
2. `fs_flags` hard-vetoes: `SF_DATALESS`→REPORT_ONLY(dataless), `SF_NOUNLINK|SF_IMMUTABLE|SF_APPEND|UF_IMMUTABLE|UF_APPEND`→PROTECTED(v2.1: SF_NOUNLINK added — blocks unlink/rename), `SF_FIRMLINK`→resolve-alias-then-recheck. **Descendant rule (v2.1): any entry inside a candidate tree carrying a veto flag downgrades the ENTIRE tree — trees are deleted whole or not at all.**
3. Adapter rules: `name + required_markers(sibling/parent ≤3 up) + platform + class + deterministic flag`.
4. Builtin patterns → category + certainty hint.
5. Agent-harness dirs (`~/.claude`, `~/.codex`, `~/.config/devin`, `~/.devin`, `~/Library/Application Support/devin`) → protected subtrees per adapter; UNKNOWN elsewhere.
6. Structural signals (has_git, Cargo.toml, package.json, pyvenv.cfg, CACHEDIR.TAG…) → confidence inputs for UNCERTAIN tier and review bundles — **never for SAFE promotion alone**.

`Certainty`: Definite = hard structural proof (CACHEDIR.TAG, ≥2 ecosystem markers, DerivedData path, pyvenv.cfg, pnpm store layout); Likely = name+location+age; Unclear = rest.

### 7.5 Tier decision v2 (deterministic)

```
fn decide(cand, ctx) -> Verdict:
    if floor_match || protected_class        → PROTECTED
    if report_only_class || dataless          → REPORT_ONLY
    if worktree && !git_aware_quarantine_ready → UNCERTAIN-preserve (v1)
    # SAFE gate — ALL must hold:
    if class.deterministic_allowlisted
       && certainty == Definite_or_policy_sufficient
       && conditions H1..H12 pass (vetoes empty)
       && coverage_clean_for_class
       && category_not_suspended
       → SAFE (requires_review per policy: usually None;
                Dual only if policy explicitly marks class review-gated)
    # UNCERTAIN:
    elif identified && (certainty==Likely || minor evidence gaps)
       && quarantine_move_safe(path)          # same volume, parent writable,
                                            # dest root exists, no symlink comps
       → UNCERTAIN-quarantinable
    elif identified
       → UNCERTAIN-preserve
    else → UNKNOWN
```

`quarantine_move_safe(path)` pre-check — **v2.1 split into two predicates; BOTH required**:

```
filesystem_move_capable(path):        # can rename() succeed safely at FS level?
  statfs(src) fstypename in {apfs,...capable}; src & resolved-qroot same volume
  (VolumeKey equality, NOT mount path); qroot writable+owned by euid; depth/len OK;
  no SF_DATALESS/SF_NOUNLINK/SF_IMMUTABLE/SF_APPEND/UF_* on entry;
  estimated bytes ≤ max_bytes_per_cycle; rename probe on sibling tmp OK

operationally_move_safe(path, coverage):   # will moving break a running app?
  coverage.clean_for_safe() == true        # pids_denied==0, no fsevents drops,
                                           # fd+region sweeps completed
  no lease (any state≠expired) on path or ancestor
  no process cwd/fd/rooted inside path (fd index dev+ino match, not path string)
  artifact class ∈ move_tolerant set (caches, tmp — NOT databases, agent state,
    anything with absolute-path references like .claude projects/, worktrees)
  path not referenced by any approved/pending plan item
```

`quarantine_move_safe = filesystem_move_capable ∧ operationally_move_safe`. UNCERTAIN candidates failing the operational half → **preserve in place + report** (never moved "just in case").

Vetoes still apply as force-down before tier assignment (L1-L3 scan-time; L4-L5 at exec). `SkipReason` enum retained.

---

## 8. Quarantine v2 — transaction protocol

### 8.1 The contradiction, resolved

v1: `rename → journal.append` (journal after). §12: journal before. → v2 single protocol:

```
PHASE 1 INTENT (durable):
  journal.append({kind:"qintent", entry_id, plan_id, seq,
                  original, quarantine_path, bytes, reason,
                  tier_at_scan, evidence_hash, expires_at})
  F_FULLFSYNC(journal_fd)          # MUST succeed or abort op
PHASE 2 MOVE:
  renameatx_np(src_parent_fd, src_name, dst_parent_fd, dst_name,
               RENAME_EXCL | RENAME_NOFOLLOW_ANY)   # v2.2: ONLY atomic no-replace
                                                   # primitive. NO rename(2)
                                                   # fallback — plain rename can
                                                   # replace dst. ENOENT/EEXIST →
                                                   # abort, src preserved.
                                                   # Both names resolved via pinned
                                                   # parent dirfds (no path strings).
  F_FULLFSYNC(src_parent_dir); F_FULLFSYNC(dst_parent_dir)
PHASE 3 COMMIT (durable):
  journal.append({kind:"qcommit", entry_id, result, moved_at})
  F_FULLFSYNC(journal_fd)
  SQLite: quarantine_insert(state=quarantined) in txn
```

On restart, reconcile journal vs fs (deterministic state machine):

| fs state | journal state | resolution |
|---|---|---|
| src exists, dst absent | intent, no commit | not-started → mark aborted |
| src absent, dst exists | intent, no commit | moved → write commit, index it |
| both exist | intent, no commit | ambiguous → `unknown`, alert, touch neither |
| neither exists | intent | critical → manual review, alert |

### 8.2 Layout & identity

- **Quarantine root (v2.1 redesign)**: NEVER `<mount>/.hmcm-quarantine/` — daemon runs as user; mount roots are typically not user-writable (system volume, external volumes with foreign ownership). Instead `QuarantineRootResolver` per volume:
  1. Candidates in preference order: `{volume}/Users/*/Library/Application Support/hmcm/quarantine` (boot Data volume), `{volume}/.DocumentRevisions`-style user dirs if present, `{volume}/Users/Shared/hmcm-quarantine` (Shared is world-writable but sticky — verify), a `~/.Trash`-adjacent dir is NOT used (Finder-owned).
  2. For each candidate: verify `statfs` VolumeKey == target volume, `access(W_OK)` as euid, **owner==euid AND mode 0700** (v2.2: group-writable REJECTED — another group member could plant/replace entries), not a symlink, parent owned by euid-or-root AND not group/world-writable-without-sticky (symlink-plant risk), `rename` probe succeeds (create+rename+delete a `.probe` file via dirfd).
  3. Cache resolved root per VolumeKey; re-verify on every quarantine txn (volume can be remounted).
  4. No valid root → `QuarantineRootUnavailable` → preserve+report. **No data-root fallback copy in v2.**
  5. Boot-volume note: `~/Library/Application Support/hmcm/quarantine` resolves through firmlinks to the Data volume — same APFS container as user caches, so same-volume rename holds for all `$HOME`-under candidates.
- Entry path: `<qroot>/<plan-id>/<NNN>-<sanitized-basename>`; plan-id = `YYYYMMDD-<rand6>`; basename sanitized `[A-Za-z0-9._-]`, >100 bytes → hash-suffix; total path <1024.
- `QuarantineEntry` schema v2 adds: `volume_id`, `fs_fsid`, `src_parent_dev/ino` (for restore verification), `journal_seq`.

### 8.3 Retention & purge v2

Entry becomes purge-eligible at `expires_at` (7d default) AND only when ALL hold:

0. **v2.2 capacity gates (pre-quarantine, not just purge)**: total `quarantine_bytes` across volume < `quarantine.max_total_bytes_per_volume` (default 20% of volume or 100GB); per-op bytes ≤ `max_bytes_per_cycle`; volume headroom after move ≥ `volume_reserve_bytes` + quarantine metadata overhead (~4KB/entry). Quarantine is NEVER emergency reclaim — under critical pressure it defers like everything else (pressure may even SUSPEND new quarantine moves to protect headroom). `quarantined_bytes` and `reclaimed_bytes` reported separately in every heartbeat.

1. `check_in_quarantine(entry)` — canonical path strictly inside correct qroot, layout pattern matches, no symlink components, journal agrees (last record = commit), state=quarantined.
2. Entry bytes/manifest unchanged since move (size + mtime spot-check; full rehash only if size changed → investigate).
3. No `.hmcm-protect` marker appeared at original_path or inside entry.
4. Current policy still permits purge for this class (policy_version may have tightened → honor newest).
5. No active lease referencing entry or original path.
6. Volume writable, headroom OK, not read-only.
7. Purge itself = fd-relative DeleteTree semantics under qroot fd (§9) with entry cap.

Any check fails → retain, retry next sweep (min interval 10min), count `purge_deferred`. **TTL expiry alone NEVER purges.**

Restore: `QuarantineRestore` op — check_in_quarantine → collision check at original (exists ⇒ suffix-rename + notify, never overwrite) → rename back → dir fsyncs → journal+ledger. Worktree entries: N/A v1 (never quarantined).

---

## 9. Executor v2

### 9.1 DeleteTree — fd-relative implementation

```
fn delete_tree(root_canon, fingerprint, budget) -> Result<Stats>:
    root_fd = open_root_pinned(root_canon)     # §6.2 probes + F_GETPATH verify
    # pre: fingerprint revalidation (getattrlistat on root_fd vs stored)
    stack = [(root_fd, name_of_root)]
    while stack:
        (dirfd, name) = pop
        entries = getattrlistbulk(dirfd, …)    # capped per-dir
        for e in entries:
            cancel_check every 4096 entries
            if e.is_dir && !e.is_symlink:
                child = openat(dirfd, e.name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY)
                if open fails ELOOP → it's a symlink-ish → unlinkat(dirfd,name,0)
                else push (child, e.name); keep fd budget bounded (close after descend)
            else:
                unlinkat(dirfd, e.name, 0)     # files AND symlinks: link removed, target untouched
        # post-order: after children processed →
        unlinkat(parent_fd_of_dirfd, name, AT_REMOVEDIR)   # ENOTEMPTY = safe abort signal
    # root itself removed by caller's parent fd
```

Properties:
- **Symlink safety is syscall-level**: `unlinkat` never follows; a symlink swapped in mid-delete loses only the link.
- **Ancestor rename can't redirect**: walk is fd-relative; renaming `/a/b` to `/a/b2` mid-walk doesn't change where we delete (we hold the fd). Documented residual: attacker can still swap entries *inside* the pinned tree — bounded by entry cap + post-delete verification + the fact that targets are inside an already-approved root.
- `AT_REMOVEDIR` on non-empty dir fails `ENOTEMPTY`/`EEXIST` → abort that branch, report, don't force.
- Entry caps: `max_entries` per op (default 2M), `max_entries_per_dir` (50k), depth ≤64.
- `SF_DATALESS`/`SF_NOUNLINK`/`SF_IMMUTABLE`/`SF_APPEND`/`UF_IMMUTABLE`/`UF_APPEND` entries: **veto the whole deletion unit** — skip the tree, mark `ContainsProtectedDescendant`, REPORT_ONLY. Deleting a dataless placeholder severs the link to user data (materialization may be remote); deleting an immutable/nounlink entry fails anyway mid-tree leaving partial state. Never unlink "just to be tidy".
- Honest limit documented: **best-effort, not race-atomic** — same-UID attacker with precise timing can still cause deletion of swapped-in content inside the approved root; mitigations = caps, fingerprint re-checks, post-verify. No macOS API does better (no openat2-pinned delete).

### 9.2 Deletion-unit policy per class

| Class | Unit | Partial-failure behavior |
|---|---|---|
| `target/` (cargo), `node_modules`, `.venv`, `dist`, `build` | whole tree, atomic-ish intent | abort at first unverifiable entry; keep remainder; retry next cycle fresh |
| `DerivedData/<App>` | per-app subdir | per-subdir independent |
| caches (`~/Library/Caches/<app>`) | per-app dir | per-dir; NEVER whole `~/Library/Caches` |
| log files | TruncateLog op | n/a |
| tool caches | PruneToolCache op | tool's own semantics |

Rule: an op declares `deletion_unit` + `partial_policy ∈ {abort_all, keep_remainder, per_unit}`. `abort_all` for anything containing mixed provenance; `keep_remainder` only for pure-regenerable trees.

### 9.3 Op dispatch v2

| CleanOp | Mechanism | Gate |
|---|---|---|
| DeleteTree | §9.1 fd-relative | H1-H12 + fingerprint |
| DeleteEmptyDirs | post-order `unlinkat(AT_REMOVEDIR)` under pinned root fd, depth-capped | same revalidation as DeleteTree; root containment verified |
| TruncateLog | `renameatx_np(RENAME_EXCL)` rotate + create, or ftruncate keep-tail | file-only, fingerprint, no symlink |
| PruneToolCache | fixed argv table §11, no-shell, timeout, env scrubbed | tool classification + no-active-tool-process + caps |
| GitWorktreeRemove | `git worktree remove` (never --force) | worktree state machine + dual review |
| GitWorktreePrune | REPORT_ONLY v1 (v2.2) — list candidates, never auto-prune | dry-run→prune race; no per-path args |
| QuarantineMove | §8 transaction | quarantine_move_safe pre-check |
| PurgeQuarantineEntry | §8.3 chain + §9.1 under qroot fd | all 7 checks |
| QuarantineRestore | §8.3 inverse | check_in_quarantine |

**Removed vs v1:** `DeleteEmptyDirs` now carries same fingerprint/revalidation contract as DeleteTree (review fix). Cross-volume copy path **deleted** — no such op exists.

### 9.4 Rate limits & breaker (unchanged concept, tightened)

Per-kind hourly caps, per-cycle byte/item budgets, volume reserve check pre-op (defer, never partial), 3-consecutive-failure circuit breaker → suspend kind 1h → possible `fallback_safe` mode. `unrecorded` ops (journal commit failed post-mutation) → reconcile sweep + alert; **never start a new destructive op while `unrecorded` ops are unresolved** (review fix: no mutate-before-audit).

---

## 10. Git worktree protocol v2

### 10.1 v1 ruling

UNCERTAIN worktrees: **preserve in place + report**. No generic quarantine. SAFE-eligible worktree cleanup (fully merged, clean, unlocked, idle past all thresholds, dual-review approved) may use `GitWorktreeRemove` — git-native, admin dir cleaned by git itself.

### 10.2 Git-aware quarantine — **DEFERRED, NOT IN V1 (v2.2 ruling)**

*v1/v2 implementation scope: worktrees are inventory + classify + report ONLY.*
No code path may quarantine or copy a worktree's admin dir. Rationale (external
review): `worktree lock` does not freeze concurrent git writers; admin-dir copy
lacks a defined protocol for mid-copy mutation, locks, xattrs/ACLs, hardlinks,
source-B disposition, and restore collision; B-original handling is unspecified.
This section is retained as a **design note for a future version** — do not
implement from it. Until a protocol survives the full crash+concurrency matrix,
UNCERTAIN worktrees = preserve + report, period.

A worktree spans TWO locations that must move as a unit:

```
A = <worktree-dir>/           (files + .git FILE "gitdir: <abs admin path>")
B = <repo>/.git/worktrees/<id>/  (gitdir=abs back-pointer, commondir=../..,
                                 HEAD, index, ORIG_HEAD, MERGE_*, logs/, locked)
```

Protocol (all verified against git ≥2.30 semantics):

```
1. eligibility: state==StaleCandidate|Reclaimable, NOT locked, NOT bare,
   no populated submodules (move/remove refuse), dual-review approved
2. git -C <wt> worktree lock --reason "hmcm-quarantine-<ts>"   # v2.1 clarification:
      # lock here is CORRECT — it only blocks git-side prune/move/remove while we
      # hold the entry; it does NOT interfere with file-level quarantine rename.
      # (The REMOVE path must NOT use git lock — see GitWorktreeRemove rules.)
3. journal INTENT (qintent-worktree: records BOTH paths + fingerprints)
4. same-volume only: rename A → qroot/<plan>/<seq>-<name>
                   AND copy B → qroot/<plan>/<seq>-admin-<id>/  (admin dir is
                   small; must be captured — contains index/HEAD state)
   cross-volume → NOT SUPPORTED (skip, preserve)
5. dir fsyncs both parents; journal COMMIT
6. restore: rename A back to ORIGINAL path (preferred — zero git surgery);
   copy B back to original admin path; verify git worktree list shows
   entry non-prunable; journal+ledger
   (v2.2: `git worktree unlock` ONLY if journal proves HMCM created that lock
    under this transaction ID — NEVER unlock a pre-existing/user lock.
    In v1 remove path we don't git-lock at all, so this branch is N/A.)
   (alternative: restore to new path + `git worktree repair <path>` —
    repair since git 2.30 fixes both pointers; avoid on copied-repo edge
    cases per upstream bug)
7. NEVER let `git worktree prune` see the missing entry while quarantined
   (lock prevents; also our purge of admin copy is manual)
```

What quarantine preserves: uncommitted changes, staged index, ignored files (.env!), in-progress merge/rebase state, lock reason, reflog. What it does NOT need to preserve: branch commits (shared object store), remotes.

Submodule worktrees: **excluded** from auto-quarantine (git refuses move/remove; manual repair can't fix submodule internals).

### 10.3 Worktree evidence (corrected commands)

```
git -C <repo> worktree list --porcelain -z        # NUL-safe; fields:
   # worktree <path> / HEAD <sha> / branch <ref>|detached / bare /
   # locked[ reason] / prunable <reason>
# per worktree:
git -C <wt> status --porcelain --ignored=matching  # dirty+untracked+ignored
git -C <wt> ls-files --others --ignored --exclude-standard --directory
   # every ignored entry must match regenerable_patterns else IgnoredNonRegenerable
git -C <wt> rev-list --count HEAD --not --remotes  # unpushed (works detached)
   # FALSE-POSITIVE after squash-merge → pair with:
git -C <wt> cherry -v <upstream> HEAD              # patch-id: '-' = already upstream
git -C <wt> merge-base --is-ancestor HEAD <main>   # merged (merge/ff only)
   # squash → tree-equality / simulated-merge checks (worktrunk 6-condition)
# in-progress state: admin dir MERGE_HEAD|REBASE_HEAD|CHERRY_PICK_HEAD|rebase-merge/
git -C <wt> rev-parse --path-format=absolute --git-dir --git-common-dir
   # NEVER hand-construct .git/worktrees/<id>; env overrides respected
```

State machine (from v1, retained): Active → SuspectedIdle → StaleCandidate → Reclaimable, with Deleted/Protected/Unknown. Transitions require multi-signal evidence; lease expiry alone → SuspectedIdle + grace period.

---

## 11. Tool-prune classification (research-verified)

| Tool | Command | Class | Conditions |
|---|---|---|---|
| npm | `cache clean --force` | AUTO-SAFE | no npm procs; prefer `cache verify` monthly |
| pnpm | `store prune` | AUTO-SAFE | canonical correct primitive (unreferenced only, hardlink-safe) |
| yarn v1 | `cache clean` | AUTO-SAFE | global cache path only |
| yarn ≥2 | — | POLICY-SCOPED | `.yarn/cache` may be committed zero-install; only `--mirror` global |
| bun | `pm cache prune` | AUTO-SAFE | NOT `cache rm` (breaks globalStore symlinks) |
| brew | `cleanup --prune=all` | **POLICY-SCOPED** (v2.1 downgrade) | brew cleanup also removes OLD VERSIONS of installed formulae + stale locks, not just downloads — needs explicit policy opt-in + no-brew-procs gate; never `autoremove` (can drop in-use deps) |
| go | `clean -cache -testcache` | POLICY-SCOPED | no active go build/test; `-modcache` stricter (offline builds) — default OFF |
| cargo | target/ dirs | via DeleteTree per-project | CACHEDIR.TAG + no cargo/rustc procs; `cargo-cache` tool optional v2; NEVER `~/.cargo/bin`, `~/.rustup` |
| uv | `cache prune` | POLICY-SCOPED | check `link-mode!=symlink` in project configs; prefer prune>clean; no `--force` while uv runs |
| pip | `cache purge` | AUTO-SAFE | wheels+http only |
| gem | `cache/*.gem` delete | AUTO-SAFE (files) | `gem cleanup`/`bundle clean` = POLICY-SCOPED (uninstalls gems) |
| composer | `clear-cache --gc` | AUTO-SAFE | prefer `--gc`; full clear acceptable |
| gradle | `~/.gradle/caches`+`wrapper/dists` | POLICY-SCOPED | no daemons/IDE sync; keep properties/init.d/jdks |
| maven | `~/.m2/repository` | REPORT-ONLY leaning scoped | `mvn install`ed artifacts + private repos lost; age-based subdir pruning only |
| docker | `builder prune -f`, `image prune -f` (dangling) | **POLICY-SCOPED** (v2.1 downgrade) | dangling images may still be useful for offline/build workflows; build cache loss raises rebuild cost — opt-in only; `image prune -a`, `system prune` → POLICY-SCOPED; **`--volumes`/`volume prune` NEVER** |
| xcode | DerivedData, DeviceSupport-old, CoreSimulator/Caches | AUTO-SAFE w/ gate | no xcodebuild/swift-frontend/indexbuild/Simulator procs; Archives/iOS DeviceSupport-current/Devices NEVER |
| HF hub | `hf cache rm/prune` | POLICY-SCOPED | CLI only — raw blob deletion breaks snapshot symlinks; NEVER manual |
| ollama | `ollama rm <model>` | POLICY-SCOPED | explicit list only; orphan-blob audit REPORT-ONLY; raw blobs NEVER |
| playwright | `playwright uninstall`/GC | POLICY-SCOPED | version-pinned dirs; hermetic `PLAYWRIGHT_BROWSERS_PATH=0` installs = project files |
| android | IDE caches | AUTO-SAFE | AVDs/system-images REPORT-ONLY (use avdmanager/sdkmanager) |

Every PruneToolCache op records: tool version detected, exact argv, stdout/stderr tail, measured delta. Unknown tool version → REPORT_ONLY until adapter updated.

---

## 12. Storage & durability v2

### 12.1 Authority model

- **JSONL journal (`quarantine/journal.jsonl`) + ledger (`ledger/*.jsonl`) = authoritative.** Append-only, one JSON/line, `write_all` + **`fullfsync(fd)`** — a dedicated helper issuing `fcntl(fd, F_FULLFSYNC)` directly (Rust `sync_all()` is plain `fsync()` and is NOT equivalent). Journal INTENT/COMMIT and all quarantine-txn records **require** `fullfsync` success; ENOTSUP/EINVAL on the volume → abort the op, no mutation. Degraded plain-`fsync()` fallback is permitted ONLY for non-authoritative telemetry (pressure samples, heartbeats) and is marked `durability=degraded`.
- **SQLite = rebuildable index** for queries (candidates, leases, sessions, reviews, plans-mirror). `synchronous=NORMAL` acceptable BECAUSE authority is JSONL; on open run `quick_check`; rebuild from ledger/journal on corruption.
- Per-record checksum (crc32c) + optional hash chain `prev_hash` for tamper-evidence; torn tail truncated on open.

### 12.2 Fixed bugs

- `leases` PK → `session_id TEXT NOT NULL DEFAULT ''` in composite PK (SQLite can't do expressions in PK).
- Pragma set: `journal_mode=WAL; synchronous=NORMAL; foreign_keys=ON; busy_timeout=5000; wal_autocheckpoint=1000; temp_store=MEMORY; fullfsync=ON` (fullfsync helps even at NORMAL for checkpoint writes).
- Store failure policy: **no destructive op starts while journal/audit write path is unhealthy** (`ledger_health != ok` ⇒ exec-worker refuses new ops, scan continues read-only).

### 12.3 Durable write patterns (verified sequences)

```
ledger append (authoritative): write_all(line) → fullfsync(fd)   # REQUIRED, no fallback
ledger append (telemetry):     write_all(line) → sync_all()      # fsync ok; degraded flag if ENOTSUP
new segment:          create → write → fullfsync(file) → fullfsync(dir)
atomic JSON (state/plans/config):
                      tmp=dir/.name.tmp-PID-SEQ → write → fullfsync(file)
                      → rename → fullfsync(dir)
quarantine txn:       INTENT fullfsync(journal) → rename
                      → fullfsync(src_parent_dir)+fullfsync(dst_parent_dir)
                      → COMMIT fullfsync(journal) → sqlite txn
                      # EVERY step required; any ENOTSUP → abort before mutation
fd-pinned delete:     INTENT fullfsync(journal) → unlinkat loop
                      → fullfsync EVERY directory fd whose entries changed
                        (v2.2: STRICT ONLY — "pragmatic top-parents" option
                        REMOVED; syncing only the top parent does NOT prove
                        inner dir metadata durable. Dirfds recorded in journal
                        NOTE record; if any changed-dir fsync fails → op aborts
                        BEFORE COMMIT, partial state reported honestly)
                      → COMMIT fullfsync(journal)
cross-volume:         DOES NOT EXIST in v2
```

`fullfsync(fd)` helper: `fcntl(fd, F_FULLFSYNC)`; returns Err on ENOTSUP/EINVAL/ENOTTY → caller decides abort vs degrade per record class. Directory fsync uses the same helper on a dir fd opened `O_RDONLY` — verify F_FULLFSYNC semantics on dirs during Phase-0 probe (may behave differently than files; probe both).

### 12.4 Recovery on open

1. Truncate torn JSONL tail (last line fails parse/checksum).
2. Replay journal intents vs fs → resolve per §8.1 table.
3. `quick_check` SQLite; rebuild index tables from JSONL if corrupt.
4. Leases: expire by monotonic TTL; sessions: reconcile with live PIDs.
5. Candidates table: drop rows with stale cycle_id (>7d).
6. Emit `daemon_started` + `recovery_report` ledger records.

---

## 13. Daemon, IPC, CLI, launchd v2

### 13.1 Process model (retained, minor edits)

Single `hmcm` binary. `hmcm daemon` runs the loop; `hmcm <cmd>` talks IPC. Threads: scheduler, pressure-tick (15s), FSEvents→dirty marks, worker pool {scan, classify, review-dispatch, regret-sweep}, **exec-worker (single)**, **store-worker (single)**, lease-sweeper, quarantine-maintainer, ipc-server, self-monitor. All channels bounded; `try_send` overflow → drop low-priority + metric.

### 13.2 IPC (length-prefixed frames per §25.2 — single canonical spec; auth verified)

`~/Library/Application Support/hmcm/hmcm.sock`, dir 0700, socket 0600. `getpeereid()` on accept → require `euid == getuid()` (and egid match or wheel). No abstract namespace on macOS — path socket only. `LOCAL_PEERPID` recorded for audit. Commands: same 22 as v1 minus nothing; `shutdown` performs drain → `launchctl bootout` self or exit-nonzero per KeepAlive choice.

### 13.3 Single instance

`flock(LOCK_EX|LOCK_NB)` on `<data_root>/daemon.lock` (0600), held for process lifetime, CLOEXEC so children don't inherit. Released automatically on death — no stale lock. PID written inside for diagnostics only.

### 13.4 launchd plist v2 (corrected)

```xml
<key>Label</key><string>ai.hmcm.daemon</string>
<key>ProgramArguments</key><array>
  <string>~/.local/bin/hmcm</string><string>daemon</string>
  <string>--config</string><string>~/.config/hmcm/guardian.yaml</string>
</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>            <!-- always-on; NOT SuccessfulExit:false -->
<key>ThrottleInterval</key><integer>10</integer>
<key>ExitTimeOut</key><integer>35</integer>   <!-- > shutdown_timeout_secs(30) -->
<key>ProcessType</key><string>Standard</string>
<key>Nice</key><integer>10</integer>
<key>LowPriorityIO</key><true/>
<key>StandardOutPath</key><string>.../launchd.out.log</string>
<key>StandardErrorPath</key><string>.../launchd.err.log</string>
```

Shutdown: IPC `shutdown` → drain ≤30s → daemon `launchctl bootout gui/$(id -u)/ai.hmcm.daemon` then exit (KeepAlive=true would otherwise restart). `service uninstall` = bootout + rm plist. Do NOT use WatchPaths/QueueDirectories (lossy). App Nap N/A for agents; 15s tick survives coalescing.

### 13.5 Notifications v2

- **Baseline audit**: `os_log` subsystem `ai.hmcm.daemon`, categories executor/quarantine/notify/forecast — `log show --predicate 'subsystem=="ai.hmcm.daemon"'`.
- **User banner**: `osascript -e 'display notification …'` best-effort (may need one-time Script Editor notification permission; silent-fail possible → record `delivered|denied|unknown` in ledger).
- **Optional upgrade**: detect `terminal-notifier` → use if present; post-v1: tiny `HmcmNotifier.app` for UNUserNotificationCenter (needs bundle+signing).
- Rate limit: 1/category/hour unless critical (avail <5%).

### 13.6 CLI (unchanged surface, one binary)

`hmcm daemon|scan|status|plan|approve|reject|cancel|verify|quarantine|lease|review|advise|doctor|service|config|policy|ledger|hook|completion`. `--no-daemon` scan is observe-only always. Exit codes retained.

---

## 14. Agent integration v2 — devin / claude / codex (user-prioritized)

### 14.1 Verified surfaces

| Agent | Lifecycle push | Session registry (poll fallback) | Worktree dirs | Payload cwd signal |
|---|---|---|---|---|
| **Claude Code** | `~/.claude/settings.json` hooks: SessionStart/End, WorktreeCreate/Remove, PostToolUse… (merge-safe, async ok) | `~/.claude/sessions/<id>.json` `{pid,sessionId,cwd,status}` + `claude agents --json` | `<repo>/.claude/worktrees/` | `cwd` field in every hook payload |
| **Codex** | `~/.codex/hooks.json` or `[[hooks.Event]]` in config.toml — SessionStart/End, Stop, Pre/PostToolUse (NEW, needs one-time trust review) | `$CODEX_HOME/sessions/YYYY/MM/DD/rollout-*.jsonl` mtimes; no live registry | `$CODEX_HOME/worktrees/` | `cwd` in payload |
| **Devin CLI** | `~/.config/devin/config.json` hooks key or `.devin/hooks.v1.json` — 8 events incl. SessionStart/End; strict event names | `~/Library/Application Support/devin/cli/sessions.db` (SQLite WAL: `working_directory`,`last_activity_at`,`hidden`) + `session_locks/<slug>.lock`→PID liveness | none itself; Desktop uses `~/.windsurf/worktrees/` | `DEVIN_PROJECT_DIR` env in hooks |

Common payload shape (de-facto standard): `{session_id, cwd|DEVIN_PROJECT_DIR, hook_event_name, source|reason}`.

### 14.2 Lease protocol v2

```
hook shim (per agent, ~30-line script/binary):
  stdin JSON → extract {agent, session_id, cwd, event}
  → IPC lease_acquire|lease_heartbeat|lease_release to hmcm.sock
  → ALWAYS exit 0, never block agent (async where supported)

lease record: {path=canon(cwd or worktree), owner=agent, session_id,
               kind=AgentSession, acquired_at, heartbeat_at, expires_at}
TTL: default 900s, heartbeat extends (debounced ≥60s per session),
     max total 24h per lease_id — sessions living >24h get lease ROTATION
     (new lease_id, same session_id, continuity noted in agent_meta;
     sweeper treats rotation as continuous evidence, never a gap);
     sweeper expires → SUSPECTED_IDLE grace (7d) →
     STALE_CANDIDATE — never instant delete
cleanup lock: during CleanOp on P, meta lock:<canon(P)> denies new leases
daemon-side verification: lease claims cross-checked vs sessions.db /
     ~/.claude/sessions / proc cwd — a lease without live process+recent
     heartbeat still expires normally (leases are evidence, not truth)
```

Hook installer: idempotent JSON merge (dedup by `hmcm` substring), `.bak` backup, `--dry-run`, `--doctor` verify. Per-agent adapter files under `hmcm/agent/hooks/`.

**Fallback (no hooks)**: FSEvents on agent dirs + sessions.db/`~/.claude/sessions` polling + proc cwd scan — covers crashed sessions, cloud sessions (no SessionEnd), pre-install sessions.

Backlog (post-v1): Cursor, Gemini, OpenCode(plugin/db), Goose, Droid, Continue — research data preserved in agent report.

---

## 15. Edge cases v2 (delta vs v1's 60)

New/changed:
- **E-journal**: intent-without-commit recovery states (§8.1) — tested by crash-injection at each phase boundary.
- **E-crossvol**: quarantine unavailable → preserve+report; NEVER copy-quarantine.
- **E-worktree**: plain rename forbidden; git-aware protocol only; submodule worktrees excluded.
- **E-dataless**: SF_DATALESS → report_only; never read (materialization); delete frees ~0.
- **E-clone**: st_blocks overcounts; private_bytes est has caveats; batch clone delete not safely additive → use allocated upper bound for expectations, measured delta for truth.
- **E-stdev**: APFS volume groups share st_dev → volume identity via mount/UUID.
- **E-firmlink**: /Users,/private,/Library are firmlinks (not /tmp,/var,/etc which are symlinks); canonicalize resolves; statfs reports Data volume.
- **E-case**: APFS case-insensitive+preserving, normalization-insensitive (NOT NFD-stored) → capability-driven compare via ATTR_VOL_CAPABILITIES.
- **E-tcc**: Files&Folders prompts per-folder; FDA needs stable codesign; denial ⇒ coverage flag ⇒ no SAFE.
- **E-fsfallback**: F_FULLFSYNC ENOTSUP on exotic volumes → degraded flag.
- **E-keepalive**: shutdown must bootout self (KeepAlive=true).
- **E-nfs**: no FSEvents on network volumes; mutation on network volumes = REPORT_ONLY v1.
- **E-apfsquota**: effective headroom = min(container avail, quota remaining).
- **E-purgeconf**: signed deltas only; confounded measurements flagged; concurrent ops on same container serialize measurement windows.

Retained from v1 (still valid): PID reuse, zombie exclusion, sleep/wake FSEvents gap, clock skew (monotonic TTLs), config corruption→last-good, policy tighten mid-cycle→PolicyChanged skip, hook storms→debounce, reviewer unavailability→defer, plan expiry, approve-after-downgrade recheck, emergency uses SAFE-cache only.

---

## 16. Threat model v2 (delta)

| Threat | v2 mitigation |
|---|---|
| fd-relative escape | O_NOFOLLOW_ANY + F_GETPATH verify + (26+) O_RESOLVE_BENEATH runtime probe; unlinkat never follows symlinks |
| mid-delete entry swap | entry caps, post-order ENOTEMPTY abort, post-verify, journal reconcile; documented best-effort ceiling |
| journal torn tail | per-record crc32c + hash chain; truncate-on-open; intent/commit state machine |
| quarantine escape | check_in_quarantine: canonical-inside-qroot + layout regex + no-symlink-components + journal agreement |
| worktree metadata loss | git-aware two-sided quarantine or preserve-only; never generic move; lock-before-hide |
| TCC blind spot | coverage.tcc flags → tier ceiling UNCERTAIN; doctor reports fda_missing |
| other-user/root file use | pids_denied coverage → no SAFE; document limitation honestly |
| dataless materialization | SF_DATALESS pre-check before ANY read/hash/copy |
| tool-prune semantic drift | per-tool version gate; unknown version → report_only; NEVER-list enforced in adapter validation |
| reviewer injection | bundle JSON-encoded; fixed prompts; schema-validated output; advisory-only ratchet |
| launchd restart-loop | ThrottleInterval 10s; circuit breaker; self-monitor degrade |
| flock inheritance | CLOEXEC on lock fd |

---

## 17. Testing v2 (delta)

New required suites:
- **fd-walker**: synthetic trees with symlink farms, hardlink webs, mid-walk renames (injector thread), dataless-flagged fake entries, deep nesting, 1M-entry perf.
- **journal-crash**: kill -9 at each phase boundary (post-intent, mid-rename, post-commit-pre-sqlite) → recovery produces exactly one consistent state.
- **quarantine-txn**: same state matrix on real APFS tempdir; cross-volume attempt → assert preserve+report.
- **worktree-git**: real repos — clean/dirty/unpushed/squash-merged/locked/detached/submodule worktrees; state classification + report-only verification; `git worktree list` non-prunable after any restore path exercised. (v2.2: NO quarantine roundtrip test — that protocol is deferred, §10.2.)
- **tool-prune**: fake tool binaries asserting exact argv + env scrub; classification table unit tests; NEVER-list compile-time assertion test.
- **forecast**: replayed volume_sample fixtures; hysteresis transitions; container-dedup.
- **coverage**: fake proc sources with EPERM mixes → assert tier ceiling.
- **property**: unlinkat-symlink semantics (model test), quarantine roundtrip hash-equality, fingerprint sensitivity, mode machine reachability, lease TTL monotonicity.
- **shadow/canary**: unchanged — 7d observe → canary tool-prune-only → SAFE enforce; `hmcm replay` regression diffs.

---

## 18. Roadmap v2 (per review ordering)

| Phase | Content | Exit criteria |
|---|---|---|
| **0. Spec validation** | this doc; resolve open questions §19; macOS capability probes on real hardware (O_RESOLVE_BENEATH, getattrlistbulk, F_FULLFSYNC on dirs, proc flavors, TCC behavior) | probe report; spec sign-off |
| **1. Read-only inventory daemon** | sampler+forecast(simple), walker(fd), classifiers, adapters, evidence store, IPC status/scan_now, heartbeat ledger, doctor | `hmcm scan` on real Mac: candidates+verdicts+coverage; ZERO mutations; 7d soak |
| **2. Deterministic SAFE cleanup** | exec DeleteTree/DeleteEmptyDirs/TruncateLog + fd-walker + revalidation + journal txn + verify + rate limits; SAFE allowlist = temp dirs + proven ecosystem artifacts only | canary on real caches; regret=0; crash tests green |
| **3. Quarantine & recovery** | §8 transaction, restore, retention sweeper, purge chain; UNCERTAIN-quarantinable classes | full lifecycle e2e; recovery matrix green |
| **4. Advanced intelligence** | worktree collector+state machine, lease/hooks (devin/claude/codex), tool-prune table expansion, review quorum (advisory), forecast data collection | worktree fixtures green; hooks live on 3 agents |
| **5. Autonomous operation** | mode transitions, SAFE enforce, UNCERTAIN quarantine, fallback_safe, self-monitor tuning | 30d incident-free enforce |

v2+ backlog: git-aware worktree quarantine, ES-entitlement root helper, cross-volume quarantine (if fidelity solved), snapshot thinning report→op, more agents, menubar app, conformal forecast (with data).

---

## 19. Open questions (post-research)

1. `O_RESOLVE_BENEATH` real behavior on macOS 15.x vs 26 (gnulib saw EACCES vs ENOTCAPABLE) — runtime probe decides; verify on target OS.
2. `RENAME_SECLUDE` semantics — undocumented; avoid unless needed.
3. `PROC_PIDFDVNODEPATHINFO` on SIP processes as root — moot v1 (no root).
4. Devin CLI macOS data root exact path (`~/Library/Application Support/devin/cli/` vs variant) — verify on target; sessions.db schema is volatile (20 migrations) → pin stable columns only.
5. Codex hooks trust-gate UX for headless install — test once on real machine.
6. `ATTR_CMNEXT_PRIVATESIZE` additive-safety for batch clone deletes — treat as estimate only.
7. F_FULLFSYNC throughput on ledger under load — benchmark; batch telemetry records if needed (intent/commit always per-record).
8. Whether `pids_denied>0` should block ALL SAFE or only non-tolerant classes — decide with shadow data.
9. Windsurf/Cline hook event names — verify before v2 adapters (not v1 scope).
10. ES entitlement approval odds for cleaner product — only pursue if v1 proves insufficient.

---

## 20. Invariant checklist v2

| # | Invariant | Enforcement |
|---|---|---|
| SI-1 | Mutation only via CleanOp through exec | sealed enum, single exec-worker |
| SI-2 | Evidence→action binding | fingerprint+evidence_hash; exec revalidation |
| SI-3 | Floor unbypassable | compiled globs post-canonicalization |
| SI-4 | UNCERTAIN never auto-deleted | quarantine-or-preserve only |
| SI-5 | Verdicts justified | basis/alternatives/factors; phrase gate |
| SI-6 | Unknown/insufficient coverage ≠ Safe | coverage object + tier ceiling |
| SI-7 | Purge revalidates quarantine membership | check_in_quarantine 7-point chain |
| SI-8 | Review advisory-only | one-way ratchet |
| SI-9 | Serialized mutations | single exec-worker |
| SI-10 | Durable intent before mutate | journal F_FULLFSYNC ordering |
| SI-11 | Honest accounting | signed measured deltas; est≠measured |
| SI-12 | Floor survives config failure | compiled + last-good + observe fallback |
| SI-13 | SAFE = deterministic only | no statistical/AI promotion path |
| SI-14 | fd-relative or journaled mutation | no path-based recursive delete |

---

*End of spec v2. Research evidence base: 8 subagent reports (fd-ops, git-worktree, file-usage, APFS, package-prune, agent-hooks, devin-cli, durability) — all claims above cite verified macOS APIs/docs; items marked for runtime probe are listed in §19.*

---
---

# PART II — IMPLEMENTATION DETAIL (v2-corrected)

> Implements the v2 decisions above. Where v1 detail survives it is corrected; where v2 changed semantics it is rewritten.

## 21. Core types (`hmcm-core`)

Types, traits, pure helpers only. No I/O, no fs, no process, no wall-clock (time via `Clock`).

### 21.1 Identity, fingerprints, fs metadata

```rust
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FsIdentity { pub dev: u64, pub ino: u64, pub kind: FsKind }
// dev/ino kept for fingerprinting but NEVER volume identity
// (APFS volume groups share st_dev). Volume identity = VolumeKey.

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathFingerprint {
    pub canonical_path: PathBuf,
    pub identity: Option<FsIdentity>,
    pub size_bytes: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub link_id: Option<u64>,        // ATTR_CMNEXT_LINKID — preferred over ino
    pub computed_at: Timestamp,
}
impl PathFingerprint {
    pub fn still_matches(&self, meta: &FsMeta) -> bool;
    pub fn short_id(&self) -> String;   // sha256[..12]
}

/// Per-file metadata via getattrlistbulk/getattrlist.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FsMeta {
    pub name: OsString,
    pub kind: FsKind,                 // File|Dir|Symlink|Other
    pub logical_data_bytes: u64,      // st_size / ATTR_FILE_DATALENGTH
    pub logical_allfork_bytes: u64,   // ATTR_FILE_TOTALSIZE (incl resource fork)
    pub allocated_bytes: u64,         // ATTR_FILE_ALLOCSIZE or st_blocks*512 — UPPER BOUND
    pub private_bytes_est: Option<u64>,// ATTR_CMNEXT_PRIVATESIZE — clone/snapshot-aware est
    pub fs_flags: FsFlags,
    pub ext_flags: Option<u64>,       // EF_IS_SPARSE|EF_IS_PURGEABLE|EF_SHARES_ALL_BLOCKS…
    pub clone_id: Option<u64>,
    pub clone_refcnt: Option<u32>,
    pub dataless: bool,               // derived: fs_flags & SF_DATALESS
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub nlink: u32,                 // v2.1: st_nlink — needed to prove no hardlink escapes the cleanup unit
    pub volume_id: VolumeId,
    pub file_id: u64,                 // ATTR_CMNEXT_LINKID or ino fallback
}

bitflags! {
    /// Values verified against XNU `sys/stat.h` (v2.1 fix — SF_* were
    /// previously mis-declared with UF_* values).
    /// Probe test must assert each bit against SDK headers on target OS.
    pub struct FsFlags: u32 {
        const UF_NODUMP      = 0x0000_0001;
        const UF_IMMUTABLE   = 0x0000_0002;
        const UF_APPEND      = 0x0000_0004;
        const UF_OPAQUE      = 0x0000_0008;
        const UF_COMPRESSED  = 0x0000_0020;
        const UF_TRACKED     = 0x0000_0040;
        const UF_DATAVAULT   = 0x0000_0080;
        const UF_HIDDEN      = 0x0000_8000;
        const SF_ARCHIVED    = 0x0001_0000;
        const SF_IMMUTABLE   = 0x0002_0000;   // system-level: even root can't modify w/o clearing
        const SF_APPEND      = 0x0004_0000;
        const SF_RESTRICTED  = 0x0008_0000;
        const SF_NOUNLINK    = 0x0010_0000;   // v2.1: added — blocks unlink/rename of entry
        const SF_SNAPSHOT    = 0x0020_0000;
        const SF_FIRMLINK    = 0x0080_0000;
        const SF_DATALESS    = 0x4000_0000;
    }
}

/// v2.2: THE single veto set — walker, classifier, planner, L4 revalidation,
/// quarantine_move_safe, and DeleteTree descendant audit ALL use this const.
/// No section may keep its own flag list.
pub const HARD_VETO_FLAGS: FsFlags = FsFlags::SF_DATALESS
    .union(FsFlags::SF_NOUNLINK)
    .union(FsFlags::SF_IMMUTABLE)
    .union(FsFlags::SF_APPEND)
    .union(FsFlags::UF_IMMUTABLE)
    .union(FsFlags::UF_APPEND);
// SF_FIRMLINK is NOT a veto — it resolves to alias target then re-checks.
// SF_RESTRICTED/SF_SNAPSHOT/SF_ARCHIVED: informational, not vetoes.

### 21.2 Volume identity & samples (corrected)

```rust
/// Volume identity — NEVER st_dev (shared across APFS volume groups).
/// v2.1: PartialEq/Eq/Hash are HAND-IMPLEMENTED over
/// (fstypename, mount_uuid, container_id) only — mount location is display-only.
#[derive(Clone, Serialize, Deserialize)]
pub struct VolumeKey {
    pub fstypename: String,           // "apfs" | "hfs" | "exfat" | "smbfs" …
    pub mount_uuid: Option<String>,   // ATTR_VOL_UUID — stable identity
    pub container_id: Option<String>, // APFS container reference if known
    // v2.1: mount_point is display-only metadata — NOT part of identity.
    // (automount/remount can change the path; uuid is the stable key)
    pub mount_point_display: Option<PathBuf>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct VolumeSample {
    pub volume: VolumeKey,
    pub ts: Timestamp,
    pub container_total_bytes: u64,   // f_blocks*f_bsize — shared pool on APFS
    pub container_free_bytes: u64,    // f_bfree*f_bsize — diagnostic only
    pub container_avail_bytes: u64,   // f_bavail*f_bsize — HEADROOM = forecast input
    pub volume_used_bytes: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub reserve_bytes: Option<u64>,
    pub purgeable_est_bytes: Option<u64>,
    pub fs_kind: FsKind,
    pub fs_caps: FsCaps,
    pub read_only: bool,
    pub coverage: SampleCoverage,
}

bitflags! {
    pub struct FsCaps: u32 {
        const CASE_SENSITIVE   = 1<<0;   // VOL_CAP_FMT_CASE_SENSITIVE
        const CASE_PRESERVING  = 1<<1;
        const CLONE            = 1<<2;
        const SNAPSHOT         = 1<<3;
        const SPARSE_FILES     = 1<<4;
        const RENAME_SWAP      = 1<<5;
        const RENAME_EXCL      = 1<<6;
        const COPYFILE         = 1<<7;
        const PUNCHHOLE        = 1<<8;
        const XATTR            = 1<<9;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PressureLevel { Green, Yellow, Orange, Red, Critical, Unknown }
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trigger { Clear, EarlyWarning, DeepScan, PreemptiveCleanup, EmergencyReclaim }
```

### 21.3 Coverage (mandatory — SI-6 enforcement)

```rust
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub pids_seen: u32,
    pub pids_denied: u32,             // EPERM — other users/root/SIP
    pub fd_sweep_completed: bool,
    pub region_sweep_completed: bool,
    pub fsevents_dropped: bool,       // MustScanSubDirs/KernelDropped/UserDropped
    pub tcc_fda: Option<bool>,        // None=untested, Some(false)=denied/missing
    pub tcc_folders_denied: Vec<PathBuf>,
    pub network_volumes_skipped: u32,
    pub scan_completed_at: Timestamp,
    pub roots_covered: Vec<PathBuf>,
    // v2.1: per-root observation windows — fs_idle_days can only be claimed
    // for roots with CONTINUOUS FSEvents coverage since (now - fs_idle_days)
    // and no drop flags in that window. Fresh install ⇒ window starts at
    // install; no retroactive history exists.
    pub root_windows: Vec<RootWindow>,
    // budget exhaustion is coverage loss, not silence:
    pub subtrees_skipped_budget: u32,   // depth/entry/fd caps hit
    pub subtrees_scan_error: u32,       // EACCES/ENOTDIR walk failures
}
pub struct RootWindow {
    pub root: PathBuf,
    pub fsevents_since: Timestamp,      // stream start (resume point after restart)
    pub last_event_id: u64,             // FSEventStreamEventId for resume
    pub drops_in_window: u32,
    pub gap_detected: bool,             // event-id jump / MustScanSubDirs
    pub observed_days: f64,             // min over (now - fsevents_since, gap-free span)
}
impl Coverage {
    /// v1 conservative rule: pids_denied>0 || fsevents_dropped
    /// || !fd_sweep_completed ⇒ tier ceiling UNCERTAIN (no SAFE).
    pub fn clean_for_safe(&self) -> bool;
    pub fn tier_ceiling(&self) -> Tier;
}
```

### 21.4 Evidence, verdicts, skip reasons

```rust
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub path: PathBuf,
    pub canonical: PathBuf,
    pub fingerprint: Option<PathFingerprint>,
    pub category: ArtifactCategory,
    pub size_bytes: u64,
    pub allocated_bytes: u64,
    pub reclaimable_bytes_est: u64,   // ESTIMATE — labeled as such
    pub newest_file_mtime: Option<Timestamp>,
    pub file_count: u64,
    pub structural: StructuralSignals,
    pub git: Option<GitEvidence>,
    pub processes: Vec<ProcessRef>,
    pub leases: Vec<LeaseRef>,
    pub fs_flags: FsFlags,
    pub dataless: bool,
    pub volume: VolumeKey,
    pub coverage: Coverage,
    pub adapter_class: Option<AdapterClass>,
    pub collected_at: Timestamp,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub tier: Tier,
    pub certainty: Certainty,         // ranking aid — never creates SAFE (SI-13)
    pub confidence: f32,
    pub basis: String,
    pub alternatives: Vec<String>,
    pub factors: Vec<FactorContribution>,
    pub vetoes: Vec<SkipReason>,
    pub requires_review: ReviewLevel, // None|Single|Dual
    pub safe_eligible: bool,          // deterministic gates ALL passed
    pub quarantine_eligible: bool,    // same-volume move provably safe
    pub policy_rule_id: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Certainty { Definite, Likely, PolicySufficient, Unclear }
// PolicySufficient: deterministic-allowlisted class; structural proof beyond
// adapter markers not required.

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier { Safe, Uncertain, Protected, Unknown, ReportOnly }
```

```rust
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkipReason {
    // identity/path
    PathGone, IdentityUnavailable, SymlinkEscape, SourceRootDenied,
    FingerprintChanged, IdentityMismatch, CrossDevice,
    CrossVolumeQuarantineUnavailable,
    // protection
    ContainsProtectedMarker, FloorMatch, ProtectedClass, SacredStowaway,
    StowawayBudgetExhausted, IgnoredNonRegenerable, ContainsGit,
    // usage evidence
    ActiveLease, ProcessUsing, ExecutableRunning, OpenScanIncomplete,
    CoverageDegraded, FsEventsDropped, TccDenied, DatalessFile,
    ImmutableFlag, AppendFlag,
    // policy/state
    CategorySuspended, ModeObserve, ModeCanaryRestriction, PolicyChanged,
    VolumeReadOnly, VolumeReserveBreached, QuarantineRootUnavailable,
    ReviewRejected, ReviewPartial, ReviewUnavailable,
    RateLimited, CircuitOpen, RegretSuspended, WorktreeLocked,
    WorktreeSubmodules, WorktreeInProgressOp, UnpushedCommits,
    // tool ops
    ToolProcessActive, ToolVersionUnknown, ToolNeverAllowed,
    // quarantine/purge
    QuarantineCheckFailed, ManifestChanged, ProtectionMarkerNew,
    RestoreCollision, JournalUnhealthy,
    // misc
    BudgetExhausted, Cancelled, InternalError,
}
```

### 21.5 CleanOp — sealed set v2

```rust
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CleanOp {
    DeleteTree {
        path: PathBuf,
        fingerprint: PathFingerprint,
        deletion_unit: DeletionUnit,   // WholeTree | PerAppSubdir | PerEntry
        partial_policy: PartialPolicy, // AbortAll | KeepRemainder | PerUnit
        max_entries: u32,
        expected_min_bytes: u64,
    },
    DeleteEmptyDirs { root: PathBuf, fingerprint: PathFingerprint, max_depth: u8 },
    TruncateLog { path: PathBuf, fingerprint: PathFingerprint, keep_bytes: u64 },
    PruneToolCache {
        tool: ToolKind,
        argv: Vec<String>,             // fixed table only — NEVER-list validated
        cwd: Option<PathBuf>,
        tool_version_detected: String,
    },
    GitWorktreeRemove { repo: PathBuf, worktree: PathBuf,
                        fingerprint: PathFingerprint },
    GitWorktreePrune { repo: PathBuf, dry_run_validated: Vec<PathBuf> },
    QuarantineMove {
        path: PathBuf,
        fingerprint: PathFingerprint,
        reason: String,
        tier_at_scan: Tier,
        evidence_hash: String,
    },
    // v2.1: restore/purge are FIRST-CLASS ops — SI-1 requires EVERY mutation
    // (incl. maintenance) go through the dispatcher with revalidation+journal.
    QuarantineRestore {
        quarantine_id: String,
        fingerprint: PathFingerprint,
    },
    PurgeQuarantineEntry {
        quarantine_id: String,
        fingerprint: PathFingerprint,
    },
}
// Cross-volume copy variant does NOT exist. QuarantineMove = same-volume
// rename only; quarantine_move_safe() is a precondition, never a fallback.

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeletionUnit { WholeTree, PerAppSubdir, PerEntry }
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartialPolicy { AbortAll, KeepRemainder, PerUnit }

pub enum ToolKind { Npm, Pnpm, YarnV1, Bun, Brew, Go, CargoProject, Uv, Pip,
                   GemCache, Composer, GradleCache, DockerBuilder,
                   DockerImages, XcodeDerived, XcodeSimCache, HfCache,
                   Ollama, Playwright }
// NEVER auto: M2Repo(full), Rustup, CargoBin, DockerVolumes,
// XcodeArchives, SimDevices, Avd, SystemImages, YarnBerryProjectCache,
// OllamaBlobsRaw, HfBlobsRaw, BrewAutoremove, GemCleanup, BundleCleanForce,
// GradleProps, PlaywrightHermetic
```

### 21.6 Quarantine, plans, leases, worktrees

```rust
#[derive(Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String, pub plan_id: String, pub seq: u32,
    pub original_path: PathBuf,
    pub quarantine_path: PathBuf,
    pub volume: VolumeKey,
    pub fs_fsid: u64,
    pub src_parent_dev: u64,
    pub src_parent_ino: u64,
    pub bytes: u64,
    pub reason: String,
    pub tier_at_scan: Tier,
    pub evidence_hash: String,
    pub manifest: EntryManifest,
    pub state: QState,                 // Intent|MoveInProgress|Quarantined|
                                       // Restored|Purged|Failed|Unknown
    pub journal_seqs: Vec<u64>,
    pub quarantined_at: Timestamp,
    pub expires_at: Timestamp,
    pub restored_at: Option<Timestamp>,
    pub purged_at: Option<Timestamp>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct EntryManifest {
    // v2.1 strengthened: per-entry digest so quarantine drift is detectable,
    // not just aggregate counts. Cap: if entries > manifest_cap (default 200k)
    // store aggregate + sampled digest and mark manifest=sampled.
    pub file_count: u64,
    pub dir_count: u64,
    pub allocated_bytes: u64,
    pub private_bytes_est: Option<u64>,
    pub newest_mtime_ns: i64,
    pub oldest_mtime_ns: i64,
    pub root_fingerprint: PathFingerprint,
    pub entries_merkle: Option<String>, // sha256 over sorted per-entry (ino,size,mtime_ns) hashes
    pub sampled: bool,                  // true ⇒ drift check is best-effort only
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Plan {
    pub plan_id: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,         // 24h
    pub policy_version: String,
    pub mode: Mode,
    pub items: Vec<PlanItem>,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<String>,
    pub fingerprint: String,           // binds approval to exact item set
}
pub struct PlanItem { pub candidate_id: String, pub op: CleanOp, pub tier: Tier,
                      pub size_bytes: u64, pub evidence_hash: String }

#[derive(Clone, Serialize, Deserialize)]
pub struct Lease {
    pub path: PathBuf,
    pub owner: String,                 // "devin"|"claude"|"codex"|"user"|"hmcm"
    pub session_id: Option<String>,
    pub kind: LeaseKind,               // AgentSession|Editor|Process|Manual
    pub agent_meta: Option<AgentMeta>,
    pub acquired_at: Timestamp,
    pub heartbeat_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AgentMeta { pub pid: Option<u32>, pub status: Option<String>,
                       pub registry: Option<RegistryKind> }
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryKind { DevinSessionsDb, ClaudeSessionsDir, CodexRollouts,
                        HookOnly, ProcOnly }
```

## 22. Storage (`hmcm-store`)

### 22.1 Layout

```
~/Library/Application Support/hmcm/          (0700)
├── hmcm.db                # SQLite WAL — REBUILDABLE INDEX ONLY
├── journal/
│   └── journal.jsonl      # quarantine transaction journal — AUTHORITATIVE
├── ledger/
│   ├── ledger.NNNN.jsonl  # append-only segments, fullfsync per authoritative
│   │                      # record; rotate @64MB; ALL segments retained per
│   │                      # ledger_retention_days (default 365) then compressed-
│   │                      # archived — never deleted while referenced ops are
│   │                      # within quarantine+regret windows (v2.1)
│   └── ...
├── state.json             # atomic-write daemon state
├── plans/<plan-id>.json   # 24h TTL
├── reviews/<evidence-hash>.json
├── leases.json            # snapshot; SQLite authoritative for queries
├── daemon.lock            # flock single-instance
├── launchd.{out,err}.log
└── hmcm.sock              # 0600, getpeereid auth
```

Quarantine roots: resolved per-volume by `QuarantineRootResolver` (§8.2 v2.1 — user-writable location on the SAME volume; never `<mount>/.hmcm-quarantine/`). No valid root → `QuarantineRootUnavailable` → preserve+report. **No data-root fallback copy in v2.**

### 22.2 SQLite schema (corrected)

```sql
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;      -- OK: JSONL is authority; SQLite rebuildable
PRAGMA fullfsync=ON;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
PRAGMA wal_autocheckpoint=1000;
PRAGMA temp_store=MEMORY;

CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE candidates (
  id TEXT PRIMARY KEY, path TEXT NOT NULL, canonical TEXT NOT NULL,
  fingerprint TEXT NOT NULL, category TEXT NOT NULL,
  tier TEXT NOT NULL, certainty TEXT NOT NULL,
  size_bytes INTEGER NOT NULL, allocated_bytes INTEGER NOT NULL,
  reclaimable_est INTEGER NOT NULL, verdict_json TEXT NOT NULL,
  evidence_hash TEXT NOT NULL, coverage_json TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  cycle_id INTEGER NOT NULL
);
CREATE INDEX idx_cand_tier ON candidates(tier);
CREATE INDEX idx_cand_cycle ON candidates(cycle_id);

CREATE TABLE decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL, cycle_id INTEGER NOT NULL, candidate_id TEXT NOT NULL,
  tier TEXT NOT NULL, action TEXT NOT NULL, op_kind TEXT,
  policy_version TEXT NOT NULL, mode TEXT NOT NULL,
  reason_codes TEXT NOT NULL
);
CREATE INDEX idx_dec_ts ON decisions(ts);

CREATE TABLE review_requests (
  id TEXT PRIMARY KEY, ts INTEGER NOT NULL, evidence_hash TEXT NOT NULL,
  candidate_ids TEXT NOT NULL, bundle_json TEXT NOT NULL,
  status TEXT NOT NULL, quorum_needed INTEGER NOT NULL DEFAULT 2,
  expires_at INTEGER NOT NULL
);
CREATE TABLE review_verdicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL REFERENCES review_requests(id),
  reviewer TEXT NOT NULL, session_id TEXT, model_label TEXT,
  decision TEXT NOT NULL, confidence REAL, reasons TEXT,
  missing_evidence TEXT, latency_ms INTEGER, ts INTEGER NOT NULL,
  UNIQUE(request_id, reviewer)
);

CREATE TABLE quarantine_entries (
  id TEXT PRIMARY KEY, plan_id TEXT NOT NULL, seq INTEGER NOT NULL,
  original_path TEXT NOT NULL, quarantine_path TEXT NOT NULL,
  volume_key TEXT NOT NULL, bytes INTEGER NOT NULL, reason TEXT NOT NULL,
  tier_at_scan TEXT NOT NULL, evidence_hash TEXT NOT NULL,
  manifest_json TEXT NOT NULL, state TEXT NOT NULL,
  journal_seqs TEXT NOT NULL,
  quarantined_at INTEGER, expires_at INTEGER,
  restored_at INTEGER, purged_at INTEGER,
  UNIQUE(plan_id, seq)
);
CREATE INDEX idx_q_state ON quarantine_entries(state, expires_at);

-- FIXED: session_id NOT NULL '' — SQLite bans expressions in PK
CREATE TABLE leases (
  path TEXT NOT NULL, owner TEXT NOT NULL,
  session_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL, agent_meta TEXT,
  acquired_at INTEGER NOT NULL, heartbeat_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (path, owner, session_id)
);
CREATE INDEX idx_lease_exp ON leases(expires_at);

CREATE TABLE agent_sessions (
  agent TEXT NOT NULL, session_id TEXT NOT NULL,
  state TEXT NOT NULL, worktree TEXT,
  registry TEXT, last_activity INTEGER NOT NULL,
  PRIMARY KEY (agent, session_id)
);

CREATE TABLE clean_ops (
  id TEXT PRIMARY KEY, ts INTEGER NOT NULL, cycle_id INTEGER NOT NULL,
  op_kind TEXT NOT NULL, target TEXT NOT NULL,
  status TEXT NOT NULL,
  -- executed|failed|skipped|no_effect|partial|unrecorded
  bytes_freed_measured INTEGER,       -- SIGNED statfs delta, may be <=0
  quarantined_bytes INTEGER,
  duration_ms INTEGER, detail_json TEXT NOT NULL
);
CREATE INDEX idx_ops_ts ON clean_ops(ts);

CREATE TABLE regret_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
  category TEXT NOT NULL, kind TEXT NOT NULL,
  candidate_id TEXT, detail_json TEXT NOT NULL
);
CREATE TABLE category_stats (
  category TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0,
  successes INTEGER NOT NULL DEFAULT 0, suspensions INTEGER NOT NULL DEFAULT 0,
  last_suspension INTEGER
);

CREATE TABLE plans (
  plan_id TEXT PRIMARY KEY, created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, mode TEXT NOT NULL,
  policy_version TEXT NOT NULL, fingerprint TEXT NOT NULL,
  item_count INTEGER NOT NULL, total_bytes INTEGER NOT NULL
);
```

### 22.3 Ledger record kinds (authoritative JSONL)

Envelope: `{"v":2,"kind":"<kind>","seq":<u64>,"ts":<rfc3339>,"mono_ms":<u64>,"prev_hash":<h>,"crc32c":<u32>,...}` — hash chain optional v2, crc32c always.

| kind | required fields |
|---|---|
| daemon_started | version, config_hash, policy_hash, mode, recovery_report |
| heartbeat | mode, uptime_s, ledger_health, last_cycle_id, pending_reviews, quarantine_expiring_24h, coverage_summary |
| volume_sample | per VolumeSample fields |
| process_sample | count, coverage{pids_seen,pids_denied}, sweep_ms, region_sweep_completed |
| scan_cycle | cycle_id, trigger, roots, entries_seen, candidates, veto_histogram, coverage, cpu_ms, wall_ms |
| candidate | id, path, canonical, category, size, allocated, reclaimable_est, certainty, tier, confidence, basis, factors, vetoes, evidence_hash, fs_flags, dataless |
| decision | candidate_id, tier, action, op_kind, policy_version, mode, reason_codes |
| review_request / review_verdict | as schema §22.2 |
| clean_op | op (full CleanOp JSON), preflight checks, result, bytes_freed_measured(signed), quarantined_bytes, duration_ms, status, durability flag |
| qintent / qcommit / qabort | journal txn records: entry_id, phase payloads, seq linkage |
| quarantine_restore / quarantine_purge | entry_id, result, revalidation detail |
| verification | op_id, before_avail, after_avail(+30s/+60s/+5m), verdict: confirmed_reclaimed|confirmed_no_reclaim|pending_reclaim|refuted|unknown, confounded flag |
| regret_event | category, kind(recreated_in_use|clean|unknown), candidate_id, posterior |
| policy_transition | from, to, reason, evidence |
| lease_event / agent_session | as v1 |
| error | stage, code, context — never fatal to ledger |
| self_monitor | rss_bytes, cpu_pct, degradation_level, ledger_bytes, queue_depths |
| notify | channel(os_log|osascript|terminal-notifier), level, title, delivered|denied|unknown |

### 22.4 Store API

```rust
pub struct Store;
impl Store {
    pub fn open(data_root: &Path, clock: Arc<dyn Clock>) -> Result<Store, HmcmError>;
    pub fn health(&self) -> LedgerHealth;         // ok|degraded|failed
    // all persistence via single store-worker channel (callers send records)
    pub fn append_ledger(&self, rec: LedgerRecord) -> Result<(), HmcmError>;
    pub fn journal_append(&self, rec: JournalRecord) -> Result<JournalSeq, HmcmError>;
    pub fn read_ledger_range(&self, from: Timestamp, to: Timestamp,
                             kinds: &[&str]) -> Result<Vec<LedgerRecord>, HmcmError>;
    pub fn upsert_candidates(&self, cycle: u64, rows: &[CandidateRow]) -> Result<(), _>;
    pub fn record_decision(&self, d: &DecisionRow) -> Result<(), _>;
    pub fn quarantine_insert(&self, e: &QuarantineEntry) -> Result<(), _>;
    pub fn quarantine_transition(&self, id: &str, to: QState,
                                 at: Timestamp) -> Result<(), _>;
    pub fn quarantine_due_for_purge(&self, now: Timestamp)
        -> Result<Vec<QuarantineEntry>, _>;
    pub fn lease_upsert(&self, l: &Lease) -> Result<(), _>;
    pub fn leases_for_path(&self, p: &Path) -> Result<Vec<Lease>, _>;
    pub fn session_upsert(&self, s: &AgentSession) -> Result<(), _>;
    pub fn review_request_create(&self, r: &ReviewRequest) -> Result<(), _>;
    pub fn review_verdict_insert(&self, v: &ReviewVerdict) -> Result<(), _>;
    pub fn plan_save(&self, p: &Plan) -> Result<(), _>;
    pub fn plan_load(&self, id: &str) -> Result<Plan, _>;
    pub fn op_record(&self, op: &CleanOpRecord) -> Result<(), _>;
    pub fn meta_get(&self, k: &str) -> Result<Option<String>, _>;
    pub fn meta_set(&self, k: &str, v: &str) -> Result<(), _>;
}
```

**Ordering rule**: callers never write SQLite/JSONL directly; all go through store-worker mpsc channel. Journal writes for qintent MUST complete (fsync ack) before exec proceeds — synchronous request/response on that channel for journal ops.

## 23. Algorithms

### 23.1 Volume sampling & simple forecast (v2)

```
fn sample_volumes(pal) -> Vec<VolumeSample>:
    for mount in getmntinfo():
        st = statfs(mount)
        s.container_avail_bytes = st.f_bavail * st.f_bsize   # HEADROOM
        s.container_free_bytes  = st.f_bfree  * st.f_bsize   # diagnostic
        s.container_total_bytes = st.f_blocks * st.f_bsize
        gl = getattrlist(mount, ATTR_VOL_*)
        s.volume_used_bytes = gl.ATTR_VOL_SPACEUSED
        s.quota/reserve      = gl.ATTR_VOL_QUOTA_SIZE/RESERVED_SIZE
        s.fs_caps            = gl.ATTR_VOL_CAPABILITIES
        s.volume.mount_uuid  = gl.ATTR_VOL_UUID
        s.purgeable_est      = cached(NSURL importantUsage - available, 300s)
    # dedupe APFS container pool: identical (f_blocks,f_bfree,f_bavail)
    #   → one forecast per pool; effective_headroom =
    #     min(container_avail, quota_remaining if quota exists)

struct SimpleForecaster {            # per container pool
    samples: VecDeque<(mono_ts, avail_bytes)>,   # 24h @15s ≈ 5760
    level_state: PressureLevel,
    level_run: u32,                   # consecutive ticks at candidate level
}

fn forecast(f, cur, cfg) -> Forecast:
    f.samples.push_back((mono, cur.effective_headroom)); trim >24h
    avail_pct = headroom / total * 100
    # consumption rate: median of last 40 deltas (robust to spikes)
    pos = positive deltas of last 40 samples
    rate_bps = pos.is_empty() ? 0 : median(pos) / median_dt
    # level with hysteresis (v2.1: both directions explicit; Unknown never
    # participates in ordering comparisons):
    candidate = level_from(avail_pct, absolute_floors)
    if candidate == Unknown: keep level_state (statfs failure ≠ pressure signal)
    elif candidate > level_state: level_run+=1; level = level_run>=up_ticks ? candidate : level_state
    elif candidate < level_state: level_run+=1; level = level_run>=down_ticks ? candidate : level_state
    else: level_run=0; level = level_state
    # linear TTE only if rate>0 sustained (>=5 samples):
    tte = if rate_bps > 0 { headroom / rate_bps } else { INF }
    # trigger:
    if level >= Red          → EmergencyReclaim
    elif level >= Orange     → PreemptiveCleanup
    elif level >= Yellow     → DeepScan
    elif tte < early_warn_hours*3600 && rate_confident → EarlyWarning
    else                     → Clear
    # NO conformal/e-process/ACI in v1 — deferred pending shadow data.
    # Forecast NEVER relaxes safety (SI-13); worst case = extra scan.
```

### 23.2 Walker — fd-relative

```
fn walk(root_canon, cfg, fdops) -> WalkResult:
    root_fd = fdops.open_dir_pinned(root_canon)
        # openat(AT_FDCWD, canon, O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC)
        # macOS11+; pre-11: per-component O_NOFOLLOW descent
        # macOS26+: +O_RESOLVE_BENEATH after runtime probe
        # then fcntl(F_GETPATH) verify == canon (detection layer)
    stack = [(root_fd, PathBuf::new())]
    open_fds = 1                            # budget ~256 dir fds
    while let Some((dirfd, rel)) = stack.pop():
        for e in fdops.getattrlistbulk(dirfd, ATTRS):   # capped per-dir
            if cancelled or budget.exceeded: break
            path = rel.join(e.name)
            if e.fs_flags & HARD_FLAGS:      # DATALESS|IMMUTABLE|APPEND|UF_*
                record FsMeta; apply class flags; continue  # never open content
            if e.is_dir && !e.is_symlink:
                if depth < max_depth && entries < cap:
                    child = fdops.open_dir_at(dirfd, e.name)
                    # O_NOFOLLOW_ANY fails ELOOP on symlink → file branch
                    if child.ok && open_fds < 256:
                        stack.push((child, path)); open_fds += 1
            else:
                record FsMeta{...}           # files & symlinks — never followed
        # coverage per dir: ok|denied|ioerr|excluded|foreign_volume
    # hardlink dedup key: (volume_id, file_id)
    # dir newest_mtime = max over FILE mtimes (dir mtimes ignored)
```

`open_fds` discipline: parent fd stays open while children pending; close dirfd after its entries are pushed. Iterative DFS with explicit fd stack, fd budget 256.

### 23.3 Classification (deterministic)

```
fn classify(entry, ctx) -> ArtifactClassification:
    canon = canonicalize(entry.path)      # resolves firmlinks + symlinks
    # 1. FLOOR post-canonicalization → Protected
    if floor_glob_match(canon): return Protected(FloorMatch)
    # 2. fs flag hard rules
    if entry.dataless: return ReportOnly(DatalessFile)
    if fs_flags & (SF_NOUNLINK|SF_IMMUTABLE|SF_APPEND|UF_IMMUTABLE|UF_APPEND):
        return Protected(ImmutableFlag|AppendFlag)
    # 3. adapter rules (most-specific first):
    #    match{names[], markers_required, under[], platforms[], class,
    #          deterministic, min_idle_days, active_process_names}
    if let Some(ad) = adapter_match(entry, ctx):
        return classify_by_adapter(ad, entry, ctx)
    # 4. builtin name patterns → category + certainty hint
    # 5. agent-harness dirs → per-adapter protected/mixed rules
    # 6. else → Unknown
    → ArtifactClassification{category, adapter_class, certainty_hint,
        name_confidence, structural_confidence, deterministic: bool}
```

`deterministic=true` requires adapter-declared name pattern AND required markers (sibling/parent ≤3 levels) AND documented regeneration semantics. Examples: `target/`+`Cargo.toml`+`CACHEDIR.TAG`; `node_modules`+`package.json`; `.venv`+`pyvenv.cfg`; DerivedData path.

**v2.1 marker-strengthening (P0.8):** markers prove the PROJECT exists, not that every byte inside the artifact dir is regenerable. Additional gates for SAFE:
- `CACHEDIR.TAG` alone is NEVER sufficient (it's just a tag file — user can drop anything in).
- Parent-located markers classify the artifact dir, but the **descendant audit** must pass: every entry in the tree must match expected provenance (file types/sizes plausible for tool output) OR be itself a recognized artifact; ANY unrecognized user-content file (docs, .env, media, source files not matching tool patterns) → downgrade to UNCERTAIN/REPORT_ONLY for the whole tree.
- Trees > `descendant_audit_max_entries` (default 50k) without full audit → UNCERTAIN, not SAFE.
- **v2.2 enforcement**: descendant audit is a REQUIRED pipeline stage for any tree-delete candidate, not a guideline — implemented as `audit_tree(fd_root) -> AuditReport` in exec path, result stamped on op.
- **v1 SAFE narrowing (external review)**: `target/` and `node_modules`-style dirs are **NOT auto-delete eligible in v1** — they require descendant audit + concurrent_use analysis that isn't proven yet. v1 auto-delete = OS/tmp dirs + tool-native prune caches only (§11 AUTO-SAFE rows). Artifact dirs stay UNCERTAIN (quarantine-or-preserve) until audit machinery is battle-tested; promote to SAFE in v1.5.

### 23.4 Tier decision (deterministic — SI-13)

```
fn decide(cand, ctx) -> Verdict:
    vetoes = evaluate_vetoes(cand, ctx)          # §23.5
    if floor_match || protected_class   → Protected
    if report_only_class || dataless     → ReportOnly
    if worktree && !final_state          → per §24 state machine
    # SAFE gate — v2.2 FIVE independent conditions, ALL required:
    #   1. artifact_identity:     name/markers matched an adapter/builtin rule
    #   2. regeneration_contract: class=regenerable AND deterministic=true
    #                             AND tool-native prune exists OR descendant
    #                             audit proves tree_integrity (§23.3 v2.1 rules)
    #   3. tree_integrity:        descendant audit clean (no veto flags, no
    #                             unrecognized user-content files, within budget)
    #   4. execution_safety:      concurrent_use_excluded (native tool semantics
    #                             OR concurrent_use_tolerant class) + coverage
    #   5. policy_permission:     guardian.yaml enables class; floor respected
    safe = all five conditions
        && cand.certainty in {Definite, PolicySufficient}
        && vetoes.is_empty()
        && ctx.coverage.clean_for_safe()
        && !category_suspended(cand.category)
        && ctx.mode.allows(op_for(cand))
        && h1_h12_pass(cand, ctx)               # §3.2 hard conditions
    if safe → Tier::Safe; requires_review = policy.review_for(class)
    # UNCERTAIN:
    elif identified && certainty >= Likely && !hard_vetoes:
        if quarantine_move_safe(cand.path, ctx) → Uncertain(quarantinable)
        else → Uncertain(preserve)
    elif identified → Uncertain(preserve)
    else → Unknown
```

`quarantine_move_safe(path, ctx)`:
```
src_vol = statfs(path); qroot = quarantine_root_for(src_vol)
checks: same VolumeKey for src+resolved-qroot (not mount path);
        qroot owner==euid, mode 0700, parent not group/world-writable
        w/o sticky (v2.2 — group-writable REJECTED);
        src fs not read-only; (fs_flags & HARD_VETO_FLAGS)==0;
        path depth+name length OK; est_bytes <= max_q_bytes_per_cycle;
        no symlink components in qroot; plan-id dir creatable via dirfd 0700;
        filesystem_move_capable AND operationally_move_safe (§7.3)
fail → QuarantineRootUnavailable | CrossVolumeQuarantineUnavailable
```

### 23.5 Veto evaluation (scan-time)

```
fn evaluate_vetoes(cand, ctx) -> Vec<SkipReason>:
    v = []
    if !exists(lstat(cand))                    → PathGone
    if identity unavailable                    → IdentityUnavailable
    if symlink_escape(canon, admitted_roots)   → SymlinkEscape
    if ancestor_has(.hmcm-protect)             → ContainsProtectedMarker
    if lease_active(canon or ancestor)         → ActiveLease
    if category_suspended                      → CategorySuspended
    if mode == Observe                         → ModeObserve
    if ctx.coverage.fsevents_dropped           → FsEventsDropped
    if ctx.coverage.pids_denied > 0            → CoverageDegraded
    if tcc_fda==Some(false) && under_tcc_root  → TccDenied
    if process_refs_inside(cand)               → ProcessUsing|ExecutableRunning
    if open_file_index.intersects(cand)        → ProcessUsing
    if stowaway_walk(cand,budget).found        → SacredStowaway
       # budget exhausted → StowawayBudgetExhausted (fail closed)
    if worktree && (locked|submodules|inprog)  → WorktreeLocked|
       WorktreeSubmodules|WorktreeInProgressOp
    return v    # cheap→expensive order; exec re-runs L4-L5 subset
```

L4 exec revalidation = same checks re-run live via fd-relative ops (§24.3).

### 23.6 Quarantine transaction (journal protocol)

```
PHASE 1 INTENT (durable):
  seq = journal.append({kind:"qintent", entry_id, plan_id, seq_no,
        original, quarantine_path, bytes, reason, tier_at_scan,
        evidence_hash, manifest, expires_at, journal_seq_base})
  F_FULLFSYNC(journal)          # MUST succeed or abort — no mutation
PHASE 2 MOVE (same volume only):
  renameatx_np(src_parent_fd, src_name, dst_parent_fd, dst_name,
               RENAME_EXCL | RENAME_NOFOLLOW_ANY)   # same rule as §8.1 —
                                                   # atomic no-replace ONLY,
                                                   # no rename(2) fallback
  F_FULLFSYNC(src_parent_dir); F_FULLFSYNC(dst_parent_dir)
PHASE 3 COMMIT (durable):
  journal.append({kind:"qcommit", entry_id, seq_ref, result, moved_at})
  F_FULLFSYNC(journal)
  sqlite: quarantine_insert(state=Quarantined) in one txn
# crash recovery (§12.4): reconcile journal vs fs per §8.1 matrix
```

`check_in_quarantine(entry)` — ALL required for purge/restore:
```
canon = canonicalize(entry.quarantine_path)
root  = quarantine_root_for(volume_of(canon))
canon.starts_with(root)
rel path = <plan-id>/<NNN>-*  (regex + plan-id format)
no component of canon is symlink
state == Quarantined && journal last record == qcommit
manifest spot-check (size+mtime) unchanged
```

### 23.7 Worktree evidence (verified commands)

```
git -C <repo> worktree list --porcelain -z
   # fields: worktree|HEAD|branch|detached|bare|locked[reason]|prunable
# per worktree:
git -C <wt> status --porcelain --ignored=matching
git -C <wt> ls-files --others --ignored --exclude-standard --directory
   # every ignored entry must match regenerable_patterns else veto
git -C <wt> rev-list --count HEAD --not --remotes   # unpushed (detached ok)
git -C <wt> cherry -v <upstream> HEAD               # patch-id: '-'=>upstream
git -C <wt> merge-base --is-ancestor HEAD <main>    # merged (merge/ff)
   # squash → tree-equality/simulated-merge checks
git -C <wt> rev-parse --path-format=absolute \
     --git-dir --git-common-dir --show-toplevel    # NEVER hand-construct paths
# in-progress: admin dir MERGE_HEAD|REBASE_HEAD|CHERRY_PICK_HEAD|rebase-merge/
```

State machine (retained): Active→SuspectedIdle→StaleCandidate→Reclaimable; lease expiry alone → SuspectedIdle + 7d grace. `has_submodules` → excluded from ALL auto-ops.

### 23.8 Review quorum (advisory — ratchet unchanged)

```
bundle = build_evidence_bundle(candidates)   # §5 schema, JSON-safe, bounded
evidence_hash = sha256(canonical_json(bundle) + policy_version + prompt_version)
if cache fresh → reuse verdicts
req = ReviewRequest{quorum:2, expires: now+30min}
spawn claude.review + codex.review (deadline 120s each, bounded concurrency)
collect until decided or all returned/timeout:
  approve==2 && reject==0 && abstain==0 && !timeout → Approved
  any reject → Rejected
  abstain|timeout|unavailable|parse-fail → Partial → treated as defer
# RATchet: approval only moves UNCERTAIN→proceed; NEVER upgrades
# PROTECTED/UNKNOWN/vetoed; exec revalidation still applies.
```

### 23.9 Regret watch (retained, simplified)

```
on_delete_complete(op): watch={(dev,ino,parent_canon), 30min window, category}
regret_sweep(60s):
  path recreated && process_using → recreated_in_use → beta_posterior.fail
  !recreated → clean → beta_posterior.success
  recreated idle → unknown (no credit/penalty)
  # v2.1 unified rule (supersedes contradictory CP-bound formulas):
  # cell = (tier × skip_reason-class × artifact_class); Beta(1,1) prior,
  # posterior Beta(1+regrets, 1+cleans) over trailing 30d window.
  # suspend cell iff P(true_rate > alpha | data) > 0.95  (i.e. we're 95%
  # confident regret exceeds tolerance) AND n ≥ min_samples(=10 ops).
  # zero-regret with tiny n NEVER proves safety — gate is min_samples first.
  # re-enable: MANUAL only (auto-unsuspend removed — v2.1).
alpha: Definite 0.02 else 0.005
```

### 23.10 Executor per-op flow

```
fn execute(op, ctx) -> CleanOpRecord:
    # serialized on single exec-worker
    if store.health() != ok → refuse (no mutate-before-audit)
    t0 = mono()
    pre = revalidate_l4(op, ctx)        # §24.3 — live fs re-check
    if pre.err → record skipped(reason); return
    journal INTENT (F_FULLFSYNC)        # per-op-kind template
    before = volume.avail_bytes(target_volume)
    result = dispatch(op)               # §24.2 — the ONLY mutation site
    fsync affected parent dirs (strict: changed dirs; pragmatic: tops)
    settle 500ms; after = volume.avail_bytes(...)
    delta = after - before              # SIGNED; may be ≤0
    journal COMMIT (F_FULLFSYNC)
    sqlite txn: clean_ops + decisions + quarantine transitions
    verify.schedule(op_id, {before_avail, expected_range}, +30s/+60s/+5m)
    rate-limit counters; breaker on 3 consecutive same-kind failures
```

## 24. Executor (`hmcm-exec`)

### 24.1 Design rules

1. Single exec-worker thread — all mutations serialized.
2. Every op: L4 revalidation on live fs immediately before dispatch.
3. Journal INTENT fsynced before mutation; COMMIT after; abort if journal unhealthy.
4. fd-relative ops only (§24.4) — no path-based recursive delete.
5. `bytes_freed` = signed `f_bavail` delta, confounded-flagged; `quarantined_bytes` separate.
6. Cancel token per op; shutdown drains ≤30s then exit (launchd ExitTimeOut 35s).

### 24.2 Dispatch table

| CleanOp | Mechanism | Never |
|---|---|---|
| DeleteTree | §24.4 fd-relative walker | follow symlinks, exceed caps, cross volume |
| DeleteEmptyDirs | post-order `unlinkat(AT_REMOVEDIR)` under pinned root fd, depth cap | non-empty (ENOTEMPTY = safe abort) |
| TruncateLog | `renameatx_np(RENAME_EXCL)` rotate+create or ftruncate keep-tail | delete in-use log |
| PruneToolCache | fixed argv (§11 table), no-shell, env-scrubbed, timeout 10m, version gate | user args, NEVER-list tools, unknown version |
| GitWorktreeRemove | `git worktree remove` plain — **NEVER `--force`, NEVER `worktree lock` beforehand** (locked worktree requires double `--force` to remove; we don't want force at all). If git refuses → abort+preserve. Concurrency guard = hmcm-internal meta lock `lock:<canon>` | `--force` (any form), `rm -rf`, git lock before remove |
| GitWorktreePrune | **v2.2: REPORT_ONLY in v1** — `git worktree prune` has no per-path args and dry-run→prune is racy (entries can appear/change between calls). Daemon lists prune candidates + reasons only. Auto-prune deferred until a provably atomic mechanism exists | always in v1 |
| QuarantineMove | §23.6 transaction | cross-volume, unwritable qroot |
| QuarantineRestore | check_in_quarantine → collision-suffix → rename back → dir fsyncs | overwrite existing dest |
| PurgeQuarantineEntry | §23.6 checks + §24.4 under qroot fd | outside qroot, failed checks |

### 24.3 L4 revalidation (per op, immediately pre-dispatch)

```
fn revalidate_l4(op, ctx) -> Result<(), SkipReason>:
    match op.path-bearing variant:
        # open pinned fd FIRST (O_NOFOLLOW_ANY), then:
        fstatat(fd) vs fingerprint {identity, size, mtime, link_id}
        F_GETPATH(fd) == canonical_path
        getattrlist flags: (fs_flags & HARD_VETO_FLAGS) == 0
            # HARD_VETO_FLAGS = SF_DATALESS|SF_NOUNLINK|SF_IMMUTABLE|SF_APPEND|
            #                    UF_IMMUTABLE|UF_APPEND  (single const in hmcm-core,
            #                    used by walker+classifier+planner+L4+quarantine+audit)
        # (dev,ino)→canon still resolves under approved root (anti rename-out)
        ancestor walk (≤depth): no .hmcm-protect, no symlink comps
        volume: same VolumeKey, !read_only, caps support op
        leases_for_path(canon)+ancestors → none active
        process/openfile index re-query (fresh sweep if >60s old)
            # v2.2 honesty: this proves `no_process_observed`, NOT
            # `concurrent_use_excluded` — a process can open the tree in the
            # gap. File-deletion ops therefore require EITHER native-tool
            # semantics (PruneToolCache relies on the tool's own locking) OR
            # the artifact class marked concurrent_use_tolerant. Ops lacking
            # both → UNCERTAIN at best. Polling frequency cannot close this.
        policy.recheck(op, mode, pressure) → PolicyChanged if tightened
        quarantine ops → check_in_quarantine(entry)
        worktree ops → git_dirs resolve + state re-check + !locked
        PruneToolCache → binary exists, owner user/root, not world-writable,
                         no active processes with cwd in target root,
                         tool_version still matches adapter min_version
    any fail → SkipReason, record decision, NO mutation
```

### 24.4 DeleteTree — fd-relative implementation

```
fn delete_tree(root_canon, fingerprint, unit, partial, budget) -> Stats:
    root_fd = open_root_pinned(root_canon)     # probes + F_GETPATH verify
    # fingerprint check via fstatat/getattrlistat on root_fd
    stack = [(root_fd, "")]
    seen = 0; freed_est = 0; anomalies = []
    while let Some((dirfd, rel)) = stack.pop():
        if cancel: break partial
        entries = getattrlistbulk(dirfd, capped)
        for e in entries:
            seen += 1; if seen > max_entries → abort+alert+partial
            if e.is_dir && !e.symlink:
                child = openat(dirfd, e.name, O_RDONLY|O_DIRECTORY|
                               O_NOFOLLOW_ANY|O_CLOEXEC)
                match child:
                    Ok(fd) → stack.push((fd, rel/e.name))
                    Err(ELOOP) → unlinkat(dirfd, e.name, 0)  # symlink-ish
                    Err(_) → anomalies.push; per partial_policy
            else:
                # files AND symlinks: unlinkat removes the LINK, never target
                unlinkat(dirfd, e.name, 0)
                # (dev,ino) hardlink dedup for accounting only
            every 4096: cancel check + deadline refresh
        # post-order: parent removes dir entry after children done
        if rel != "": unlinkat(parent_fd, basename, AT_REMOVEDIR)
            # ENOTEMPTY/EEXIST → safe abort: something raced in
    # root removal by caller via its parent fd
    # v2.2: SF_DATALESS / HARD_VETO_FLAGS descendants NEVER reach unlinkat —
    # descendant audit vetoed the whole unit at plan time; executor RE-CHECKS
    # flags per entry during walk and aborts the unit on any veto flag found
    # (flags can change between scan and exec — see L4). No "unlink anyway" path.
    # partial_policy: AbortAll → stop at first anomaly;
    #   KeepRemainder → continue siblings, keep failed branch;
    #   PerUnit → caller re-invokes per subdir
```

Residual race (documented honestly): same-UID attacker can swap ancestors before root-open (mitigated: O_NOFOLLOW_ANY+F_GETPATH, RESOLVE_BENEATH on 26+) or inject entries mid-walk inside approved root (bounded by caps+post-verify). **Best-effort ceiling — no macOS API is stronger.**

### 24.5 Failure taxonomy

| Failure | Response |
|---|---|
| PathGone at L4 | skip `path_gone` (already clean) |
| IdentityMismatch/FingerprintChanged | skip+audit — correct behavior |
| Journal write fails | abort BEFORE mutation |
| Store unhealthy | refuse new ops; scan continues |
| Partial delete | per partial_policy; retry next cycle fresh evidence |
| Tool prune fails | stderr tail recorded; breaker count |
| Quarantine move fails | entry stays; alert if critical |
| Commit fsync fails post-mutation | `unrecorded` → blocks new destructive ops → reconcile |
| check_in_quarantine fails | retain entry; retry sweep; never force |
| Volume unmounts mid-op | statfs fails → abort op, mark unknown |

## 25. Daemon, IPC, CLI (`hmcm` binary)

### 25.1 Process model

```
hmcm daemon (launchd gui agent, single process)
├── scheduler task        trigger engine → cycle plan
├── pressure tick         every sample_interval_secs (15s)
├── fs-event task         FSEvents → dirty-root marks (never scans on event alone)
├── worker pool (bounded 4):
│   ├── scan-worker       incremental walk, one root at a time
│   ├── classify-worker   evidence→verdict batching
│   ├── review-dispatcher reviewer calls, deadline-bounded
│   └── regret-sweep      every 60s
├── exec-worker           SINGLE thread — all mutations serialized
├── store-worker          SINGLE thread — all persistence serialized
├── lease-sweeper         every 30s
├── quarantine-maintainer expiry/purge scheduling (min 10min interval)
├── session-poller        devin sessions.db / claude sessions / codex rollouts
├── ipc-server            unix socket hmcm.sock (0600, getpeereid)
└── self-monitor          RSS/CPU/FD/queue sampling → degrade mode
shutdown: drain exec ≤30s → flush ledger → bootout self (KeepAlive=true)
```

Backpressure: bounded channels (~10k); `try_send` overflow → drop low-priority + `backpressure_events` metric. Scan results carry cycle_id; stale cycles discarded.

### 25.2 IPC protocol — length-prefixed JSON frames over unix socket (v2.1: unified; supersedes earlier NDJSON draft)

Framing (single canonical spec — §39 examples conform):

```
frame   := u32_be length (1..=1_048_576) + UTF-8 JSON payload
request := {"v":2,"id":"req-7","cmd":"status","args":{...}}
reply   := {"v":2,"id":"req-7","ok":true,"data":{...}}
        |  {"v":2,"id":"req-7","ok":false,"error":{"code":"HMCMM-5003","message":"..."}}
```

Rules: partial reads loop until length satisfied; partial writes loop; client disconnect mid-request → drop silently; daemon→client async events use `{"v":2,"ev":"...",...}` with no id; backpressure = bounded per-conn queue (64 msgs) then disconnect; version: daemon accepts v∈{1,2}, replies in min(client_v,2); unknown cmd → `HMCMM-4001`.

Auth: socket 0600 in 0700 dir + `getpeereid()` euid==uid check on accept (before reading). `LOCAL_PEERPID` logged. No network listener ever.

| cmd | args | returns |
|---|---|---|
| status | — | mode, per-container pressure+forecast, last cycle, uptime, ledger health, pending reviews, quarantine expiring, coverage |
| scan_now | {roots?, full?, depth?} | {cycle_id, candidates, summary} — never mutates |
| plan | {cycle_id?\|candidate_ids?} | Plan (saved+fingerprinted) |
| approve | {plan_id, only?:[]} | {executed[], skipped[{id,reason}]} |
| reject | {plan_id, reason?} | ack |
| cancel | {plan_id\|op_id} | ack |
| verify | {op_id?} | verification records |
| quarantine_list | {state?, expiring?} | entries |
| quarantine_restore | {entry_id} | result |
| quarantine_purge_now | {entry_id} | result (full revalidation) |
| lease_acquire | {path, owner, session_id, ttl_secs?} | {ok, expires_at} |
| lease_release / lease_heartbeat / lease_list | … | ack / leases |
| agent_sessions | {agent?} | merged view: hooks + registries + proc |
| review_request / review_status | {candidate_ids[]} / {request_id} | request id / verdicts |
| policy_get / policy_set_mode | — / {mode, reason} | effective policy+version / transition |
| doctor | {fix?} | capability report §25.4 |
| regret_report | {days?} | per-category outcomes |
| ledger_tail / ledger_stats | {n?,kinds?} / — | records / aggregates |
| replay | {from,to,fixture?} | deterministic replay report |
| shutdown | {drain_secs?} | ack + exit |

### 25.3 CLI surface (one binary)

```
hmcm daemon install|uninstall|status|logs
hmcm scan [--full] [--root P]... [--json] [--no-daemon]
hmcm status [--json] [--watch]
hmcm plan [--approve-safe]
hmcm approve <plan-id> [--only ID...] [--dry-run]
hmcm reject <plan-id> | hmcm verify [op-id]
hmcm quarantine list|restore <id>|purge <id>|stats
hmcm lease acquire|release|heartbeat|list
hmcm agent sessions [--agent devin|claude|codex]
hmcm review request|status
hmcm advise [--category X]
hmcm doctor [--fix]
hmcm service status|install|uninstall
hmcm config show|validate|path
hmcm policy get|mode <observe|canary|enforce|fallback_safe>
hmcm ledger tail|stats|replay
hmcm hook <agent> <event>            # stdin JSON → lease IPC, exit 0 always
hmcm completion <shell>
```

Global: `--config`, `--data-root`, `--json`, `--quiet`, `--no-color`. Exit codes: 0 ok / 1 generic / 2 usage / 3 daemon-unreachable / 4 policy-invalid / 5 permission.

### 25.4 Doctor checks

macOS ≥13 + arch; launchd job state; data-root 0700 writable; SQLite opens + quick_check; socket 0600 + getpeereid; statfs/getattrlistbulk/proc_pidinfo/FSEvents smoke probes; lsof+git present; reviewer CLIs (claude/codex) present+authed; TCC probe per protected root → `fda_missing`/`folders_denied` flags; quarantine roots writable per volume; reserve check; config validate + policy hash + floor intact. Output `{ok, warnings[], failures[], capabilities{}, recommendations[]}`.

## 26. Agent integration — devin / claude / codex (v1 scope)

### 26.1 Verified integration surfaces

| Agent | Push hooks | Poll registry | Worktree dirs | cwd signal |
|---|---|---|---|---|
| Claude Code | `~/.claude/settings.json` hooks (merge-safe): SessionStart/End, WorktreeCreate/Remove, PostToolUse, async ok | `~/.claude/sessions/<id>.json` `{pid,sessionId,cwd,status}` + `claude agents --json` | `<repo>/.claude/worktrees/` | `cwd` payload field |
| Codex | `~/.codex/hooks.json` or `[[hooks.Event]]` in config.toml — SessionStart/End, Stop, Pre/PostToolUse (new; one-time trust review) | `$CODEX_HOME/sessions/YYYY/MM/DD/rollout-*.jsonl` mtimes; no live registry | `$CODEX_HOME/worktrees/` | `cwd` payload |
| Devin CLI | `~/.config/devin/config.json` hooks or `.devin/hooks.v1.json` — 8 events incl SessionStart/End; strict event names | `~/Library/Application Support/devin/cli/sessions.db` (SQLite WAL: `working_directory`,`last_activity_at`,`hidden`) + `session_locks/<slug>.lock`→PID liveness | none itself; Desktop `~/.windsurf/worktrees/` | `DEVIN_PROJECT_DIR` env |

Common payload (de-facto standard): `{session_id, cwd|DEVIN_PROJECT_DIR, hook_event_name, source|reason}`.

### 26.2 Lease protocol

```
hook shim (~30 lines per agent):
  read stdin JSON → {agent, session_id, cwd, event}
  → IPC lease_acquire|lease_heartbeat|lease_release to hmcm.sock
  → ALWAYS exit 0; never block agent (async where supported)
  cwd resolution: payload.cwd ?? DEVIN_PROJECT_DIR ?? $PWD of hook process

lease: {path=canon(cwd|worktree), owner=agent, session_id, kind=AgentSession,
        agent_meta{pid?,status?,registry?}, acquired_at, heartbeat_at,expires_at}
TTL: 900s default; heartbeat debounced ≥60s/session; max 24h total;
     sweeper expiry → SUSPECTED_IDLE + 7d grace → STALE_CANDIDATE
cleanup lock: during CleanOp on P → meta lock:<canon(P)> denies new leases
cross-check: lease vs sessions.db/~/.claude/sessions/proc cwd —
     lease is evidence not truth; expiry is monotonic-time based
```

### 26.3 Hook installer (per agent adapter)

Idempotent JSON merge into agent's settings file: ensure event arrays exist → dedup entries containing `hmcm hook` → append missing → write tmp+fsync+rename (atomic) → `.bak` first → `--dry-run` diff → `--doctor` verify. Strict event names only (Devin rejects whole file on unknown event).

Per-agent event map:

| Agent event | hmcm action |
|---|---|
| SessionStart (all) | lease_scan under cwd → acquire; debounced scan_hint |
| PostToolUse/UserPromptSubmit/Stop (debounced ≥60s) | lease_heartbeat for session worktrees |
| SessionEnd | lease_release_candidate (daemon verifies before release) |
| WorktreeCreate/Remove (claude) | worktree inventory refresh |
| PreCompact/PostCompact | inject policy reminder to stdout (claude/devin) |

### 26.4 Fallback pollers (no hooks needed)

- Devin: `sessions.db` read-only query (`working_directory`,`last_activity_at`,`hidden=0`) + `session_locks/*.lock` PID liveness via kill -0/proc_pidinfo.
- Claude: `~/.claude/sessions/*.json` file watch + PID check.
- Codex: rollout file mtimes under `$CODEX_HOME/sessions/`.
- Universal: proc cwd sweep (same-uid) — covers crashed sessions, cloud sessions (no SessionEnd), pre-install sessions.

### 26.5 Agent data classification (adapters)

| Path | Class |
|---|---|
| `~/.claude/projects/**` transcripts | PROTECTED (user-data) |
| `~/.claude/{debug,file-history,shell-snapshots,paste-cache,statsig,telemetry}` | **PROTECTED / REPORT_ONLY** (v2.1 downgrade) — file-history may hold file versions, shell-snapshots/paste-cache may hold commands+clipboard content, debug logs may contain paths/session data. Only subpaths verified disposable-by-schema may be re-classified regenerable later |
| `~/.claude/sessions/*.json` | ephemeral — report only |
| `~/.codex/sessions/**` rollouts | PROTECTED |
| `$CODEX_HOME/worktrees/**` | worktree protocol |
| `~/.config/devin`, `~/Library/Application Support/devin` | PROTECTED except logs/tmp regenerable subpaths |
| agent CLI binaries | PROTECTED (never touch installs) |

## 27. Policy (`hmcm-policy` → module in hmcm-scan initially)

### 27.1 Load & merge

```
fn load(path) -> Policy:
    # v2.1 single-source model:
    #   compiled floor (Rust const, SI-3) — CANNOT be overridden, not a file
    #   ONE user-editable file: ~/.config/hmcm/guardian.yaml (default path;
    #     repo-local policies/guardian.yaml supported ONLY if explicitly
    #     allowlisted in user config — no implicit two-file precedence)
    #   adapters/*.toml = technical REGISTRY (what exists + markers + argv
    #     tables), NOT policy — they propose candidates; guardian.yaml decides
    #     what's enabled/scoped. Every decision stamps policy_version AND
    #     adapter_set_version.
    serde_yaml: unknown keys → WARN via custom Visitor (serde's deny_unknown_fields
    REJECTS — we want warn+ignore); type errors/missing required → load fails;
    invalid → keep last-good; no last-good → observe-only + alert
    policy_version = "sha256:" + sha256(canonical_yaml)
    stamped on EVERY decision/clean_op/heartbeat record
```

### 27.2 Immutable floor (compiled, §3.2 SI-3)

```rust
// hmcm-core/src/floor.rs — CANNOT be weakened by config
pub const FLOOR_PROTECTED_GLOBS: &[&str] = &[
    "**/.git", "**/.git/**",            // dir form; .git FILE (worktree) handled separately
    "**/.env", "**/.env.*",
    "**/*.pem", "**/*.key", "**/id_rsa*", "**/id_ed25519*",
    "**/.ssh/**", "**/.gnupg/**", "**/.aws/**",
    "**/Library/Keychains/**",
    "**/*.db", "**/*.sqlite", "**/*.sqlite3", "**/*-wal", "**/*-shm",
    "**/memory/**", "**/transcripts/**",
    "**/.beads/**",
    "**/.hmcm-quarantine/**", "**/.hmcm-protect",
    // agent protected subtrees (from adapters marked class=protected)
];
pub const FLOOR_PROTECTED_ROOTS: &[&str] = &[
    "/System", "/usr", "/bin", "/sbin", "/etc", "/var/db/dslocal",
    "/Library/Keychains", "/private/var/db",
    // user dirs — REPORT_ONLY floor (never auto-clean, may inventory):
    "{home}/Documents", "{home}/Desktop", "{home}/Downloads",
    "{home}/Pictures", "{home}/Library/Mail", "{home}/Library/Messages",
    "{home}/Library/Safari", "{home}/Movies", "{home}/Music",
];
```

Applied AFTER canonicalization, BEFORE scoring. Config `protected_paths` only ADDS. Validation rejects any config key referencing floor patterns.

### 27.3 Mode state machine

```
observe → canary:   min_shadow_days && shadow clean (manual OR auto flag)
canary → enforce:   min_canary_cycles verified && regret_rate < alpha
                    && zero safety incidents (manual OR auto flag)
enforce → fallback_safe: guardrail breach | calibration breach |
                    3 consecutive exec failures | internal fault |
                    ledger_unhealthy | policy_invalid_no_good
fallback_safe → prev: N clean windows && (manual OR auto_recover_to=observe)
                    NEVER auto to enforce
mode stamped on every decision + clean_op + heartbeat
```

## 28. Config reference (`guardian.yaml`)

```yaml
# ~/.config/hmcm/guardian.yaml — THE single user policy file (v2.2).
# Compiled floor is Rust consts (not a file); adapters are a technical
# registry, not policy. Repo-local guardian.yaml is NOT auto-loaded —
# only if explicitly allowlisted via `policy.extra_files` below.
version: 2
mode: observe                    # observe|canary|enforce|fallback_safe

roots:
  - "~/Library/Caches"
  - "~/Library/Developer/Xcode/DerivedData"
  - "~/Library/Containers"
  - "~/Library/Logs"
  - "~/Downloads"                # REPORT_ONLY floor — inventory only
  - "~/Projects"
  - "{tmpdir}"                    # $TMPDIR,/private/tmp,/var/tmp
  - "~/.cache"
  - "~/.npm"
  - "~/.yarn"
  - "~/.pnpm-store"
  - "~/.bun/install/cache"
  - "~/.cargo/registry"
  - "~/.cargo/git"                # NOT ~/.cargo/bin, NOT ~/.rustup
  - "~/.rustup"                   # toolchains → POLICY-SCOPED via rustup only
  - "~/Library/pnpm"
  - "~/Library/Caches/pnpm"
  - "~/Library/Caches/Yarn"
  - "~/Library/Android"
  - "~/.android"
  - "~/.gradle/caches"
  - "~/.gradle/wrapper"
  - "~/.ollama"
  - "~/.cache/huggingface"
  - "~/.cache/whisper"
  - "~/.codex"
  - "~/.gemini"
  - "~/.config/devin"
  - "~/Library/Application Support/devin"
  - "~/Library/Application Support/Claude"
  - "~/.docker"                   # report_only class
exclude_roots:
  - "~/Library/Mail"
  - "~/Library/Messages"
  - "~/Library/Safari"
  - "~/Library/Application Support/com.apple.TCC"
  - "{quarantine_root}"          # auto-added

pressure:
  sample_interval_secs: 15
  hysteresis: { up_ticks: 4, down_ticks: 8 }   # ~1min/2min @15s
  levels:
    green_min_free_pct: 20
    yellow_min_free_pct: 15
    orange_min_free_pct: 10
    red_min_free_pct: 5
    critical_min_free_pct: 3
    min_free_bytes: 20GB
  forecast:
    horizon_hours: 24
    early_warn_hours: 6
    rate_window_samples: 40
    min_rate_samples: 5

scan:
  max_parallel_walkers: 3
  max_depth: 64
  cpu_budget_pct: 25
  io_nice: 19
  max_entries_per_dir: 50000
  max_walk_entries_per_pass: 2000000
  incremental: true
  rescan_interval_hours: 24
  stowaway_budget_entries: 20000
  stowaway_max_depth: 12
  fd_budget: 256

classify:
  min_idle_days_default: 14
  fs_idle_days: 7
  descendant_audit_max_entries: 50000   # v2.2: audit budget — over → UNCERTAIN
  location_priors: { ... }        # ranking only — NEVER creates SAFE
  # v2.2: regret calibration keys REMOVED from here — single source is
  # `regret:` block below (Beta posterior, §23.9/§48). No parallel mechanism.

worktrees:
  idle_threshold_days: 14
  session_idle_days: 30
  grace_after_lease_expiry_days: 7
  require_clean: true
  require_no_unpushed: true
  merged_policy: allow_squash
  check_locks: true
  check_ignored_regenerable: true
  exclude_submodules: true
  safe_action: git_worktree_remove    # only fully-verified stale worktrees
  uncertain_action: preserve_report   # v1: NO quarantine for worktrees
  dual_review: true

leases:
  default_ttl_secs: 900
  max_ttl_secs: 86400
  sweep_interval_secs: 30
  heartbeat_debounce_secs: 60

agents:
  enabled: [devin, claude, codex]     # v1 scope
  hooks_install: true
  poll_fallback: true
  session_poll_interval_secs: 30

quarantine:
  retention_days: 7
  min_purge_interval_secs: 600
  max_bytes_per_cycle_gb: 50
  max_total_bytes_per_volume_gb: 100    # v2.2 capacity gate (§8.3 rule 0)
  max_total_pct_of_volume: 20
  suspend_on_critical_pressure: true    # quarantine defers under red/critical
  restore_collision: suffix           # suffix|fail — never replace
  journal_fsync: true                 # always F_FULLFSYNC — not configurable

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
  require_healthy_journal: true       # no mutate-before-audit

review:
  enabled: true
  quorum: 2
  reviewers: [claude, codex]
  approval_ttl_secs: 1800
  request_ttl_secs: 1800
  max_cycles_per_day: 50
  max_tokens_per_day: 2000000
  max_concurrency: 2
  prompts: { forensic: "...", risk: "..." }   # <=32KB each

regret:
  # v2.2: single calibration mechanism — Beta(1,1) posterior per cell,
  # suspend iff P(rate>alpha|data)>0.95 AND n>=10; manual re-enable only.
  watch_window_secs: 1800        # post-op watch; events then fold into 30d cell stats
  window_days: 30
  min_samples: 10
  suspend_confidence: 0.95
  alpha_definite: 0.02
  alpha_other: 0.005
  re_enable: manual              # no auto-unsuspend

modes:
  min_shadow_days: 7
  min_canary_cycles: 3
  auto_promote: false
  fallback_safe: true
  auto_recover_to: observe

notify:
  enabled: true
  min_interval_per_category_secs: 3600
  critical_free_pct: 5

self_monitor:
  max_rss_mb: 1024
  critical_rss_mb: 2048
  ledger_max_bytes: 536870912
  degrade_after_cycles: 3

adapters_dir: "<data_root>/adapters"   # + built-ins compiled in
policy_file: "~/.config/hmcm/guardian.yaml"
data_root: "~/Library/Application Support/hmcm"
socket_path: "<data_root>/hmcm.sock"
log_level: "info"
```

Unknown keys → warn (strict: reject). All paths canonicalized at load; `~`, `{env:VAR|fallback}`, `{home}`, `{tmpdir}`, `{quarantine_root}` expanded.

## 29. Crate layout & file trees (5 crates + bin + testkit)

```
Cargo.toml                     # workspace
crates/
  hmcm-core/src/
    lib.rs  types.rs  fingerprint.rs  cleaop.rs  verdict.rs  skipreason.rs
    coverage.rs  volume.rs  lease.rs  worktree.rs  quarantine.rs  forecast.rs
    traits.rs  error.rs  clock.rs  floor.rs  phrase.rs
  hmcm-store/src/
    lib.rs  db.rs  schema.sql  ledger.rs  journal.rs  plans.rs  state.rs
    candidates.rs  leases.rs  sessions.rs  reviews.rs  ops.rs  meta.rs  recover.rs
  hmcm-scan/src/
    lib.rs  walker.rs  walkfd.rs  classify.rs  adapters.rs  adapter_toml.rs
    patterns.rs  stowaway.rs  veto.rs  decide.rs  worktree.rs  gitops.rs
    forecast.rs  pressure.rs  evidence.rs  review.rs  regret.rs
  hmcm-exec/src/
    lib.rs  dispatch.rs  delete_tree.rs  dirfd.rs  revalidate.rs  quarantine.rs
    toolprune.rs  gitops.rs  ratelimit.rs  breaker.rs  verify.rs
  hmcm-macos/src/
    lib.rs  sys/  volume.rs  getattr.rs  procinfo.rs  fsevents.rs  launchd.rs
    lsof.rs  notify.rs  oslog.rs  caps.rs  probe.rs
  hmcm/src/
    main.rs  daemon.rs  scheduler.rs  ipc_server.rs  ipc_client.rs
    cli.rs  agent/  hooks/  monitor.rs  service.rs  doctor.rs
    replay.rs  notify.rs
  hmcm-testkit/src/            # dev-dependency only
    fakefs.rs  fakeclock.rs  mockvol.rs  mockproc.rs  mockgit.rs  mockreview.rs
    fixtures/  gen_tree.sh
adapters/                      # built-in TOML (include_str!)
  agents/{devin,claude-code,codex}.toml
  ecosystems/{rust,node,pnpm,yarn,bun-python,go,dotnet,jvm,docker,xcode,
              android,hf-ollama,playwright,misc}.toml
policies/guardian.yaml         # default policy
schemas/                       # JSON schemas: ledger, ipc, bundle, verdict
install.sh                     # curl installer (arm64/x86_64)
```

Dependency rule: `core ← store ← {scan, exec} ← macos(traits) ← hmcm(bin)`. `exec`→`scan` types OK; `scan` never→`exec`. Only `hmcm-macos` has `unsafe`. `hmcm-testkit` never in release deps.

> **Errata (2026-12-05, bead `csr`):** the shipped workspace has 8 crates, not 5:
> `hmcm-quarantine` exists as its own crate (quarantine transactions/restore/purge,
> extracted from the planned `hmcm-exec/quarantine.rs`), and `hmcm-probe` is a standalone
> probe binary crate with its own `[workspace]` table, intentionally outside the main
> workspace (see root `Cargo.toml` comment). `hmcm-core` currently depends on `rusqlite`
> for its error type — known boundary debt, tracked for extraction to `hmcm-store`.
> Two `unsafe` boundary violations are also tracked: `libc::kill` in `hmcm-scan/review.rs`
> and the `malloc_zone_pressure_relief` extern in `hmcm-scan/walker.rs` should move behind
> `hmcm-macos`/PAL traits. The 5-crate list above remains the target shape, not reality.

## 30. Adapter TOML schema (v2)

```toml
# adapters/agents/devin.toml
id = "devin"
kind = "agent"
platforms = ["macos"]

[[paths]]
path = "{home}/.config/devin"
class = "mixed"
note = "config protected; logs/tmp regenerable subpaths"

[[paths]]
path = "{home}/Library/Application Support/devin/cli/{logs,session_locks}"
class = "regenerable"
min_idle_days = 7

[[paths]]
path = "{home}/Library/Application Support/devin/cli/{transcripts,summaries,sessions.db}"
class = "protected"
note = "session data — never touch"

[[worktree_roots]]
path = "{home}/.windsurf/worktrees/*"     # Desktop-created worktrees

[[hooks]]
agent = "devin"
config_file = "{home}/.config/devin/config.json"
project_file = ".devin/hooks.v1.json"
format = "claude-hooks-v1"                 # same shape; strict event names
project_dir_env = "DEVIN_PROJECT_DIR"

[[processes]]
names = ["devin", "devin-server"]
protect = true

[[session_registry]]
kind = "sqlite"
path = "{home}/Library/Application Support/devin/cli/sessions.db"
table = "sessions"
cols = { id = "id", dir = "working_directory",
         activity = "last_activity_at", hidden = "hidden" }
lock_dir = "{home}/Library/Application Support/devin/cli/session_locks"
```

```toml
# adapters/ecosystems/rust.toml
id = "rust"
kind = "ecosystem"

[[artifact]]
name = "target"
markers = ["Cargo.toml", "Cargo.lock", "CACHEDIR.TAG", ".rustc_info.json"]
required_markers = 1
class = "regenerable"
deterministic = true          # REQUIRED for SAFE eligibility
certainty = "definite_if"     # definite when CACHEDIR.TAG or >=2 markers
subdirs_prefer_tool = true
active_process_names = ["cargo","rustc","cargo-watch","clippy-driver",
                        "rust-analyzer","rust-analyzer-proc-macro-srv"]
notes = "shared CARGO_TARGET_DIR: parse .cargo/config.toml; per-project target preferred"

[[artifact]]
name = ".cargo/registry/{cache,src}"
markers = [".package-cache", "config.json"]
class = "regenerable"
deterministic = true
action = "report_only"         # v1: registry prune deferred (cargo-cache tool optional)

[[artifact]]
name = ".rustup/toolchains"
class = "policy_scoped"        # only via `rustup toolchain uninstall <name>`
deterministic = false
```

```toml
# adapters/ecosystems/docker.toml
id = "docker"
kind = "ecosystem"

[[artifact]]
name = "Docker.raw"
under = ["{home}/Library/Containers/com.docker.docker"]
class = "report_only"          # VM disk image — never delete/truncate

[[tool_prune]]
tool = "docker"
min_version = "23.0"
commands = [
  { args = ["docker","builder","prune","-f"], cls = "policy_scoped" },
  { args = ["docker","image","prune","-f"],     cls = "policy_scoped" },
  { args = ["docker","image","prune","-a","-f"],cls = "policy_scoped" },
  { args = ["docker","system","prune","-f"],   cls = "policy_scoped" },
]
never = ["--volumes", "volume prune", "system prune --volumes"]
requires = "no_active_containers_for_scoped"
```

Adapter fields: `class ∈ {regenerable, user_data, protected, model, download, mixed, report_only, policy_scoped}`; `deterministic` gates SAFE; `markers`/`required_markers` = sibling-or-parent(≤3) proof; `min_idle_days`, `active_process_names`, `editor_names`; `action ∈ {delete_tree, tool_prune, report_only, preserve}`; `tool`+`argv_template` for prunes; `never` list enforced at validation AND runtime argv check.

Validation at load: unknown fields warn; `deterministic=true` requires `class=regenerable` + ≥1 marker + `action` present; NEVER-list tools rejected outright; path templates resolved+canonicalized.

## 31. Roadmap — task breakdown with acceptance

### Phase 0 — Spec validation & probes (wk 1)
- [ ] Runtime probes on real macOS: `O_NOFOLLOW_ANY` (11+), `O_RESOLVE_BENEATH`/`AT_RESOLVE_BENEATH`/`ENOTCAPABLE` (26 vs 15.x), `getattrlistbulk` attrs, `F_FULLFSYNC` on dirs, `proc_pidinfo` flavors same-uid, `getpeereid`, `flock`, TCC prompt behavior per root, `NSURL` capacity keys vs statfs, `st_flags` SF_DATALESS visibility.
- [ ] Resolve §19 open questions; freeze spec.
- **Accept**: probe report committed; spec sign-off.

### Phase 1 — Read-only inventory daemon (wk 2-5)
- [ ] hmcm-core types + hmcm-store (JSONL+SQLite+recover) + testkit
- [ ] hmcm-macos: statfs/getattrlist/getattrlistbulk/proc/FSEvents/launchctl probes
- [ ] walker fd-relative + classifier + builtin patterns + adapter loader + floor
- [ ] simple forecast + hysteresis + daemon loop + IPC status/scan_now + heartbeat
- [ ] doctor v1
- **Accept**: `hmcm scan` real machine → candidates+verdicts+coverage; ZERO mutations; 7d soak, ledger complete, RSS<1GB.

### Phase 2 — Deterministic SAFE cleanup, NARROW (wk 6-9)
- [ ] exec: DeleteTree/DeleteEmptyDirs/TruncateLog fd-relative + L4 revalidation
- [ ] journal txn + durable writes (STRICT dir-fsync) + per-op recovery (§52.1)
- [ ] verify (signed deltas, confounded flags) + rate limits + breaker
- [ ] plan/approve IPC + CLI wiring; launchd install/status
- [ ] **v1 SAFE scope = OS/tmp dirs + tool-native prune caches ONLY** —
      NO target//node_modules auto-delete (needs descendant audit v1.5)
- **Accept**: synthetic-tree e2e; crash-injection at EVERY phase boundary;
  canary = separate opt-in rollout on real caches (npm/pip caches only);
  minimum op count ≥50 verified ops; restore roundtrip tested; post-op
  verification confirms reclaim; regret=0 is NECESSARY not SUFFICIENT —
  also require zero `unknown`/`partial` op outcomes unexplained.

### Phase 3 — Quarantine & recovery (wk 10-12)
- [ ] quarantine txn (§23.6) + check_in_quarantine + restore + purge chain
- [ ] retention sweeper + journal reconcile on boot
- [ ] UNCERTAIN-quarantinable classes live
- **Accept**: lifecycle e2e incl. crash matrix; restore roundtrip hash-equal; purge deferral paths tested.

### Phase 4 — Advanced intelligence (wk 13-16)
- [ ] worktree collector + state machine + GitWorktreeRemove (safe path only)
- [ ] agent hooks installers (devin/claude/codex) + lease manager + session pollers
- [ ] tool-prune table v1 (auto_safe classes only) + version gates
- [ ] review quorum (claude+codex advisory) + evidence bundles
- [ ] stowaway walk + IgnoredNonRegenerable
- **Accept**: worktree git fixture suite; hooks live-verified on 3 agents; review quorum matrix.

### Phase 5 — Autonomous operation (wk 17+)
- [ ] mode transitions + fallback_safe + self-monitor tuning
- [ ] 30d enforce soak SAFE tier; UNCERTAIN quarantine-only
- [ ] forecast data review → decide v1.5 complexity
- **Accept**: 30d zero safety incidents; regret < alpha; spec v1.5 decisions recorded.

## 32. Testing detail

```
unit:        fingerprint sensitivity, SkipReason→tier exhaustiveness,
             quarantine_move_safe matrix, coverage.tier_ceiling,
             floor-merge rejection, mode machine reachability,
             adapter validation (NEVER-list, deterministic requirements),
             forecast hysteresis/median-rate on synthetic series
prop:        delete_tree never escapes root (model vs naive),
             quarantine move→restore hash-equality,
             lease TTL monotonic, journal seq ordering
integration: tempdir SQLite+JSONL; crash-injection kill -9 at every
             journal phase boundary; torn-tail salvage; WAL rebuild
daemon:      IPC e2e all commands; getpeereid reject foreign uid;
             flock second-instance refusal; shutdown drain+bootout
platform:    #[ignore] live macOS probes (statfs/getattrlistbulk/proc/
             FSEvents/lsof/osascript) gated on env HMCM_LIVE_MACOS=1
worktrees:   real git repos: clean/dirty/unpushed/squash/locked/detached/
             submodule/in-progress-op → expected state+veto per case
toolprune:   fake tool binaries assert argv+env; version-gate matrix
hooks:       per-agent settings merge idempotency; stdin fixtures;
             exit-0-always contract
review:      mock reviewers approve/reject/abstain/timeout/garbage;
             quorum matrix; ratchet property (never upgrades)
replay:      record real cycle → deterministic replay; verdict diff
             harness for classifier/policy changes (no Safe→Protected
             regressions unexplained)
bench:       walker throughput 1M files; RSS 24h soak; ledger growth;
             F_FULLFSYNC cost on journal under load
shadow:      Phase-1 exit = 7d observe on real machine before ANY exec
```

No test ever deletes real user files: exec ops tested against FakeFs/overlay or synthetic tempdir trees only.

## 33. Open questions → resolved-by-probe list

| # | Question | Resolution path |
|---|---|---|
| 1 | O_RESOLVE_BENEATH on macOS 15.x vs 26 | runtime probe; degrade gracefully |
| 2 | RENAME_SECLUDE semantics | avoid unless needed |
| 3 | Devin macOS data root exact path | verify on target Mac |
| 4 | sessions.db schema volatility | stable columns only + failure tolerance |
| 5 | Codex hooks trust-gate UX | one-time manual test |
| 6 | PRIVATESIZE additive safety for batch clones | estimate-only usage |
| 7 | F_FULLFSYNC journal throughput | bench; batch telemetry only |
| 8 | pids_denied scope: block all SAFE vs tolerant classes | shadow data decision |
| 9 | Windsurf/Cline hook names | v2 adapter work |
| 10 | ES entitlement for root helper | only if v1 insufficient |

---

*End of COMPREHENSIVEPLANFORHMCMM.md — Part I: decisions & architecture (research-verified); Part II: implementation detail. v1 draft preserved in git history (commit 846c187).*

---
---

# PART III — REFERENCE & CATALOGS

## 34. Edge-case & failure catalog (full)

### A. Identity & paths
1. TCC denial on any root → `coverage.tcc_folders_denied` → tier ceiling UNCERTAIN; doctor reports.
2. APFS clone: `st_blocks` full-size per clone → reclaimable uses private_bytes_est (caveated) + allocated upper bound.
3. Sparse file: `st_size`≫allocated; account via ALLOCSIZE; SEEK_DATA/HOLE unreliable (delayed alloc, ENXIO trailing).
4. Hardlinks across trees: dedup key `(volume_id, file_id)`; reclaimable counts once globally; file linked into protected location ⇒ exclude.
5. Firmlinks: `/Users`,`/private`,`/Library`,`/Applications`,`/opt`,`/usr/local` → canonicalize resolves to Data volume; `/tmp`,`/var`,`/etc` are SYMLINKS not firmlinks.
6. Case-insensitive APFS: match case-insensitively, preserve case for ops; capability via ATTR_VOL_CAPABILITIES (some volumes case-sensitive).
7. Unicode: APFS normalization-insensitive, preserves form — do NOT normalize to NFD; compare raw + case-fold per caps.
8. Long names: quarantine basename >100B or path >1024 → hash-suffix scheme.
9. Emoji/CJK/space/newline in names: porcelain `-z` parsing; quarantine sanitize `[A-Za-z0-9._-]`.
10. Volume unmounted between scan & exec → revalidate statfs fails → `volume_gone` skip.
11. Read-only fs → all ops skip; report-only for that volume.
12. APFS quota → effective headroom = min(container_avail, quota_remaining).
13. External/network volumes: FSEvents absent; mutation REPORT_ONLY v1; lsof/proc still work but slow.
14. `st_dev` shared across APFS volume groups → never use for volume boundary; use VolumeKey.
15. Dataless files: `SF_DATALESS` detect via stat/getattrlistbulk; `st_blocks≈0`; reading materializes (network!) → never read; delete frees ~0 → REPORT_ONLY class.

### B. Process & usage evidence
16. Other-user/root/SIP processes → `pids_denied>0` → no SAFE that cycle.
17. PID reuse → identity `(pid, start_usec, boot_uuid)`; PROC_PIDUNIQIDENTIFIERINFO cross-uid fallback.
18. Zombie/defunct → excluded from "using" evidence.
19. kernel_task/pid 0 → excluded.
20. Open-then-unlinked files → invisible to path matching; inode-keyed index catches if fd still open at sweep time.
21. TOCTOU open between sweep & delete → L4 re-sweep if index >60s old; residual gap documented.
22. lsof `+D` skips mount points w/o `-x f`; slow on network mounts; timeout 10s → partial=incomplete.
23. FSEvents drop flags (MustScanSubDirs/KernelDropped/UserDropped) → coverage degraded → rescan all roots.
24. FSEvents never reports opens — quiet tree ≠ unused; only writes/renames/deletes.
25. Sleep/wake → treat as MustScanSubDirs; monotonic clock for TTLs.
26. TCC Files&Folders per-folder prompts → user "Don't Allow" = permanent blind spot → flag, never retry-spam.
27. FDA requires stable codesign — ad-hoc rebuilds lose grant → document; doctor detects.
28. Process cwd via PROC_PIDVNODEPATHINFO same-uid only; fallback lsof per-pid.
29. mmap'd files → PROC_PIDREGIONPATHINFO2 (expensive — bounded); lsof shows as txt/mem.
30. Agent hooks absent/crashed → lease TTL expiry → SUSPECTED_IDLE grace; never instant.

### C. Git & worktrees
31. Plain rename worktree → admin `gitdir` back-pointer (absolute) breaks → `prunable` → prune destroys admin dir.
32. Worktree `.git` FILE vs DIR — file=gitfile pointer, dir=real repo internals (ContainsGit).
33. `git worktree move` refuses locked/submodule-populated; not transactional.
34. `git worktree repair` (≥2.30) fixes both pointers; avoid on copied-repo edge (upstream bug).
35. Submodule worktrees → excluded from ALL auto-ops.
36. `core.worktree`/`GIT_DIR`/`GIT_WORK_TREE` env overrides → resolve via `rev-parse --path-format=absolute`.
37. Ignored files don't count as dirty for `worktree remove` → audit `ls-files --others --ignored` ourselves; `.env` inside ignored → IgnoredNonRegenerable veto.
38. Unpushed count false-positive after squash-merge+branch-delete → pair with `git cherry` patch-id.
39. In-progress merge/rebase/cherry-pick/bisect → WorktreeInProgressOp veto (admin dir state files).
40. Stash is shared across worktrees → check `git stash list` separately before Reclaimable.
41. `gc.worktreePruneExpire` default 14d → lock quarantined admin entries or restore before expiry.
42. Bare repos → never delete candidates; `rev-parse --is-bare-repository`.
43. Repo inside another worktree → nested; stowaway `.git` FILE allowed, `.git` DIR vetoed.
44. Worktree on different volume than repo → git-aware quarantine unsupported → preserve.
45. `.git` file with `gitdir:` relative path → handle both absolute+relative on restore.

### D. Quarantine & journal
46. Journal torn tail → crc32c per record; truncate-on-open; never repair middle.
47. Crash post-INTENT pre-MOVE → src exists,dst absent → aborted.
48. Crash post-MOVE pre-COMMIT → src absent,dst exists → moved; write commit on reconcile.
49. Both exist → ambiguous `unknown` → alert, touch neither.
50. Neither exists → critical → manual review.
51. Quarantine root unwritable → preserve+report (NO data-root copy fallback).
52. Cross-volume → op doesn't exist; pre-check rejects.
53. Restore collision (original re-occupied) → suffix-rename + notify; NEVER overwrite.
54. `.hmcm-protect` appears during retention → extend retention, skip purge.
55. Manifest drift (size/mtime changed in quarantine) → investigate, skip+alert.
56. Purge check fails → retain, retry ≥10min, `purge_deferred` count.
57. Journal unhealthy → exec refuses new destructive ops; scan continues.
58. Commit fsync fails post-mutation → `unrecorded` → blocks new ops → reconcile.
59. Plan expiry mid-review → approve checks expires_at + fingerprint.
60. Approve after mode downgrade → re-checks current mode; skips if tightened.
61. Emergency trigger during pending review → SAFE-cache only, bypasses UNCERTAIN reviews.
62. Two hmcm instances → flock daemon.lock; second exits error.
63. Hook storm (100 events/s) → debounce 60s/session + daemon rate-limit.
64. Reviewer CLI missing/unauthed → Unavailable → quorum fails → defer (never auto-approve).
65. Reviewer output garbage → schema-validate; one retry; fail → abstain.
66. Evidence hash stale → cache key includes policy_version+prompt_version.
67. Config corrupted → last-good; none → observe-only + alert.
68. Policy tightened mid-cycle → PolicyChanged skip at L4.
69. Clock skew → monotonic for TTLs; wall for display only.
70. NTP backward jump → monotonic unaffected; ledger dual timestamps.

### E. Tool prunes & deletes
71. npm/pnpm concurrent installs → gate on no-tool-process.
72. Yarn Berry `.yarn/cache` committed zero-install → project cache NEVER; only `--mirror`.
73. uv `link-mode=symlink` → cache IS venv files → check project config first.
74. go `-modcache` breaks offline builds → default OFF; `-cache` needs no-build gate.
75. cargo `cargo-cache` tool is third-party → check installed; fallback manual rules.
76. HF hub blobs raw-delete → dangling snapshot symlinks → `hf cache` CLI only.
77. Ollama orphan blobs → no GC command → manifest-diff audit REPORT_ONLY.
78. Docker.raw sparse → report size via `du` not `ls`; prune frees inside VM only.
79. Xcode Archives dSYMs irreplaceable → NEVER; DerivedData regenerable.
80. CoreSimulator Devices = app data → only `simctl delete unavailable`.
81. Playwright hermetic installs inside node_modules → project files, not cache.
82. pnpm store hardlinks → `store prune` unreferenced-only is safe primitive.
83. `st_blocks` on clone → overcount; batch clone delete not additive-safe.
84. DeleteTree entry cap hit → abort+alert+partial per partial_policy.
85. ENOTEMPTY on post-order rmdir → raced-in content → safe abort branch.
86. F_FULLFSYNC ENOTSUP (exotic fs) → degraded flag, plain fsync fallback.
87. Launchd KeepAlive=true → shutdown must `bootout` self, not exit(0).
88. ExitTimeOut < shutdown_timeout → SIGKILL mid-drain → set 35>30.
89. flock fd inherited by child → keeps lock after death → CLOEXEC required.
90. `getpeereid` on accept before any read → foreign uid rejected.
91. Socket path >sun_path (~104B) → keep under `Application Support/hmcm/hmcm.sock`.
92. Stale socket file on boot → lstat+unlink only if socket, then bind 0600.
93. `os_log` always works; `osascript` may silently fail → ledger delivery status.
94. UNUserNotificationCenter needs bundle → NOT usable from bare CLI.
95. App Nap N/A for launchd agents; 15s tick survives timer coalescing.
96. `setiopolicy_np` available for finer I/O throttle (v2 optimization).

## 35. Threat model (detailed)

| # | Threat | Vector | Mitigation | Residual |
|---|---|---|---|---|
| T1 | Wrong classification → delete user data | scanner bug/edge case | SI-4 rules, floor, markers, coverage ceiling, canary soak | Low — bounded by canary + regret watch |
| T2 | Attacker-controlled tree content | poisoned CACHEDIR.TAG/markers | markers need sibling proof; REVIEWER triggers for untrusted roots | Medium — bounded |
| T3 | Path races (rename/symlink swap) | concurrent process | fd-relative ops, unlinkat, post-op verify, L4 re-sweep | Low-moderate — same-UID race residual documented. **v2.1 precise limit: fd pins the INODE, not the path — a same-UID process can rename an approved dir OUT of the scanned root before/during delete; ops then act on an inode no longer under the approved path. Mitigation: re-resolve canon path at L4 AND verify (dev,ino)→canon still under root post-open; if moved out → abort. Residual: rename DURING the unlink loop still bounded by caps+post-verify — documented, not eliminated.** |
| T4 | Journal corruption/loss | crash, disk failure | F_FULLFSYNC, seq+crc32c, torn-tail salvage, reconcile-on-boot | Low |
| T5 | Unauthorized IPC client | local process | socket 0600+0700 dir, getpeereid uid check | Low |
| T6 | Daemon runs as root | misconfig | v1 LaunchAgent user-only; root helper explicitly rejected | None v1 |
| T7 | Malicious adapter TOML | config injection | adapters compiled-in; user dir adapters=warn-only, no exec fields | Low |
| T8 | `safe_paths` glob escapes | config error | resolved+canonicalized+floor-rechecked per path | Low |
| T9 | Tool-prune argv injection | adapter bug | runtime argv whitelist check vs `never` list | Low |
| T10 | Reviewer compromise (leaked creds) | hook/agent env | reviewers run with user's own agent CLIs — same trust domain; quorum 2 + deterministic floor means worst case = defer, never auto-approve | Medium — bounded |
| T11 | Agent hooks spawn shell | hook cmd string | fixed shim binary path, no shell interpolation, stdin JSON only | Low |
| T12 | Supply chain (deps) | crates.io | pinned versions, `cargo audit`, minimal dep tree (tokio/sqlite/rusqlite/serde/clap/etc.) | Low |
| T13 | Disk-full during quarantine | volume fills | reserve bytes checked pre-op; ops fail-safe (src preserved) | Low |
| T14 | Journal DB growth attack | pathological files | entry caps, db_gc, ledger_max_bytes degrade | Low |
| T15 | TOCTOU on review approval | delay between approve & exec | plan expires_at + fingerprint recheck at dispatch | Low |
| T16 | Purge deletes restored-needed data | user restores post-purge | retention 7d; purge checks .hmcm-protect + open usage | Low |
| T17 | Privacy leak via reviewer bundle | evidence sent to agent CLI | **v2.1 corrected: local CLI binary ≠ local-only processing — claude/codex send prompts to cloud model endpoints.** Mitigations: `review.enabled` defaults OFF until user opts in; `review.redact_paths=true` (home→`~`, usernames stripped); bundle contains ONLY fields reviewers need (no transcripts, no file contents — paths+metadata+sizes); `reviewers.allowed_endpoints` documented per CLI; reviewer unavailable → preserve/defer (never blocks SAFE tier) | Medium — user opt-in + redaction |
| T18 | Hook shim DoS on agent | malformed stdin | shim always exits 0 fast; bounded read; no blocking | Low |
| T19 | Second instance races ops | user runs CLI while daemon | flock daemon.lock; CLI ops route via IPC to daemon only | Low |
| T20 | FDA/TCC grant loss after rebuild | codesign change | documented; doctor checks; degrade to UNCERTAIN | Low |
| T21 | APFS snapshot holding deleted blocks | local snapshots | purge deferred until f_bavail recovers — conservative correct | Low (delays reclaim only) |
| T22 | Hardlink to protected file | cross-tree link | inode-keyed global dedup; protected-link → exclude | Low |
| T23 | Dataless file materialization | reading triggers download | walker never reads file contents; exec skips SF_DATALESS | None |
| T24 | `git` binary trojaned in PATH | exec'd git ops | absolute `/usr/bin/git` preferred; env scrub; `--no-pager` | Low |

## 36. Performance budget (targets)

| Metric | Target | Mechanism |
|---|---|---|
| Scanner CPU | ≤25% of 1 core avg | cpu_budget_pct, nice 19, NiceLevel, incremental walks |
| Scanner I/O | background class | setiopolicy_np(IOPOL_THROTTLE) where available |
| Walker throughput | ≥50k entries/sec warm | getattrlistbulk batching, fd-relative, bounded parallelism=3 |
| Memory RSS | <1GB steady, <2GB critical | streaming walk, 256-fd budget, entry caps, indexed inode sets |
| Journal fsync | ≤5ms/op | F_FULLFSYNC batched per txn, not per file |
| IPC latency | <10ms status | Unix socket, small payloads |
| Review cycle | ≤15min incl. reviewer latency | 2 reviewers parallel, request_ttl 30min, 2-concurrency |
| Daemon tick | 15s pressure, 60s scheduler | coalesced timers; no busy loop |
| Ledger growth | <500MB | db_gc weekly, telemetry retention 30d |
| Boot recovery | <60s for 100k entries | streaming reconcile, no full-table scans |
| First scan (cold) | ≤10min typical $HOME | incremental after; caps prevent pathological |

## 37. Dependencies & supply chain

```
Core runtime (hmcm-* crates):
  tokio (rt-multi-thread, net, time, sync, fs)
  rusqlite { bundled, features=["backup","hooks"] }
  serde { derive }, serde_json, serde_yaml, toml
  clap { derive }                    # CLI only
  tracing + tracing-subscriber (oslog layer optional)
  thiserror, anyhow (bin only)
  libc (direct FFI — ONLY in hmcm-macos)
  nix? NO — raw libc to control flags exactly
  walkdir? NO — custom fd-relative walker
  ignore? NO — custom pattern engine (globset ok for non-fd paths)
  globset, regex-lite
  sha2, crc32c (journal), hex
  chrono/time — use std::time + boot_uuid; NO wall-clock deps in core
  uuid (v7-ish via time+rand — or hand-roll)
  smallvec, parking_lot? (tokio sync suffices)

Dev-deps:
  proptest, tempfile, assert_cmd, predicates, similar (diff)
  cargo-nextest (test runner), cargo-llvm-cov? optional
  insta? no — explicit expected files

Audit:
  cargo audit in CI; deny warnings; MSRV pinned in rust-toolchain.toml
  target: macOS 13+ arm64+x86_64 (deployment target 13.0; probes for 26-only flags)
```

Build: `cargo build --release` → strip → sign ad-hoc (documented FDA caveat) → `install.sh` copies to `~/.local/bin` or `/usr/local/bin` + writes launchd plist.

## 38. Ledger record schemas (field-level)

### 38.1 `clean_ops` (one row per CleanOp; JSON in `ops/` + index in SQLite)

```json
{
  "op_id": "op_01J...",
  "kind": "delete_tree|quarantine_move|tool_prune|truncate_log|git_worktree_remove|purge_quarantine_entry|delete_empty_dirs",
  "tier": "SAFE|UNCERTAIN|PROTECTED",
  "mode_at_decide": "observe|canary|enforce|fallback_safe",
  "policy_version": "sha256:...",
  "fingerprint_version": "fpv3",
  "path": "abs path pre-canonicalization",
  "canon_path": "canonical",
  "volume_key": "vol:...",
  "size_bytes": 123, "files_count": 10, "dirs_count": 2,
  "confidence": 0.97, "evidence_json": "{...}",
  "skip_reason_if_any": null,
  "state": "planned|approved|executing|verify_pending|committed|aborted|compensated|unrecorded|reverted_by_restore",
  "created_at": "...", "decided_at": "...", "approved_at": "...|null",
  "executed_at": "...|null", "verified_at": "...|null", "committed_at": "...|null",
  "parent_op_id": "...|null", "review_id": "...|null",
  "reclaimed_bytes_observed": "...|null",
  "revert_of": "...|null", "reverted_by": "...|null",
  "error": "...|null", "journal_seq": 1234
}
```

### 38.2 `journal` records (append-only, seq-ordered)

```
INTENT   {seq, ts, op_id, kind, path, canon, dst?, size, fingerprint, prev_crc}
MOVE     {seq, ts, op_id, src, dst, rename_rc, errno?}
FSYNC    {seq, ts, op_id, dir_fds[], result}
COMMIT   {seq, ts, op_id, reclaimed_est, verdict_pending}
ABORT    {seq, ts, op_id, phase, reason, src_state, dst_state}
REVERT   {seq, ts, op_id, action=restore|compensate, result}
NOTE     {seq, ts, op_id?, free_text≤4KB}
```
Each record: crc32c over canonical bytes; header `{magic,len,seq}`; torn tail truncated on open.

### 38.3 `leases`

```json
{"lease_id","path","canon","owner_agent","session_id","kind",
 "agent_meta":{"pid":1234,"status":"busy","registry":"sessions.db"},
 "acquired_at","heartbeat_at","expires_at","state":"active|suspected_idle|stale_candidate|released|expired"}
```

### 38.4 `reviews`

```json
{"review_id","op_id","fingerprint","bundle_hash","prompt_versions",
 "reviewers":[{"agent","verdict":"approve|reject|abstain","confidence","reasons","ts","model"}],
 "quorum_result","decided_at","expires_at","policy_version"}
```

### 38.5 `regret_events`

```json
{"event_id","op_id","detected_at","kind":"restore|reopen|report",
 "path","detected_via":"lease|proc|fsevents|manual","window_secs":1800}
```

### 38.6 `heartbeats` (every cycle, compact)

```json
{"ts","mode","pressure","free_bytes","reclaimable_est","ops_planned","ops_executed",
 "ops_aborted","skipped_by_reason":{},"coverage":{},"errors":[],"rss_bytes","uptime_secs"}
```

### 38.7 `pressure_samples` (15s ring, 7d)

`{ts_mono, ts_wall, boot_uuid, free_bytes, purgeable_est?, pressure_level}` — purgeable unknown → NULL allowed.

## 39. IPC protocol examples

Framing: **4-byte big-endian length + UTF-8 JSON** (canonical spec §25.2). Max frame 1MB. Payload `"v":2`, request `id` echoed in reply. (Earlier v:1 draft superseded — v2.1.)

```json
→ {"v":2,"cmd":"status"}
← {"v":2,"ok":true,"daemon":{"pid":1234,"uptime_secs":3600,"mode":"enforce",
   "pressure":"green","version":"0.1.0","policy_version":"sha256:.."},
   "socket":"...","ledger":{"ops_24h":12,"reclaimed_24h":3.2e9,"errors_24h":0}}

→ {"v":2,"cmd":"scan_now","roots":["~/Library/Caches"],"force":false}
← {"v":2,"ok":true,"scan_id":"sc_...","est_seconds":45}

→ {"v":2,"cmd":"plan","kind_hint":"delete_tree","path":"~/Library/Caches/x"}
← {"v":2,"ok":true,"op_id":"op_...","tier":"SAFE","est_bytes":1.2e9,
   "expires_at":"...","requires_approval":false}

→ {"v":2,"cmd":"approve","op_id":"op_...","reviewer":"user","ttl_secs":3600}
← {"v":2,"ok":true,"state":"approved"}

→ {"v":2,"cmd":"reject","op_id":"op_...","reason":"..."}
→ {"v":2,"cmd":"list","filter":{"tier":"UNCERTAIN","state":"planned"},"limit":50}
→ {"v":2,"cmd":"show","op_id":"op_..."}     → full evidence_json
→ {"v":2,"cmd":"restore","op_id":"op_..."}  → quarantine restore path
→ {"v":2,"cmd":"pause","scope":"exec|scan|all","secs":3600}
→ {"v":2,"cmd":"resume","scope":"all"}
→ {"v":2,"cmd":"mode","set":"canary"}      → manual transition w/ guards
→ {"v":2,"cmd":"doctor","deep":true}
→ {"v":2,"cmd":"replay","op_id":"op_..."}   → re-run decision on recorded evidence
→ {"v":2,"cmd":"leases","session_id":"..."} → lease list/inspect
→ {"v":2,"cmd":"journal_tail","n":50}
→ {"v":2,"cmd":"config_get","key":"quarantine.retention_days"}
→ {"v":2,"cmd":"shutdown"}                  → graceful drain + bootout
```

Errors: `{"ok":false,"error":{"code":"E_MODE","msg":"...","hint":"..."}}` — codes: E_AUTH,E_BUSY,E_MODE,E_NOTFOUND,E_STALE,E_JOURNAL,E_FLOOR,E_CAP,E_ARG.

Auth: accept → `getpeereid` → uid==getuid() else close. No token needed (same-uid + 0600 socket).

## 40. launchd integration (exact)

```xml
<!-- ~/Library/LaunchAgents/ai.hmcm.daemon.plist -->
<plist version="1.0"><dict>
  <key>Label</key><string>ai.hmcm.daemon</string>
  <key>ProgramArguments</key>
  <array><string>/Users/USER/.local/bin/hmcm</string><string>daemon</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>            <!-- respawn on crash; daemon must bootout on shutdown -->
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ExitTimeOut</key><integer>35</integer>  <!-- > shutdown_timeout_secs=30 -->
  <key>Nice</key><integer>10</integer>
  <key>LowPriorityIO</key><true/>
  <key>ProcessType</key><string>Background</string>
  <!-- v2.1: launchd does NOT expand ~ — installer MUST write absolute paths.
       /Users/USER below is a template; `hmcm service install` substitutes
       $HOME at install time. -->
  <key>StandardOutPath</key><string>/Users/USER/Library/Logs/hmcm/stdout.log</string>
  <key>StandardErrorPath</key><string>/Users/USER/Library/Logs/hmcm/stderr.log</string>
  <key>EnvironmentVariables</key>
  <dict><key>HMCM_DATA_ROOT</key><string>/Users/USER/Library/Application Support/hmcm</string></dict>
  <key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>4096</integer></dict>
</dict></plist>
```

Install: `hmcm service install` → write plist → `launchctl bootstrap gui/$(id -u) plist` → verify `launchctl print gui/$UID/ai.hmcm.daemon`. Uninstall: `bootout` → rm plist. Status: parse `launchctl print` state + socket ping.

Self-shutdown path: IPC `shutdown` → drain (finish current op ≤30s) → `launchctl bootout gui/$UID/ai.hmcm.daemon` → exit. Plain exit(0) would trigger KeepAlive respawn — bootout is mandatory.

## 41. `hmcm doctor` output schema

```json
{
  "checks": [
    {"id":"platform","ok":true,"detail":"macOS 15.1 arm64"},
    {"id":"fd_ops","ok":true,"detail":"openat/unlinkat/getattrlistbulk available; O_NOFOLLOW_ANY=ok; O_RESOLVE_BENEATH=unsupported(graceful)"},
    {"id":"fsync","ok":true,"detail":"F_FULLFSYNC ok on data volume"},
    {"id":"sqlite","ok":true,"detail":"journal_mode=wal synchronous=NORMAL fullfsync=ON (index-only; JSONL is authority)"},
    {"id":"socket","ok":true,"detail":"0700 dir, 0600 sock, getpeereid ok"},
    {"id":"flock","ok":true,"detail":"daemon.lock held by pid N"},
    {"id":"tcc","ok":true,"warnings":["Documents: authorized","Downloads: not-determined"]},
    {"id":"fsevents","ok":true,"detail":"stream ok, no drop flags"},
    {"id":"proc_scan","ok":true,"detail":"same-uid coverage ~98%, denied_pids=0"},
    {"id":"lsof","ok":true,"detail":"/usr/sbin/lsof v4.x"},
    {"id":"git","ok":true,"detail":"/usr/bin/git 2.39"},
    {"id":"reviewers","ok":true,"detail":{"claude":"authed","codex":"authed","devin":"n/a"}},
    {"id":"adapters","ok":true,"detail":"14 loaded, 0 invalid, 2 warn"},
    {"id":"policy","ok":true,"detail":"sha256:.., mode=observe"},
    {"id":"journal","ok":true,"detail":"healthy, seq=N, last_commit=.."},
    {"id":"ledger","ok":true,"detail":"N ops, db_gc due in Xd"},
    {"id":"launchd","ok":true,"detail":"loaded, KeepAlive, last exit=0"},
    {"id":"notify","ok":true,"detail":"os_log ok; osascript last-delivery=ok"},
    {"id":"codesign","warn":true,"detail":"ad-hoc signature — FDA grant may not persist across rebuilds"},
    {"id":"disk","ok":true,"detail":"data volume free=42%, container headroom=42%"}
  ],
  "verdict": "ok|degraded|blocked",
  "blocking": ["..."],
  "warnings": ["..."]
}
```

`--deep` adds: per-root TCC probe, fd-op microbenchmark, journal fsync latency, reviewer dry-run prompt.

## 42. Adapter catalog sketches (remaining ecosystems)

```toml
# node.toml
[[artifact]] name="node_modules" markers=["package.json","package-lock.json|pnpm-lock.yaml|yarn.lock"]
  required_markers=2 class="regenerable" deterministic=true
  active_process_names=["node","npm","pnpm","yarn","bun","vite","next","webpack"]
  subdirs_prefer_tool=true note="rm -rf last resort; prefer package-manager clean"
[[artifact]] name=".npm/_cacache" class="regenerable" action="tool_prune" tool="npm"
[[artifact]] name=".yarn/berry/cache" project_only=true note="zero-install: NEVER"
[[artifact]] name=".pnpm-store" class="regenerable" action="tool_prune" tool="pnpm"

# go.toml
[[artifact]] name="pkg/mod/cache" class="regenerable" action="tool_prune"
  tool="go" args="clean -cache" note="-modcache OFF by default (offline builds)"
[[artifact]] name="bin/" class="user_data" note="compiled binaries = user work"

# docker/hf/ollama → see §30 examples; xcode/android/jvm similar pattern:
#   DerivedData regenerable | Archives NEVER | CoreSimulator simctl-only |
#   .gradle/caches regenerable, .gradle/wrapper dist cache |
#   .m2 NEVER full (settings.xml creds) | HF/ollama blobs → tool-only or report
```

Rule: every `[[artifact]]` needs `markers`+`class`; `deterministic=true` ONLY for `regenerable`+markers+action; `never` enforced at validation+runtime.

## 43. Git command reference (exact invocations)

```
identity:    git -C <wt> rev-parse --path-format=absolute --git-dir --git-common-dir --show-toplevel --is-bare-repository
             git -C <wt> rev-parse --abbrev-ref HEAD   (empty=detached)
status:      git -C <wt> status --porcelain=v1 -z --untracked-files=all
             git -C <wt> diff --quiet; diff --cached --quiet
ignored:     git -C <wt> ls-files --others --ignored --exclude-standard -z
unpushed:    git -C <wt> rev-list --count @{u}..HEAD        (needs upstream)
             upstream: git -C <wt> rev-parse --abbrev-ref --symbolic-full-name @{u}
squash-check: git -C <repo> cherry <upstream> <head>         (patch-id based)
merge-base:  git -C <wt> merge-base HEAD @{u}
locks:       test -f <admin>/index.lock|MERGE_HEAD|REBASE_HEAD|CHERRY_PICK_HEAD|REVERT_HEAD|BISECT_LOG
worktree list: git -C <repo> worktree list --porcelain -z   (git≥2.36)
worktree lock:   git -C <repo> worktree lock --reason "hmcm-quarantine" <path>
                 # ONLY for the v2+ two-sided quarantine-hold (§10); NEVER before remove
worktree repair: git -C <repo> worktree repair [<path>...]
worktree remove: git -C <repo> worktree remove <path>   # NEVER --force; locked→refuses→abort
                 # concurrency guard = hmcm meta-lock, not git lock (v2.1)
worktree prune:  git -C <repo> worktree prune -v -n --expire now   (DRY-RUN check before real)
stash:        git -C <wt> stash list
remotes:      git -C <repo> remote -v ; git -C <wt> remote get-url origin
submodule:    git -C <wt> submodule status --recursive
bare check:   git -C <path> rev-parse --is-bare-repository
nested .git:  child .git is FILE → ok; DIR → veto StowawayGitDir
```

All git calls: absolute `/usr/bin/git` if present else `xcrun git` fallback; `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`, `--no-pager`, `-c core.fsmonitor=false`; timeout 15s; no network ops (ls-remote forbidden in scan path).

## 44. Config defaults table (compiled-in)

| Key | Default | Range/constraint |
|---|---|---|
| mode | observe | enum; observe is floor default |
| scan.max_parallel_walkers | 3 | 1–8 |
| scan.max_depth | 64 | 8–256 |
| scan.cpu_budget_pct | 25 | 5–80 |
| scan.max_entries_per_dir | 50000 | 1k–500k |
| scan.max_walk_entries_per_pass | 2_000_000 | 100k–20M |
| scan.stowaway_budget_entries | 20000 | 0–200k |
| scan.fd_budget | 256 | 64–1024 |
| scan.incremental | true | bool |
| scan.rescan_interval_hours | 24 | 1–720 |
| classify.min_idle_days_default | 14 | 0–365 |
| classify.fs_idle_days | 7 | 1–90 |
| pressure.sample_interval_secs | 15 | 5–60 |
| pressure.hysteresis.up/down | 4/8 ticks | up<down required |
| pressure.levels.green..critical | 20/15/10/5/3% | strictly decreasing |
| pressure.min_free_bytes | 20GB | 1GB–1TB |
| forecast.horizon_hours | 24 | 6–72 |
| forecast.early_warn_hours | 6 | 1–24 |
| forecast.rate_window_samples | 40 | 10–200 |
| worktrees.idle_threshold_days | 14 | 1–365 |
| worktrees.session_idle_days | 30 | 1–365 |
| worktrees.grace_after_lease_expiry_days | 7 | 0–90 |
| leases.default_ttl_secs | 900 | 60–86400 |
| leases.max_ttl_secs | 86400 | ≤7d |
| leases.heartbeat_debounce_secs | 60 | 10–600 |
| quarantine.retention_days | 7 | 1–90 |
| quarantine.min_purge_interval_secs | 600 | 60–86400 |
| quarantine.max_bytes_per_cycle_gb | 50 | 1–500 |
| exec.max_bytes_per_cycle_gb | 100 | 1–1000 |
| exec.max_items_per_cycle | 500 | 10–10000 |
| exec.per_kind_hourly_cap.* | table §21.9 | each ≥1 |
| exec.circuit_breaker_failures | 3 | 1–10 |
| exec.volume_reserve_bytes | 20GB | 1GB–500GB |
| review.quorum | 2 | 1–3 |
| review.request_ttl_secs | 1800 | 300–7200 |
| review.max_cycles_per_day | 50 | 1–500 |
| review.max_tokens_per_day | 2M | 100k–50M |
| regret.watch_window_secs | 1800 | 300–86400 |
| modes.min_shadow_days | 7 | 1–90 |
| modes.min_canary_cycles | 3 | 1–30 |
| notify.min_interval_per_category_secs | 3600 | 300–86400 |
| self_monitor.max_rss_mb | 1024 | 256–8192 |
| self_monitor.ledger_max_bytes | 512MB | 64MB–10GB |

Validation: monotonic pressure levels, up<down hysteresis, quorum≤reviewers count, ttl≤max, caps≥1. Invalid → reject load → last-good.

## 45. Notification catalog

| Category | Trigger | Channel | Throttle |
|---|---|---|---|
| critical_free | pressure=critical/red sustained 2 ticks | osascript + os_log error | 1/hr |
| forecast_warn | projected <min_free within early_warn | osascript + os_log | 4/hr |
| plan_ready | UNCERTAIN ops awaiting review | osascript + CLI list | 1/hr |
| exec_summary | cycle completed | os_log info (+osascript if reclaimed>threshold) | 1/4hr |
| regret_detected | restore/reopen within window | osascript + os_log error | immediate |
| mode_change | any transition | os_log + osascript | immediate |
| degraded | coverage.tier_ceiling<SAFE or journal warn | os_log warn | 1/hr |
| self_fault | breaker/journal/db fault | os_log fault + osascript | immediate |

Delivery record in ledger `{ts, category, channel, rc}`; osascript failure → ledger warn, never blocks.

## 46. Reconciliation sweep detail

Runs at boot + every `rescan_interval_hours` + on FSEvents MustScanSubDirs:

```
for each root:
  walk(fd-relative, stowaway-limited)
  index: (dev,ino) → {path, mtime, size, flags}   // global inode map
  detect:
    - new markers where none before → possible new repo/worktree
    - marker disappeared → worktree deleted externally → reconcile lease
    - paths in plans/ops no longer match fingerprint → mark stale
    - quarantine contents vs journal entries → drift report
    - leases whose path no longer exists → suspected_idle advance
    - .hmcm-protect files → protect list refresh
  update SQLite candidates index (delete+insert per root txn)
  emit heartbeat coverage block
```

## 47. Self-monitor thresholds

```
RSS:    warn>768MB, throttle-scan>1024MB, pause-scan>1536MB, critical>2048MB→fallback_safe
CPU:    sustained>50% 5min → reduce parallelism
FDs:    >80% fd_budget → halve walker concurrency
IO:     setiopolicy already throttled; disk queue depth high → skip stowaway
Ledger: >400MB → db_gc now; >512MB → degrade telemetry retention to 7d
Journal: fsync p99>50ms sustained → batch NOTE records, alert
Errors: 3 consecutive exec failures → breaker; any journal fault → halt exec
```

## 48. Regret statistics (exact)

```
Window: trailing 30d per cell (tier × skip_reason-class × artifact_class);
  events also watched 30min post-op (§23.9) then folded into cell stats.
Statistic (v2.1 unified — supersedes earlier contradictory CP formulas):
  Beta(1,1) prior; posterior Beta(1+regrets, 1+cleans).
  suspend cell iff P(rate > alpha | data) > 0.95  AND  n ≥ 10 ops.
  P computed via incomplete-beta (or normal approx for large n — document choice).
  alpha: 0.02 definite-marker cells, 0.005 others.
  Re-enable: MANUAL only — auto-unsuspend removed (v2.1).
  Regret stats are a CALIBRATION signal, never a substitute for SI invariants —
  they can suspend a cell, they can never justify unsafe ops.
Suspension state: {cell_key, suspended_at, observed_n, observed_regrets,
                   posterior_params, alpha, evidence_op_ids[]} — ledger `suspensions`.
```

## 49. Test fixture catalog

```
fixtures/git/
  clean_repo/ dirty_untracked/ dirty_ignored_env/ unpushed/ squash_merged/
  detached/ locked_worktree/ submodule_wt/ in_progress_merge/ bare/ nested/
  worktree_on_other_volume/ stale_prunable/
fixtures/fs/
  deep_tree(>64)/ long_names/ unicode_nfd_nfc/ hardlink_pair/ cross_volume_link/
  sparse_file/ clone_pair/ dataless_sim/ fifo_socket_device/ broken_symlink/
  symlink_loop/ case_variants/
fixtures/quarantine/
  journal_torn_tail/ journal_crc_bad/ both_exist/ neither_exists/ dst_collision/
fixtures/agents/
  claude_settings_preexisting_hooks/ codex_hooks_trust_pending/ devin_sessions_db/
  stale_lock_pid_reused/ hook_stdin_malformed/
fixtures/review/
  approve/reject/abstain/garbage/timeout/partial_quorum/expired_plan/
fixtures/policy/
  valid/unknown_key/invalid_yaml/floor_weaken_attempt/mode_tightened_mid_cycle/
```

Fixture gen: `fixtures/gen.sh` builds trees under tmpdir; git fixtures via scripted `git init/commit/worktree add`; never touches real repos.

## 50. Glossary

| Term | Meaning |
|---|---|
| canon_path | realpath-resolved absolute path, symlinks+firmlinks resolved |
| fingerprint | sha256 over canonical evidence set for a candidate (fpv3) |
| tier | SAFE / UNCERTAIN / PROTECTED classification |
| SkipReason | deterministic veto enum → reason a path can't proceed |
| coverage | per-cycle evidence-availability object w/ tier_ceiling |
| lease | agent session hold on a path, TTL'd, heartbeat-renewed |
| stowaway | candidate found nested inside another candidate's subtree |
| journal | append-only F_FULLFSYNC'd op log (INTENT→MOVE→FSYNC→COMMIT) |
| op | CleanOp record = one intended filesystem mutation |
| verdict | post-op reclaim measurement (confirmed_reclaimed/…) |
| cell | (tier × skip_reason × artifact_class) regret-statistics bucket |
| floor | compiled-in PROTECTED globs/roots config cannot weaken |
| mode | observe/canary/enforce/fallback_safe state machine |
| shadow | observe-mode decision recording w/o execution |
| canary | limited-scope enforce (caches only) |
| fallback_safe | degraded mode: observe-like, no destructive exec |
| quarantine | same-volume holding dir w/ manifest+journal+restore |
| VolumeKey | (uuid, role, firmlink_target) volume identity |
| private_bytes_est | ATTR_CMNEXT_PRIVATESIZE sum — clone-aware estimate |
| pids_denied | count of processes we couldn't inspect (coverage) |

## 51. Diagrams

### 51.1 Component diagram (runtime)

```
                        ┌──────────────────────────── hmcm daemon ────────────────────────────┐
                        │                                                                     │
  user / launchd ──────►│  ipc-server (hmcm.sock, 0600, getpeereid)                            │
  agent hook shims ────►│       │                                                             │
                        │       ▼                                                             │
                        │  scheduler ──► scan-worker pool (≤3) ──► classifier ──► decide       │
                        │       │                    │                │          │            │
                        │       │              pressure-tick   adapters │     plans DB        │
                        │       │              (15s, hysteresis)      │     (SQLite WAL)     │
                        │       │                                     ▼                     │
                        │       │                              evidence/coverage              │
                        │       │                                     │                     │
                        │       │              lease-sweeper ◄── agent registry pollers        │
                        │       │              (devin/claude/codex)   (sessions.db,           │
                        │       │                                     ~/.claude/sessions,     │
                        │       │                                     codex rollouts)        │
                        │       │                                     │                     │
                        │       ▼                                     ▼                     │
                        │  review-dispatch ──► claude / codex CLIs (advisory, quorum 2)       │
                        │       │                                                             │
                        │       ▼                                                             │
                        │  exec-worker (SINGLE) ──► revalidate(L0-L4) ──► journal txn         │
                        │       │                              │            │                 │
                        │       │                              ▼            ▼                 │
                        │       │                        fd-relative    store-worker           │
                        │       │                        ops (hmcm-macos)  (single, ordered)   │
                        │       │                              │            │                 │
                        │       │                              ▼            ▼                 │
                        │       │                        quarantine/    ledger+ops+leases       │
                        │       │                        delete/fs     +heartbeats              │
                        │       │                              │                               │
                        │       ▼                              ▼                               │
                        │  verify (statfs deltas) ◄── post-op remeasure                        │
                        │       │                                                             │
                        │       ▼                                                             │
                        │  regret-sweeper / quarantine-maintainer / self-monitor / notify       │
                        └─────────────────────────────────────────────────────────────────────┘
                                          │
              hmcm-core (types, fingerprint, verdict, floor, traits)
              hmcm-store (SQLite+JSONL journal, recover)
              hmcm-scan  (walker, classify, adapters, worktree, review, forecast)
              hmcm-exec  (dispatch, fd ops, quarantine txn, tool-prune, breaker)
              hmcm-macos (all unsafe FFI — only crate allowed)
```

Single-writer rule: only exec-worker mutates; only store-worker writes DB. Scan/classify are read-only and parallel.

### 51.2 Worktree state machine

```
                    ┌──────────────┐
                    │  DISCOVERED  │  git worktree list / stowaway .git FILE / hooks
                    └──────┬───────┘
                           ▼
                    ┌──────────────┐   any veto (dirty/unpushed/locked/in-progress/
                    │  COLLECTING  │   submodule/bare/nested-dir/same-uid-denied…)
                    └──────┬───────┘──► terminal: PROTECTED | UNCERTAIN(veto_reason)
                           ▼  all checks pass
                    ┌──────────────┐
                    │  EVIDENCE    │  two-sided snapshot intent: worktree dir +
                    │  GATHERING   │  admin dir .git/worktrees/<id>; lease cross-check
                    └──────┬───────┘
              coverage OK? ├─no─► UNCERTAIN + report
                           ▼ yes
                    ┌──────────────┐
                    │  CLASSIFIED  │  Reclaimable (stale, merged-or-abandoned,
                    └──────┬───────┘   no lease, no veto) → SAFE|UNCERTAIN by tier
                           ▼
              UNCERTAIN?   │ dual review (quorum 2) may only downgrade→proceed-plan
                           ▼ SAFE only
                    ┌──────────────┐
                    │   PLANNED    │  CleanOp kind=GitWorktreeRemove, fingerprint,
                    └──────┬───────┘   expiry, policy_version stamped
                           ▼ approved (SAFE: auto per mode; UNCERTAIN: advisory
                             review → quarantine iff move-safe, else preserve;
                             NO routine human approval step)
                    ┌──────────────┐
                    │  EXECUTING   │  hmcm meta-lock → revalidate git state
                    └──────┬───────┘   → git worktree remove (NEVER --force,
                                      NEVER git worktree lock) → verify
                           ▼
                    ┌──────────────┐
              ┌────►│   COMMITTED  │   journal COMMIT + ledger + reclaimed verdict
              │     └──────────────┘
              │ failure at any exec step
              ▼
        ┌───────────┐   unlock ONLY if journal proves hmcm created the lock
        │  ABORTED  │   (never a user's/pre-existing lock); never leaves
        └───────────┘   locked/half-removed state → restore or report

Terminal non-clean states: UNKNOWN (evidence conflict) → preserve + alert.
Worktrees NEVER enter generic QuarantineMove path (v2 §10).
```

### 51.3 Journal transaction state machine

```
   plan ──► INTENT ──(F_FULLFSYNC)──► MUTATE ──► VERIFY ──► COMMIT ──► DONE
              │                        │          │           │
              │ crash                  │ crash    │ crash     │ crash
              ▼                        ▼          ▼           ▼
        reconcile:               reconcile:  reconcile:  reconcile:
        src exists,              ambiguous  verify or    commit record
        dst absent →            → UNKNOWN  rerun        may be missing →
        mark ABORTED            alert      verify       'unrecorded' →
                                                   reconcile + HALT new ops
```

### 51.4 Mode state machine

```
 observe ──(min_shadow_days ∧ shadow clean)──► canary
 canary  ──(min_canary_cycles ∧ regret<α ∧ 0 incidents)──► enforce
 any     ──(guardrail/calibration breach | 3 exec fails | journal fault
          | ledger_unhealthy | invalid policy)──► fallback_safe
 fallback_safe ──(N clean windows; manual OR auto→observe)──► observe
 enforce ──(manual)──► canary|observe     NEVER auto promote past canary→enforce gate
```

## 52. v2.1 Corrections — recovery contracts & remaining resolutions

*(Applied per external review. Each item: problem → resolution → where fixed.)*

### 52.1 Per-CleanOp recovery contract (P0.7)

Every op kind has explicit post-crash semantics. `AbortAll` = stop issuing new unlinks; it is NOT rollback — already-deleted entries stay deleted. Ops never claim atomicity they don't have.

| Op | INTENT records | Crash mid-op → recovery action | Terminal states |
|---|---|---|---|
| DeleteTree | root fp, entry_count_est, caps | reconcile: tree partially/fully gone → mark `partial`/`committed`; NEVER auto-retry with stale evidence; new scan required for remainder | committed, partial, aborted, unrecorded |
| DeleteEmptyDirs | root fp, depth cap | idempotent — re-run safe (ENOTEMPTY just skips) | committed, aborted |
| TruncateLog | path fp, keep_bytes, pre-size | if rotated tmp exists → complete rotation or restore original; if truncated in place → verify size≤keep_bytes else `unknown`+alert | committed, compensated, unknown |
| PruneToolCache | tool, argv, version | tool may have partially pruned — DO NOT re-run blindly; record `partial`, verify via tool's own state next cycle | committed, partial, unknown |
| GitWorktreeRemove | repo+wt paths, git state snapshot | git ops are not journaled internally — reconcile via `git worktree list`: entry gone+admin gone→committed; entry gone+admin remains→run `worktree repair`-equivalent reconcile or report `unknown`; admin only→`worktree prune` candidate (REPORT_ONLY) | committed, partial, unknown |
| QuarantineMove | full §8.1 matrix | src/dst existence determines outcome (§8.1 table) | committed, moved-uncommitted→commit-on-reconcile, aborted, unknown |
| QuarantineRestore | entry_id, original path, collision policy | same matrix as move (inverse) | committed, aborted, collision-suffixed |
| PurgeQuarantineEntry | entry_id, manifest hash | entry partially deleted → `partial`; remaining entries still valid quarantine members; NEVER resume with stale manifest — re-verify first | committed, partial, aborted |

Rule: any op ending `unknown`/`partial`/`unrecorded` → exec-worker HALTS new destructive ops on that volume until reconcile completes (§12.4 + review fix "no mutate-before-audit").

### 52.2 Resolutions index (v2.1)

| Review item | Resolution | Location |
|---|---|---|
| P0.1 SF_* constants wrong | Fixed to XNU-verified values + SF_NOUNLINK added; probe test asserts bits vs SDK | §21.1 FsFlags |
| P0.2 sync_all≠F_FULLFSYNC | `fullfsync()` fcntl helper; journal/txn REQUIRE it; degrade only telemetry | §12.1/12.3, corrections #16 |
| P0.3 quarantine at mount root | QuarantineRootResolver — user-writable same-volume locations only, probe-verified | §8.2 |
| P0.4 move-safe conflation | Split filesystem_move_capable ∧ operationally_move_safe | §7.3 |
| P0.5 dataless descendants | Veto flags on ANY descendant downgrade whole tree | §9.1, §7.4 |
| P0.6 worktree lock/--force | Remove path: no git lock, never --force, meta-lock instead; quarantine-hold lock clarified | §10, §24.2, §43, §51.2 |
| P0.7 recovery gaps | Per-op recovery contract table | §52.1 |
| P0.8 markers too weak | CACHEDIR.TAG insufficient; descendant provenance audit; narrowed SAFE allowlist | §23.3 |
| P1.1 policy sources | Single user guardian.yaml + compiled floor + adapters=registry | §27.1 |
| P1.2 human approval | Removed from routine path; UNCERTAIN→advisory review→quarantine-or-preserve | §51.2, §3 |
| P1.3 launchd label/paths | Unified `ai.hmcm.daemon`; absolute paths (no ~) | §40 |
| P1.4 IPC dual spec | Length-prefixed frames v:2 canonical everywhere | §25.2, §13.2, §39 |
| P1.5 CleanOp missing variants | QuarantineRestore + PurgeQuarantineEntry added | §21.5 |
| P1.6 FSEvents 7d claim | RootWindow per-root coverage; fs_idle requires observed_days≥threshold | §21.3, H5 |
| P1.7 regret formula | Unified Beta-posterior rule, min_samples=10, manual re-enable | §23.9, §48 |
| P1.8 brew/docker over-broad | brew cleanup + docker prunes → POLICY-SCOPED | §11, §30 |
| P1.9 agent dirs too broad | ~/.claude debug/file-history/etc → PROTECTED/REPORT_ONLY | §26.5 |
| P1.10 local≠local-only AI | review.enabled opt-in + redact_paths + endpoint docs | T17, §27 config |
| st_nlink missing | Added to FsMeta | §21.1 |
| EntryManifest weak | dir_count, mtime range, private_bytes, merkle digest | §21.6 |
| fd-budget silent skip | subtrees_skipped_budget/scan_error counted → coverage loss | §21.3 |
| rename-out-of-root | L4 re-resolve + post-open (dev,ino)→canon check; T3 wording | §24.3, T3 |
| VolumeKey mountpoint | mount_point → display-only; hand-impl Eq/Hash | §21.2 |
| PressureLevel::Unknown | excluded from ordering; keeps last level | §23.1 |
| down_ticks unused | explicit de-escalation hysteresis | §23.1 |
| lease >24h sessions | lease rotation same session_id | §16.2 |
| GitWorktreePrune dry-run gap | prune only if dry-run ⊆ validated set; else REPORT_ONLY | §24.2, §43 |
| ledger retention vs append-only | segment rotation + retention_days + archive, never silent-delete | §22.1 |

### 52.3 Canary vs test distinction (rollout rule)

- **Tests** (CI/local): synthetic trees, FakeFs, tempdirs — never real user data.
- **Canary** (production rollout): limited-scope ops on REAL caches = separate rollout decision requiring explicit user opt-in (`mode: canary` + `canary.roots` allowlist), NOT a test activity. Phase-2 exit criteria evaluate canary ops separately from test-suite results.

### 52.4 Phase-0 additions (probe checklist v2.1)

- Assert every FsFlags bit against SDK headers on target macOS (compile-time test).
- `fcntl(F_FULLFSYNC)` on file AND directory fds; measure latency; ENOTSUP behavior per fs type.
- `QuarantineRootResolver` candidates on real system + external volumes.
- `git worktree remove` refusal behavior on locked/dirty/submodule worktrees (confirm no --force path exists that we want).
- FSEvents resume-from-event-id across daemon restart (verify no gap).
- proc_pidinfo coverage measurement on real multi-user-ish system.

## 53. v2.2 Consistency Pass — index

*(Third external review. Rule applied: fix contradictions AT the contradicting
section, not only in a corrections appendix — one rule, one place.)*

| # | Issue | Fix | Location |
|---|---|---|---|
| P0.1 | `unlink normally` for SF_DATALESS still in §24.4 | Removed — veto flags re-checked per entry in executor walk; unit aborts | §24.4 |
| P0.2 | Flag lists diverged across sections | `HARD_VETO_FLAGS` single const in hmcm-core; H7/L4/quarantine/audit all reference it | §21.1, H7, §24.3, §23.4 |
| P0.3 | `RENAME_EXCL?`/`rename(2)` fallback ambiguous | Atomic no-replace ONLY via `renameatx_np(RENAME_EXCL|RENAME_NOFOLLOW_ANY)` on pinned parent dirfds; collision→abort; no rename(2) | §8.1, §23.6 |
| P0.4 | DeleteTree "pragmatic" dir-fsync option | STRICT ONLY — every changed dirfd fullfsynced, recorded in journal; failure→abort pre-COMMIT | §12.3 |
| P0.5 | target//node_modules too easy | Descendant audit = required pipeline stage (`audit_tree`); v1 SAFE narrowed to tmp dirs + tool-native prunes; artifact dirs UNCERTAIN until v1.5 | §23.3, Phase 2 |
| P0.6 | qroot group-writable accepted | owner==euid AND 0700 required; parent checks; per-txn re-verify; dirfd-created subdirs | §8.2, §23.4 |
| P1.1 | Worktree two-sided quarantine unsafe/incomplete | **Deferred entirely** — §10.2 marked design-note-only; v1 = inventory+classify+report | §10.2, §17 |
| P1.2 | ABORTED could unlock user's git lock | Unlock only if journal proves hmcm created it; v1 remove path doesn't git-lock | §10.2, §51.2 |
| P1.3 | 60s process-scan window overstated | `no_process_observed` ≠ `concurrent_use_excluded`; native-tool semantics or tolerant class required; polling can't close gap | §24.3 |
| P1.4 | YAML list syntax + merge comment wrong | Fixed to one-item-per-line; single-source comment; repo policy not auto-loaded | §28 |
| P1.5 | Old regret config keys leftover | Removed `cp_upper_alpha`/`regret_window_secs` from classify; single `regret:` block | §28 |
| P1.6 | SQLite NORMAL vs doctor FULL | Unified: NORMAL (index-only, JSONL authority); doctor updated | §12.2, §41 |
| 4.1 | SAFE gate implicit | Five explicit conditions: identity/regeneration/tree_integrity/execution_safety/policy_permission | §23.4 |
| 4.2 | Quarantine could fill volume | Capacity gates: max_total_bytes/volume, pct cap, suspend on critical pressure, quarantined≠reclaimed bytes | §8.3, §28 |
| 4.3 | GitWorktreePrune racy | REPORT_ONLY in v1 — no auto-prune | §24.2, §10.x |
| 4.4 | v1 too broad | Phase 2 narrowed; acceptance requires ≥50 ops + restore + zero unexplained partial | Phase 2 |

**v1 destructive scope after v2.2**: DeleteTree/DeleteEmptyDirs/TruncateLog on OS/tmp + tool-native AUTO-SAFE prunes (§11) + QuarantineMove for move-safe UNCERTAIN. Everything else: report-only.
