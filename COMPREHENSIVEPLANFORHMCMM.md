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
16. `fsync` on macOS ≠ `F_FULLFSYNC`; Rust `sync_all()` already maps to F_FULLFSYNC but has no ENOTSUP fallback → durability helper with degraded marking (§12).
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
| H5 | No FSEvents activity in subtree within `fs_idle_days` |
| H6 | Git state clean where applicable (no `.git` internals touched; worktrees → separate path) |
| H7 | `st_flags` clean: not `SF_DATALESS`, not `SF_IMMUTABLE`/`UF_IMMUTABLE`, not `SF_APPEND` |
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
2. `fs_flags` hard-vetoes: `SF_DATALESS`→REPORT_ONLY(dataless), `SF_IMMUTABLE|UF_IMMUTABLE|SF_APPEND`→PROTECTED, `SF_FIRMLINK`→resolve-alias-then-recheck.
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

`quarantine_move_safe(path)` pre-check: `statfs(src).f_fstypename=="apfs"` (or capable fs), src+dest same `f_fsid`/mount, quarantine root writable, path depth/length OK, no `SF_DATALESS`/`SF_IMMUTABLE`, estimated bytes ≤ `max_bytes_per_cycle`.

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
  renameatx_np(src, dst, RENAME_EXCL?) or rename(2)   # same volume only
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

- Per-volume quarantine root: `<mount>/.hmcm-quarantine/` (hidden, 0700). Fallback if root unwritable → **skip quarantine** (preserve+report), NOT data-root copy (v1 rule).
- Entry path: `<qroot>/<plan-id>/<NNN>-<sanitized-basename>`; plan-id = `YYYYMMDD-<rand6>`; basename sanitized `[A-Za-z0-9._-]`, >100 bytes → hash-suffix; total path <1024.
- `QuarantineEntry` schema v2 adds: `volume_id`, `fs_fsid`, `src_parent_dev/ino` (for restore verification), `journal_seq`.

### 8.3 Retention & purge v2

Entry becomes purge-eligible at `expires_at` (7d default) AND only when ALL hold:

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
- `SF_DATALESS` entries: unlink normally (frees ~nothing, harmless) — but flag in stats.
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
| GitWorktreePrune | dry-run list → filter → prune | only when no foreign quarantined entries for repo |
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

### 10.2 Git-aware quarantine (v2 feature — spec'd, gated on tests)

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
2. git -C <wt> worktree lock --reason "hmcm-quarantine-<ts>"   # survives moves,
      # prevents prune/gc (default expire 14d anyway, but lock is belt)
3. journal INTENT (qintent-worktree: records BOTH paths + fingerprints)
4. same-volume only: rename A → qroot/<plan>/<seq>-<name>
                   AND copy B → qroot/<plan>/<seq>-admin-<id>/  (admin dir is
                   small; must be captured — contains index/HEAD state)
   cross-volume → NOT SUPPORTED (skip, preserve)
5. dir fsyncs both parents; journal COMMIT
6. restore: rename A back to ORIGINAL path (preferred — zero git surgery);
   copy B back to original admin path; verify git worktree list shows
   entry non-prunable; git worktree unlock; journal+ledger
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
| brew | `cleanup --prune=all` | AUTO-SAFE | downloads only; never `autoremove` (can drop in-use deps) |
| go | `clean -cache -testcache` | POLICY-SCOPED | no active go build/test; `-modcache` stricter (offline builds) — default OFF |
| cargo | target/ dirs | via DeleteTree per-project | CACHEDIR.TAG + no cargo/rustc procs; `cargo-cache` tool optional v2; NEVER `~/.cargo/bin`, `~/.rustup` |
| uv | `cache prune` | POLICY-SCOPED | check `link-mode!=symlink` in project configs; prefer prune>clean; no `--force` while uv runs |
| pip | `cache purge` | AUTO-SAFE | wheels+http only |
| gem | `cache/*.gem` delete | AUTO-SAFE (files) | `gem cleanup`/`bundle clean` = POLICY-SCOPED (uninstalls gems) |
| composer | `clear-cache --gc` | AUTO-SAFE | prefer `--gc`; full clear acceptable |
| gradle | `~/.gradle/caches`+`wrapper/dists` | POLICY-SCOPED | no daemons/IDE sync; keep properties/init.d/jdks |
| maven | `~/.m2/repository` | REPORT-ONLY leaning scoped | `mvn install`ed artifacts + private repos lost; age-based subdir pruning only |
| docker | `builder prune -f`, `image prune -f` (dangling) | AUTO-SAFE | `image prune -a`, `system prune` → POLICY-SCOPED; **`--volumes`/`volume prune` NEVER** |
| xcode | DerivedData, DeviceSupport-old, CoreSimulator/Caches | AUTO-SAFE w/ gate | no xcodebuild/swift-frontend/indexbuild/Simulator procs; Archives/iOS DeviceSupport-current/Devices NEVER |
| HF hub | `hf cache rm/prune` | POLICY-SCOPED | CLI only — raw blob deletion breaks snapshot symlinks; NEVER manual |
| ollama | `ollama rm <model>` | POLICY-SCOPED | explicit list only; orphan-blob audit REPORT-ONLY; raw blobs NEVER |
| playwright | `playwright uninstall`/GC | POLICY-SCOPED | version-pinned dirs; hermetic `PLAYWRIGHT_BROWSERS_PATH=0` installs = project files |
| android | IDE caches | AUTO-SAFE | AVDs/system-images REPORT-ONLY (use avdmanager/sdkmanager) |

Every PruneToolCache op records: tool version detected, exact argv, stdout/stderr tail, measured delta. Unknown tool version → REPORT_ONLY until adapter updated.

---

## 12. Storage & durability v2

### 12.1 Authority model

- **JSONL journal (`quarantine/journal.jsonl`) + ledger (`ledger/*.jsonl`) = authoritative.** Append-only, one JSON/line, `write_all` + `sync_all()` (=F_FULLFSYNC on Apple; custom fallback marks `durability=degraded` on ENOTSUP volumes).
- **SQLite = rebuildable index** for queries (candidates, leases, sessions, reviews, plans-mirror). `synchronous=NORMAL` acceptable BECAUSE authority is JSONL; on open run `quick_check`; rebuild from ledger/journal on corruption.
- Per-record checksum (crc32c) + optional hash chain `prev_hash` for tamper-evidence; torn tail truncated on open.

### 12.2 Fixed bugs

- `leases` PK → `session_id TEXT NOT NULL DEFAULT ''` in composite PK (SQLite can't do expressions in PK).
- Pragma set: `journal_mode=WAL; synchronous=NORMAL; foreign_keys=ON; busy_timeout=5000; wal_autocheckpoint=1000; temp_store=MEMORY; fullfsync=ON` (fullfsync helps even at NORMAL for checkpoint writes).
- Store failure policy: **no destructive op starts while journal/audit write path is unhealthy** (`ledger_health != ok` ⇒ exec-worker refuses new ops, scan continues read-only).

### 12.3 Durable write patterns (verified sequences)

```
ledger append:        write_all(line) → sync_all()          # per safety-relevant record
new segment:          create → write → sync_all → fsync(dir)
atomic JSON (state/plans/config):
                      tmp=dir/.name.tmp-PID-SEQ → write → sync_all → rename → fsync(dir)
quarantine txn:       INTENT sync_all → rename → fsync(src_parent)+fsync(dst_parent)
                      → COMMIT sync_all → sqlite txn
fd-pinned delete:     INTENT sync_all → unlinkat loop → fsync affected dirs
                      (strict: every changed dir; pragmatic: top parents) → COMMIT
cross-volume:         DOES NOT EXIST in v2
```

Directory fsync: open dir `O_RDONLY`, `sync_all()`; ENOTSUP/EINVAL/ENOTTY → fallback plain fsync + `durability=degraded` flag in record.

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

### 13.2 IPC (retained NDJSON; auth verified)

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
     max total 24h; sweeper expires → SUSPECTED_IDLE grace (7d) →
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
- **worktree-git**: real repos — clean/dirty/unpushed/squash-merged/locked/detached/submodule worktrees; quarantine protocol roundtrip; `git worktree list` non-prunable after restore.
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
