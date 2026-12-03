# Deferred Design Note — Git-Aware Worktree Quarantine

> **Status: DEFERRED, NOT IN V1 (spec v2.2 ruling, §10.2).**
> This document preserves the design reasoning for a future version.
> **Do not implement from this note.** In v1, worktrees are
> inventory + classify + report ONLY. No code path may quarantine or
> copy a worktree's admin dir. Until a protocol survives the full
> crash+concurrency matrix, UNCERTAIN worktrees = preserve + report.

Bead: `help_me_clean_my_mac-dwp` (Epic: Git Worktree Protocol)

## Why deferred (v2.2 ruling)

External review found the two-sided quarantine unsafe/incomplete:

- `git worktree lock` does not freeze concurrent git writers — it only
  blocks git-side prune/move/remove.
- Admin-dir copy lacks a defined protocol for mid-copy mutation, locks,
  xattrs/ACLs, hardlinks, source-B disposition, and restore collision.
- B-original handling (what happens to the admin dir after copy) was
  unspecified.
- `git worktree unlock` in an ABORTED branch contradicted the rule that
  hmcm must never unlock a lock it didn't create.

## The two-location problem

A worktree spans TWO locations that must move as a unit:

```
A = <worktree-dir>/                files + .git FILE "gitdir: <abs admin path>"
B = <repo>/.git/worktrees/<id>/    gitdir=abs back-pointer, commondir=../..,
                                   HEAD, index, ORIG_HEAD, MERGE_*, logs/, locked
```

## Sketched protocol (verified against git >= 2.30 semantics — for v2+)

1. **Eligibility**: state == StaleCandidate|Reclaimable, NOT locked,
   NOT bare, no populated submodules (move/remove refuse), dual-review
   approved.
2. `git -C <wt> worktree lock --reason "hmcm-quarantine-<ts>"` — correct
   here: blocks git-side prune/move/remove while we hold the entry; does
   NOT interfere with file-level quarantine rename. (The REMOVE path
   must NOT use git lock — see GitWorktreeRemove rules.)
3. Journal INTENT (`qintent-worktree`: records BOTH paths + fingerprints).
4. Same-volume only: rename A -> qroot/<plan>/<seq>-<name> AND copy B ->
   qroot/<plan>/<seq>-admin-<id>/ (admin dir is small; must be captured —
   contains index/HEAD state). Cross-volume -> NOT SUPPORTED (skip,
   preserve).
5. Dir fsyncs both parents; journal COMMIT.
6. Restore: rename A back to ORIGINAL path (preferred — zero git
   surgery); copy B back to original admin path; verify `git worktree
   list` shows entry non-prunable; journal+ledger.
   - `git worktree unlock` ONLY if journal proves HMCM created that lock
     under this transaction ID — NEVER unlock a pre-existing/user lock.
   - Alternative: restore to new path + `git worktree repair <path>`
     (repair since git 2.30 fixes both pointers; avoid on copied-repo
     edge cases per upstream bug).
7. NEVER let `git worktree prune` see the missing entry while
   quarantined (lock prevents; purge of admin copy is manual).

## What quarantine would preserve

Uncommitted changes, staged index, ignored files (.env!), in-progress
merge/rebase state, lock reason, reflog. What it does NOT need:
branch commits (shared object store), remotes.

## Submodule worktrees

**Excluded** from auto-quarantine (git refuses move/remove; manual
repair can't fix submodule internals).

## Open questions for the future version

- Defined protocol for mid-copy mutation (what if a git writer touches
  B while we copy?).
- xattrs/ACLs/hardlink handling inside admin dir copy.
- Source-B disposition after copy (keep? delete? when?).
- Restore collision semantics when original admin path was recreated.
- Full crash+concurrency matrix must pass before this leaves deferred
  status.
