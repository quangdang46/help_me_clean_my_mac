# Probe Report: proc_pidinfo flavors, same-uid coverage, getpeereid, flock

- **Bead:** `help_me_clean_my_mac-mw3`
- **Spec refs:** COMPREHENSIVEPLANFORHMCMM.md §5.3 (process evidence), §6.1, §13.3, §52.4; coverage accounting (`pids_denied` ⇒ tier ceiling UNCERTAIN)
- **Harness:** `crates/hmcm-probe` bin `hmcm-probe`, subcommand `mw3` (`src/probes/mw3.rs`, `src/ffi.rs`)
- **Run:** `cargo run --manifest-path crates/hmcm-probe/Cargo.toml --bin hmcm-probe -- mw3`
- **Raw JSON:** captured on macOS 26.4 (25E246), arm64, uid 501, ~93 processes

## Environment

| Item | Value |
|---|---|
| macOS | 26.4 (25E246), arm64 |
| Probe uid | 501 |
| boot session uuid | `52E19C1D-AE3E-44EE-965E-B47252E5B28B` (via `sysctlbyname("kern.bootsessionuuid")` — works, NUL-terminated) |

## Results

### proc_pidinfo flavor matrix (self + sampled pids)

| Flavor | Const | Result |
|---|---|---|
| `PROC_PIDTBSDINFO` | 3 | **OK** 136 B — pid/ppid/uid/comm/start time/status |
| `PROC_PIDT_SHORTBSDINFO` | 13 | **OK** 64 B — pid/ppid/uid/gid/**comm** — works cross-uid (see coverage) |
| `PROC_PIDLISTFDS` | 1 | **OK** — arg=0 returns `n × sizeof(proc_fdinfo)` bytes (560 B observed); full list needs second call with buffer |
| `PROC_PIDVNODEPATHINFO` | 9 | **OK** 2352 B — cwd vnode info |
| `PROC_PIDPATHINFO` | 11 | returned 0 bytes/errno 0 on self — **unreliable for cwd path**; use `VNODEPATHINFO` + path resolution instead |
| `proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO=2)` | fd-ns | **OK** 1200 B per fd (fds 0–2; fd 3 → EBADF as expected) — **fd→path evidence works** |
| private flavors 17–24 scan | — | 17→56 B, 18→192 B, 19→8 B (`PROC_PIDARCHINFO`), 20→40 B, **22→1272 B** (REGIONPATHINFO2 candidate — returns region/path records), 21/24→EPERM, 23→EINVAL |

**Correction discovered during probe:** fd-relative flavors live in the **`proc_pidfdinfo(pid, fd, flavor, …)`** namespace, NOT `proc_pidinfo`. Calling flavor 2 via `proc_pidinfo` hits `PROC_PIDTASKALLINFO` — a different struct entirely. `hmcm-macos` must use `proc_pidfdinfo` for fd→vnode-path evidence.

`struct proc_bsdshortinfo` is **64 bytes** and includes `pbsi_comm[16]` after `pbsi_status` — an earlier draft of the probe omitted `comm` and got ENOMEM; fixed layout verified against SDK `sys/proc_info.h:85`.

### Same-uid vs other-uid coverage (60 pids sampled)

| Scope | Count | Deep `LISTFDS` |
|---|---|---|
| same-uid (501) | 45 | **45/45 OK — 100% coverage** |
| other-uid | 15 | 15/15 denied (EPERM) — expected; `SHORTBSDINFO` still returns uid/comm for all 15 |

**Verdict:** on this machine, same-uid process evidence is effectively complete via `proc_pidinfo` alone — `lsof` fallback rarely needed. Other-uid processes still yield identity (pid/uid/comm via SHORTBSDINFO) which is enough for `pids_denied` accounting → UNCERTAIN ceiling per spec.

### getpeereid

`getpeereid()` on an `AF_UNIX` `socketpair` fd returns `(uid=501, gid=20)` matching `getuid()/getgid()` — **works**, suitable for IPC peer authentication on `hmcm.sock` (spec §IPC).

### flock

- `LOCK_EX|LOCK_NB` on fd1: OK.
- Same on second fd of same file: **EWOULDBLOCK(35)** — mutual exclusion confirmed.
- After `LOCK_UN` on fd1: fd2 acquires — correct.
- `FD_CLOEXEC` is **set by default** on `open()` (`F_GETFD`=1) — good default for daemon fds.
- **Auto-release on death verified** (shell-level flock(1) equivalent): holder `flock -x` on `/tmp/hmcm-flock-test.lock` blocked a contender (`LOCK_NB` → EWOULDBLOCK); after `kill` of the holder, a new contender acquired immediately — kernel releases flock on process death, **no stale-lock recovery needed** for `daemon.lock` (spec §13.3).

## Implementation notes for hmcm-macos

- `proc_pidfdinfo` wrapper needed alongside `proc_pidinfo` (fd-relative vnode paths).
- `PROC_PIDLISTFDS` two-call pattern: size query (buf=NULL) then fetch; divide by `sizeof(proc_fdinfo)` (~large struct — read exact size from SDK or use returned byte count / constant verified at runtime).
- Region sweep (`REGIONPATHINFO2`, flavor 22 candidate, 1272 B records) exists and returns data — expensive per-pid; keep behind scan budget per spec.
- `getpeereid` + `flock` confirmed for IPC auth and single-instance daemon lock.
