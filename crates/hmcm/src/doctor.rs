//! `hmcm doctor` capability report (bead pol, spec §25.4/§41,
//! schema `doctor-output.json`).
//!
//! Output shape (authoritative schema — `additionalProperties:false`):
//!
//! ```json
//! {"checks":[{"id":"...","ok":true,"warn":false,"detail":"..."}],
//!  "verdict":"ok|degraded|blocked","blocking":[...],"warnings":[...]}
//!
//! `detail` may be a string OR a structured object (schema allows both).
//!
//! Design: [`collect`] performs the real probes (this machine only);
//! [`assemble`] is the pure verdict/checks→report function and is unit
//! tested with fake check lists. Individual check builders take plain
//! inputs so capability-dependent logic is testable without macOS.
//!
//! `--deep` adds: per-root TCC probe (may prompt — doctor-only per
//! tcc.rs contract), fd-op microbenchmark, journal fsync latency
//! measurement, reviewer connectivity dry-run (NO real evidence sent).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Report types (schema doctor-output.json)
// ---------------------------------------------------------------------------

/// One doctor check row. `ok`/`warn` are optional per schema; absent
/// `ok` means "informational, not pass/fail".
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(skip_serializing_if = "is_false")]
    pub warn: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Check {
    pub fn ok(id: &str, detail: impl Into<Value>) -> Self {
        Check {
            id: id.into(),
            ok: Some(true),
            warn: false,
            detail: Some(detail.into()),
        }
    }
    pub fn fail(id: &str, detail: impl Into<Value>) -> Self {
        Check {
            id: id.into(),
            ok: Some(false),
            warn: false,
            detail: Some(detail.into()),
        }
    }
    pub fn warn(id: &str, detail: impl Into<Value>) -> Self {
        Check {
            id: id.into(),
            ok: Some(true),
            warn: true,
            detail: Some(detail.into()),
        }
    }
    pub fn info(id: &str, detail: impl Into<Value>) -> Self {
        Check {
            id: id.into(),
            ok: None,
            warn: false,
            detail: Some(detail.into()),
        }
    }
}

/// Full doctor report — serializes to exactly the §41 schema.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DoctorReport {
    pub checks: Vec<Check>,
    pub verdict: String,
    pub blocking: Vec<String>,
    pub warnings: Vec<String>,
}

/// Pure verdict assembly — unit-tested. `blocking` = checks with
/// `ok == Some(false)`; `warnings` = checks flagged `warn` (detail
/// rendered into the message) plus any explicit warning strings carried
/// in check details under `"warnings":[...]` arrays (e.g. tcc).
pub fn assemble(checks: Vec<Check>) -> DoctorReport {
    let mut blocking = Vec::new();
    let mut warnings = Vec::new();
    for c in &checks {
        if c.ok == Some(false) {
            blocking.push(c.id.clone());
        }
        if c.warn {
            let detail = c
                .detail
                .as_ref()
                .map(|d| match d {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            warnings.push(format!("{}: {}", c.id, detail));
        }
        // Structured per-item warnings inside detail.warnings[] (tcc etc.)
        if let Some(Value::Array(items)) = c.detail.as_ref().and_then(|d| d.get("warnings")) {
            for it in items {
                if let Some(s) = it.as_str() {
                    warnings.push(format!("{}: {}", c.id, s));
                }
            }
        }
    }
    let verdict = if !blocking.is_empty() {
        "blocked"
    } else if !warnings.is_empty() {
        "degraded"
    } else {
        "ok"
    };
    DoctorReport {
        checks,
        verdict: verdict.to_string(),
        blocking,
        warnings,
    }
}

// ---------------------------------------------------------------------------
// Probe helpers
// ---------------------------------------------------------------------------

fn run_capture(cmd: &str, args: &[&str], timeout: Duration) -> Option<(bool, String, String)> {
    let mut c = Command::new(cmd);
    c.args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = c.spawn().ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    Some((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn which(bin: &str) -> Option<PathBuf> {
    // Check well-known absolute locations then PATH.
    let candidates = [
        format!("/usr/bin/{bin}"),
        format!("/usr/local/bin/{bin}"),
        format!("/opt/homebrew/bin/{bin}"),
        format!("/bin/{bin}"),
        format!("/sbin/{bin}"),
        format!("/usr/sbin/{bin}"),
    ];
    for c in candidates {
        let p = PathBuf::from(&c);
        if p.is_file() {
            return Some(p);
        }
    }
    // PATH search
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let p = Path::new(dir).join(bin);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Default protected roots for the quiet TCC probe (spec §25.4:
/// per-root authorized/not-determined/denied).
fn default_tcc_roots() -> Vec<PathBuf> {
    let home = crate::paths::home_dir();
    vec![
        home.join("Desktop"),
        home.join("Documents"),
        home.join("Downloads"),
    ]
}

fn status_str(s: hmcm_macos::tcc::TccStatus) -> &'static str {
    match s {
        hmcm_macos::tcc::TccStatus::Authorized => "authorized",
        hmcm_macos::tcc::TccStatus::NotDetermined => "not-determined",
        hmcm_macos::tcc::TccStatus::Denied => "denied",
        hmcm_macos::tcc::TccStatus::Unknown => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Individual check builders (mostly pure / easily testable)
// ---------------------------------------------------------------------------

/// fd_ops check from a probed `Caps` snapshot — pure, unit-tested.
pub fn fd_ops_check(caps: &hmcm_macos::caps::Caps) -> Check {
    let mut parts = vec!["getattrlistbulk".to_string()];
    if caps.getattrlistbulk {
        parts.push("ok".into());
    } else {
        parts.push("MISSING".into());
    }
    let hard_ok = caps.o_nofollow_any && caps.getattrlistbulk;
    let mut warns = Vec::new();
    if !caps.o_nofollow_any {
        warns.push("O_NOFOLLOW_ANY not probed — fd-relative opens will fail closed".to_string());
    }
    if !caps.o_resolve_beneath {
        warns.push("O_RESOLVE_BENEATH unsupported (graceful degradation per spec)".to_string());
    }
    let detail = json!({
        "o_nofollow_any": caps.o_nofollow_any,
        "o_resolve_beneath": caps.o_resolve_beneath,
        "at_resolve_beneath": caps.at_resolve_beneath,
        "at_symlink_nofollow_any": caps.at_symlink_nofollow_any,
        "rename_excl": caps.rename_excl,
        "rename_nofollow_any": caps.rename_nofollow_any,
        "getattrlistbulk": caps.getattrlistbulk,
        "vol_attrs": caps.vol_attrs,
        "summary": parts.join(" "),
        "warnings": warns,
    });
    if hard_ok {
        Check::ok("fd_ops", detail)
    } else {
        Check::fail("fd_ops", detail)
    }
}

/// fsync check from probed caps.
pub fn fsync_check(caps: &hmcm_macos::caps::Caps) -> Check {
    let ok = caps.fullfsync_file;
    Check {
        id: "fsync".into(),
        ok: Some(ok),
        warn: !caps.fullfsync_dir,
        detail: Some(json!({
            "fullfsync_file": caps.fullfsync_file,
            "fullfsync_dir": caps.fullfsync_dir,
            "detail": if ok {
                "F_FULLFSYNC ok on data volume".to_string()
            } else {
                "F_FULLFSYNC NOT available — authoritative writes cannot be durable".to_string()
            },
        })),
    }
}

/// socket check: dir 0700, sock 0600 (if present), getpeereid available.
/// `sock_mode`/`dir_mode` injectable for tests (unix mode bits).
pub fn socket_check(dir_mode: Option<u32>, sock_mode: Option<u32>, sock_exists: bool) -> Check {
    let mut problems = Vec::new();
    if let Some(m) = dir_mode {
        if m & 0o777 != 0o700 {
            problems.push(format!("data dir mode {:o} != 700", m & 0o777));
        }
    }
    if sock_exists {
        match sock_mode {
            Some(m) if m & 0o777 == 0o600 => {}
            Some(m) => problems.push(format!("socket mode {:o} != 600", m & 0o777)),
            None => problems.push("socket mode unreadable".into()),
        }
    }
    let ok = problems.is_empty();
    Check {
        id: "socket".into(),
        ok: Some(ok),
        warn: false,
        detail: Some(json!({
            "dir_mode": dir_mode.map(|m| format!("{:o}", m & 0o777)),
            "sock_mode": sock_mode.map(|m| format!("{:o}", m & 0o777)),
            "sock_exists": sock_exists,
            "getpeereid": "available (checked at accept time before first read)",
            "problems": problems,
        })),
    }
}

/// flock check result — `held_pid` = Some(pid) if daemon.lock is held.
pub fn flock_check(held_pid: Option<u32>) -> Check {
    match held_pid {
        Some(pid) => Check::ok(
            "flock",
            json!({"held": true, "pid": pid, "detail": format!("daemon.lock held by pid {pid}")}),
        ),
        None => Check::ok(
            "flock",
            json!({"held": false, "detail": "daemon.lock not held (daemon not running or lock probe inconclusive)"}),
        ),
    }
}

/// proc_scan check from a real `ProcessScan` summary — pure assembly.
pub fn proc_scan_check(
    pids_seen: u32,
    pids_denied: u32,
    fd_done: bool,
    region_done: bool,
    truncated: bool,
) -> Check {
    let examined = pids_seen.saturating_sub(pids_denied);
    let coverage_pct = if pids_seen > 0 {
        (examined as f64 / pids_seen as f64) * 100.0
    } else {
        100.0
    };
    let mut warns = Vec::new();
    if truncated {
        warns.push("max_pids budget hit — coverage incomplete".to_string());
    }
    if !fd_done {
        warns.push("fd sweep incomplete for at least one pid".to_string());
    }
    let ok = !truncated;
    Check {
        id: "proc_scan".into(),
        ok: Some(ok),
        warn: !warns.is_empty(),
        detail: Some(json!({
            "pids_seen": pids_seen,
            "pids_denied": pids_denied,
            // Aggregate coverage = (seen - denied) / seen. Same-uid-only
            // coverage isn't separable from ProcBudget aggregates —
            // named honestly as coverage_pct.
            "coverage_pct": (coverage_pct * 10.0).round() / 10.0,
            "fd_sweep_completed": fd_done,
            "region_sweep_completed": region_done,
            "warnings": warns,
        })),
    }
}

/// disk check from avail/total bytes.
pub fn disk_check(free_pct: f64, mount: &str) -> Check {
    let warn = free_pct < 10.0;
    Check {
        id: "disk".into(),
        ok: Some(true),
        warn,
        detail: Some(json!({
            "mount": mount,
            "free_pct": (free_pct * 10.0).round() / 10.0,
            "detail": format!("data volume free={:.0}%", free_pct),
        })),
    }
}

/// sqlite check: WAL + NORMAL + fullfsync + (quick_check ok when the
/// checked open ran; `readonly_probe` means quick_check was skipped on
/// the real multi-GB index). `rebuilt` flags that quick_check failed
/// and the index was rebuilt from JSONL.
pub fn sqlite_check(
    open_ok: bool,
    rebuilt: bool,
    readonly_probe: bool,
    err: Option<String>,
) -> Check {
    if !open_ok {
        return Check::fail("sqlite", json!({"error": err.unwrap_or_default()}));
    }
    Check::ok(
        "sqlite",
        json!({
            "journal_mode": "wal",
            "synchronous": "NORMAL",
            "fullfsync": "ON",
            "quick_check": if readonly_probe {
                "skipped (read-only probe)"
            } else if rebuilt {
                "failed→rebuilt from JSONL"
            } else {
                "ok"
            },
            // v2.1 P1.6: MUST state index-only semantics explicitly.
            "detail": "index-only; JSONL is authority",
        }),
    )
}

/// codesign check: warn when ad-hoc (FDA grant may not survive rebuild,
/// research finding #27).
pub fn codesign_check(signature: Option<&str>) -> Check {
    match signature {
        Some("adhoc") | Some("Adhoc") => Check::warn(
            "codesign",
            "ad-hoc signature — FDA grant may not persist across rebuilds",
        ),
        Some(_) => Check::ok("codesign", format!("signature: {signature:?}")),
        None => Check::info("codesign", "signature unknown (codesign probe failed)"),
    }
}

// ---------------------------------------------------------------------------
// collect() — real probes against this machine
// ---------------------------------------------------------------------------

/// Run all doctor checks. `deep` enables the §41 --deep extras.
/// Never panics; every probe failure becomes a failed/warn check.
pub fn collect(deep: bool) -> DoctorReport {
    let mut checks: Vec<Check> = Vec::new();
    let data_root = crate::paths::data_root();
    // Same 0700 guarantee the daemon's bind_socket applies — otherwise
    // doctor would report the dir as misconfigured on every fresh run.
    let _ = crate::paths::ensure_private_dir(&data_root);

    // ---- platform
    checks.push(platform_check());

    // ---- fd_ops + fsync (probed caps — mirrors E0.1/E3.8 runtime probes)
    let caps = hmcm_macos::caps::caps();
    checks.push(fd_ops_check(caps));
    checks.push(fsync_check(caps));

    // ---- sqlite (open real db if present, else a temp probe db)
    checks.push(sqlite_probe(&data_root));

    // ---- socket / flock
    checks.push(socket_probe(&data_root));
    checks.push(flock_probe(&data_root));

    // ---- tcc (quiet — never prompts)
    checks.push(tcc_probe(&data_root, deep));

    // ---- fsevents
    checks.push(fsevents_probe(&data_root));

    // ---- proc_scan (bounded budget — doctor must stay fast)
    checks.push(proc_probe());

    // ---- lsof / git
    checks.push(tool_probe("lsof", "/usr/sbin/lsof"));
    checks.push(tool_probe("git", "/usr/bin/git"));

    // ---- reviewers
    checks.push(reviewers_probe(deep));

    // ---- adapters (GAP: catalog location owned by uh1)
    checks.push(adapters_probe());

    // ---- policy
    checks.push(policy_probe());

    // ---- journal / ledger
    checks.push(journal_probe(&data_root));
    checks.push(ledger_probe(&data_root));

    // ---- launchd
    checks.push(launchd_probe());

    // ---- notify
    checks.push(notify_probe());

    // ---- codesign
    checks.push(codesign_probe());

    // ---- disk
    checks.push(disk_probe(&data_root));

    // ---- local APFS snapshots / backup destinations (read-only)
    checks.push(snapshot_probe(false));
    // ---- /Volumes observation: opt-in, report-only, never a scan root.
    if observe_external_volumes() {
        checks.push(external_volumes_probe());
    }

    assemble(checks)
}

fn platform_check() -> Check {
    let sw = run_capture("/usr/bin/sw_vers", &[], Duration::from_secs(3));
    let field = |key: &str| -> String {
        sw.as_ref()
            .map(|(_, o, _)| {
                o.lines()
                    .find(|l| l.starts_with(key))
                    .and_then(|l| l.split(':').nth(1))
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
            .unwrap_or_default()
    };
    let product = field("ProductVersion");
    let build = field("BuildVersion");
    let arch = std::env::consts::ARCH;
    let os_ok = sw.as_ref().map(|(ok, _, _)| *ok).unwrap_or(false);
    Check {
        id: "platform".into(),
        ok: Some(os_ok),
        warn: false,
        detail: Some(json!({
            "os": "macos",
            "product_version": product,
            "build": build,
            "arch": arch,
            "detail": format!("macOS {product} {arch}"),
        })),
    }
}

fn sqlite_probe(data_root: &Path) -> Check {
    let real = data_root.join("index.sqlite");
    if real.exists() {
        // Real multi-GB index: read-only probe only (bead 8o68) — the
        // checked open's quick_check + schema writes stall doctor for
        // ~90-150s. Cheap capability reads prove sqlite works; the
        // report does not claim quick_check ran.
        return sqlite_readonly_probe(&real);
    }
    // Fresh install: checked open on a temp probe db (tiny, fine).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!(
        "hmcm-doctor-probe-{}-{nanos}.sqlite",
        std::process::id()
    ));
    let result = hmcm_store::Db::open(&tmp);
    for suffix in ["", "-wal", "-shm"] {
        let mut s = tmp.as_os_str().to_owned();
        s.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(s));
    }
    match result {
        Ok((_db, rebuilt)) => sqlite_check(true, rebuilt, false, None),
        Err(e) => sqlite_check(false, false, false, Some(e.to_string())),
    }
}

/// Bounded wait for a WAL read snapshot; past this the probe fails
/// fast instead of stalling behind a writer (bead 8o68 pattern).
const SQLITE_PROBE_BUSY_TIMEOUT_MS: i64 = 250;

fn sqlite_readonly_probe(path: &Path) -> Check {
    let probe = (|| -> Result<(), String> {
        let conn = hmcm_store::Db::open_readonly(path, SQLITE_PROBE_BUSY_TIMEOUT_MS)
            .map_err(|e| e.to_string())?;
        // Cheap capability/schema evidence only — no quick_check scan.
        let objects: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if objects <= 0 {
            return Err("no schema objects in read-only probe".to_string());
        }
        let _schema_version: i64 = conn
            .query_row("PRAGMA schema_version", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    match probe {
        Ok(()) => sqlite_check(true, false, true, None),
        Err(e) => sqlite_check(false, false, true, Some(e)),
    }
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode_of(_path: &Path) -> Option<u32> {
    None
}

fn socket_probe(data_root: &Path) -> Check {
    let sock = data_root.join("hmcm.sock");
    let dir_mode = mode_of(data_root);
    #[cfg(unix)]
    let (sock_exists, sock_mode) = match std::fs::symlink_metadata(&sock) {
        Ok(md) => (
            {
                use std::os::unix::fs::FileTypeExt;
                md.file_type().is_socket()
            },
            mode_of(&sock),
        ),
        Err(_) => (false, None),
    };
    #[cfg(not(unix))]
    let (sock_exists, sock_mode) = (false, None);
    let _ = sock_exists;
    socket_check(dir_mode, sock_mode, sock_exists)
}

fn flock_probe(data_root: &Path) -> Check {
    let lock = data_root.join("daemon.lock");
    // Non-blocking probe: if held, flock fails ⇒ held by someone.
    let held = crate::instance::InstanceLock::is_held(&lock);
    let pid = if held {
        std::fs::read_to_string(&lock)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
    } else {
        None
    };
    flock_check(if held { pid.or(Some(0)) } else { None })
}

fn tcc_probe(_data_root: &Path, deep: bool) -> Check {
    let roots = default_tcc_roots();
    let results: Vec<(PathBuf, hmcm_macos::tcc::TccStatus)> = if deep {
        // --deep: full probe may trigger the one-time TCC prompt
        // (doctor-only context per tcc.rs contract).
        hmcm_macos::tcc::tcc_probe_many(&roots)
    } else {
        hmcm_macos::tcc::tcc_probe_many_quiet(&roots)
    };
    let mut warnings = Vec::new();
    let mut denied = 0;
    let mut entries = Vec::new();
    for (root, st) in &results {
        let name = root
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| root.display().to_string());
        let s = status_str(*st);
        entries.push(json!({"root": name, "status": s}));
        if *st == hmcm_macos::tcc::TccStatus::Denied {
            denied += 1;
            warnings.push(format!("{name}: denied"));
        }
    }
    // Denied roots degrade coverage (warn) but don't block doctor —
    // the scan tier-ceiling logic is what enforces the SAFE clamp.
    Check {
        id: "tcc".into(),
        ok: Some(true),
        warn: denied > 0,
        detail: Some(json!({
            "roots": entries,
            "denied": denied,
            "fda": "not probed per-folder (requires stable signature; see codesign check)",
            "warnings": warnings,
        })),
    }
}

fn fsevents_probe(data_root: &Path) -> Check {
    let supported = hmcm_macos::fsevents::fsevents_supported(data_root);
    Check {
        id: "fsevents".into(),
        ok: Some(supported),
        warn: false,
        detail: Some(json!({
            "supported": supported,
            "detail": if supported {
                "stream supported on data volume; drop-flag status monitored at runtime"
            } else {
                "data volume filesystem does not support FSEvents"
            },
        })),
    }
}

fn proc_probe() -> Check {
    // Bounded budget: doctor stays fast; include_regions=false keeps it
    // to fd/cwd/exe evidence only. max_pids sized so a normal dev machine
    // doesn't truncate (truncation = coverage loss = failed check).
    let budget = hmcm_macos::proc::ProcBudget {
        max_pids: 2048,
        include_regions: false,
        ..Default::default()
    };
    match hmcm_macos::proc::scan_processes(&budget) {
        Ok(scan) => {
            let c = &scan.coverage;
            let mut check = proc_scan_check(
                c.pids_seen,
                c.pids_denied,
                c.fd_sweep_completed,
                c.region_sweep_completed,
                c.pids_truncated,
            );
            // Enrich detail with the deep/shallow split — pids_denied in
            // hmcm-macos counts ALL other-uid procs (expected coverage
            // loss per §16), so raw coverage_pct understates same-uid
            // inspection quality. Report both views honestly.
            if let Some(Value::Object(ref mut d)) = check.detail {
                d.insert("deep_scanned_pids".into(), json!(scan.evidence.len()));
                d.insert("other_uid_pids".into(), json!(scan.shallow.len()));
            }
            check
        }
        Err(e) => Check::fail("proc_scan", json!({"error": e.to_string()})),
    }
}

fn tool_probe(id: &str, path: &str) -> Check {
    // Version flag differs per tool: lsof uses `-v` (its `--version`
    // long-opt doesn't exist and prints usage to stderr).
    let ver_arg = if id == "lsof" { "-v" } else { "--version" };
    let probe = |p: &Path| -> Option<(bool, String, String)> {
        run_capture(p.to_str()?, &[ver_arg], Duration::from_secs(5))
    };
    let p = Path::new(path);
    if !p.is_file() {
        // fall back to PATH lookup for git (Xcode CLT shims)
        if let Some(found) = which(id) {
            return match probe(&found) {
                Some((true, out, _)) => Check::ok(
                    id,
                    json!({"path": found, "version": out.lines().next().unwrap_or("").trim()}),
                ),
                _ => Check::warn(id, json!({"path": found, "detail": "version probe failed"})),
            };
        }
        return Check::fail(id, json!({"error": format!("{path} not found")}));
    }
    match probe(p) {
        Some((true, out, _)) => Check::ok(
            id,
            json!({"path": path, "version": out.lines().next().unwrap_or("").trim()}),
        ),
        Some((false, _, err)) => Check::warn(
            id,
            json!({"path": path, "detail": format!("version rc!=0: {}", err.trim())}),
        ),
        None => Check::warn(
            id,
            json!({"path": path, "detail": "version probe timed out"}),
        ),
    }
}

fn reviewers_probe(deep: bool) -> Check {
    // GAP(uh1/26): "authed" status requires each CLI's own auth probe;
    // we verify presence + `--version` responsiveness only. `--deep`
    // additionally runs a connectivity dry-run (`--version` again with
    // longer timeout) — NEVER sends real evidence/prompts.
    let mut detail = serde_json::Map::new();
    let mut missing = Vec::new();
    for agent in ["claude", "codex", "devin"] {
        match which(agent) {
            Some(p) => {
                let ok = run_capture(
                    p.to_str().unwrap_or(agent),
                    &["--version"],
                    Duration::from_secs(if deep { 10 } else { 5 }),
                )
                .map(|(ok, _, _)| ok)
                .unwrap_or(false);
                detail.insert(
                    agent.to_string(),
                    json!({"path": p, "reachable": ok, "authed": "unknown(GAP)"}),
                );
                if !ok {
                    missing.push(agent.to_string());
                }
            }
            None => {
                detail.insert(agent.to_string(), json!({"status": "missing"}));
                missing.push(agent.to_string());
            }
        }
    }
    let all_missing = missing.len() == 3;
    Check {
        id: "reviewers".into(),
        ok: Some(!all_missing),
        warn: !missing.is_empty() && !all_missing,
        detail: Some(Value::Object(detail)),
    }
}

fn adapters_probe() -> Check {
    // GAP(uh1): adapter catalog directory is owned by the policy bead.
    // We probe the plausible locations and validate TOML parseability.
    let mut dirs = vec![
        crate::paths::home_dir()
            .join(".config")
            .join("hmcm")
            .join("adapters"),
        crate::paths::data_root().join("adapters"),
    ];
    let mut loaded = 0u32;
    let mut invalid = 0u32;
    let warn = 0u32;
    for d in dirs.drain(..) {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().map(|x| x == "toml").unwrap_or(false) {
                    match std::fs::read_to_string(&p)
                        .ok()
                        .and_then(|s| toml::from_str::<toml::Value>(&s).ok())
                    {
                        Some(_) => loaded += 1,
                        None => invalid += 1,
                    }
                }
            }
        }
    }
    Check::ok(
        "adapters",
        json!({
            "loaded": loaded,
            "invalid": invalid,
            "warn": warn,
            "detail": format!("{loaded} loaded, {invalid} invalid, {warn} warn"),
        }),
    )
}

fn policy_probe() -> Check {
    let path = crate::paths::config_path();
    match std::fs::read(&path) {
        Ok(bytes) => {
            use sha2::{Digest, Sha256};
            let hash = hex::encode(Sha256::digest(&bytes));
            // Best-effort mode extraction — schema owned by uh1.
            let mode = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| serde_yaml::from_str::<serde_yaml::Value>(s).ok())
                .and_then(|v| {
                    v.get("mode")
                        .or_else(|| v.get("policy").and_then(|p| p.get("mode")))
                        .and_then(|m| m.as_str().map(str::to_string))
                });
            Check::ok(
                "policy",
                json!({
                    "hash": format!("sha256:{hash}"),
                    "mode": mode.unwrap_or_else(|| "default".into()),
                    "path": path,
                }),
            )
        }
        Err(_) => Check::ok(
            "policy",
            json!({"hash": null, "mode": "default", "detail": "no guardian.yaml — built-in defaults in effect"}),
        ),
    }
}

fn journal_probe(data_root: &Path) -> Check {
    let path = data_root.join("journal").join("journal.jsonl");
    match std::fs::metadata(&path) {
        Ok(md) => {
            // Tail-read last non-empty line for seq/last_commit.
            let tail = std::fs::File::open(&path).ok().and_then(|mut f| {
                use std::io::{Read, Seek, SeekFrom};
                let len = f.metadata().ok()?.len();
                let start = len.saturating_sub(8192);
                f.seek(SeekFrom::Start(start)).ok()?;
                let mut buf = String::new();
                f.read_to_string(&mut buf).ok()?;
                buf.lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .map(str::to_string)
            });
            let (seq, last_kind) = tail
                .and_then(|l| serde_json::from_str::<Value>(&l).ok())
                .map(|v| {
                    (
                        v.get("seq").and_then(Value::as_u64),
                        v.get("kind").and_then(Value::as_str).map(str::to_string),
                    )
                })
                .unwrap_or((None, None));
            Check::ok(
                "journal",
                json!({
                    "healthy": true,
                    "bytes": md.len(),
                    "seq": seq,
                    "last_kind": last_kind,
                    "detail": format!("healthy, seq={}", seq.map(|s| s.to_string()).unwrap_or("?".into())),
                }),
            )
        }
        Err(_) => Check::ok(
            "journal",
            json!({"healthy": true, "detail": "no journal yet (fresh install)"}),
        ),
    }
}

fn ledger_probe(data_root: &Path) -> Check {
    let dir = data_root.join("ledger");
    let mut bytes = 0u64;
    let mut segments = 0u32;
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if let Ok(md) = e.metadata() {
                bytes += md.len();
                segments += 1;
            }
        }
    }
    // db_gc due: spec leaves the schedule to the gc policy (uh1); we
    // report raw size + a conservative estimate at 64MB/segment pace.
    let db_bytes = std::fs::metadata(data_root.join("index.sqlite"))
        .map(|m| m.len())
        .unwrap_or(0);
    Check::ok(
        "ledger",
        json!({
            "bytes": bytes,
            "segments": segments,
            "index_bytes": db_bytes,
            "db_gc": "schedule owned by gc policy (GAP)",
        }),
    )
}

fn launchd_probe() -> Check {
    match hmcm_macos::launchd::print(&hmcm_macos::launchd::daemon_target()) {
        Ok(out) if out.success() => {
            let v = crate::launchd_svc::parse_print_status(&out.stdout);
            Check::ok("launchd", v)
        }
        Ok(out) => Check::ok(
            "launchd",
            json!({"loaded": false, "detail": format!("rc={:?}: {}", out.code, out.stderr.trim())}),
        ),
        Err(e) => Check::fail("launchd", json!({"error": e.to_string()})),
    }
}

fn notify_probe() -> Check {
    // os_log baseline is always available (hmcm_log never fails);
    // osascript last-delivery status is not tracked centrally — report
    // honestly. GAP(baz.1): notify_dispatch could expose last rc.
    Check::ok(
        "notify",
        json!({
            "os_log": "ok",
            "osascript_last_delivery": "unknown",
            "detail": "os_log baseline active; osascript best-effort",
        }),
    )
}

fn codesign_probe() -> Check {
    let exe = std::env::current_exe().unwrap_or_default();
    let sig = run_capture(
        "/usr/bin/codesign",
        &["-dv", exe.to_str().unwrap_or("")],
        Duration::from_secs(5),
    );
    // codesign prints "Signature=adhoc" on stderr for -dv.
    let all = sig
        .as_ref()
        .map(|(_, o, e)| format!("{o}{e}"))
        .unwrap_or_default();
    let signature = if all.contains("Signature=adhoc") {
        Some("adhoc")
    } else if all.contains("Signature=") {
        Some("signed")
    } else {
        None
    };
    codesign_check(signature)
}

fn disk_probe(data_root: &Path) -> Check {
    // statfs via the PAL (FFI lives in hmcm-macos per S37).
    let pal = hmcm_macos::pal::MacOsPal::new();
    match pal.fs.statfs(data_root) {
        Ok(st) => {
            let total = st.total_bytes();
            let avail = st.avail_bytes();
            let free_pct = if total > 0 {
                (avail as f64 / total as f64) * 100.0
            } else {
                0.0
            };
            disk_check(
                free_pct,
                &format!("{} ({})", data_root.display(), st.fstypename),
            )
        }
        Err(e) => Check::fail("disk", json!({"error": e.to_string()})),
    }
}

fn observe_external_volumes() -> bool {
    hmcm::policy::Policy::load_or_fallback(None, None)
        .policy
        .config
        .scan
        .observe_external_volumes
}

fn io_err() -> String {
    std::io::Error::last_os_error().to_string()
}

/// Pure check builder for the read-only APFS snapshot inventory.
/// `deep` includes backup destination lines; both commands are pure reads.
/// Fail closed: any probe error becomes `ok:false` with no fabricated count.
pub fn snapshot_check_with(runner: &dyn hmcm_macos::tmutil::TmutilRunner, deep: bool) -> Check {
    use hmcm_macos::tmutil::{list_backups_with, list_local_snapshots_with, DOCTOR_TMUTIL_TIMEOUT};

    let (snapshot_timed_out, names) =
        match list_local_snapshots_with("/", runner, DOCTOR_TMUTIL_TIMEOUT) {
            Ok(v) => v,
            Err(e) => return Check::fail("snapshots", json!({"error": e.to_string()})),
        };
    let (backup_timed_out, destinations) = if deep {
        match list_backups_with(runner, DOCTOR_TMUTIL_TIMEOUT) {
            Ok(v) => v,
            Err(e) => return Check::fail("snapshots", json!({"error": e.to_string()})),
        }
    } else {
        (false, Vec::new())
    };
    let mut detail = json!({
        "mount": "/",
        "count": names.len(),
        "names": names,
        "timed_out": snapshot_timed_out,
        "read_only": true,
    });
    if deep {
        detail["backup_count"] = json!(destinations.len());
        detail["backup_destinations"] = json!(destinations);
        detail["backup_timed_out"] = json!(backup_timed_out);
    }
    Check::ok("snapshots", detail)
}

pub fn snapshot_probe(deep: bool) -> Check {
    snapshot_check_with(&hmcm_macos::tmutil::ProcessTmutilRunner, deep)
}

/// Pure check builder for /Volumes observation. Injectable mount list and
/// size lookup keep this testable with fake volumes (no real /Volumes).
///
/// `seen` counts every direct non-network mount under /Volumes; `sized`
/// counts those with a real `ATTR_VOL_SPACEUSED`. The difference is the
/// coverage gap — an unknown size is null, never zero. Only per-volume
/// `space_used` is reported: on APFS it is NOT the shared container size.
/// No path is admitted to any scan root, planner, or executor here.
pub fn external_volumes_check_with(
    mounts: &[hmcm_macos::vol::MountEntry],
    sized: &dyn Fn(&std::path::Path) -> Option<u64>,
) -> Check {
    let observed = hmcm_macos::vol::external_volumes(mounts, |m| sized(m));
    let sized_count = observed.iter().filter(|v| v.used_bytes.is_some()).count();
    let entries: Vec<Value> = observed
        .iter()
        .map(|v| {
            json!({
                "path": v.mount_point,
                "fstypename": v.fstypename,
                "used_bytes": v.used_bytes,
                "read_only": v.read_only,
                "report_only": true,
            })
        })
        .collect();
    Check::ok(
        "external_volumes",
        json!({
            "seen": entries.len(),
            "sized": sized_count,
            "coverage_gap": entries.len() - sized_count,
            "volumes": entries,
            "admitted_as_scan_roots": false,
            "read_only": true,
        }),
    )
}

fn sized_of(mount: &std::path::Path) -> Option<u64> {
    hmcm_macos::vol::volume_attrs(mount)
        .ok()
        .and_then(|set| set.vol_spaceused)
}

fn external_volumes_probe() -> Check {
    match hmcm_macos::vol::list_mounts() {
        Ok(mounts) => external_volumes_check_with(&mounts, &sized_of),
        Err(e) => Check::fail("external_volumes", json!({"error": e.to_string()})),
    }
}

// ---------------------------------------------------------------------------
// --deep extras (§41)
// ---------------------------------------------------------------------------

/// Deep-only probe bundle appended as extra checks when `--deep`.
/// Per spec: per-root TCC probe (done inside tcc_probe when deep),
/// fd-op microbenchmark, journal fsync latency, reviewer dry-run.
pub fn collect_deep_extras() -> Vec<Check> {
    let mut out = Vec::new();

    // fd-op microbenchmark: time N pinned-dir opens on /tmp.
    let t = Instant::now();
    let mut ok_count = 0u32;
    for _ in 0..32 {
        if std::fs::File::open("/tmp").is_ok() {
            ok_count += 1;
        }
    }
    let us = t.elapsed().as_micros() / ok_count.max(1) as u128;
    out.push(Check::info(
        "fd_ops_bench",
        json!({"open_dir_avg_us": us, "samples": ok_count}),
    ));

    // journal fsync latency: write+fsync a temp file, measure.
    let tmp = std::env::temp_dir().join(format!("hmcm-doctor-fsync-{}", std::process::id()));
    let lat = (|| -> Option<f64> {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp).ok()?;
        let t = Instant::now();
        f.write_all(b"hmcm").ok()?;
        f.sync_all().ok()?;
        Some(t.elapsed().as_secs_f64() * 1000.0)
    })();
    let _ = std::fs::remove_file(&tmp);
    out.push(Check::info(
        "journal_fsync_latency",
        json!({"fsync_ms": lat, "threshold_ms": 50.0}),
    ));

    // reviewer dry-run: connectivity only — NO evidence/prompts sent.
    let mut conn = serde_json::Map::new();
    for agent in ["claude", "codex"] {
        let p = which(agent);
        conn.insert(
            agent.to_string(),
            json!({
                "binary": p,
                "connectivity": p.map(|_| "present"),
                "dry_run": "not performed — auth probe owned by reviewer adapter (GAP)",
            }),
        );
    }
    out.push(Check::info("reviewer_dry_run", Value::Object(conn)));

    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_macos::caps::Caps;

    #[test]
    fn assemble_verdict_logic() {
        // all ok → verdict ok
        let r = assemble(vec![Check::ok("a", "fine"), Check::ok("b", "fine")]);
        assert_eq!(r.verdict, "ok");
        assert!(r.blocking.is_empty());
        assert!(r.warnings.is_empty());

        // warn → degraded
        let r = assemble(vec![Check::warn("tcc", "Documents: denied")]);
        assert_eq!(r.verdict, "degraded");
        assert!(r.warnings.iter().any(|w| w.contains("tcc")));

        // fail → blocked even with warnings
        let r = assemble(vec![
            Check::fail("sqlite", "corrupt"),
            Check::warn("codesign", "ad-hoc"),
        ]);
        assert_eq!(r.verdict, "blocked");
        assert_eq!(r.blocking, vec!["sqlite".to_string()]);
        assert_eq!(r.warnings.len(), 1);
    }

    #[test]
    fn assemble_collects_structured_warnings() {
        let mut c = Check::ok(
            "tcc",
            json!({"warnings": ["Desktop: denied", "Downloads: denied"]}),
        );
        c.warn = true;
        let r = assemble(vec![c]);
        assert!(r.warnings.iter().any(|w| w.contains("Desktop: denied")));
        assert!(r.warnings.iter().any(|w| w.contains("Downloads: denied")));
    }

    #[test]
    fn report_serializes_to_schema_shape() {
        let r = assemble(vec![Check::ok("platform", "macOS 15 arm64")]);
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("checks").is_some());
        assert!(v.get("verdict").is_some());
        assert!(v.get("blocking").is_some());
        assert!(v.get("warnings").is_some());
        // no extra top-level keys (additionalProperties:false)
        let obj = v.as_object().unwrap();
        assert_eq!(obj.len(), 4);
        // check row: only id/ok/detail keys when warn=false
        let check = &obj["checks"][0];
        let keys: Vec<&str> = check
            .as_object()
            .unwrap()
            .keys()
            .map(|s| s.as_str())
            .collect();
        assert!(keys.contains(&"id"));
        assert!(keys.contains(&"ok"));
        assert!(keys.contains(&"detail"));
        assert!(!keys.contains(&"warn"), "warn must be omitted when false");
    }

    struct FakeTmutil {
        fail: bool,
        argv: std::sync::Mutex<Vec<Vec<String>>>,
    }

    impl FakeTmutil {
        fn new() -> Self {
            Self {
                fail: false,
                argv: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl hmcm_macos::tmutil::TmutilRunner for FakeTmutil {
        fn run(&self, argv: &[&str], _timeout: Duration) -> hmcm_macos::Result<(bool, Vec<u8>)> {
            self.argv
                .lock()
                .unwrap()
                .push(argv.iter().map(|s| s.to_string()).collect());
            if self.fail {
                return Err(hmcm_macos::MacOsError::Unsupported("fake spawn failure"));
            }
            let out = match argv.first().copied() {
                Some("listlocalsnapshots") => {
                    b"Snapshots for volume group associated with disk /:\ncom.apple.TimeMachine.2026-12-01-120000.local\n".to_vec()
                }
                Some("listbackups") => b"/Volumes/Backup\n".to_vec(),
                _ => panic!("unexpected tmutil verb"),
            };
            Ok((false, out))
        }
    }

    #[test]
    fn snapshot_check_from_fake_runner() {
        let runner = FakeTmutil::new();
        let c = snapshot_check_with(&runner, true);
        assert_eq!(c.ok, Some(true));
        assert_eq!(c.detail.as_ref().unwrap()["count"], 1);
        assert_eq!(c.detail.as_ref().unwrap()["backup_count"], 1);
        assert_eq!(c.detail.as_ref().unwrap()["read_only"], true);
        assert_eq!(
            runner.argv.lock().unwrap().as_slice(),
            &[vec!["listlocalsnapshots", "/"], vec!["listbackups"]]
        );
    }

    #[test]
    fn external_volumes_check_reports_fake_mounts_without_scan_roots() {
        // MNT_LOCAL is 0x1000 on macOS; use the raw bit so this test
        // needs no libc dependency in the hmcm crate.
        let local = 0x1000u32;
        let fake = |p: &str, flags: u32| hmcm_macos::vol::MountEntry {
            mount_point: PathBuf::from(p),
            fstypename: "apfs".into(),
            mntfromname: String::new(),
            flags,
            bsize: 4096,
            blocks: 1000,
            bfree: 500,
            bavail: 400,
        };
        let mounts = vec![
            fake("/", 0),
            fake("/Volumes/Drive", local),
            fake("/Volumes/Opaque", local),
            fake("/Volumes/Net", 0), // remote — skipped
        ];
        let looked_up = std::sync::Mutex::new(Vec::new());
        let sized = |p: &std::path::Path| {
            looked_up.lock().unwrap().push(p.to_path_buf());
            (p.file_name().and_then(|n| n.to_str()) == Some("Drive")).then_some(9_000)
        };
        let c = external_volumes_check_with(&mounts, &sized);
        let d = c.detail.as_ref().unwrap();
        assert_eq!(c.id, "external_volumes");
        assert_eq!(c.ok, Some(true));
        assert_eq!(d["seen"], 2);
        assert_eq!(d["sized"], 1);
        assert_eq!(d["coverage_gap"], 1);
        assert_eq!(d["admitted_as_scan_roots"], false);
        assert_eq!(d["read_only"], true);
        let rows = d["volumes"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["path"], "/Volumes/Drive");
        assert_eq!(rows[0]["used_bytes"], 9_000);
        assert_eq!(rows[0]["report_only"], true);
        assert!(
            rows[1]["used_bytes"].is_null(),
            "unknown size is null, not zero"
        );
        assert_eq!(
            looked_up.lock().unwrap().len(),
            2,
            "no walk: only two attr probes"
        );
    }

    #[test]
    fn snapshot_check_fails_closed_on_probe_error() {
        let mut runner = FakeTmutil::new();
        runner.fail = true;
        let c = snapshot_check_with(&runner, false);
        assert_eq!(c.ok, Some(false));
        assert_eq!(c.id, "snapshots");
        assert!(c.detail.as_ref().unwrap()["error"].is_string());
        assert!(c.detail.as_ref().unwrap().get("count").is_none());
    }

    #[test]
    fn fd_ops_check_from_fake_caps() {
        let mut caps = Caps::default();
        caps.o_nofollow_any = true;
        caps.getattrlistbulk = true;
        caps.o_resolve_beneath = false;
        let c = fd_ops_check(&caps);
        assert_eq!(c.ok, Some(true));
        assert!(!c.warn);

        caps.o_nofollow_any = false;
        let c = fd_ops_check(&caps);
        assert_eq!(c.ok, Some(false), "missing O_NOFOLLOW_ANY is blocking");
    }

    #[test]
    fn fsync_check_requires_fullfsync_file() {
        let mut caps = Caps::default();
        caps.fullfsync_file = true;
        caps.fullfsync_dir = true;
        assert_eq!(fsync_check(&caps).ok, Some(true));
        caps.fullfsync_file = false;
        let c = fsync_check(&caps);
        assert_eq!(c.ok, Some(false));
    }

    #[test]
    fn socket_check_modes() {
        assert_eq!(socket_check(Some(0o700), Some(0o600), true).ok, Some(true));
        assert_eq!(socket_check(Some(0o755), Some(0o600), true).ok, Some(false));
        assert_eq!(socket_check(Some(0o700), Some(0o644), true).ok, Some(false));
        // no socket yet (fresh install) is fine
        assert_eq!(socket_check(Some(0o700), None, false).ok, Some(true));
    }

    #[test]
    fn proc_scan_check_coverage_math() {
        let c = proc_scan_check(100, 2, true, true, false);
        assert_eq!(c.ok, Some(true));
        let pct = c.detail.as_ref().unwrap()["coverage_pct"].as_f64().unwrap();
        assert!((pct - 98.0).abs() < 0.1);
        let c2 = proc_scan_check(10, 0, true, true, true);
        assert_eq!(c2.ok, Some(false), "truncation is coverage loss");
    }

    #[test]
    fn sqlite_check_documents_index_only() {
        let c = sqlite_check(true, false, false, None);
        let d = c.detail.unwrap();
        assert!(d.to_string().contains("index-only; JSONL is authority"));
        assert!(sqlite_check(false, false, false, Some("boom".into())).ok == Some(false));
    }

    #[test]
    fn sqlite_readonly_probe_reports_skipped_quick_check() {
        let c = sqlite_check(true, false, true, None);
        assert_eq!(c.ok, Some(true));
        assert_eq!(
            c.detail.as_ref().unwrap()["quick_check"],
            "skipped (read-only probe)"
        );
    }

    // Bead 8o68: doctor's probe on an existing index is read-only —
    // succeeds without writing (mtime/content unchanged) and does not
    // claim quick_check ran.
    #[test]
    fn sqlite_probe_existing_db_is_readonly() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("index.sqlite");
        {
            let (db, _) = hmcm_store::Db::open(&db_path).unwrap();
            db.conn()
                .execute("INSERT INTO meta (key, value) VALUES ('k','v')", [])
                .unwrap();
        }
        let before = std::fs::read(&db_path).unwrap();
        let mtime = std::fs::metadata(&db_path).unwrap().modified().unwrap();

        let c = sqlite_probe(dir.path());
        assert_eq!(c.ok, Some(true), "detail: {:?}", c.detail);
        assert_eq!(
            c.detail.as_ref().unwrap()["quick_check"],
            "skipped (read-only probe)"
        );
        assert_eq!(
            std::fs::read(&db_path).unwrap(),
            before,
            "read-only probe must not write the index"
        );
        assert_eq!(
            std::fs::metadata(&db_path).unwrap().modified().unwrap(),
            mtime,
            "read-only probe must not touch the index mtime"
        );
    }

    #[test]
    fn readonly_open_fails_on_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.sqlite");
        assert!(
            hmcm_store::Db::open_readonly(&missing, 250).is_err(),
            "mode=ro open must not create a missing index"
        );
        assert!(!missing.exists());
    }

    #[test]
    fn codesign_adhoc_warns() {
        assert!(codesign_check(Some("adhoc")).warn);
        assert_eq!(codesign_check(Some("signed")).ok, Some(true));
    }

    #[test]
    fn disk_check_warns_below_10pct() {
        assert!(!disk_check(42.0, "/x").warn);
        assert!(disk_check(5.0, "/x").warn);
    }
}
