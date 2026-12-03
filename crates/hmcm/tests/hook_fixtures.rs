//! hook_fixtures — S49 `fixtures/agents/` suite (bead help_me_clean_my_mac-1bo,
//! spec §17/§32/§49; threats T11/T18).
//!
//! Fixture → assertion matrix:
//!   claude_settings_preexisting_hooks → merge into settings.json that already
//!     carries OTHER tools' hooks: preserved verbatim, ours appended, second
//!     install is a byte-identical no-op (never a duplicate entry).
//!   (per-agent)                      → install-twice idempotency for
//!     claude / codex / devin via `hmcm::agent::installer` + `{home}`/`CODEX_HOME`
//!     tempdir redirection. Every merge test logs the before/after JSON diff.
//!   codex_hooks_trust_pending        → installer surfaces the trust-gated note
//!     and the alternate-surface note; `config.toml` (TOML trust surface) is
//!     NEVER written.
//!   devin_sessions_db                → REAL sessions.db (SQLite) built with
//!     rusqlite in a tempdir; `DevinPoller` + `SqliteSessionsDb` +
//!     `FsLockSource` read it exactly as the daemon does.
//!   stale_lock_pid_reused            → `session_locks/*.lock` whose PID is
//!     held by an UNRELATED live process. `ProcPidProbe` verifies process
//!     IDENTITY (comm/exe basename via hmcm-macos proc pidinfo), so the
//!     reused PID reports `"crashed"`, not `"active"`.
//!   hook_stdin_malformed             → malformed / truncated / garbage /
//!     oversized / never-closing stdin through the REAL `hmcm hook` binary:
//!     always exit 0, never crash, never hang (T18).
//!   (ipc-unreachable)                → valid payload + dead `hmcm.sock`:
//!     exit 0 within the IPC_TIMEOUT bound.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmcm::agent::installer::{self, InstallOptions};
use hmcm::agent::pollers::devin::{DevinPoller, FsLockSource, SqliteSessionsDb};
use hmcm::agent::pollers::{KillPidProbe, PidLiveness, PidProbe, ProcPidProbe, SessionPoller};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

fn home_dir() -> (tempfile::TempDir, String) {
    let d = tempfile::tempdir().unwrap();
    let s = d.path().to_string_lossy().into_owned();
    (d, s)
}

fn write_json(path: &Path, v: &Value) {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(path, serde_json::to_string_pretty(v).unwrap()).unwrap();
}

/// Detailed merge logging (bead requirement): before/after JSON plus a
/// line-level diff so a merge-logic regression is visible in test output.
fn log_merge_diff(tag: &str, path: &Path, before: &str, after: &str) {
    eprintln!("[{tag}] settings file: {}", path.display());
    eprintln!("[{tag}] --- before ---\n{before}");
    eprintln!("[{tag}] --- after ---\n{after}");
    let b: Vec<&str> = before.lines().collect();
    let a: Vec<&str> = after.lines().collect();
    eprintln!("[{tag}] --- diff (before → after) ---");
    let mut i = 0;
    let mut j = 0;
    while i < b.len() || j < a.len() {
        match (b.get(i), a.get(j)) {
            (Some(x), Some(y)) if x == y => {
                eprintln!("    {x}");
                i += 1;
                j += 1;
            }
            (Some(x), _) => {
                eprintln!("  - {x}");
                i += 1;
            }
            (None, Some(y)) => {
                eprintln!("  + {y}");
                j += 1;
            }
            (None, None) => break,
        }
    }
}

/// Count array elements whose serialization contains the hmcm marker —
/// the never-duplicate-entry assertion.
fn hmcm_entry_count(doc: &Value, event: &str) -> usize {
    doc.pointer(&format!("/hooks/{event}"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|e| e.to_string().contains("hmcm"))
                .count()
        })
        .unwrap_or(0)
}

const CLAUDE_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "PostToolUse",
    "Stop",
    "PreCompact",
    "PostCompact",
    "WorktreeCreate",
    "WorktreeRemove",
];
const CODEX_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "Stop",
    "PreToolUse",
    "PostToolUse",
];
const DEVIN_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
    "PreCompact",
    "PostCompact",
];

// ---------------------------------------------------------------------------
// fixtures/agents/claude_settings_preexisting_hooks
// ---------------------------------------------------------------------------

/// Preexisting foreign hooks that MUST survive the merge untouched.
fn foreign_hooks_doc() -> Value {
    json!({
        "theme": "dark",
        "permissions": {"allow": ["Bash(ls:*)"]},
        "hooks": {
            // A DIFFERENT tool's hook on an event hmcm also declares.
            "SessionStart": [
                {"matcher": "", "hooks": [{"type": "command", "command": "other-tool session-init"}]}
            ],
            // A foreign hook on an event hmcm does NOT declare.
            "Notification": [
                {"matcher": "", "hooks": [{"type": "command", "command": "other-tool notify"}]}
            ],
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "other-tool guard"}]}
            ]
        }
    })
}

#[test]
fn claude_settings_preexisting_hooks_merge_preserves_foreign() {
    let (_tmp, home) = home_dir();
    let settings = Path::new(&home).join(".claude/settings.json");
    let before_v = foreign_hooks_doc();
    write_json(&settings, &before_v);
    let before_text = std::fs::read_to_string(&settings).unwrap();

    // --- install #1 -------------------------------------------------------
    let r1 = installer::install(
        "claude",
        &InstallOptions {
            dry_run: false,
            home: Some(home.clone()),
        },
    )
    .expect("claude install #1");
    assert!(r1.changed_any(), "first install must change the file");
    let f1 = &r1.files[0];
    assert!(f1.created == false);
    assert!(f1.backup.is_some(), ".bak must be taken before modifying");
    // .bak is byte-identical to the pre-merge file.
    assert_eq!(
        std::fs::read_to_string(f1.backup.as_ref().unwrap()).unwrap(),
        before_text,
        ".bak must preserve the pre-modification file"
    );

    let after1_text = std::fs::read_to_string(&settings).unwrap();
    log_merge_diff("claude#1", &settings, &before_text, &after1_text);
    let after1: Value = serde_json::from_str(&after1_text).unwrap();

    // Foreign content preserved: top-level keys + foreign hook arrays.
    assert_eq!(after1["theme"], json!("dark"));
    assert_eq!(after1["permissions"], before_v["permissions"]);
    assert_eq!(
        after1["hooks"]["Notification"], before_v["hooks"]["Notification"],
        "foreign-only event array must be untouched"
    );
    assert_eq!(
        after1["hooks"]["PreToolUse"], before_v["hooks"]["PreToolUse"],
        "foreign PreToolUse entry must be untouched (claude declares no PreToolUse)"
    );
    // Foreign SessionStart entry still present, ours APPENDED after it.
    let sa = after1["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(sa.len(), 2, "foreign + hmcm entries, no clobber");
    assert_eq!(sa[0], before_v["hooks"]["SessionStart"][0]);
    assert!(sa[1].to_string().contains("hmcm hook claude SessionStart"));
    for ev in CLAUDE_EVENTS {
        assert_eq!(
            hmcm_entry_count(&after1, ev),
            1,
            "{ev}: exactly one hmcm entry"
        );
    }

    // --- install #2: no-op diff, never a duplicate ------------------------
    let r2 = installer::install(
        "claude",
        &InstallOptions {
            dry_run: false,
            home: Some(home.clone()),
        },
    )
    .unwrap();
    assert!(!r2.changed_any(), "second install must be a no-op");
    for f in &r2.files {
        assert!(f.backup.is_none(), "no-op install must not re-backup");
        assert_eq!(f.already_present.len(), CLAUDE_EVENTS.len());
    }
    let after2_text = std::fs::read_to_string(&settings).unwrap();
    log_merge_diff("claude#2(noop)", &settings, &after1_text, &after2_text);
    assert_eq!(
        after1_text, after2_text,
        "second install: byte-identical file"
    );
    let after2: Value = serde_json::from_str(&after2_text).unwrap();
    for ev in CLAUDE_EVENTS {
        assert_eq!(hmcm_entry_count(&after2, ev), 1, "{ev}: still exactly one");
    }
}

// ---------------------------------------------------------------------------
// per-agent settings-merge idempotency (claude / codex / devin)
// ---------------------------------------------------------------------------

#[test]
fn settings_merge_idempotent_all_agents() {
    // --- claude -----------------------------------------------------------
    {
        let (_t, home) = home_dir();
        let p = Path::new(&home).join(".claude/settings.json");
        write_json(
            &p,
            &json!({"hooks": {"Stop": [{"matcher": "", "hooks": [{"type": "command", "command": "mine"}]}]}}),
        );
        let opts = InstallOptions {
            dry_run: false,
            home: Some(home),
        };
        installer::install("claude", &opts).unwrap();
        let mid = std::fs::read_to_string(&p).unwrap();
        let r = installer::install("claude", &opts).unwrap();
        assert!(!r.changed_any());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), mid);
    }
    // --- codex (CODEX_HOME redirected into the tempdir) -------------------
    {
        let (_t, codex_home) = home_dir();
        // SAFETY-FREE (edition 2021): env mutation is process-wide but only
        // this test reads CODEX_HOME within this test binary.
        std::env::set_var("CODEX_HOME", &codex_home);
        let hooks = Path::new(&codex_home).join("hooks.json");
        write_json(
            &hooks,
            &json!({"hooks": {"Stop": [{"matcher": "", "hooks": [{"type": "command", "command": "mine"}]}]}}),
        );
        let opts = InstallOptions {
            dry_run: false,
            home: None,
        };
        let r1 = installer::install("codex", &opts).unwrap();
        assert!(r1.changed_any());
        let mid = std::fs::read_to_string(&hooks).unwrap();
        let r2 = installer::install("codex", &opts).unwrap();
        assert!(!r2.changed_any(), "codex second install no-op");
        assert_eq!(std::fs::read_to_string(&hooks).unwrap(), mid);
        let doc: Value = serde_json::from_str(&mid).unwrap();
        for ev in CODEX_EVENTS {
            assert_eq!(hmcm_entry_count(&doc, ev), 1, "codex {ev}: one hmcm entry");
        }
        std::env::remove_var("CODEX_HOME");
    }
    // --- devin ------------------------------------------------------------
    {
        let (_t, home) = home_dir();
        let p = Path::new(&home).join(".config/devin/config.json");
        write_json(
            &p,
            &json!({"hooks": {"Stop": [{"matcher": "", "hooks": [{"type": "command", "command": "mine"}]}]}}),
        );
        let opts = InstallOptions {
            dry_run: false,
            home: Some(home),
        };
        let r1 = installer::install("devin", &opts).unwrap();
        assert!(r1.changed_any());
        let mid = std::fs::read_to_string(&p).unwrap();
        log_merge_diff("devin#1", &p, "{seed}", &mid);
        let r2 = installer::install("devin", &opts).unwrap();
        assert!(!r2.changed_any(), "devin second install no-op");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), mid);
        let doc: Value = serde_json::from_str(&mid).unwrap();
        for ev in DEVIN_EVENTS {
            assert_eq!(hmcm_entry_count(&doc, ev), 1, "devin {ev}: one hmcm entry");
        }
    }
}

// ---------------------------------------------------------------------------
// fixtures/agents/codex_hooks_trust_pending
// ---------------------------------------------------------------------------

#[test]
fn codex_hooks_trust_pending_surfaces_note_never_writes_toml() {
    let (_t, codex_home) = home_dir();
    std::env::set_var("CODEX_HOME", &codex_home);

    // Trust-pending state: config.toml exists (the trust-gated TOML
    // `[[hooks.*]]` surface) but carries NO approved hooks yet.
    let toml_path = Path::new(&codex_home).join("config.toml");
    std::fs::write(
        &toml_path,
        "# codex config — hooks not yet trust-approved\nmodel = \"gpt-5\"\n",
    )
    .unwrap();
    let toml_before = std::fs::read_to_string(&toml_path).unwrap();

    let r = installer::install(
        "codex",
        &InstallOptions {
            dry_run: false,
            home: None,
        },
    )
    .unwrap();

    // The trust note MUST be surfaced — never a silent write.
    assert!(
        r.notes.iter().any(|n| n.contains("trust-gated")),
        "codex install must surface the trust note, got: {:?}",
        r.notes
    );
    assert!(
        r.notes.iter().any(|n| n.contains("config.toml")),
        "alternate trust surface must be called out, got: {:?}",
        r.notes
    );

    // JSON surface written; TOML trust surface byte-identical.
    let hooks = Path::new(&codex_home).join("hooks.json");
    assert!(hooks.exists(), "hooks.json (JSON surface) must be written");
    assert_eq!(
        std::fs::read_to_string(&toml_path).unwrap(),
        toml_before,
        "config.toml trust surface must never be written by the JSON merger"
    );
    std::env::remove_var("CODEX_HOME");
}

// ---------------------------------------------------------------------------
// fixtures/agents/devin_sessions_db + stale_lock_pid_reused
// ---------------------------------------------------------------------------

/// Build a real sessions.db (SQLite) shaped like the Devin CLI registry:
/// `sessions(id, working_directory, last_activity_at, hidden)` in WAL mode.
fn build_sessions_db(dir: &Path) -> PathBuf {
    let db_path = dir.join("sessions.db");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE sessions (
           id TEXT PRIMARY KEY,
           working_directory TEXT,
           last_activity_at INTEGER,
           hidden INTEGER
         );",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO sessions (id, working_directory, last_activity_at, hidden) VALUES (?1,?2,?3,?4)",
        rusqlite::params![
            "sess-active", "/repo/active", 1_700_000_000_000i64, 0i64
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO sessions (id, working_directory, last_activity_at, hidden) VALUES (?1,?2,?3,?4)",
        rusqlite::params!["sess-crashed", "/repo/crashed", 1_700_000_000_000i64, 0i64],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO sessions (id, working_directory, last_activity_at, hidden) VALUES (?1,?2,?3,?4)",
        rusqlite::params!["sess-reused", "/repo/reused", 1_700_000_000_000i64, 0i64],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO sessions (id, working_directory, last_activity_at, hidden) VALUES (?1,?2,?3,?4)",
        rusqlite::params!["sess-dbonly", "/repo/dbonly", 1_700_000_000_000i64, 0i64],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO sessions (id, working_directory, last_activity_at, hidden) VALUES (?1,?2,?3,?4)",
        rusqlite::params!["sess-hidden", "/repo/hidden", 1_700_000_000_000i64, 1i64],
    )
    .unwrap();
    drop(conn);
    db_path
}

fn write_lock(dir: &Path, slug: &str, contents: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(format!("{slug}.lock")), contents).unwrap();
}

/// Spawn a real unrelated live process (`sleep`) — its PID stands in for a
/// REUSED pid: alive, but not the session's process.
fn spawn_sleep(secs: u64) -> Child {
    Command::new("sleep")
        .arg(secs.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep")
}

/// Spawn `sleep` under an agent-looking binary name (copy of /bin/sleep in
/// `dir`): comm/exe basename read as `name`, standing in for the real agent
/// process that legitimately holds a session lock — no agent install needed.
fn spawn_agentish(dir: &Path, name: &str, secs: u64) -> Child {
    let bin = dir.join(name);
    std::fs::copy("/bin/sleep", &bin).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Command::new(&bin)
        .arg(secs.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agentish")
}

/// A guaranteed-dead PID: spawn+reap a child, then confirm Dead.
fn dead_pid() -> u32 {
    let mut c = Command::new("true").spawn().unwrap();
    c.wait().unwrap();
    let pid = c.id();
    assert_eq!(
        KillPidProbe.liveness(pid),
        PidLiveness::Dead,
        "reaped pid must be dead"
    );
    pid
}

#[test]
fn devin_sessions_db_and_stale_lock_pid_reused() {
    let tmp = tempfile::tempdir().unwrap();
    let cli = tmp.path().join("cli");
    std::fs::create_dir_all(&cli).unwrap();
    let db = build_sessions_db(&cli);
    let locks = cli.join("session_locks");

    // Live processes whose PIDs populate the locks. `sess-active` and the
    // orphan lock are held by a process NAMED like the agent (devin) —
    // ProcPidProbe verifies identity, so only those read as alive.
    let mut live_children: Vec<Child> = Vec::new();
    let active_child = spawn_agentish(tmp.path(), "devin", 60);
    let reused_child = spawn_sleep(60);
    let orphan_child = spawn_agentish(tmp.path(), "devin-orphan", 60);
    let active_pid = active_child.id();
    let reused_pid = reused_child.id();
    let orphan_pid = orphan_child.id();
    live_children.push(active_child);
    live_children.push(reused_child);
    live_children.push(orphan_child);

    write_lock(&locks, "sess-active", &active_pid.to_string());
    write_lock(&locks, "sess-crashed", &dead_pid().to_string());
    // THE FIXTURE: lock whose PID now belongs to an unrelated process.
    write_lock(&locks, "sess-reused", &reused_pid.to_string());
    // Unparseable lock content → pid None → must degrade, never panic.
    write_lock(&locks, "sess-dbonly", "{\"pid\":\"not-a-number\"}");
    // Orphan lock (no db row) with a live agent-named pid → warning path.
    write_lock(&locks, "sess-orphan", &orphan_pid.to_string());

    let poller = DevinPoller::new(
        Arc::new(SqliteSessionsDb::new(&db)),
        Arc::new(FsLockSource::new(&locks)),
        Arc::new(ProcPidProbe),
    );
    let report = poller.poll();

    eprintln!("[devin_sessions_db] poll report:");
    for s in &report.sessions {
        eprintln!(
            "    session={} state={} pid={:?} cwd={:?} registry={:?}",
            s.session_id,
            s.state,
            s.pid,
            s.cwd.as_ref().map(|p| p.display().to_string()),
            s.registry
        );
    }
    for w in &report.warnings {
        eprintln!("    warning: {w}");
    }

    let get = |id: &str| report.sessions.iter().find(|s| s.session_id == id);

    // sessions.db rows decode through the real SQLite path.
    let active = get("sess-active").expect("sess-active emitted");
    assert_eq!(active.state, "active");
    assert_eq!(active.pid, Some(active_pid));
    assert_eq!(active.cwd.as_deref(), Some(Path::new("/repo/active")));

    // Dead lock PID → crashed (§26.4), NOT active — lock presence alone
    // is never trusted.
    let crashed = get("sess-crashed").expect("sess-crashed emitted");
    assert_eq!(crashed.state, "crashed");

    // db_only: unparseable lock → pid None → db_only, no panic.
    let dbonly = get("sess-dbonly").expect("sess-dbonly emitted");
    assert_eq!(dbonly.state, "db_only");
    assert_eq!(dbonly.pid, None);

    // hidden=1 row skipped entirely.
    assert!(
        get("sess-hidden").is_none(),
        "hidden session must be skipped"
    );

    // Orphan live lock (no db row) → observability warning, no session.
    assert!(get("sess-orphan").is_none());
    assert!(
        report.warnings.iter().any(|w| w.contains("unmatched")),
        "orphan live lock must surface a warning, got: {:?}",
        report.warnings
    );

    // --- stale_lock_pid_reused -------------------------------------------
    // FIXED (bead help_me_clean_my_mac-alm): `ProcPidProbe::liveness_for`
    // runs kill(pid,0) then verifies process IDENTITY — comm/exe basename
    // must match the expected agent binary ("devin"). The reused pid is
    // held by an unrelated `sleep`, so it is Dead for session purposes →
    // the session reports "crashed", not "active".
    let reused = get("sess-reused").expect("sess-reused emitted");
    eprintln!(
        "[stale_lock_pid_reused] reused pid {} (unrelated `sleep`) reported state={}",
        reused_pid, reused.state
    );
    assert_eq!(reused.pid, Some(reused_pid));
    assert_eq!(
        reused.state, "crashed",
        "reused pid held by an unrelated process must report crashed, \
         not active — kill(pid,0) alone cannot detect PID reuse"
    );

    for mut c in live_children.drain(..) {
        let _ = c.kill();
        let _ = c.wait();
    }
}

// ---------------------------------------------------------------------------
// fixtures/agents/hook_stdin_malformed + exit-0-always contract (T18)
// ---------------------------------------------------------------------------

const BIN: &str = env!("CARGO_BIN_EXE_hmcm");

struct HookOut {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
    elapsed: Duration,
}

/// Run the REAL `hmcm hook` binary against a fresh tempdir data-root (no
/// hmcm.sock → IPC-unreachable is part of every case here). stdin is
/// written on a thread then closed → EOF for the shim.
fn run_hook(agent: &str, event: Option<&str>, stdin: &[u8]) -> HookOut {
    let root = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(BIN);
    cmd.arg("--data-root").arg(root.path());
    cmd.arg("hook").arg(agent);
    if let Some(e) = event {
        cmd.arg(e);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let data = stdin.to_vec();
    let mut stdin_h = child.stdin.take().unwrap();
    std::thread::spawn(move || {
        use std::io::Write;
        let _ = stdin_h.write_all(&data);
        // stdin closed on drop → EOF for the shim.
    });
    let t = Instant::now();
    let out = child.wait_with_output().unwrap();
    HookOut {
        status: out.status,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        elapsed: t.elapsed(),
    }
}

#[test]
fn hook_stdin_malformed_garbage_truncated_always_exit_zero() {
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("garbage", b"this is not json at all{{{".to_vec()),
        ("truncated", b"{\"hook_event_name\":\"Session".to_vec()),
        ("truncated2", b"{\"cwd\":\"/tmp\",\"sess".to_vec()),
        ("invalid utf8", vec![0xff, 0xfe, 0x00, 0x7b, 0x22]),
        ("non-object", b"42".to_vec()),
        ("non-object str", b"\"just a string\"".to_vec()),
        ("array", b"[1,2,3]".to_vec()),
        ("null", b"null".to_vec()),
        ("binary-ish", (0u8..=255).collect()),
    ];
    // Oversized: > MAX_STDIN_BYTES (64 KiB) — must truncate+no-op, exit 0.
    let mut big = b"{\"hook_event_name\":\"SessionStart\",\"pad\":\"".to_vec();
    big.extend(std::iter::repeat(b'a').take(100 * 1024));
    big.extend(b"\"}".iter());
    cases.push(("oversized 100KiB", big));

    for agent in ["claude", "codex", "devin"] {
        for (name, payload) in &cases {
            let o = run_hook(agent, Some("SessionStart"), payload);
            assert!(
                o.status.success(),
                "agent={agent} stdin={name}: expected exit 0, got {:?}\nstderr: {}",
                o.status.code(),
                o.stderr
            );
            assert!(
                o.elapsed < Duration::from_secs(10),
                "agent={agent} stdin={name}: shim took {:?} — T18 hang?",
                o.elapsed
            );
        }
    }
}

#[test]
fn hook_valid_payloads_per_agent_exit_zero_with_dead_socket() {
    // IPC-unreachable contract: --data-root has NO hmcm.sock; every valid
    // payload per agent must still exit 0 (daemon-down collapses to no-op).
    for agent in ["claude", "codex", "devin"] {
        let payload = json!({
            "hook_event_name": "SessionStart",
            "session_id": "fix-sess-1",
            "cwd": "/tmp",
            "agent": agent,
        });
        let o = run_hook(
            agent,
            None,
            serde_json::to_string(&payload).unwrap().as_bytes(),
        );
        assert!(
            o.status.success(),
            "{agent} SessionStart: {:?}",
            o.status.code()
        );
        assert!(
            o.elapsed < Duration::from_secs(10),
            "{agent}: IPC-unreachable took {:?} (IPC_TIMEOUT=1.5s bound)",
            o.elapsed
        );
    }
    // Every canonical event name through the dead socket.
    for ev in [
        "SessionStart",
        "SessionEnd",
        "PostToolUse",
        "UserPromptSubmit",
        "Stop",
        "WorktreeCreate",
        "WorktreeRemove",
        "PreCompact",
        "PostCompact",
    ] {
        let payload = json!({"hook_event_name": ev, "session_id": "s", "cwd": "/tmp"});
        let o = run_hook(
            "claude",
            None,
            serde_json::to_string(&payload).unwrap().as_bytes(),
        );
        assert!(o.status.success(), "event {ev}: {:?}", o.status.code());
    }
    // Unknown event → no-op exit 0.
    let o = run_hook("claude", Some("TotallyBogus"), b"{\"cwd\":\"/tmp\"}");
    assert!(o.status.success());
}

#[test]
fn hook_stdin_never_closes_still_exits_zero() {
    // T18 worst case: agent spawns the hook and NEVER closes stdin.
    // read_stdin_bounded must time out (500ms) and the shim must exit 0.
    let root = tempfile::tempdir().unwrap();
    let mut child = Command::new(BIN)
        .arg("--data-root")
        .arg(root.path())
        .arg("hook")
        .arg("claude")
        .arg("SessionStart")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Deliberately keep child.stdin open (held in `child`).
    let t = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "shim hung >10s with stdin never closed (T18)"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    eprintln!(
        "[hook_stdin_open] exit after {:?}: {:?}",
        t.elapsed(),
        status.code()
    );
    assert!(status.success(), "exit-0-always: {:?}", status.code());
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "must exit near STDIN_TIMEOUT"
    );
}

#[test]
fn hook_precompact_stdout_policy_reminder_claude_only() {
    // §26.3: PreCompact/PostCompact inject an informational reminder to
    // stdout for claude/devin — the ONLY stdout the shim may write.
    let payload = br#"{"hook_event_name":"PreCompact","session_id":"s","cwd":"/tmp"}"#;
    let claude = run_hook("claude", None, payload);
    assert!(claude.status.success());
    assert!(
        claude.stdout.contains("hmcm: PreCompact"),
        "claude PreCompact must emit policy reminder, stdout={:?}",
        claude.stdout
    );
    let codex = run_hook("codex", None, payload);
    assert!(codex.status.success());
    assert!(
        codex.stdout.trim().is_empty(),
        "codex is not in the compact-reminder set, stdout={:?}",
        codex.stdout
    );
    let devin = run_hook("devin", None, payload);
    assert!(devin.status.success());
    assert!(devin.stdout.contains("hmcm: PreCompact"));
}
