//! Agent hook shim (bead help_me_clean_my_mac-7uf; spec §14.2 / §26.2 /
//! §26.3; threat T18 "Hook shim DoS on agent").
//!
//! Contract — NON-NEGOTIABLE:
//! - reads the agent's hook payload on stdin, BOUNDED (≤ [`MAX_STDIN_BYTES`]
//!   bytes, ≤ [`STDIN_TIMEOUT`] wait) — a hook that can hang the parent
//!   agent's tool call is a severe regression (T18);
//! - maps the event per the §26.3 table onto IPC lease commands;
//! - every IPC call is wrapped in [`IPC_TIMEOUT`]; daemon-down / refused /
//!   malformed input / unknown event ALL collapse to exit 0;
//! - the ONLY stdout output is the PreCompact/PostCompact policy reminder —
//!   informational context for the agent, never an error channel.
//!
//! Field resolution:
//! - cwd:     `payload.cwd` ?? `$DEVIN_PROJECT_DIR` ?? `payload.DEVIN_PROJECT_DIR`
//!            ?? `$PWD` of the hook process (spec §26.2 fallback chain);
//! - event:   `payload.hook_event_name|event|event_name|name` ?? CLI arg —
//!            the payload is authoritative when present;
//! - agent:   CLI `--agent`/positional ?? `payload.agent|agent_name` ??
//!            `"unknown"`;
//! - session: `payload.session_id|sessionId|conversation_id` ?? `"unknown"`.
//!
//! Debounce: the shim is a one-shot process — it CANNOT debounce. The
//! ≥60s/session heartbeat debounce and the scan_hint debounce are
//! daemon-side (`LeaseManager::heartbeat_entry`, `LeaseConfig`), exactly
//! as §26.2 specifies ("leases are evidence, not truth").
//!
//! IPC surface note: `lease_scan` and `lease_release_candidate` are the
//! §26.3 command names; they were added to `ipc::COMMANDS` +
//! `schemas/ipc-message.json` by this bead. Until the lease backend bead
//! wires handlers the daemon honestly replies `E_CAP` — the shim treats
//! every reply identically (fire-and-forget, exit 0).

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::ipc::IpcClient;

/// Process exit code — ALWAYS 0 (hook contract, threat T18).
pub const EXIT_OK: i32 = 0;
/// Hard cap on stdin payload (hook JSON is a few hundred bytes; 64 KiB is
/// generous headroom that still bounds a hostile/buggy parent).
pub const MAX_STDIN_BYTES: u64 = 65_536;
/// Max time to wait for the agent to finish writing the hook payload.
/// Agents close stdin immediately after the JSON; 500ms is generous.
pub const STDIN_TIMEOUT: Duration = Duration::from_millis(500);
/// Per-IPC-call hard timeout. Unix-socket connect+reply is normally <5ms;
/// 1.5s is the backstop for a wedged daemon — the hook must never hang.
pub const IPC_TIMEOUT: Duration = Duration::from_millis(1500);
/// §26.2 default lease TTL (matches `LeaseConfig::default_ttl`).
pub const LEASE_TTL_SECS: u64 = 900;

// ---------------------------------------------------------------------------
// Event normalization (§26.3 canonical names)
// ---------------------------------------------------------------------------

/// Canonical hook events the shim understands. Anything else → no-op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookEvent {
    SessionStart,
    SessionEnd,
    PostToolUse,
    UserPromptSubmit,
    Stop,
    WorktreeCreate,
    WorktreeRemove,
    PreCompact,
    PostCompact,
}

impl HookEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            HookEvent::SessionStart => "SessionStart",
            HookEvent::SessionEnd => "SessionEnd",
            HookEvent::PostToolUse => "PostToolUse",
            HookEvent::UserPromptSubmit => "UserPromptSubmit",
            HookEvent::Stop => "Stop",
            HookEvent::WorktreeCreate => "WorktreeCreate",
            HookEvent::WorktreeRemove => "WorktreeRemove",
            HookEvent::PreCompact => "PreCompact",
            HookEvent::PostCompact => "PostCompact",
        }
    }
}

/// Normalize an agent-supplied event name to the canonical §26.3 form.
/// Accepts PascalCase, snake_case, kebab-case, and lowercase variants
/// (Devin uses "strict event names"; Claude/Codex use PascalCase; we do
/// not want installer drift to silently disable the shim).
/// Returns `None` for unknown events → caller no-ops (exit 0).
pub fn normalize_event(raw: &str) -> Option<HookEvent> {
    let key: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    match key.as_str() {
        "sessionstart" => Some(HookEvent::SessionStart),
        "sessionend" => Some(HookEvent::SessionEnd),
        "posttooluse" => Some(HookEvent::PostToolUse),
        "userpromptsubmit" => Some(HookEvent::UserPromptSubmit),
        "stop" => Some(HookEvent::Stop),
        "worktreecreate" => Some(HookEvent::WorktreeCreate),
        "worktreeremove" => Some(HookEvent::WorktreeRemove),
        "precompact" => Some(HookEvent::PreCompact),
        "postcompact" => Some(HookEvent::PostCompact),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Payload field extraction (all tolerant — missing/mistyped → fallback)
// ---------------------------------------------------------------------------

/// First non-empty string among `keys` in `payload`.
fn payload_str<'a>(payload: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        payload
            .get(*k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    })
}

/// Event name from the payload (authoritative), normalized.
pub fn payload_event(payload: &Value) -> Option<HookEvent> {
    ["hook_event_name", "event", "event_name", "name", "hook"]
        .iter()
        .find_map(|k| payload.get(*k).and_then(Value::as_str))
        .and_then(normalize_event)
}

/// Agent name from the payload (last-resort; CLI arg normally supplies it).
/// NOTE: `source`/`reason` are NOT agent names — §14.1 documents them as
/// hook provenance (startup/resume/…), deliberately excluded here.
pub fn payload_agent(payload: &Value) -> Option<String> {
    payload_str(payload, &["agent", "agent_name", "adapter"]).map(|s| s.to_lowercase())
}

/// Session id from the payload.
pub fn payload_session_id(payload: &Value) -> String {
    payload_str(
        payload,
        &[
            "session_id",
            "sessionId",
            "session",
            "conversation_id",
            "conversationId",
        ],
    )
    .unwrap_or("unknown")
    .to_string()
}

/// cwd resolution (§26.2): `payload.cwd` ?? `$DEVIN_PROJECT_DIR` ??
/// `payload.DEVIN_PROJECT_DIR` ?? `$PWD` of the hook process.
/// `devin_project_dir` is passed in (env read by caller) so this stays
/// pure/testable; `pwd` is the process cwd fallback.
pub fn resolve_cwd(payload: &Value, devin_project_dir: Option<&str>, pwd: &Path) -> PathBuf {
    if let Some(c) = payload_str(payload, &["cwd"]).filter(|s| !s.is_empty()) {
        return PathBuf::from(c);
    }
    if let Some(d) = devin_project_dir.filter(|s| !s.is_empty()) {
        return PathBuf::from(d);
    }
    if let Some(d) = payload_str(payload, &["DEVIN_PROJECT_DIR"]).filter(|s| !s.is_empty()) {
        return PathBuf::from(d);
    }
    pwd.to_path_buf()
}

/// Worktree path hint for WorktreeCreate/Remove payloads — agents put it
/// under different keys; cwd is the final fallback (handled by caller).
pub fn payload_worktree_path(payload: &Value) -> Option<PathBuf> {
    payload_str(
        payload,
        &["worktree_path", "worktree", "worktree_dir", "path"],
    )
    .map(PathBuf::from)
}

// ---------------------------------------------------------------------------
// Event → IPC plan (§26.3 table)
// ---------------------------------------------------------------------------

/// One outbound IPC request the shim wants to fire.
#[derive(Clone, Debug)]
pub struct IpcCall {
    pub cmd: &'static str,
    pub args: Value,
}

/// What the shim will do for one hook event.
#[derive(Clone, Debug, Default)]
pub struct HookPlan {
    pub calls: Vec<IpcCall>,
    /// Informational stdout injection (PreCompact/PostCompact only).
    pub stdout_message: Option<String>,
}

/// Base lease args shared by all lease commands (§26.2 record fields that
/// the IPC layer needs to reconstruct `{path,owner,session_id,kind}`).
fn lease_args(agent: &str, event: HookEvent, session_id: &str, cwd: &Path) -> Value {
    json!({
        "path": cwd,
        "owner": agent,
        "session_id": session_id,
        "agent": agent,
        "event": event.as_str(),
        "kind": "AgentSession",
    })
}

/// Map `(agent, event, session, cwd, worktree)` onto the §26.3 action table.
///
/// | agent event                                  | hmcm action                                    |
/// |----------------------------------------------|------------------------------------------------|
/// | SessionStart (all)                           | lease_scan under cwd (debounced) + acquire     |
/// | PostToolUse/UserPromptSubmit/Stop            | lease_heartbeat (session scope; daemon ≥60s    |
/// |                                              | debounce per §26.2)                            |
/// | SessionEnd                                   | lease_release_candidate — daemon verifies      |
/// |                                              | before releasing (stale payload ≠ release)     |
/// | WorktreeCreate/Remove                        | lease_scan scope=worktree_inventory            |
/// | PreCompact/PostCompact (claude/devin)        | policy reminder → stdout (informational)       |
/// | anything else                                | no-op                                          |
pub fn plan(
    agent: &str,
    event: HookEvent,
    session_id: &str,
    cwd: &Path,
    worktree: Option<&Path>,
) -> HookPlan {
    let agent = agent.to_lowercase();
    let mut p = HookPlan::default();
    match event {
        HookEvent::SessionStart => {
            // §26.3: "lease_scan under cwd → acquire; debounced scan_hint".
            // lease_scan lets the daemon refresh lease/worktree inventory
            // under cwd (it owns the ≥60s debounce); acquire establishes
            // the session lease immediately. Both idempotent daemon-side.
            p.calls.push(IpcCall {
                cmd: "lease_scan",
                args: json!({
                    "path": cwd,
                    "owner": agent,
                    "session_id": session_id,
                    "agent": agent,
                    "event": event.as_str(),
                    "scope": "cwd",
                    "debounce": true,
                }),
            });
            let mut args = lease_args(&agent, event, session_id, cwd);
            args["ttl_secs"] = json!(LEASE_TTL_SECS);
            args["scan_hint"] = json!(true);
            p.calls.push(IpcCall {
                cmd: "lease_acquire",
                args,
            });
        }
        HookEvent::PostToolUse | HookEvent::UserPromptSubmit | HookEvent::Stop => {
            // Session-scoped heartbeat: covers ALL of the session's leases
            // (incl. worktrees) — path is deliberately omitted so the
            // daemon heartbeats the whole session, not just cwd. The
            // daemon's per-session ≥60s debounce absorbs hook spam.
            p.calls.push(IpcCall {
                cmd: "lease_heartbeat",
                args: json!({
                    "owner": agent,
                    "session_id": session_id,
                    "agent": agent,
                    "event": event.as_str(),
                    "scope": "session_worktrees",
                }),
            });
        }
        HookEvent::SessionEnd => {
            // Candidate only — the DAEMON cross-checks live registries
            // (sessions.db / ~/.claude/sessions / proc cwd) before
            // releasing; a stale SessionEnd from a crashed hook must not
            // drop a lease still legitimately in use (§26.3).
            p.calls.push(IpcCall {
                cmd: "lease_release_candidate",
                args: lease_args(&agent, event, session_id, cwd),
            });
        }
        HookEvent::WorktreeCreate | HookEvent::WorktreeRemove => {
            // Worktree inventory refresh hint (ties to E7). Reuses
            // lease_scan with a distinct scope; path = the worktree dir
            // when the payload carries it, else the session cwd.
            let root = worktree.unwrap_or(cwd);
            p.calls.push(IpcCall {
                cmd: "lease_scan",
                args: json!({
                    "path": root,
                    "owner": agent,
                    "session_id": session_id,
                    "agent": agent,
                    "event": event.as_str(),
                    "scope": "worktree_inventory",
                }),
            });
        }
        HookEvent::PreCompact | HookEvent::PostCompact => {
            // §26.3: inject a policy reminder to stdout — claude/devin
            // only, informational, never blocking, no IPC.
            if matches!(agent.as_str(), "claude" | "devin") {
                p.stdout_message = Some(format!(
                    "hmcm: {} — HMCM storage-guardian policy remains active \
                     across compaction: protected paths, active agent leases \
                     and quarantine rules are unaffected. No action needed.",
                    event.as_str()
                ));
            }
        }
    }
    p
}

// ---------------------------------------------------------------------------
// stdin (bounded) + dispatch
// ---------------------------------------------------------------------------

/// Parse hook stdin bytes → JSON object. `None` = empty or unparseable →
/// caller no-ops. Valid non-object JSON coerces to `{}` (fields fall back).
fn parse_payload(bytes: &[u8]) -> Option<Value> {
    if bytes.is_empty() {
        return None;
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(v) if v.is_object() => Some(v),
        Ok(_) => Some(json!({})),
        Err(_) => None,
    }
}

/// Bounded stdin read: ≤ MAX_STDIN_BYTES, ≤ STDIN_TIMEOUT. Any failure
/// (timeout, EOF error, oversize truncation breaking JSON) degrades to an
/// empty buffer → no-op. NEVER blocks the agent beyond the bound (T18).
///
/// tokio's `io-std` feature is not enabled in this workspace, so the
/// blocking read runs on a dedicated thread raced against a timeout. If
/// the agent never closes stdin the reader thread lingers — harmless: the
/// hook process exits immediately after, killing it.
async fn read_stdin_bounded() -> Vec<u8> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = std::io::stdin()
            .take(MAX_STDIN_BYTES + 1)
            .read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    match tokio::time::timeout(STDIN_TIMEOUT, rx).await {
        Ok(Ok(mut b)) => {
            b.truncate(MAX_STDIN_BYTES as usize);
            b
        }
        _ => Vec::new(),
    }
}

/// Fire one IPC call with a hard timeout; result deliberately discarded —
/// the hook contract is fire-and-forget.
async fn fire_and_forget(sock: PathBuf, call: IpcCall) {
    let client = IpcClient::new(sock);
    let _ = tokio::time::timeout(IPC_TIMEOUT, client.call(call.cmd, call.args)).await;
}

/// Core entry: agent-supplied stdin bytes → plan → IPC → exit code.
/// Separated from [`run`] so tests can inject payloads without a pipe.
/// ALWAYS returns [`EXIT_OK`].
pub async fn run_with_bytes(
    agent_arg: Option<&str>,
    event_arg: Option<&str>,
    sock: &Path,
    bytes: &[u8],
) -> i32 {
    let _ = dispatch(agent_arg, event_arg, sock, bytes).await;
    EXIT_OK
}

/// CLI entry (`hmcm hook`). Reads bounded stdin, then delegates.
/// ALWAYS returns 0 — even on panic-free internal failure paths; there is
/// no `Err` path out of this function by design.
pub async fn run(agent_arg: Option<&str>, event_arg: Option<&str>, sock: &Path) -> i32 {
    let bytes = read_stdin_bounded().await;
    run_with_bytes(agent_arg, event_arg, sock, &bytes).await
}

async fn dispatch(
    agent_arg: Option<&str>,
    event_arg: Option<&str>,
    sock: &Path,
    bytes: &[u8],
) -> Result<(), ()> {
    let payload = match parse_payload(bytes) {
        Some(p) => p,
        None => return Ok(()), // malformed/empty stdin → no-op (exit 0)
    };

    // Event: payload authoritative, CLI arg fallback. Unknown → no-op.
    let event = match payload_event(&payload).or_else(|| event_arg.and_then(normalize_event)) {
        Some(e) => e,
        None => return Ok(()),
    };

    let agent = agent_arg
        .map(|s| s.to_lowercase())
        .or_else(|| payload_agent(&payload))
        .unwrap_or_else(|| "unknown".to_string());
    let session_id = payload_session_id(&payload);

    let devin_dir = std::env::var("DEVIN_PROJECT_DIR").ok();
    let pwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let cwd = resolve_cwd(&payload, devin_dir.as_deref(), &pwd);
    let worktree = payload_worktree_path(&payload);

    let plan = plan(&agent, event, &session_id, &cwd, worktree.as_deref());

    // Informational stdout injection — the ONLY stdout the shim ever
    // writes (agent hook protocols surface stdout as context).
    if let Some(msg) = &plan.stdout_message {
        println!("{msg}");
    }

    // Fire all planned calls CONCURRENTLY so total wall time ≈ one
    // IPC_TIMEOUT regardless of call count (T18: never block the agent).
    let mut handles = Vec::with_capacity(plan.calls.len());
    for call in plan.calls {
        handles.push(tokio::spawn(fire_and_forget(sock.to_path_buf(), call)));
    }
    for h in handles {
        let _ = h.await; // JoinHandle err = task panic — still exit 0.
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{self, CommandHandler, EventBus, Request};
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    // -- normalize_event ----------------------------------------------------

    #[test]
    fn normalize_event_variants() {
        assert_eq!(
            normalize_event("SessionStart"),
            Some(HookEvent::SessionStart)
        );
        assert_eq!(
            normalize_event("session_start"),
            Some(HookEvent::SessionStart)
        );
        assert_eq!(
            normalize_event("sessionstart"),
            Some(HookEvent::SessionStart)
        );
        assert_eq!(normalize_event("Session End"), Some(HookEvent::SessionEnd));
        assert_eq!(
            normalize_event("post_tool_use"),
            Some(HookEvent::PostToolUse)
        );
        assert_eq!(normalize_event("PostToolUse"), Some(HookEvent::PostToolUse));
        assert_eq!(
            normalize_event("UserPromptSubmit"),
            Some(HookEvent::UserPromptSubmit)
        );
        assert_eq!(
            normalize_event("user_prompt_submit"),
            Some(HookEvent::UserPromptSubmit)
        );
        assert_eq!(normalize_event("Stop"), Some(HookEvent::Stop));
        assert_eq!(normalize_event("stop"), Some(HookEvent::Stop));
        assert_eq!(
            normalize_event("WorktreeCreate"),
            Some(HookEvent::WorktreeCreate)
        );
        assert_eq!(
            normalize_event("worktree_remove"),
            Some(HookEvent::WorktreeRemove)
        );
        assert_eq!(normalize_event("PreCompact"), Some(HookEvent::PreCompact));
        assert_eq!(
            normalize_event("post-compact"),
            Some(HookEvent::PostCompact)
        );
        assert_eq!(normalize_event("bogus"), None);
        assert_eq!(normalize_event(""), None);
        assert_eq!(normalize_event("PostToolUseFailure"), None);
    }

    // -- cwd resolution chain ----------------------------------------------

    #[test]
    fn cwd_prefers_payload_then_env_then_pwd() {
        let pwd = Path::new("/pwd/fallback");
        // payload.cwd wins over everything
        let p = json!({"cwd": "/payload/cwd", "DEVIN_PROJECT_DIR": "/payload/devin"});
        assert_eq!(
            resolve_cwd(&p, Some("/env/devin"), pwd),
            PathBuf::from("/payload/cwd")
        );
        // env DEVIN_PROJECT_DIR next
        let p = json!({});
        assert_eq!(
            resolve_cwd(&p, Some("/env/devin"), pwd),
            PathBuf::from("/env/devin")
        );
        // payload DEVIN_PROJECT_DIR field
        let p = json!({"DEVIN_PROJECT_DIR": "/payload/devin"});
        assert_eq!(resolve_cwd(&p, None, pwd), PathBuf::from("/payload/devin"));
        // $PWD of hook process last
        let p = json!({});
        assert_eq!(resolve_cwd(&p, None, pwd), pwd);
        // empty strings do not short-circuit the chain
        let p = json!({"cwd": ""});
        assert_eq!(
            resolve_cwd(&p, Some("/env/devin"), pwd),
            PathBuf::from("/env/devin")
        );
    }

    #[test]
    fn payload_event_prefers_hook_event_name() {
        let p = json!({"hook_event_name": "SessionStart", "event": "Stop"});
        assert_eq!(payload_event(&p), Some(HookEvent::SessionStart));
        let p = json!({"event": "session_end"});
        assert_eq!(payload_event(&p), Some(HookEvent::SessionEnd));
        let p = json!({"name": "pre_compact"});
        assert_eq!(payload_event(&p), Some(HookEvent::PreCompact));
        let p = json!({"unrelated": 1});
        assert_eq!(payload_event(&p), None);
        // source/reason are NOT events (claude uses them for provenance)
        let p = json!({"source": "startup", "reason": "clear"});
        assert_eq!(payload_event(&p), None);
        // ... and NOT agent names either
        assert_eq!(payload_agent(&p), None);
    }

    // -- event → IPC plan table (§26.3) -------------------------------------

    #[test]
    fn plan_session_start_scans_then_acquires() {
        let cwd = Path::new("/repo");
        let p = plan("claude", HookEvent::SessionStart, "sess-1", cwd, None);
        assert_eq!(p.calls.len(), 2);
        assert_eq!(p.calls[0].cmd, "lease_scan");
        assert_eq!(p.calls[0].args["scope"], "cwd");
        assert_eq!(p.calls[0].args["debounce"], true);
        assert_eq!(p.calls[1].cmd, "lease_acquire");
        assert_eq!(p.calls[1].args["path"], json!("/repo"));
        assert_eq!(p.calls[1].args["owner"], "claude");
        assert_eq!(p.calls[1].args["session_id"], "sess-1");
        assert_eq!(p.calls[1].args["ttl_secs"], LEASE_TTL_SECS);
        assert_eq!(p.calls[1].args["scan_hint"], true);
        assert!(p.stdout_message.is_none());
    }

    #[test]
    fn plan_heartbeat_events_are_session_scoped() {
        for ev in [
            HookEvent::PostToolUse,
            HookEvent::UserPromptSubmit,
            HookEvent::Stop,
        ] {
            let p = plan("codex", ev, "s9", Path::new("/x"), None);
            assert_eq!(p.calls.len(), 1, "{ev:?}");
            assert_eq!(p.calls[0].cmd, "lease_heartbeat");
            // session scope: NO path filter — heartbeat covers all session
            // leases incl. worktrees (§26.3 "session worktrees")
            assert!(p.calls[0].args.get("path").is_none());
            assert_eq!(p.calls[0].args["scope"], "session_worktrees");
            assert_eq!(p.calls[0].args["session_id"], "s9");
        }
    }

    #[test]
    fn plan_session_end_is_release_candidate() {
        let p = plan("devin", HookEvent::SessionEnd, "s1", Path::new("/r"), None);
        assert_eq!(p.calls.len(), 1);
        assert_eq!(p.calls[0].cmd, "lease_release_candidate");
        assert_eq!(p.calls[0].args["path"], json!("/r"));
        assert_eq!(p.calls[0].args["owner"], "devin");
    }

    #[test]
    fn plan_worktree_events_refresh_inventory() {
        let wt = Path::new("/repo/.claude/worktrees/feat");
        for ev in [HookEvent::WorktreeCreate, HookEvent::WorktreeRemove] {
            let p = plan("claude", ev, "s", Path::new("/repo"), Some(wt));
            assert_eq!(p.calls.len(), 1, "{ev:?}");
            assert_eq!(p.calls[0].cmd, "lease_scan");
            assert_eq!(p.calls[0].args["scope"], "worktree_inventory");
            assert_eq!(p.calls[0].args["path"], json!(wt));
        }
        // no worktree hint → falls back to cwd
        let p = plan(
            "claude",
            HookEvent::WorktreeCreate,
            "s",
            Path::new("/repo"),
            None,
        );
        assert_eq!(p.calls[0].args["path"], json!("/repo"));
    }

    #[test]
    fn plan_compact_events_stdout_only_for_claude_devin() {
        for agent in ["claude", "devin"] {
            for ev in [HookEvent::PreCompact, HookEvent::PostCompact] {
                let p = plan(agent, ev, "s", Path::new("/"), None);
                assert!(p.calls.is_empty(), "{agent} {ev:?} must not IPC");
                let msg = p.stdout_message.expect("reminder expected");
                assert!(msg.contains(ev.as_str()));
                assert!(msg.contains("hmcm"));
            }
        }
        // codex / unknown agents → silent no-op
        for agent in ["codex", "unknown"] {
            let p = plan(agent, HookEvent::PreCompact, "s", Path::new("/"), None);
            assert!(p.calls.is_empty() && p.stdout_message.is_none());
        }
    }

    // -- stdin parsing -------------------------------------------------------

    #[test]
    fn parse_payload_tolerance() {
        assert!(parse_payload(b"").is_none());
        assert!(parse_payload(b"not json{").is_none());
        assert!(parse_payload(b"\x00\x01garbage").is_none());
        // valid non-object coerces to {} (fields fall back, no panic)
        assert_eq!(parse_payload(b"[1,2]").unwrap(), json!({}));
        assert_eq!(parse_payload(b"42").unwrap(), json!({}));
        let p = parse_payload(br#"{"hook_event_name":"Stop"}"#).unwrap();
        assert_eq!(payload_event(&p), Some(HookEvent::Stop));
    }

    // -- IPC integration: real socket, recording handler --------------------

    /// Recording CommandHandler — captures (cmd,args) per request.
    struct Recorder {
        calls: Arc<Mutex<Vec<(String, Value)>>>,
    }
    impl CommandHandler for Recorder {
        fn handle(&self, req: &Request) -> Result<Value, crate::ipc::IpcError> {
            self.calls
                .lock()
                .unwrap()
                .push((req.cmd.clone(), req.args.clone()));
            Ok(json!({"recorded": true}))
        }
    }

    /// Spin up a real ipc::serve_forever on a tempdir socket; returns
    /// (tempdir guard — MUST be held for the socket to stay alive, socket
    /// path, recorded calls, server task). Caller aborts the task.
    async fn fake_daemon() -> (
        tempfile::TempDir,
        PathBuf,
        Arc<Mutex<Vec<(String, Value)>>>,
        tokio::task::JoinHandle<std::io::Result<()>>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hmcm.sock");
        let listener = ipc::bind_socket(&sock).unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let rec = Recorder {
            calls: calls.clone(),
        };
        let events = EventBus::new();
        let handle = tokio::spawn(ipc::serve_forever(listener, Arc::new(rec), events));
        tokio::time::sleep(Duration::from_millis(30)).await;
        (dir, sock, calls, handle)
    }

    #[tokio::test]
    async fn session_start_emits_scan_and_acquire_over_ipc() {
        let (_dir, sock, calls, srv) = fake_daemon().await;
        let payload =
            br#"{"hook_event_name":"SessionStart","session_id":"s-1","cwd":"/work/repo"}"#;
        let code = run_with_bytes(Some("claude"), None, &sock, payload).await;
        assert_eq!(code, EXIT_OK);
        srv.abort();

        let got = calls.lock().unwrap();
        let cmds: Vec<&str> = got.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(cmds, vec!["lease_scan", "lease_acquire"]);
        assert_eq!(got[1].1["path"], json!("/work/repo"));
        assert_eq!(got[1].1["owner"], "claude");
        assert_eq!(got[1].1["session_id"], "s-1");
    }

    #[tokio::test]
    async fn session_end_emits_release_candidate() {
        let (_dir, sock, calls, srv) = fake_daemon().await;
        let payload = br#"{"event":"SessionEnd","session_id":"s-2","cwd":"/w"}"#;
        let code = run_with_bytes(Some("devin"), None, &sock, payload).await;
        assert_eq!(code, EXIT_OK);
        srv.abort();
        let got = calls.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "lease_release_candidate");
        assert_eq!(got[0].1["owner"], "devin");
    }

    #[tokio::test]
    async fn heartbeat_and_unknown_events() {
        let (_dir, sock, calls, srv) = fake_daemon().await;
        // PostToolUse → heartbeat
        let p1 = br#"{"hook_event_name":"PostToolUse","session_id":"s","cwd":"/w"}"#;
        assert_eq!(
            run_with_bytes(Some("claude"), None, &sock, p1).await,
            EXIT_OK
        );
        // unknown event → no IPC at all
        let p2 = br#"{"hook_event_name":"SomethingNew","session_id":"s","cwd":"/w"}"#;
        assert_eq!(
            run_with_bytes(Some("claude"), None, &sock, p2).await,
            EXIT_OK
        );
        // malformed stdin → no IPC, exit 0
        assert_eq!(
            run_with_bytes(Some("claude"), None, &sock, b"{bad").await,
            EXIT_OK
        );
        assert_eq!(
            run_with_bytes(Some("claude"), None, &sock, b"").await,
            EXIT_OK
        );
        srv.abort();
        let got = calls.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "lease_heartbeat");
        assert_eq!(got[0].1["scope"], "session_worktrees");
    }

    #[tokio::test]
    async fn event_arg_is_fallback_when_payload_lacks_event() {
        let (_dir, sock, calls, srv) = fake_daemon().await;
        let payload = br#"{"session_id":"s","cwd":"/w"}"#;
        let code = run_with_bytes(Some("codex"), Some("Stop"), &sock, payload).await;
        assert_eq!(code, EXIT_OK);
        srv.abort();
        let got = calls.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "lease_heartbeat");
        assert_eq!(got[0].1["agent"], "codex");
    }

    #[tokio::test]
    async fn cwd_falls_back_to_pwd_when_payload_has_none() {
        let (_dir, sock, calls, srv) = fake_daemon().await;
        // no cwd in payload → resolve_cwd uses process cwd (test process cwd)
        let payload = br#"{"hook_event_name":"SessionEnd","session_id":"s"}"#;
        assert_eq!(
            run_with_bytes(Some("claude"), None, &sock, payload).await,
            EXIT_OK
        );
        srv.abort();
        let got = calls.lock().unwrap();
        assert_eq!(got.len(), 1);
        let expected = std::env::current_dir().unwrap();
        // serde serializes PathBuf as string
        assert_eq!(got[0].1["path"], json!(expected));
    }

    #[tokio::test]
    async fn daemon_down_exits_zero_fast() {
        // Socket path that does not exist → connect fails instantly.
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hmcm.sock");
        let payload = br#"{"hook_event_name":"SessionStart","session_id":"s","cwd":"/w"}"#;
        let t0 = std::time::Instant::now();
        let code = run_with_bytes(Some("claude"), None, &sock, payload).await;
        let elapsed = t0.elapsed();
        assert_eq!(code, EXIT_OK);
        // Must be far below IPC_TIMEOUT — connect refusal is immediate;
        // assert generous bound to avoid flake on loaded CI.
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    }

    #[tokio::test]
    async fn daemon_slow_reply_still_exits_zero_bounded() {
        // Fake a wedged daemon: a raw unix listener that accepts the
        // connection and NEVER replies (holds the stream). The client's
        // IPC_TIMEOUT must fire and the shim still exits 0 — bounded well
        // under any reasonable hook budget (T18).
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hmcm.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            // Accept and leak each stream — connection stays open, silent.
            while let Ok((s, _)) = listener.accept().await {
                std::mem::forget(s);
            }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let payload = br#"{"hook_event_name":"SessionEnd","session_id":"s","cwd":"/w"}"#;
        let t0 = std::time::Instant::now();
        let code = run_with_bytes(Some("claude"), None, &sock, payload).await;
        let elapsed = t0.elapsed();
        srv.abort();
        assert_eq!(code, EXIT_OK);
        // IPC_TIMEOUT=1.5s; generous upper bound proves boundedness.
        assert!(elapsed < Duration::from_millis(2400), "took {elapsed:?}");
        assert!(
            elapsed >= IPC_TIMEOUT,
            "timeout path not exercised: {elapsed:?}"
        );
    }

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn ipc_timeout_bounds_worst_case() {
        // Sanity: worst-case wall time ≈ IPC_TIMEOUT (calls concurrent),
        // never stdin+ipc stacked unboundedly.
        assert!(IPC_TIMEOUT <= Duration::from_secs(2));
        assert!(STDIN_TIMEOUT <= Duration::from_secs(1));
        assert!(MAX_STDIN_BYTES <= 1 << 20);
    }
}
