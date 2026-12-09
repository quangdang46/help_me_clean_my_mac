//! IPC protocol (bead ngc, spec §25.2 / §39, schema `ipc-message.json`).
//!
//! SINGLE canonical framing spec (v2.1 — supersedes any NDJSON draft):
//!
//! ```text
//! frame   := u32_be length (1..=1_048_576) + UTF-8 JSON payload
//! request := {"v":2,"id":"req-7","cmd":"status","args":{...}}
//! reply   := {"v":2,"id":"req-7","ok":true,"data":{...}}
//!         |  {"v":2,"id":"req-7","ok":false,"error":{"code":"...","message":"..."}}
//! event   := {"v":2,"ev":"...", ...fields}        // NO id — pushed async
//! ```
//!
//! Rules implemented here:
//! - partial reads loop until the declared length is satisfied;
//! - partial writes loop (`write_all`);
//! - client disconnect mid-request → connection dropped silently;
//! - backpressure = bounded per-connection queue ([`BACKPRESSURE_QUEUE`])
//!   then DISCONNECT that client — the daemon never blocks for a slow
//!   client;
//! - version: daemon accepts v ∈ {1,2}, replies in `min(client_v,2)`;
//! - unknown cmd → `HMCMM-4001`;
//! - auth: `getpeereid()` on accept, BEFORE any data is read — euid must
//!   equal `getuid()` and egid must equal `getegid()` or be wheel (0).
//!   `LOCAL_PEERPID` recorded for audit (tracing). No network listener,
//!   ever — unix domain socket only.
//!
//! Socket: `<data_root>/hmcm.sock`, containing dir 0700, socket 0600.

use serde_json::{json, Map, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::OwnedReadHalf;
use tokio::net::UnixListener;
use tokio::sync::{broadcast, mpsc};

/// Max JSON payload per frame (spec §25.2: 1 MiB).
pub const MAX_FRAME_PAYLOAD: usize = 1_048_576;
/// 4-byte big-endian length prefix size.
pub const LEN_PREFIX: usize = 4;
/// Bounded per-connection outbound queue; overflow ⇒ disconnect (§25.2).
pub const BACKPRESSURE_QUEUE: usize = 64;
/// Wire protocol versions the daemon accepts; replies use min(client,2).
pub const SUPPORTED_VERSIONS: [u32; 2] = [1, 2];
/// Current reply version written by this build.
pub const PROTOCOL_V: u32 = 2;
/// Client-side ceiling on one request→reply round trip. Generous for any
/// legitimately cheap handler; long work belongs behind the async
/// accepted/running pattern, never a slow reply.
pub const IPC_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// §39/§25.2 error codes (stable contract — do not renumber).
pub mod codes {
    pub const E_AUTH: &str = "E_AUTH";
    pub const E_BUSY: &str = "E_BUSY";
    pub const E_MODE: &str = "E_MODE";
    pub const E_NOTFOUND: &str = "E_NOTFOUND";
    pub const E_STALE: &str = "E_STALE";
    pub const E_JOURNAL: &str = "E_JOURNAL";
    pub const E_FLOOR: &str = "E_FLOOR";
    pub const E_CAP: &str = "E_CAP";
    pub const E_ARG: &str = "E_ARG";
    /// Unknown command (§25.2).
    pub const HMCMM_4001: &str = "HMCMM-4001";
}

/// Full command surface — union of the §25.2 table, §39 examples, and the
/// §26.3 hook-shim commands (mirrors `schemas/ipc-message.json` `cmd` enum).
pub const COMMANDS: &[&str] = &[
    "status",
    "scan_now",
    "plan",
    "approve",
    "reject",
    "cancel",
    "verify",
    "quarantine_list",
    "quarantine_restore",
    "quarantine_purge_now",
    "lease_acquire",
    "lease_release",
    "lease_heartbeat",
    // §26.3 hook-shim commands (bead 7uf): lease_scan = inventory/scan
    // hint under a root; lease_release_candidate = SessionEnd candidate —
    // the daemon verifies against live registries before releasing.
    "lease_scan",
    "lease_release_candidate",
    "lease_list",
    "agent_sessions",
    "review_request",
    "review_status",
    "policy_get",
    "policy_set_mode",
    "doctor",
    "regret_report",
    "ledger_tail",
    "ledger_stats",
    // S52.3 rollout gates (read-only ledger reports — Phase-1 soak /
    // Phase-2 exit criteria; never mutate).
    "soak_report",
    "phase2_report",
    "replay",
    "shutdown",
    // §39 example commands
    "list",
    "show",
    "restore",
    "pause",
    "resume",
    "mode",
    "leases",
    "journal_tail",
    "config_get",
];

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Failure surfaced to IPC clients or produced locally.
/// `Protocol` carries the wire `{code,message,hint?}` triple; the other
/// variants are transport/local failures that never reach the wire as-is
/// (they map to `HMCMM-5001`-family codes when a reply must be sent).
#[derive(Debug)]
pub enum IpcError {
    /// Wire-level protocol error `{code,message,hint?}`.
    Protocol {
        code: String,
        message: String,
        hint: Option<String>,
    },
    /// Socket connect/read/write failure (daemon unreachable etc.).
    Transport(io::Error),
    /// Frame encode/decode failure (oversize, bad JSON, bad UTF-8).
    Frame(String),
}

impl IpcError {
    pub fn protocol(code: &str, message: impl Into<String>) -> Self {
        IpcError::Protocol {
            code: code.to_string(),
            message: message.into(),
            hint: None,
        }
    }
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        if let IpcError::Protocol { hint: h, .. } = &mut self {
            *h = Some(hint.into());
        }
        self
    }
    /// Wire code if this error is protocol-shaped.
    pub fn code(&self) -> Option<&str> {
        match self {
            IpcError::Protocol { code, .. } => Some(code),
            _ => None,
        }
    }
    pub fn message(&self) -> String {
        match self {
            IpcError::Protocol { message, .. } => message.clone(),
            IpcError::Transport(e) => e.to_string(),
            IpcError::Frame(m) => m.clone(),
        }
    }
    /// True when the daemon could not be reached at all (CLI exit 3).
    pub fn is_unreachable(&self) -> bool {
        matches!(self, IpcError::Transport(_))
    }
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message())
    }
}
impl std::error::Error for IpcError {}

impl From<io::Error> for IpcError {
    fn from(e: io::Error) -> Self {
        IpcError::Transport(e)
    }
}

/// Map a domain error (`HmcmError` or any error exposing `.code()` /
/// Display) onto a wire protocol error. `HmcmError::code()` already
/// returns the `HMCMM-NNNN` family; pure-`io` failures map to
/// `HMCMM-5001` per `HmcmError::code`.
pub fn error_from_display(code: &str, msg: impl Into<String>) -> IpcError {
    IpcError::protocol(code, msg)
}

// ---------------------------------------------------------------------------
// Message builders (schema-conformant)
// ---------------------------------------------------------------------------

/// Build a request frame payload: `{v,id?,cmd,args?}`.
pub fn request(v: u32, id: Option<&str>, cmd: &str, args: Value) -> Value {
    let mut m = Map::new();
    m.insert("v".into(), json!(v));
    if let Some(i) = id {
        m.insert("id".into(), json!(i));
    }
    m.insert("cmd".into(), json!(cmd));
    if !args.is_null() {
        m.insert("args".into(), args);
    }
    Value::Object(m)
}

/// `{v,id,ok:true,data}`.
pub fn reply_ok(v: u32, id: &str, data: Value) -> Value {
    json!({"v": v, "id": id, "ok": true, "data": data})
}

/// `{v,id,ok:false,error:{code,message,hint?}}`.
pub fn reply_err(v: u32, id: &str, err: &IpcError) -> Value {
    let (code, message, hint) = match err {
        IpcError::Protocol {
            code,
            message,
            hint,
        } => (code.clone(), message.clone(), hint.clone()),
        other => (
            // Non-protocol failures still need a stable wire code; the
            // HMCMM-5001 family is `HmcmError::Io`'s code.
            "HMCMM-5001".to_string(),
            other.message(),
            None,
        ),
    };
    let mut e = Map::new();
    e.insert("code".into(), json!(code));
    e.insert("message".into(), json!(message));
    if let Some(h) = hint {
        e.insert("hint".into(), json!(h));
    }
    json!({"v": v, "id": id, "ok": false, "error": Value::Object(e)})
}

/// Daemon→client async event: `{v,ev,...}` — NO `id` field (distinguishes
/// pushed events from request/reply pairs per §25.2).
pub fn event(v: u32, name: &str, fields: Value) -> Value {
    let mut m = Map::new();
    m.insert("v".into(), json!(v));
    m.insert("ev".into(), json!(name));
    if let Value::Object(o) = fields {
        for (k, val) in o {
            m.insert(k, val);
        }
    }
    Value::Object(m)
}

// ---------------------------------------------------------------------------
// Framing — pure encode/decode (unit-testable without sockets)
// ---------------------------------------------------------------------------

/// Serialize `msg` and prepend the u32_be length. Enforces the 1-byte..
/// 1 MiB payload window.
pub fn encode_frame(msg: &Value) -> Result<Vec<u8>, IpcError> {
    let payload =
        serde_json::to_vec(msg).map_err(|e| IpcError::Frame(format!("ipc json encode: {e}")))?;
    if payload.is_empty() || payload.len() > MAX_FRAME_PAYLOAD {
        return Err(IpcError::Frame(format!(
            "ipc frame payload {} bytes outside 1..={MAX_FRAME_PAYLOAD}",
            payload.len()
        )));
    }
    let mut out = Vec::with_capacity(LEN_PREFIX + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Why a frame could not be decoded.
#[derive(Debug)]
pub enum FrameError {
    /// Not enough bytes buffered yet — caller should read more.
    Incomplete,
    /// Declared length outside 1..=MAX_FRAME_PAYLOAD.
    BadLength(u32),
    /// Payload was not valid UTF-8/JSON.
    BadPayload(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Incomplete => write!(f, "incomplete frame"),
            FrameError::BadLength(n) => write!(f, "frame length {n} out of range"),
            FrameError::BadPayload(m) => write!(f, "bad frame payload: {m}"),
        }
    }
}

/// Decode ONE frame from the front of `buf`.
///
/// Returns `(value, consumed_bytes)`. `FrameError::Incomplete` means the
/// buffer does not yet hold a full frame — NOT an error condition.
/// Partial reads are the caller's job: feed more bytes and retry.
pub fn decode_frame(buf: &[u8]) -> Result<(Value, usize), FrameError> {
    if buf.len() < LEN_PREFIX {
        return Err(FrameError::Incomplete);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > MAX_FRAME_PAYLOAD {
        return Err(FrameError::BadLength(len as u32));
    }
    let total = LEN_PREFIX + len;
    if buf.len() < total {
        return Err(FrameError::Incomplete);
    }
    let payload = &buf[LEN_PREFIX..total];
    let text =
        std::str::from_utf8(payload).map_err(|e| FrameError::BadPayload(format!("utf8: {e}")))?;
    let v: Value = serde_json::from_str(text).map_err(|e| FrameError::BadPayload(e.to_string()))?;
    Ok((v, total))
}

/// Async frame reader: loops `read_exact` until the full declared
/// payload arrives (partial reads/writes loop per §25.2).
///
/// Returns `Ok(None)` on clean EOF *or* mid-frame disconnect — per spec
/// a client disconnect mid-request is dropped silently, never logged as
/// a protocol violation. `Err` only for oversize/malformed frames.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Value>, IpcError> {
    let mut hdr = [0u8; LEN_PREFIX];
    match r.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(IpcError::Transport(e)),
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_PAYLOAD {
        return Err(IpcError::Frame(format!(
            "frame length {len} outside 1..={MAX_FRAME_PAYLOAD}"
        )));
    }
    let mut payload = vec![0u8; len];
    match r.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(IpcError::Transport(e)),
    }
    let text =
        std::str::from_utf8(&payload).map_err(|e| IpcError::Frame(format!("frame utf8: {e}")))?;
    let v: Value =
        serde_json::from_str(text).map_err(|e| IpcError::Frame(format!("frame json: {e}")))?;
    Ok(Some(v))
}

/// Async frame writer: `write_all` loops internally on partial writes.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, msg: &Value) -> Result<(), IpcError> {
    let bytes = encode_frame(msg)?;
    w.write_all(&bytes).await.map_err(IpcError::Transport)
}

// ---------------------------------------------------------------------------
// Peer authentication — getpeereid BEFORE first read (threat T5)
// ---------------------------------------------------------------------------

/// Credentials of the connected peer, for audit + authz.
#[derive(Clone, Copy, Debug)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    /// `LOCAL_PEERPID` — the peer's pid, recorded for audit only.
    /// 0 when unavailable.
    pub pid: u32,
}

/// Pure authz rule (unit-testable): peer euid must equal our euid AND
/// peer egid must equal our egid or be wheel (0). Spec §25.2:
/// "require euid==getuid() (and egid match or wheel)".
pub fn creds_allowed(peer_uid: u32, peer_gid: u32, our_uid: u32, our_gid: u32) -> bool {
    peer_uid == our_uid && (peer_gid == our_gid || peer_gid == 0)
}

/// Read `getpeereid()` + `LOCAL_PEERPID` from an accepted unix socket.
/// MUST be called before any payload is read from the connection.
pub fn peer_cred(stream: &tokio::net::UnixStream) -> io::Result<PeerCred> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let (uid, gid) = hmcm_macos::sys::peer_credentials(fd)?;
    let pid = hmcm_macos::sys::local_peer_pid(fd).unwrap_or(0);
    Ok(PeerCred { uid, gid, pid })
}

/// Authorize a peer at accept time. Returns `Err(IpcError)` with
/// `E_AUTH` when creds fail — caller closes the connection WITHOUT
/// reading any data (closes threat T5).
pub fn authorize_peer(cred: &PeerCred) -> Result<(), IpcError> {
    let (our_uid, our_gid) = hmcm_macos::sys::our_ids();
    if creds_allowed(cred.uid, cred.gid, our_uid, our_gid) {
        Ok(())
    } else {
        Err(IpcError::protocol(
            codes::E_AUTH,
            format!(
                "peer uid={} gid={} not authorized (daemon uid={} gid={})",
                cred.uid, cred.gid, our_uid, our_gid
            ),
        ))
    }
}

// ---------------------------------------------------------------------------
// Command dispatch
// ---------------------------------------------------------------------------

/// Parsed inbound request (fields per schema `request`).
#[derive(Clone, Debug)]
pub struct Request {
    /// Client-declared version (1 or 2; validated at read time).
    pub v: u32,
    pub id: String,
    pub cmd: String,
    pub args: Value,
}

/// Extract a request from a decoded frame value. `Err` ⇒ malformed
/// request (missing cmd etc.) — connection is dropped per spec.
pub fn parse_request(v: &Value) -> Result<Request, IpcError> {
    let obj = v
        .as_object()
        .ok_or_else(|| IpcError::Frame("request is not an object".into()))?;
    // Events have `ev` and no `id`/`cmd` — a client sending one is a
    // protocol violation; drop silently (caller treats as disconnect).
    if obj.contains_key("ev") {
        return Err(IpcError::Frame("event frame sent by client".into()));
    }
    let ver = obj
        .get("v")
        .and_then(Value::as_u64)
        .ok_or_else(|| IpcError::Frame("request missing v".into()))? as u32;
    if !SUPPORTED_VERSIONS.contains(&ver) {
        return Err(IpcError::protocol(
            codes::E_ARG,
            format!("unsupported protocol version {ver}"),
        ));
    }
    let cmd = obj
        .get("cmd")
        .and_then(Value::as_str)
        .ok_or_else(|| IpcError::Frame("request missing cmd".into()))?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let args = obj.get("args").cloned().unwrap_or(Value::Null);
    Ok(Request {
        v: ver,
        id,
        cmd: cmd.to_string(),
        args,
    })
}

/// Reply version: `min(client_v, 2)` per §25.2.
pub fn reply_version(client_v: u32) -> u32 {
    client_v.min(PROTOCOL_V)
}

/// Dispatch trait — the daemon supplies command handlers. Implemented
/// by the daemon runtime (run.rs); unit tests use a stub.
pub trait CommandHandler: Send + Sync {
    /// Execute `req`; return the `data` payload for `ok:true`, or an
    /// `IpcError` for `ok:false`. MUST NOT block indefinitely — long
    /// ops go through the scheduler (e4h territory).
    fn handle(&self, req: &Request) -> Result<Value, IpcError>;
}

/// Broadcast hub for daemon→client async events (`{"v":2,"ev":...}`).
/// Bounded by nature of broadcast (lagging receivers get RecvError and
/// are disconnected — equivalent to the backpressure rule).
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<Value>,
}

/// Capacity of the event broadcast channel.
pub const EVENT_BUS_CAPACITY: usize = 256;

impl EventBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        EventBus { tx }
    }
    /// Publish an event frame payload to all connected clients.
    /// `Err` only when there are zero subscribers — harmless, ignore.
    pub fn publish(&self, msg: Value) -> Result<usize, broadcast::error::SendError<Value>> {
        self.tx.send(msg)
    }
    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.tx.subscribe()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// Bind the IPC listener: ensures the parent dir is 0700, removes any
/// stale socket file, binds, chmods the socket 0600 (§25.2).
pub fn bind_socket(sock_path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = sock_path.parent() {
        crate::paths::ensure_private_dir(dir)?;
    }
    // Stale socket cleanup: a dead daemon leaves the file behind; a live
    // one is protected by the instance lock long before we get here.
    match std::fs::symlink_metadata(sock_path) {
        Ok(md) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if md.file_type().is_socket() {
                    let _ = std::fs::remove_file(sock_path);
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} exists and is not a socket", sock_path.display()),
                    ));
                }
            }
            #[cfg(not(unix))]
            {
                let _ = md;
                let _ = std::fs::remove_file(sock_path);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(sock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(listener)
}

/// Serve `listener` forever, dispatching requests to `handler` and
/// pushing `events` to every connection. Returns on accept-loop io
/// error (fatal) — per-connection errors only drop that connection.
///
/// `shutdown` (optional) is a `tokio::sync::watch`/`Notify`-style flag:
/// when it fires the accept loop exits after in-flight connections are
/// left to finish (drain is the caller's concern — §40 shutdown drains
/// ≤ `shutdown_timeout_secs`).
pub async fn serve<F>(
    listener: UnixListener,
    handler: Arc<dyn CommandHandler>,
    events: EventBus,
    shutdown: F,
) -> io::Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, _addr)) => {
                        let h = handler.clone();
                        let ev = events.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_conn(stream, h, ev).await {
                                tracing::debug!("ipc conn ended: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!("ipc accept error: {e}");
                        // transient accept errors (EMFILE etc.) — brief
                        // backoff, keep serving.
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
            _ = &mut shutdown => {
                tracing::info!("ipc shutdown signal received; stopping accept loop");
                return Ok(());
            }
        }
    }
}

/// Convenience: serve with no shutdown future (runs until listener dies).
pub async fn serve_forever(
    listener: UnixListener,
    handler: Arc<dyn CommandHandler>,
    events: EventBus,
) -> io::Result<()> {
    serve(listener, handler, events, std::future::pending::<()>()).await
}

/// One client connection: auth → read frames → dispatch → bounded
/// outbound queue → disconnect on overflow.
async fn handle_conn(
    stream: tokio::net::UnixStream,
    handler: Arc<dyn CommandHandler>,
    events: EventBus,
) -> Result<(), IpcError> {
    // AUTH FIRST — before ANY payload byte is read (threat T5, §25.2).
    let cred = peer_cred(&stream).map_err(IpcError::Transport)?;
    authorize_peer(&cred)?;
    tracing::info!(
        peer_pid = cred.pid,
        peer_uid = cred.uid,
        peer_gid = cred.gid,
        "ipc client authenticated"
    );

    let (rd, wr) = stream.into_split();
    // Bounded outbound queue — try_send only; full ⇒ disconnect (§25.2
    // backpressure: never block the daemon for a slow client).
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(BACKPRESSURE_QUEUE);
    let writer = tokio::spawn(async move {
        let mut wr = wr;
        while let Some(bytes) = out_rx.recv().await {
            if wr.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });

    let mut reader = rd;
    let mut ev_rx = events.subscribe();
    let result = conn_loop(&mut reader, &handler, &out_tx, &mut ev_rx, &cred).await;
    drop(out_tx); // close writer after queue drains
    let _ = writer.await;
    result
}

async fn conn_loop(
    reader: &mut OwnedReadHalf,
    handler: &Arc<dyn CommandHandler>,
    out_tx: &mpsc::Sender<Vec<u8>>,
    ev_rx: &mut broadcast::Receiver<Value>,
    cred: &PeerCred,
) -> Result<(), IpcError> {
    loop {
        tokio::select! {
            frame = read_frame(reader) => {
                let Some(v) = frame? else { return Ok(()) }; // disconnect: silent
                let req = match parse_request(&v) {
                    Ok(r) => r,
                    // Malformed request / event-from-client: drop conn.
                    Err(_) => return Ok(()),
                };
                // 6qw: lifecycle commands get an explicit sender audit
                // line — the accept-time "client authenticated" log is
                // ambiguous when several clients connect.
                if req.cmd == "shutdown" {
                    tracing::info!(
                        peer_pid = cred.pid,
                        peer_uid = cred.uid,
                        peer_gid = cred.gid,
                        "ipc shutdown requested"
                    );
                }
                if !COMMANDS.contains(&req.cmd.as_str()) {
                    let err = IpcError::protocol(
                        codes::HMCMM_4001,
                        format!("unknown command: {}", req.cmd),
                    );
                    let reply = reply_err(reply_version(req.v), &req.id, &err);
                    push_frame(out_tx, &reply)?;
                    continue;
                }
                // Handlers run on the blocking pool: file scans (ledger
                // tail) and store round trips must never pin a runtime
                // worker. A panic is contained as an error reply by the
                // join result, not by catching inside the handler.
                let reply_v = reply_version(req.v);
                let req_id = req.id.clone();
                let h = handler.clone();
                let reply = match tokio::task::spawn_blocking(move || h.handle(&req)).await {
                    Ok(Ok(data)) => reply_ok(reply_v, &req_id, data),
                    Ok(Err(e)) => reply_err(reply_v, &req_id, &e),
                    Err(join_err) => {
                        tracing::error!("ipc handler panicked/failed: {join_err}");
                        reply_err(
                            reply_v,
                            &req_id,
                            &IpcError::protocol(codes::E_JOURNAL, "handler panicked"),
                        )
                    }
                };
                push_frame(out_tx, &reply)?;
            }
            ev = ev_rx.recv() => {
                match ev {
                    Ok(msg) => {
                        // Events are pre-framed Values; encode + queue.
                        let bytes = encode_frame(&msg)
                            .map_err(|e| IpcError::Frame(e.message()))?;
                        if out_tx.try_send(bytes).is_err() {
                            // Lagging/slow client: disconnect, never block.
                            return Ok(());
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Our own broadcast lagged — treat as slow client.
                        return Ok(());
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        // Bus closed (shutdown) — keep serving requests.
                    }
                }
            }
        }
    }
}

/// try_send semantics for replies too: a client that can't keep up gets
/// disconnected rather than stalling the daemon (§25.2 backpressure).
fn push_frame(out_tx: &mpsc::Sender<Vec<u8>>, msg: &Value) -> Result<(), IpcError> {
    let bytes = encode_frame(msg).map_err(|e| IpcError::Frame(e.message()))?;
    match out_tx.try_send(bytes) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => {
            // Slow client — disconnect silently.
            Err(IpcError::Transport(io::Error::new(
                io::ErrorKind::WouldBlock,
                "client outbound queue full (backpressure disconnect)",
            )))
        }
        Err(mpsc::error::TrySendError::Closed(_)) => Err(IpcError::Transport(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "client writer gone",
        ))),
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Minimal IPC client used by the CLI and hook shim. Connects per call —
/// the CLI is short-lived; pooling is a daemon-side concern.
pub struct IpcClient {
    pub path: PathBuf,
}

impl IpcClient {
    pub fn new(path: PathBuf) -> Self {
        IpcClient { path }
    }

    /// Default client for the spec socket path.
    pub fn default_socket() -> Self {
        IpcClient::new(crate::paths::socket_path())
    }

    /// Connect + send one request + await its reply.
    ///
    /// # Errors
    /// `Transport` when the socket is unreachable (CLI maps to exit 3);
    /// `Protocol` when the daemon replied `ok:false`.
    pub async fn call(&self, cmd: &str, args: Value) -> Result<Value, IpcError> {
        self.call_v(PROTOCOL_V, cmd, args).await
    }

    /// Versioned call (v ∈ {1,2}).
    ///
    /// Bounded by [`IPC_CALL_TIMEOUT`]: handlers are contractually
    /// non-blocking, but a mutex-starved or wedged handler used to hang
    /// the CLI forever (observed live: `hmcm status` stuck >8min during
    /// a reconcile sweep, bead ngx6). Long work must use the async
    /// accepted/running pattern (e.g. `soak_report`), not a slow reply.
    pub async fn call_v(&self, v: u32, cmd: &str, args: Value) -> Result<Value, IpcError> {
        tokio::time::timeout(IPC_CALL_TIMEOUT, self.call_v_inner(v, cmd, args))
            .await
            .map_err(|_| {
                IpcError::Transport(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "hmcm daemon did not reply to {cmd:?} within {}s",
                        IPC_CALL_TIMEOUT.as_secs()
                    ),
                ))
            })?
    }

    async fn call_v_inner(&self, v: u32, cmd: &str, args: Value) -> Result<Value, IpcError> {
        let mut stream = tokio::net::UnixStream::connect(&self.path)
            .await
            .map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    IpcError::Transport(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "hmcm daemon is not running (socket: {}) — start with: hmcm service install",
                            self.path.display()
                        ),
                    ))
                } else {
                    IpcError::Transport(e)
                }
            })?;
        let id = uuid::Uuid::now_v7().to_string();
        let req = request(v, Some(&id), cmd, args);
        write_frame(&mut stream, &req).await?;
        let reply = read_frame(&mut stream).await?.ok_or_else(|| {
            IpcError::Transport(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "daemon closed connection without reply",
            ))
        })?;
        parse_reply(&reply, &id)
    }

    /// Convenience `status` ping — used by `service status` and doctor.
    pub async fn status(&self) -> Result<Value, IpcError> {
        self.call("status", json!({})).await
    }
}

/// Validate a reply frame against the outstanding request id and unwrap
/// `data` or reconstruct the protocol error.
pub fn parse_reply(reply: &Value, expected_id: &str) -> Result<Value, IpcError> {
    let obj = reply
        .as_object()
        .ok_or_else(|| IpcError::Frame("reply is not an object".into()))?;
    let id = obj.get("id").and_then(Value::as_str).unwrap_or("");
    if !expected_id.is_empty() && id != expected_id {
        return Err(IpcError::Frame(format!(
            "reply id {id:?} != request id {expected_id:?}"
        )));
    }
    let ok = obj.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if ok {
        Ok(obj.get("data").cloned().unwrap_or(Value::Null))
    } else {
        let e = obj.get("error").cloned().unwrap_or(json!({}));
        let code = e
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("HMCMM-5000")
            .to_string();
        let message = e
            .get("message")
            .or_else(|| e.get("msg"))
            .and_then(Value::as_str)
            .unwrap_or("unknown error")
            .to_string();
        let hint = e.get("hint").and_then(Value::as_str).map(str::to_string);
        Err(IpcError::Protocol {
            code,
            message,
            hint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let msg = request(2, Some("req-7"), "status", json!({"a":1}));
        let bytes = encode_frame(&msg).unwrap();
        // length prefix is big-endian payload size
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        assert_eq!(len, bytes.len() - LEN_PREFIX);
        let (decoded, consumed) = decode_frame(&bytes).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(decoded, msg);
    }

    #[test]
    fn decode_partial_is_incomplete_not_error() {
        let msg = json!({"v":2,"cmd":"status"});
        let bytes = encode_frame(&msg).unwrap();
        // feed byte-by-byte: every prefix must be Incomplete until full
        for i in 0..bytes.len() {
            match decode_frame(&bytes[..i]) {
                Err(FrameError::Incomplete) => {}
                other => panic!("at {i}: expected Incomplete, got {other:?}"),
            }
        }
        assert!(decode_frame(&bytes).is_ok());
    }

    #[test]
    fn oversized_and_zero_lengths_rejected() {
        // length 0
        assert!(matches!(
            decode_frame(&0u32.to_be_bytes()),
            Err(FrameError::BadLength(0))
        ));
        // length > 1MiB
        let big = (MAX_FRAME_PAYLOAD as u32 + 1).to_be_bytes();
        assert!(matches!(decode_frame(&big), Err(FrameError::BadLength(_))));
        // encode rejects oversize payload
        let huge = json!({"pad": "x".repeat(MAX_FRAME_PAYLOAD)});
        assert!(encode_frame(&huge).is_err());
    }

    #[test]
    fn request_reply_event_shapes_match_schema() {
        let req = request(2, Some("req-1"), "scan_now", json!({"roots":["/tmp"]}));
        assert_eq!(req["v"], 2);
        assert_eq!(req["cmd"], "scan_now");
        assert!(req.get("ok").is_none());

        let ok = reply_ok(2, "req-1", json!({"cycle_id":"sc_1"}));
        assert_eq!(ok["ok"], true);
        assert_eq!(ok["id"], "req-1");
        assert!(ok["data"]["cycle_id"].is_string());

        let err = reply_err(
            2,
            "req-1",
            &IpcError::protocol(codes::E_MODE, "wrong mode").with_hint("try observe"),
        );
        assert_eq!(err["ok"], false);
        assert_eq!(err["error"]["code"], "E_MODE");
        assert_eq!(err["error"]["hint"], "try observe");
        assert!(err["error"]["message"].is_string());

        let ev = event(2, "pressure_change", json!({"from":"green","to":"yellow"}));
        assert_eq!(ev["ev"], "pressure_change");
        assert!(ev.get("id").is_none(), "events must not carry id");
        assert_eq!(ev["from"], "green");
    }

    #[test]
    fn parse_request_rejects_event_and_bad_version() {
        assert!(parse_request(&event(2, "x", json!({}))).is_err());
        assert!(parse_request(&json!({"v":3,"cmd":"status"})).is_err());
        assert!(parse_request(&json!({"v":2})).is_err()); // no cmd
        let ok = parse_request(&json!({"v":1,"cmd":"status","id":"a"})).unwrap();
        assert_eq!(ok.v, 1);
        assert_eq!(reply_version(1), 1);
        assert_eq!(reply_version(2), 2);
    }

    #[test]
    fn creds_rule() {
        // same uid, same gid → ok; wheel gid → ok; other uid → deny
        assert!(creds_allowed(501, 20, 501, 20));
        assert!(creds_allowed(501, 0, 501, 20));
        assert!(!creds_allowed(502, 20, 501, 20));
        assert!(!creds_allowed(501, 0, 502, 20)); // peer wheel gid but wrong uid
    }

    #[test]
    fn parse_reply_unwraps_data_and_errors() {
        let ok = reply_ok(2, "r1", json!({"n":1}));
        assert_eq!(parse_reply(&ok, "r1").unwrap()["n"], 1);
        let err = reply_err(2, "r1", &IpcError::protocol(codes::E_NOTFOUND, "gone"));
        let e = parse_reply(&err, "r1").unwrap_err();
        assert_eq!(e.code(), Some("E_NOTFOUND"));
        // id mismatch
        assert!(parse_reply(&ok, "other").is_err());
    }

    /// Real-socket roundtrip: tokio UnixListener in a tempdir, stub
    /// handler, client call. Exercises accept → getpeereid auth → frame
    /// dispatch → reply (same-uid peer always passes auth on macOS).
    #[tokio::test]
    async fn socket_roundtrip_and_unknown_cmd() {
        struct Stub;
        impl CommandHandler for Stub {
            fn handle(&self, req: &Request) -> Result<Value, IpcError> {
                Ok(json!({"echo": req.cmd, "v": req.v}))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hmcm.sock");
        let listener = bind_socket(&sock).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let events = EventBus::new();
        let srv = tokio::spawn(serve_forever(listener, Arc::new(Stub), events.clone()));
        // let listener settle
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let client = IpcClient::new(sock.clone());
        let data = client.call("status", json!({})).await.unwrap();
        assert_eq!(data["echo"], "status");

        // unknown cmd → HMCMM-4001 via dispatch? Stub accepts all cmds;
        // unknown-cmd rejection happens in conn_loop before handler —
        // "bogus_cmd" is not in COMMANDS so we get the 4001 reply.
        let e = client.call("bogus_cmd", json!({})).await.unwrap_err();
        assert_eq!(e.code(), Some(codes::HMCMM_4001));

        // event published reaches a subscribed raw client? covered by
        // broadcast unit semantics; skip socket-level event assert.
        srv.abort();
    }
}
