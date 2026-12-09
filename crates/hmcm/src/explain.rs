//! `hmcm explain <path>` — read-only decision explainer (bead n9k).
//!
//! Answers "why was this path flagged / skipped / protected?" WITHOUT
//! touching the daemon or the scan path:
//!
//! - **ledger**: newest→oldest segment scan for `candidate`/`decision`
//!   records matching the path's stable candidate id or exact path
//!   string, stopping after the first segment that yields a match
//!   (newest-first ⇒ first hit IS the latest verdict). Individual
//!   records exist for pre-vmtk cycles and "actionable" candidates;
//!   bulk skips since vmtk part 2 are aggregate-only (scan_cycle
//!   histograms) — the report says so honestly instead of fabricating.
//! - **index.sqlite**: `sweep_index` last-seen proof via the
//!   (root, dev, ino) primary-key range — read-only open, bounded busy
//!   timeout, same pattern as the doctor probe (bead 8o68).
//!
//! candidate_id derivation MUST mirror `daemon::stable_candidate_id`
//! (bead xir): sha256("hmcm-candidate-v1\0" + canonical + dev + ino +
//! link_id)[..16]. If that recipe changes, this must change with it —
//! drift surfaces as "no records found".

use serde_json::{json, Map, Value};
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use hmcm_core::types::FsMeta;

/// sqlite busy timeout for the read-only probe — fail fast rather than
/// stall behind the store worker on the multi-GB index (8o68 pattern).
const SQLITE_BUSY_TIMEOUT_MS: i64 = 250;

/// BufReader capacity for segment scans — one syscall per ~1MB.
const SCAN_BUF_CAPACITY: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// candidate id (mirror of daemon::stable_candidate_id — keep in sync)
// ---------------------------------------------------------------------------

/// `cand-<32 hex>` from canonical path + physical identity.
fn candidate_id_for(canonical: &Path, meta: &FsMeta) -> String {
    let mut h = sha2::Sha256::new();
    h.update(b"hmcm-candidate-v1\x00");
    h.update(canonical.as_os_str().as_encoded_bytes());
    h.update(b"\x00");
    h.update(meta.dev.to_le_bytes());
    h.update(meta.ino.to_le_bytes());
    if meta.file_id != 0 {
        h.update(meta.file_id.to_le_bytes());
    }
    format!("cand-{}", hex::encode(&h.finalize()[..16]))
}

// ---------------------------------------------------------------------------
// needle set — everything the ledger scan matches against
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Needles {
    /// cand- ids derivable for the queried path (0 or 1 in practice).
    ids: HashSet<String>,
    /// Exact path strings as stored in candidate "path".
    paths: HashSet<String>,
}

// ---------------------------------------------------------------------------
// line-level extraction (compact JSON envelope; serde only on hits)
// ---------------------------------------------------------------------------

/// Record `kind` value, scanning only the envelope head. Writer records
/// are compact `{"v":2,"kind":"...","seq":...` — the kind sits within
/// the first ~30 bytes; 128 covers variants too.
fn kind_of(line: &[u8]) -> Option<&[u8]> {
    const ANCHOR: &[u8] = b"\"kind\":\"";
    let head = &line[..line.len().min(128)];
    let pos = find_subslice(head, ANCHOR)? + ANCHOR.len();
    let rest = &head[pos..];
    let end = rest.iter().position(|&b| b == b'"')?;
    Some(&rest[..end])
}

/// Extract the raw bytes of `"key":"..."` — stops at the next quote.
/// A `\\` inside the result means escapes are present: callers MUST
/// fall back to a full JSON parse before comparing.
fn field_str<'a>(line: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let mut anchor = Vec::with_capacity(key.len() + 5);
    anchor.push(b'"');
    anchor.extend_from_slice(key.as_bytes());
    anchor.extend_from_slice(b"\":\"");
    let pos = find_subslice(line, &anchor)? + anchor.len();
    let rest = &line[pos..];
    let end = rest.iter().position(|&b| b == b'"')?;
    Some(&rest[..end])
}

/// Std-only substring search. Picks the RAREST 4-byte window inside
/// `needle` as the scan anchor (JSON punctuation like `"`/`:`/`,` is
/// everywhere; letters/digits are not) — same lesson as
/// `daemon::bytes_find`: a common anchor byte makes this O(n*m).
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let w = needle.len().min(4);
    // Rarity score per byte: structural punctuation scores ~0, letters
    // and digits score high. Window score = sum of its bytes.
    fn score(b: u8) -> u32 {
        match b {
            b'"' | b':' | b',' | b'{' | b'}' | b'[' | b']' | b' ' | b'\t' => 0,
            b'0'..=b'9' => 6,
            b'A'..=b'Z' => 8,
            b'a'..=b'z' => 10,
            _ => 4,
        }
    }
    let mut best = 0usize;
    let mut best_score = 0u32;
    for i in 0..=(needle.len() - w) {
        // First byte counts double: it is the byte the scan jumps on,
        // so a window opening on punctuation (`"id"`) loses to one
        // opening on a letter (`id":`) at equal content score.
        let win = &needle[i..i + w];
        let s: u32 = win.iter().map(|&b| score(b)).sum::<u32>() + score(win[0]);
        if s > best_score {
            best_score = s;
            best = i;
        }
    }
    let anchor = &needle[best..best + w];
    let first = anchor[0];
    let mut i = 0;
    // The anchor may sit anywhere inside `needle`; a hit at `pos`
    // implies the needle starts at `pos - best`.
    while i + w <= haystack.len() {
        match haystack[i..].iter().position(|&b| b == first) {
            None => return None,
            Some(off) => {
                let pos = i + off;
                if pos + w > haystack.len() {
                    return None;
                }
                if &haystack[pos..pos + w] == anchor {
                    if let Some(start) = pos.checked_sub(best) {
                        let end = start + needle.len();
                        if end <= haystack.len() && &haystack[start..end] == needle {
                            return Some(start);
                        }
                    }
                }
                i = pos + 1;
            }
        }
    }
    None
}

fn json_str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)?.as_str().map(|s| s.to_string())
}

/// Cheap field match: raw extraction first; full JSON parse only when
/// the raw bytes contain an escape.
fn field_matches(line: &[u8], key: &str, needles: &HashSet<String>) -> bool {
    if needles.is_empty() {
        return false;
    }
    let Some(raw) = field_str(line, key) else {
        return false;
    };
    if raw.contains(&b'\\') {
        return serde_json::from_slice::<Value>(line)
            .ok()
            .and_then(|v| json_str_field(&v, key))
            .map(|s| needles.contains(&s))
            .unwrap_or(false);
    }
    std::str::from_utf8(raw)
        .map(|s| needles.contains(s))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// ledger segment scan
// ---------------------------------------------------------------------------

struct Segment {
    index: u32,
    path: PathBuf,
    gz: bool,
    /// 0 = active dir, 1 = nested archive, 2 = sibling archive —
    /// earlier dirs hold newer data at a shared index.
    dir_rank: u8,
}

/// `ledger.NNNN.jsonl` / `.jsonl.gz` → (index, gz). Same grammar as
/// hmcm-store `parse_segment_name` (kept local — that one is private).
fn parse_segment_name(name: &str) -> Option<(u32, bool)> {
    let rest = name.strip_prefix("ledger.")?;
    if let Some(idx) = rest.strip_suffix(".jsonl") {
        return idx.parse::<u32>().ok().map(|i| (i, false));
    }
    let rest = rest.strip_suffix(".jsonl.gz")?;
    rest.parse::<u32>().ok().map(|i| (i, true))
}

fn list_segments_in(dir: &Path, dir_rank: u8, out: &mut Vec<Segment>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if let Some((index, gz)) = parse_segment_name(&name) {
            out.push(Segment {
                index,
                path: e.path(),
                gz,
                dir_rank,
            });
        }
    }
}

/// All segments newest→oldest. Ordering mirrors hmcm-store
/// `segment_files`: index desc; at a shared index the live `.jsonl`
/// (uncompressed continuation) precedes the `.jsonl.gz` prefix; the
/// active dir outranks archive dirs at the same index.
///
/// Default scans the ACTIVE dir only (~2GB cap). Both archive dirs
/// hold the oldest history as `.jsonl.gz` — decompressing ~600
/// segments for a typical miss costs minutes, so they require
/// `--deep`.
fn list_segments(data_root: &Path, deep: bool) -> Vec<Segment> {
    let ledger = data_root.join("ledger");
    let mut segs = Vec::new();
    list_segments_in(&ledger, 0, &mut segs);
    if deep {
        list_segments_in(&ledger.join("ledger.archive"), 1, &mut segs);
        list_segments_in(&data_root.join("ledger.archive"), 2, &mut segs);
    }
    segs.sort_by(|a, b| {
        b.index
            .cmp(&a.index)
            .then(a.dir_rank.cmp(&b.dir_rank))
            // gz=false (.jsonl) is the NEWER half of a shared index.
            .then(a.gz.cmp(&b.gz))
    });
    segs
}

/// Best (max-seq) candidate + decision seen per key.
#[derive(Default)]
struct IdMatches {
    candidate: Option<(u64, Value, String)>, // (seq, payload, segment)
    decision: Option<(u64, Value, String)>,
}

struct ScanOutcome {
    /// candidate_id → matches.
    by_id: HashMap<String, IdMatches>,
    /// path string → matches for records with no usable id.
    by_path: HashMap<String, IdMatches>,
    segments_scanned: u64,
    bytes_read: u64,
    /// true when the scan stopped early on a primary hit.
    stopped_early: bool,
}

/// Scan segments newest→oldest; stop once some key has BOTH its
/// candidate and decision records. Newest-first means the first
/// complete pair found is the latest verdict; a decision can sit one
/// segment newer than its candidate (64MB rotation between the paired
/// appends), so a lone decision does not end the scan.
fn scan_segments(segs: &[Segment], n: &Needles) -> ScanOutcome {
    let mut out = ScanOutcome {
        by_id: HashMap::new(),
        by_path: HashMap::new(),
        segments_scanned: 0,
        bytes_read: 0,
        stopped_early: false,
    };
    // Ids learned from path-matched candidates join the match set so
    // the paired decision (no path field) resolves on later lines.
    let mut ids: HashSet<String> = n.ids.clone();

    'segments: for seg in segs {
        let file = match std::fs::File::open(&seg.path) {
            Ok(f) => f,
            Err(_) => continue, // rotated away mid-scan — skip
        };
        let reader: Box<dyn Read> = if seg.gz {
            Box::new(flate2::read::GzDecoder::new(file))
        } else {
            Box::new(file)
        };
        let mut br = BufReader::with_capacity(SCAN_BUF_CAPACITY, reader);
        let seg_name = seg
            .path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut line = Vec::with_capacity(4096);
        loop {
            line.clear();
            match br.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break, // corrupt gz tail — keep what we have
            }
            out.bytes_read += line.len() as u64;
            let kind = match kind_of(&line) {
                Some(k) => k,
                None => continue,
            };
            if kind == b"candidate" {
                let id_hit = field_matches(&line, "id", &ids);
                let path_hit = field_matches(&line, "path", &n.paths);
                if !id_hit && !path_hit {
                    continue;
                }
                let Ok(v) = serde_json::from_slice::<Value>(&line) else {
                    continue;
                };
                let seq = v.get("seq").and_then(Value::as_u64).unwrap_or(0);
                let cid = json_str_field(&v, "id").unwrap_or_default();
                let cpath = json_str_field(&v, "path").unwrap_or_default();
                if !cid.is_empty() {
                    ids.insert(cid.clone());
                }
                let entry = if !cid.is_empty() {
                    out.by_id.entry(cid).or_default()
                } else {
                    out.by_path.entry(cpath).or_default()
                };
                let dominated = entry
                    .candidate
                    .as_ref()
                    .map(|(s, _, _)| seq <= *s)
                    .unwrap_or(false);
                if !dominated {
                    let mut payload = v.as_object().cloned().unwrap_or_default();
                    payload.remove("crc32c");
                    payload.remove("_hash");
                    payload.remove("prev_hash");
                    entry.candidate = Some((seq, Value::Object(payload), seg_name.clone()));
                }
            } else if kind == b"decision" {
                let Some(cid) = (match field_str(&line, "candidate_id") {
                    Some(raw) if raw.contains(&b'\\') => serde_json::from_slice::<Value>(&line)
                        .ok()
                        .and_then(|v| json_str_field(&v, "candidate_id")),
                    Some(raw) => std::str::from_utf8(raw).ok().map(|s| s.to_string()),
                    None => None,
                }) else {
                    continue;
                };
                if !ids.contains(&cid) {
                    continue;
                }
                let Ok(v) = serde_json::from_slice::<Value>(&line) else {
                    continue;
                };
                let seq = v.get("seq").and_then(Value::as_u64).unwrap_or(0);
                let entry = out.by_id.entry(cid).or_default();
                let dominated = entry
                    .decision
                    .as_ref()
                    .map(|(s, _, _)| seq <= *s)
                    .unwrap_or(false);
                if !dominated {
                    let mut payload = v.as_object().cloned().unwrap_or_default();
                    payload.remove("crc32c");
                    payload.remove("_hash");
                    payload.remove("prev_hash");
                    entry.decision = Some((seq, Value::Object(payload), seg_name.clone()));
                }
            }
        }
        out.segments_scanned += 1;
        // Complete pair found ⇒ newest-first scan has the latest
        // verdict; older segments hold only staler duplicates.
        if out
            .by_id
            .values()
            .any(|m| m.candidate.is_some() && m.decision.is_some())
        {
            out.stopped_early = true;
            break 'segments;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// sweep_index last-seen (read-only sqlite)
// ---------------------------------------------------------------------------

fn sweep_roots(conn: &rusqlite::Connection) -> Vec<String> {
    let mut stmt = match conn.prepare("SELECT key FROM meta WHERE key LIKE 'sweep_fp:%'") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], |r| r.get::<_, String>(0))
        .map(|it| {
            it.flatten()
                .filter_map(|k| k.strip_prefix("sweep_fp:").map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn sweep_lookup(
    conn: &rusqlite::Connection,
    roots: &[String],
    canonical: &Path,
    dev: u64,
    ino: u64,
) -> Value {
    // Longest-prefix root wins — same containment rule the walker uses.
    let canon_s = canonical.to_string_lossy().to_string();
    let root = roots
        .iter()
        .filter(|r| canon_s == **r || canon_s.starts_with(&format!("{r}/")))
        .max_by_key(|r| r.len())
        .cloned();
    let Some(root) = root else {
        return json!({"seen": false, "reason": "path not under any sweep root"});
    };
    let mut stmt = match conn.prepare(
        "SELECT path, kind, size_bytes, mtime_ns, nlink, fs_flags \
         FROM sweep_index WHERE root=?1 AND dev=?2 AND ino=?3 LIMIT 8",
    ) {
        Ok(s) => s,
        Err(e) => return json!({"seen": false, "error": e.to_string()}),
    };
    let rows: Vec<Value> = stmt
        .query_map(rusqlite::params![root, dev as i64, ino as i64], |r| {
            Ok(json!({
                "path": r.get::<_, String>(0)?,
                "kind": r.get::<_, String>(1)?,
                "size_bytes": r.get::<_, i64>(2)?,
                "mtime_ns": r.get::<_, i64>(3)?,
                "nlink": r.get::<_, i64>(4)?,
                "fs_flags": r.get::<_, i64>(5)?,
            }))
        })
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    if rows.is_empty() {
        json!({"seen": false, "root": root, "reason": "not present in last reconcile sweep"})
    } else {
        json!({"seen": true, "root": root, "entries": rows})
    }
}

// ---------------------------------------------------------------------------
// report assembly
// ---------------------------------------------------------------------------

fn fmt_ts(ms: i64) -> String {
    // civil-from-days (Howard Hinnant) — no chrono dep.
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (h, mi, s) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

fn ts_of(v: &Value) -> Option<i64> {
    v.get("ts_ms")
        .and_then(Value::as_i64)
        .or_else(|| v.get("collected_at_ms").and_then(Value::as_i64))
        .or_else(|| v.get("ts").and_then(Value::as_i64))
}

/// Human phrase for a skip reason token (vocabulary: hmcm-core
/// skipreason.rs `as_str`). Empty string ⇒ caller prints the raw token.
fn reason_phrase(code: &str) -> &'static str {
    match code {
        "mode_observe" => "daemon is in observe mode — nothing is ever mutated",
        "coverage_degraded" => "scan coverage incomplete (TCC/proc gaps) — conservative skip",
        "open_scan_incomplete" => "a scan cycle was still in flight when decided",
        "floor_match" => "matches the compiled protected floor (SI-3/SI-12)",
        "protected_class" => "protected artifact class",
        "immutable_flag" => "SF_IMMUTABLE/UF_IMMUTABLE set — hard veto",
        "append_flag" => "SF_APPEND/UF_APPEND set — hard veto",
        "dataless_file" => "dataless file (SF_DATALESS) — content not local",
        "contains_protected_marker" => "contains a protected marker",
        "contains_git" => "contains a git worktree",
        "process_using" => "a process holds it open",
        "active_lease" => "an agent session lease is active",
        "executable_running" => "a running executable lives here",
        "tcc_denied" => "TCC denied access to this location",
        "fs_events_dropped" => "fsevents stream dropped — coverage degraded",
        "category_suspended" => "artifact category is suspended",
        "mode_canary_restriction" => "canary mode restricts this op",
        "policy_changed" => "policy version changed since scan",
        "volume_read_only" => "volume is read-only",
        "volume_reserve_breached" => "volume reserve threshold breached",
        "review_rejected" => "reviewer rejected",
        "review_partial" => "review quorum not met",
        "review_unavailable" => "review path unavailable",
        "rate_limited" => "rate limit active",
        "circuit_open" => "circuit breaker open",
        "regret_suspended" => "regret events suspended this category",
        "worktree_locked" => "git worktree locked",
        "worktree_submodules" => "git worktree has submodules",
        "worktree_in_progress_op" => "git worktree has an in-progress op",
        "unpushed_commits" => "git worktree has unpushed commits",
        "tool_process_active" => "tool process active",
        "tool_version_unknown" => "tool version unknown",
        "tool_never_allowed" => "tool class never allowed",
        "quarantine_check_failed" => "quarantine pre-check failed",
        "manifest_changed" => "manifest changed since quarantine",
        "protection_marker_new" => "new protection marker appeared",
        "restore_collision" => "restore path collision",
        "journal_unhealthy" => "journal unhealthy — exec halted",
        "budget_exhausted" => "cycle budget exhausted",
        "cancelled" => "cycle cancelled",
        "internal_error" => "internal error",
        "path_gone" => "path no longer exists",
        "identity_unavailable" => "filesystem identity unavailable",
        "symlink_escape" => "symlink escapes allowed roots",
        "source_root_denied" => "source root denied",
        "fingerprint_changed" => "fingerprint drifted since scan",
        "identity_mismatch" => "identity mismatch at exec time",
        "cross_device" => "cross-device move required",
        "cross_volume_quarantine_unavailable" => "cross-volume quarantine unavailable",
        "sacred_stowaway" => "sacred stowaway — never touched",
        "stowaway_budget_exhausted" => "stowaway budget exhausted",
        "ignored_non_regenerable" => "non-regenerable ignored class",
        "quarantine_root_unavailable" => "quarantine root unavailable",
        _ => "",
    }
}

fn match_json(m: &IdMatches) -> Value {
    let cand = m.candidate.as_ref().map(|(seq, p, seg)| {
        json!({
            "seq": seq, "segment": seg,
            "ts_ms": ts_of(p),
            "ts": ts_of(p).map(fmt_ts),
            "path": p.get("path"),
            "cycle_id": p.get("cycle_id"),
            "tier": p.get("tier"),
            "certainty": p.get("certainty"),
            "confidence": p.get("confidence"),
            "basis": p.get("basis"),
            "vetoes": p.get("vetoes"),
            "factors": p.get("factors"),
            "adapter_class": p.get("adapter_class"),
            "mode": p.get("mode"),
            "policy_version": p.get("policy_version"),
            "evidence_hash": p.get("evidence_hash"),
        })
    });
    let dec = m.decision.as_ref().map(|(seq, p, seg)| {
        json!({
            "seq": seq, "segment": seg,
            "ts_ms": ts_of(p),
            "ts": ts_of(p).map(fmt_ts),
            "cycle_id": p.get("cycle_id"),
            "tier": p.get("tier"),
            "action": p.get("action"),
            "op_kind": p.get("op_kind"),
            "mode": p.get("mode"),
            "policy_version": p.get("policy_version"),
            "reason_codes": p.get("reason_codes"),
        })
    });
    let mut o = Map::new();
    if let Some(c) = cand {
        o.insert("candidate".into(), c);
    }
    if let Some(d) = dec {
        o.insert("decision".into(), d);
    }
    Value::Object(o)
}

/// Plain-language "why" lines from the best available record.
fn explain_lines(
    primary_candidate: Option<&Value>,
    primary_decision: Option<&Value>,
    sweep: &Value,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(d) = primary_decision {
        let action = d.get("action").and_then(Value::as_str).unwrap_or("?");
        let tier = d.get("tier").and_then(Value::as_str).unwrap_or("?");
        let mode = d.get("mode").and_then(Value::as_str).unwrap_or("?");
        lines.push(format!("decision: {action} (tier={tier}, mode={mode})"));
        if let Some(codes) = d.get("reason_codes").and_then(Value::as_array) {
            for c in codes.iter().filter_map(Value::as_str) {
                let phrase = reason_phrase(c);
                if phrase.is_empty() {
                    lines.push(format!("  - {c}"));
                } else {
                    lines.push(format!("  - {c}: {phrase}"));
                }
            }
        }
    }
    if let Some(c) = primary_candidate {
        if let Some(basis) = c.get("basis").and_then(Value::as_str) {
            lines.push(format!("verdict basis: {basis}"));
        }
        if let Some(vetoes) = c.get("vetoes").and_then(Value::as_array) {
            let vs: Vec<&str> = vetoes.iter().filter_map(Value::as_str).collect();
            if !vs.is_empty() {
                lines.push(format!("verdict vetoes: {}", vs.join(", ")));
            }
        }
    }
    if lines.is_empty() {
        if sweep.get("seen").and_then(Value::as_bool).unwrap_or(false) {
            lines.push(
                "no individual verdict record — bulk skips are aggregate-only \
                 since bead vmtk part 2; per-cycle histograms live in \
                 scan_cycle ledger records"
                    .to_string(),
            );
        } else {
            lines.push(
                "no scan evidence for this path — outside scan roots, never \
                 enumerated, or removed before the first sweep"
                    .to_string(),
            );
        }
    }
    lines
}

// ---------------------------------------------------------------------------
// entry point
// ---------------------------------------------------------------------------

/// `hmcm explain <path>` — or `<candidate_id>`. Read-only; never talks
/// to the daemon (the index is rebuildable, the ledger is append-only).
pub fn explain(data_root: &Path, arg: &Path, deep: bool) -> Result<Value, String> {
    let pal = hmcm_macos::pal::MacOsPal::new();

    let arg_s = arg.to_string_lossy().to_string();
    // `cand-` + 32 lowercase hex (daemon::stable_candidate_id).
    let is_cid = arg_s
        .strip_prefix("cand-")
        .map(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or(false);

    let mut needles = Needles::default();
    let mut exists = false;
    let mut canonical: Option<PathBuf> = None;
    let mut meta_json = Value::Null;
    let mut dev_ino: Option<(u64, u64)> = None;

    if is_cid {
        needles.ids.insert(arg_s.clone());
    } else {
        // Absolute-ize, then canonicalize via the PAL (realpath —
        // resolves symlinks AND firmlinks, same as the walker).
        // Nonexistent paths still get path-string needles so ledger
        // history can answer for deleted files.
        let abs = if arg.is_absolute() {
            arg.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|c| c.join(arg))
                .unwrap_or_else(|_| arg.to_path_buf())
        };
        let canon = pal
            .fs
            .canonicalize(&abs)
            .ok()
            .or_else(|| abs.canonicalize().ok())
            .unwrap_or_else(|| abs.clone());
        canonical = Some(canon.clone());

        needles.paths.insert(canon.to_string_lossy().to_string());
        if abs != canon {
            needles.paths.insert(abs.to_string_lossy().to_string());
        }

        if let Ok(Some(meta)) = pal.fs.stat_path(&canon) {
            exists = true;
            dev_ino = Some((meta.dev, meta.ino));
            let cid = candidate_id_for(&canon, &meta);
            needles.ids.insert(cid);
            meta_json = json!({
                "kind": format!("{:?}", meta.kind),
                "size_bytes": meta.logical_allfork_bytes.max(meta.logical_data_bytes),
                "allocated_bytes": meta.allocated_bytes,
                "dev": meta.dev,
                "ino": meta.ino,
                "file_id": meta.file_id,
                "nlink": meta.nlink,
                "mtime_ns": meta.mtime_ns,
                "fs_flags": meta.fs_flags.bits(),
            });
        }
    }

    if needles.ids.is_empty() && needles.paths.is_empty() {
        return Err(format!("cannot resolve path or id: {arg_s}"));
    }

    // ---- ledger scan -----------------------------------------------------
    let segs = list_segments(data_root, deep);
    let outcome = scan_segments(&segs, &needles);

    // Merge id- and path-keyed matches; queried-path matches first.
    // A by_id hit is ALSO primary when its candidate "path" is a
    // queried path string (deleted-path case: id underivable, the
    // record still carries the walked path).
    let mut matches: Vec<(bool, String, Value)> = Vec::new();
    for (cid, m) in &outcome.by_id {
        let primary = needles.ids.contains(cid)
            || m.candidate
                .as_ref()
                .and_then(|(_, p, _)| p.get("path"))
                .and_then(Value::as_str)
                .map(|p| needles.paths.contains(p))
                .unwrap_or(false);
        matches.push((primary, cid.clone(), match_json(m)));
    }
    for (p, m) in &outcome.by_path {
        matches.push((
            needles.paths.contains(p),
            format!("path:{p}"),
            match_json(m),
        ));
    }
    matches.sort_by(|a, b| b.0.cmp(&a.0));

    let primary_match = matches.iter().find(|(p, _, _)| *p);
    let primary_candidate = primary_match
        .and_then(|(_, _, m)| m.get("candidate"))
        .or_else(|| matches.iter().find_map(|(_, _, m)| m.get("candidate")));
    let primary_decision = primary_match
        .and_then(|(_, _, m)| m.get("decision"))
        .or_else(|| matches.iter().find_map(|(_, _, m)| m.get("decision")));

    // ---- sweep_index -----------------------------------------------------
    let sweep = if is_cid {
        json!({"seen": false, "reason": "candidate-id query has no path to locate"})
    } else if let (Some((dev, ino)), Some(canon)) = (dev_ino, &canonical) {
        let db_path = data_root.join("index.sqlite");
        match hmcm_store::Db::open_readonly(&db_path, SQLITE_BUSY_TIMEOUT_MS) {
            Ok(conn) => {
                let roots = sweep_roots(&conn);
                sweep_lookup(&conn, &roots, canon, dev, ino)
            }
            Err(e) => json!({"seen": false, "error": e.to_string()}),
        }
    } else {
        json!({"seen": false, "reason": "path does not exist — cannot stat"})
    };

    let lines = explain_lines(primary_candidate, primary_decision, &sweep);

    Ok(json!({
        "path": arg_s,
        "primary": canonical.as_ref().map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| arg_s.clone()),
        "candidate_id_query": is_cid,
        "exists": exists,
        "canonical": canonical.map(|p| p.to_string_lossy().to_string()),
        "meta": meta_json,
        "needles": {
            "ids": needles.ids.iter().collect::<Vec<_>>(),
            "paths": needles.paths.iter().collect::<Vec<_>>(),
        },
        "ledger": {
            "segments_scanned": outcome.segments_scanned,
            "bytes_read": outcome.bytes_read,
            "archive_included": deep,
            "stopped_early": outcome.stopped_early,
            "matches": matches.iter().map(|(p, k, m)| json!({
                "primary": p, "key": k, "match": m,
            })).collect::<Vec<_>>(),
        },
        "sweep_index": sweep,
        "explanation": lines,
    }))
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_subslice_finds_needle() {
        let hay = b"xxx\"kind\":\"candidate\"yyy";
        assert_eq!(find_subslice(hay, b"\"kind\":\""), Some(3));
        assert_eq!(find_subslice(hay, b"candidate"), Some(11));
        assert_eq!(find_subslice(hay, b"nomatch"), None);
        assert_eq!(find_subslice(hay, b""), None);
        assert_eq!(find_subslice(b"ab", b"abc"), None);
    }

    #[test]
    fn find_subslice_anchor_not_first_byte() {
        // The rare window may sit mid-needle; hit position must map
        // back to the true needle start.
        let hay = b"{\"id\":\"cand-0123\"}";
        assert_eq!(find_subslice(hay, b"\"id\":\""), Some(1));
    }

    #[test]
    fn kind_of_reads_envelope_head() {
        let line = br#"{"v":2,"kind":"candidate","seq":9,"ts_ms":1}"#;
        assert_eq!(kind_of(line), Some(b"candidate".as_slice()));
        let line2 = br#"{"v":2,"kind":"decision","seq":9}"#;
        assert_eq!(kind_of(line2), Some(b"decision".as_slice()));
        let line3 = br#"{"v":2,"kind":"self_monitor","seq":9}"#;
        assert_eq!(kind_of(line3), Some(b"self_monitor".as_slice()));
        assert_eq!(kind_of(b"not json"), None);
    }

    #[test]
    fn field_str_extracts_compact_value() {
        let line = br#"{"id":"cand-abc","path":"/tmp/x","n":1}"#;
        assert_eq!(field_str(line, "id"), Some(b"cand-abc".as_slice()));
        assert_eq!(field_str(line, "path"), Some(b"/tmp/x".as_slice()));
        assert_eq!(field_str(line, "missing"), None);
    }

    #[test]
    fn parse_segment_name_both_forms() {
        assert_eq!(parse_segment_name("ledger.0042.jsonl"), Some((42, false)));
        assert_eq!(parse_segment_name("ledger.0042.jsonl.gz"), Some((42, true)));
        assert_eq!(parse_segment_name("other.0042.jsonl"), None);
        assert_eq!(parse_segment_name("ledger.abc.jsonl"), None);
    }

    #[test]
    fn fmt_ts_known_epoch() {
        // 2023-11-14 22:13:20 UTC == 1700000000000 ms.
        assert_eq!(fmt_ts(1_700_000_000_000), "2023-11-14 22:13:20 UTC");
    }

    #[test]
    fn candidate_id_is_stable_and_cand_prefixed() {
        let meta = FsMeta {
            dev: 42,
            ino: 7,
            file_id: 99,
            ..Default::default()
        };
        let id1 = candidate_id_for(Path::new("/tmp/x"), &meta);
        let id2 = candidate_id_for(Path::new("/tmp/x"), &meta);
        assert_eq!(id1, id2);
        assert!(id1.starts_with("cand-") && id1.len() == 37);
        // Different ino ⇒ different id.
        let meta2 = FsMeta { ino: 8, ..meta };
        assert_ne!(id1, candidate_id_for(Path::new("/tmp/x"), &meta2));
    }

    #[test]
    fn scan_segments_finds_pair_and_stops_early() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("ledger");
        std::fs::create_dir_all(&ledger).unwrap();
        let seg = ledger.join("ledger.0001.jsonl");
        std::fs::write(
            &seg,
            concat!(
                "{\"v\":2,\"kind\":\"candidate\",\"seq\":2,\"ts_ms\":1700000001000,\"mono_ms\":2,\"prev_hash\":\"a\",\"crc32c\":0,\"_hash\":\"h\",\"id\":\"cand-aaaabbbbccccddddeeeeffff00001111\",\"path\":\"/tmp/x\",\"tier\":\"report_only\",\"basis\":\"b\"}\n",
                "{\"v\":2,\"kind\":\"decision\",\"seq\":3,\"ts_ms\":1700000001001,\"mono_ms\":2,\"prev_hash\":\"h\",\"crc32c\":0,\"_hash\":\"h2\",\"candidate_id\":\"cand-aaaabbbbccccddddeeeeffff00001111\",\"action\":\"skip\",\"tier\":\"report_only\",\"reason_codes\":[\"mode_observe\"]}\n",
            ),
        )
        .unwrap();
        let mut ids = HashSet::new();
        ids.insert("cand-aaaabbbbccccddddeeeeffff00001111".to_string());
        let mut paths = HashSet::new();
        paths.insert("/tmp/x".to_string());
        let n = Needles { ids, paths };
        let segs = list_segments(dir.path(), false);
        assert_eq!(segs.len(), 1);
        let out = scan_segments(&segs, &n);
        assert!(out.stopped_early);
        assert_eq!(out.segments_scanned, 1);
        let m = out
            .by_id
            .get("cand-aaaabbbbccccddddeeeeffff00001111")
            .unwrap();
        assert!(m.candidate.is_some() && m.decision.is_some());
    }

    #[test]
    fn scan_segments_miss_scans_all() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("ledger");
        std::fs::create_dir_all(&ledger).unwrap();
        std::fs::write(
            ledger.join("ledger.0001.jsonl"),
            "{\"v\":2,\"kind\":\"self_monitor\",\"seq\":1,\"ts_ms\":1,\"mono_ms\":1}\n",
        )
        .unwrap();
        let mut ids = HashSet::new();
        ids.insert("cand-ffffffffffffffffffffffffffffffff".to_string());
        let n = Needles {
            ids,
            paths: HashSet::new(),
        };
        let segs = list_segments(dir.path(), false);
        let out = scan_segments(&segs, &n);
        assert!(!out.stopped_early);
        assert!(out.by_id.is_empty());
    }
}
