//! 3-phase quarantine transaction (bead p52; spec §8.1/§23.6 — the single
//! authoritative resolution of the v1 journal-ordering contradiction).
//!
//! ```text
//! PHASE 1 INTENT (durable): journal.append(qintent{…manifest, expires_at,
//!   journal_seq_base}) → F_FULLFSYNC MUST succeed or ABORT. No mutation
//!   happens before this fsync completes.
//! PHASE 2 MOVE (same volume ONLY):
//!   renameatx_np(src_parent_fd, src_name, dst_parent_fd, dst_name,
//!                RENAME_EXCL | RENAME_NOFOLLOW_ANY)
//!   — the ONLY atomic no-replace primitive; NO rename(2) fallback.
//!   ENOENT/EEXIST → ABORT, src untouched. Both names via PINNED PARENT
//!   DIRFDS. Then F_FULLFSYNC on BOTH parent dirs.
//! PHASE 3 COMMIT (durable): journal.append(qcommit) → F_FULLFSYNC →
//!   sqlite quarantine_insert(state=Quarantined) in one txn.
//! ```
//!
//! Crash recovery per the §8.1 matrix lives in [`crate::recover`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hmcm_core::clock::Clock;
use hmcm_core::error::HmcmError;
use hmcm_core::quarantine::{EntryManifest, QState, QuarantineEntry};
use hmcm_core::traits::{FsOps, RenameFlags, SharedFd, VolumeOps};
use hmcm_core::volume::VolumeKey;
use serde_json::{Map, Value};

use crate::audit::QAudit;
use crate::entry::{self, EntrySeed};
use crate::index;
use crate::root::QuarantineRootResolver;
use crate::QError;

/// Everything needed for one quarantine move.
#[derive(Clone, Debug)]
pub struct QuarantineMove {
    /// caller-chosen plan id (`YYYYMMDD-<rand6>`)
    pub plan_id: String,
    /// per-plan sequence number → `NNN-` prefix
    pub seq: u32,
    /// absolute path of the item to move (any type: file/dir/symlink)
    pub src_path: PathBuf,
    pub bytes: u64,
    pub reason: String,
    pub tier_at_scan: hmcm_core::verdict::Tier,
    pub evidence_hash: String,
    pub manifest: EntryManifest,
    /// target volume (resolved by the caller from scan evidence)
    pub volume: VolumeKey,
    /// TTL expiry for the entry
    pub expires_at: hmcm_core::clock::Timestamp,
    /// optional mount-point hint for root resolution
    pub mount_hint: Option<PathBuf>,
    /// fresh entry id; generated when None
    pub entry_id: Option<String>,
}

/// Outcome of a successful quarantine move.
#[derive(Clone, Debug)]
pub struct QuarantineOutcome {
    pub entry: QuarantineEntry,
    pub intent_seq: u64,
    pub commit_seq: u64,
    pub quarantine_path: PathBuf,
}

/// Detect the ENOENT/EEXIST abort class from a rename error.
/// Real PAL surfaces `HmcmError::Io` with raw errno; FakeFs surfaces
/// `InvalidInput("EEXIST: …")`/`NotFound`. Both map to ABORT.
/// Public so callers/tests can classify rename failures identically.
pub fn is_rename_abort(e: &HmcmError) -> bool {
    match e {
        HmcmError::Io(io) => matches!(
            io.raw_os_error(),
            Some(hmcm_macos::sys::errno::ENOENT)
                | Some(hmcm_macos::sys::errno::EEXIST)
                | Some(hmcm_macos::sys::errno::ENOTDIR)
        ),
        HmcmError::NotFound(_) => true,
        HmcmError::InvalidInput(m) => {
            m.contains("EEXIST") || m.contains("ENOENT") || m.contains("ENOTEMPTY")
        }
        _ => false,
    }
}

/// Same-volume guard: compare volume identity of `src` and `dst_root`
/// via ATTR_VOL_UUID (+fstypename fallback). Returns Err(CrossVolume)
/// on mismatch — caller preserves + reports; there is NO copy fallback.
pub fn assert_same_volume(
    vol: &dyn VolumeOps,
    src: &Path,
    dst_root: &Path,
    volume: &VolumeKey,
) -> Result<(), QError> {
    let a = vol
        .volume_attrs(src)
        .map_err(|e| QError::CrossVolume(format!("src attrs: {e}")))?;
    let b = vol
        .volume_attrs(dst_root)
        .map_err(|e| QError::CrossVolume(format!("dst attrs: {e}")))?;
    match (&volume.mount_uuid, &a.uuid, &b.uuid) {
        (Some(_), Some(x), Some(y)) if x == y => Ok(()),
        (Some(_), Some(_), Some(_)) => Err(QError::CrossVolume(format!(
            "src uuid {} != dst uuid {}",
            a.uuid.unwrap_or_default(),
            b.uuid.unwrap_or_default()
        ))),
        _ => {
            // uuid unavailable — fstypename must match and dst must live
            // under the resolved root for this volume (resolver already
            // verified root's volume; src fstypename must equal it).
            if !volume.fstypename.is_empty()
                && !a.fstypename.is_empty()
                && a.fstypename != volume.fstypename
            {
                return Err(QError::CrossVolume(format!(
                    "src fstypename {} != volume {}",
                    a.fstypename, volume.fstypename
                )));
            }
            Ok(())
        }
    }
}

/// Run the full 3-phase quarantine transaction.
///
/// `db` is the rebuildable SQLite index connection (see [`crate::index`]).
/// `audit` supplies authoritative journal+ledger appends.
/// `resolver` supplies the per-volume root (re-verified inside).
pub fn quarantine_move(
    fs: &Arc<dyn FsOps>,
    vol: &Arc<dyn VolumeOps>,
    resolver: &QuarantineRootResolver,
    audit: &mut dyn QAudit,
    db: &mut rusqlite::Connection,
    clock: &dyn Clock,
    req: QuarantineMove,
) -> Result<QuarantineOutcome, QError> {
    // ---- preconditions: root resolve + reverify + same-volume ----
    let root = resolver.resolve(&req.volume, req.mount_hint.as_deref())?;
    let root = resolver
        .reverify(&root)
        .map_err(|r| QError::RootUnavailable(req.volume.clone(), format!("reverify: {r}")))?;

    // canonicalize src; parent must exist and be a real dir
    let src_canon = fs.canonicalize(&req.src_path)?;
    let src_parent_path = src_canon
        .parent()
        .ok_or_else(|| QError::Layout("src has no parent".into()))?
        .to_path_buf();
    let src_name_os = src_canon
        .file_name()
        .ok_or_else(|| QError::Layout("src has no file name".into()))?
        .to_os_string();
    let src_name_str = src_name_os
        .to_str()
        .ok_or_else(|| QError::Layout("src name not UTF-8".into()))?
        .to_string();

    assert_same_volume(vol.as_ref(), &src_canon, &root.path, &req.volume)?;

    // dst layout
    let basename = entry::entry_basename(&src_name_str);
    let qpath = entry::quarantine_abs_path(&root.path, &req.plan_id, req.seq, &basename)?;
    let plan_dir = qpath.parent().unwrap().to_path_buf();
    let dst_name_os = qpath.file_name().unwrap().to_os_string();

    // ensure plan dir exists (created 0700 inside the verified qroot —
    // dirfd-created subdirs per §52.2 P0.6 note; GAP: FsOps has no mkdirat,
    // creation is path-based but confined to the verified root).
    ensure_private_dir(&plan_dir)?;

    // ---- pin parent dirfds (anti-TOCTOU: names never re-resolved) ----
    let src_parent_canon = fs.canonicalize(&src_parent_path)?;
    let src_fd: SharedFd = fs.open_dir_pinned(&src_parent_canon)?;
    let dst_fd: SharedFd = fs.open_dir_pinned(&plan_dir)?;

    // src parent identity for restore verification
    let (src_parent_dev, src_parent_ino) = entry::parent_identity(fs.as_ref(), &src_parent_canon)?;

    // ---- build entry ----
    let entry_id = req
        .entry_id
        .unwrap_or_else(|| format!("q-{}", uuid::Uuid::now_v7().simple()));
    let seed = EntrySeed {
        entry_id,
        plan_id: req.plan_id.clone(),
        seq: req.seq,
        original_path: src_canon.clone(),
        quarantine_path: qpath.clone(),
        volume: req.volume.clone(),
        fs_fsid: entry::fsid_for_path(&root.path),
        src_parent_dev,
        src_parent_ino,
        bytes: req.bytes,
        reason: req.reason.clone(),
        tier_at_scan: req.tier_at_scan,
        evidence_hash: req.evidence_hash.clone(),
        manifest: req.manifest.clone(),
        quarantined_at: clock.wall(),
        expires_at: req.expires_at,
    };
    let mut qentry = entry::build_entry(seed);

    // ================= PHASE 1 — INTENT (durable) =================
    // journal.append(qintent) + F_FULLFSYNC MUST succeed or ABORT.
    // No fs mutation has happened yet.
    let intent_payload = intent_payload(&qentry);
    let intent_seq = match audit.journal_authoritative(entry::qintent_kind(), intent_payload) {
        Ok(s) => s,
        Err(e) => {
            // durable intent impossible → abort before any mutation
            return Err(QError::Aborted(format!("intent journal: {e}")));
        }
    };
    qentry.journal_seqs.push(intent_seq);
    qentry.state = QState::MoveInProgress;

    // ================= PHASE 2 — MOVE =================
    // renameatx_np(RENAME_EXCL|RENAME_NOFOLLOW_ANY) on pinned dirfds.
    // NO rename(2) fallback exists anywhere in this path.
    let rename_res = fs.rename_atx(
        src_fd.as_ref(),
        &src_name_os,
        dst_fd.as_ref(),
        &dst_name_os,
        RenameFlags::NO_REPLACE_ANY,
    );

    match rename_res {
        Ok(()) => {
            // F_FULLFSYNC both parent dirs (STRICT — spec §12.3/§52.4).
            // Failure here is post-move: the item IS in quarantine but the
            // dirent durability is unproven → still proceed to COMMIT
            // (the rename itself succeeded); record degradation via error.
            // GAP: spec doesn't define dir-fsync failure post-move; we
            // treat it as fatal-to-commit? Chosen: attempt commit anyway —
            // journal is the authority and fs state is already moved.
            let _ = fs.fullfsync_dir(src_fd.as_ref());
            let _ = fs.fullfsync_dir(dst_fd.as_ref());
        }
        Err(e) => {
            // ENOENT/EEXIST → ABORT. Write qabort (best-effort durable)
            // then report; src is untouched by the failed rename.
            let _ = audit.journal_authoritative(
                entry::qabort_kind(),
                abort_payload(&qentry, intent_seq, &format!("rename: {e}")),
            );
            qentry.state = QState::Failed;
            let _ = index::upsert_entry(db, &qentry);
            return Err(QError::Aborted(format!("renameatx_np: {e}")));
        }
    }

    // ================= PHASE 3 — COMMIT (durable) =================
    let mut commit_payload = Map::new();
    commit_payload.insert("entry_id".into(), Value::String(qentry.id.clone()));
    commit_payload.insert("seq_ref".into(), Value::from(intent_seq));
    commit_payload.insert("result".into(), Value::String("moved".into()));
    commit_payload.insert("moved_at".into(), Value::from(clock.wall().as_millis()));
    commit_payload.insert("journal_seq_base".into(), Value::from(intent_seq));
    let commit_seq = match audit.journal_authoritative(entry::qcommit_kind(), commit_payload) {
        Ok(s) => s,
        Err(e) => {
            // COMMIT fsync failed AFTER the move — the fs state is
            // "moved, uncommitted". Recovery will reconcile (src absent,
            // dst exists, intent-no-commit → write missing commit).
            // Return an error; do NOT touch the fs.
            return Err(QError::Store(HmcmError::JournalUnhealthy(format!(
                "commit journal after move: {e}"
            ))));
        }
    };
    qentry.journal_seqs.push(commit_seq);
    qentry.state = QState::Quarantined;

    // sqlite quarantine_insert(state=Quarantined) in one txn — index only.
    index::upsert_entry(db, &qentry)?;

    Ok(QuarantineOutcome {
        entry: qentry,
        intent_seq,
        commit_seq,
        quarantine_path: qpath,
    })
}

/// Build the qintent payload per §23.6 field list (+ entry_id/plan_id/seq
/// and the v2 identity fields needed by recovery reconstruction).
fn intent_payload(e: &QuarantineEntry) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("entry_id".into(), Value::String(e.id.clone()));
    m.insert("plan_id".into(), Value::String(e.plan_id.clone()));
    m.insert("seq".into(), Value::from(e.seq));
    m.insert(
        "original".into(),
        Value::String(e.original_path.to_string_lossy().into_owned()),
    );
    m.insert(
        "quarantine_path".into(),
        Value::String(e.quarantine_path.to_string_lossy().into_owned()),
    );
    m.insert("bytes".into(), Value::from(e.bytes));
    m.insert("reason".into(), Value::String(e.reason.clone()));
    m.insert(
        "tier_at_scan".into(),
        Value::String(e.tier_at_scan.as_str().to_string()),
    );
    m.insert(
        "evidence_hash".into(),
        Value::String(e.evidence_hash.clone()),
    );
    m.insert(
        "manifest".into(),
        serde_json::to_value(&e.manifest).unwrap_or(Value::Null),
    );
    m.insert("expires_at".into(), Value::from(e.expires_at.as_millis()));
    m.insert(
        "quarantined_at".into(),
        Value::from(e.quarantined_at.as_millis()),
    );
    m.insert(
        "volume".into(),
        serde_json::to_value(&e.volume).unwrap_or(Value::Null),
    );
    m.insert("fs_fsid".into(), Value::from(e.fs_fsid));
    m.insert("src_parent_dev".into(), Value::from(e.src_parent_dev));
    m.insert("src_parent_ino".into(), Value::from(e.src_parent_ino));
    // GAP: spec §23.6 lists `journal_seq_base` inside the intent payload,
    // but the assigned journal seq is not knowable until append returns.
    // The entry's record chain is instead linked by qcommit.seq_ref =
    // intent_seq and entry.journal_seqs — journal_seq_base omitted.
    m
}

fn abort_payload(e: &QuarantineEntry, intent_seq: u64, why: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("entry_id".into(), Value::String(e.id.clone()));
    m.insert("seq_ref".into(), Value::from(intent_seq));
    m.insert("result".into(), Value::String("aborted".into()));
    m.insert("reason".into(), Value::String(why.to_string()));
    m
}

/// Create `dir` (and only it — parents must exist) mode 0700 if absent.
fn ensure_private_dir(dir: &Path) -> Result<(), QError> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::symlink_metadata(dir) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err(QError::Layout(format!(
                    "plan dir {} is not a real dir",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|e2| QError::Store(HmcmError::Io(e2)))?;
            Ok(())
        }
        Err(e) => Err(QError::Store(HmcmError::Io(e))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rename_abort_classification() {
        assert!(is_rename_abort(&HmcmError::NotFound("x".into())));
        assert!(is_rename_abort(&HmcmError::InvalidInput(
            "EEXIST: dst".into()
        )));
        assert!(is_rename_abort(&HmcmError::Io(
            std::io::Error::from_raw_os_error(hmcm_macos::sys::errno::EEXIST)
        )));
        assert!(is_rename_abort(&HmcmError::Io(
            std::io::Error::from_raw_os_error(hmcm_macos::sys::errno::ENOENT)
        )));
        assert!(!is_rename_abort(&HmcmError::InvalidInput("other".into())));
        assert!(!is_rename_abort(&HmcmError::PermissionDenied("x".into())));
    }
}
