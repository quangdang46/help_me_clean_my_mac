//! QuarantineRestore op (bead xm1; spec §8.3).
//!
//! `check_in_quarantine` → collision check at the ORIGINAL path (if
//! something now occupies it, the restored item gets a suffix-rename —
//! NEVER overwrite the existing occupant; `quarantine.restore_collision
//! =suffix` is the hard default) → rename back via pinned parent dirfds
//! (`renameatx_np` RENAME_EXCL|RENAME_NOFOLLOW_ANY — same no-replace
//! rule) → dir fsyncs both sides → journal + ledger record → index
//! state=Restored.
//!
//! Worktree entries: N/A in v1 — worktrees are NEVER quarantined (§10);
//! if one appears it is a bug to investigate, not a case to handle.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hmcm_core::clock::Clock;
use hmcm_core::quarantine::{QState, QuarantineEntry};
use hmcm_core::traits::{FsOps, RenameFlags, SharedFd};
use serde_json::{Map, Value};

use crate::audit::QAudit;
use crate::index;
use crate::revalidate::{self, RevalidationCtx};
use crate::root::QuarantineRootResolver;
use crate::QError;

/// Outcome of a successful restore.
#[derive(Clone, Debug)]
pub struct RestoreOutcome {
    pub entry: QuarantineEntry,
    /// where the item actually landed (may carry a `.hmcm-restored-*`
    /// suffix when the original path was occupied)
    pub restored_path: PathBuf,
    /// true when a collision suffix was applied
    pub collision_suffix: bool,
}

/// Suffix scheme for restore collisions (spec: "suffix-rename the
/// restored item + notify — NEVER overwrite").
/// Format: `<name>.hmcm-restored-<rand6>`; caller retries on EEXIST.
pub fn collision_candidate(original_name: &std::ffi::OsStr, rand6: &str) -> std::ffi::OsString {
    let mut s = original_name.to_os_string();
    s.push(format!(".hmcm-restored-{rand6}"));
    s
}

/// Restore a quarantined entry back to its original location.
///
/// `audit`/`db`/`resolver`/`fs` mirror the txn path. `notify` is
/// optional — used to report collision suffixes to the user.
pub fn restore_entry(
    fs: &Arc<dyn FsOps>,
    audit: &mut dyn QAudit,
    db: &mut rusqlite::Connection,
    clock: &dyn Clock,
    resolver: &QuarantineRootResolver,
    journal_path: &Path,
    notify: Option<&dyn hmcm_core::traits::NotifyOps>,
    mut entry: QuarantineEntry,
    rand6: impl Fn() -> String,
) -> Result<RestoreOutcome, QError> {
    // ---- gate: full 7-point revalidation (shared with purge) ----
    let ctx = RevalidationCtx {
        fs: fs.as_ref(),
        journal_path,
        db,
        resolver,
    };
    if let Err(failures) = revalidate::check_in_quarantine(&entry, &ctx) {
        return Err(QError::RevalidationFailed(
            failures
                .iter()
                .map(|f| f.to_string())
                .collect::<Vec<_>>()
                .join("; "),
        ));
    }

    // ---- original parent pinned dirfd ----
    let orig_parent_path = entry
        .original_path
        .parent()
        .ok_or_else(|| QError::Layout("original has no parent".into()))?
        .to_path_buf();
    let orig_name_os = entry
        .original_path
        .file_name()
        .ok_or_else(|| QError::Layout("original has no name".into()))?
        .to_os_string();

    let orig_parent_canon = fs.canonicalize(&orig_parent_path)?;
    let orig_fd: SharedFd = fs.open_dir_pinned(&orig_parent_canon)?;

    // ---- quarantine-side parent pinned dirfd ----
    let q_parent_path = entry
        .quarantine_path
        .parent()
        .ok_or_else(|| QError::Layout("quarantine path has no parent".into()))?
        .to_path_buf();
    let q_name_os = entry
        .quarantine_path
        .file_name()
        .ok_or_else(|| QError::Layout("quarantine path has no name".into()))?
        .to_os_string();
    let q_fd: SharedFd = fs.open_dir_pinned(&q_parent_path)?;

    // ---- collision check: NEVER overwrite the occupant ----
    // stat_at is lstat-equivalent relative to the pinned parent fd.
    let mut dst_name = orig_name_os.clone();
    let mut collision_suffix = false;
    let occupied = fs.stat_at(Some(orig_fd.as_ref()), &orig_name_os)?.is_some();
    if occupied {
        collision_suffix = true;
        // bounded suffix search — each candidate re-checked; the final
        // rename also uses RENAME_EXCL so a lost race still aborts.
        for _ in 0..64 {
            let cand = collision_candidate(&orig_name_os, &rand6());
            if fs.stat_at(Some(orig_fd.as_ref()), &cand)?.is_none() {
                dst_name = cand;
                break;
            }
        }
        if dst_name == orig_name_os {
            return Err(QError::Aborted(
                "restore collision: no free suffix after 64 tries".into(),
            ));
        }
        if let Some(n) = notify {
            let _ = n.notify(
                "hmcm restore",
                &format!(
                    "original path occupied; restored as {}",
                    orig_parent_path.join(&dst_name).display()
                ),
            );
        }
    }

    // ---- rename back (atomic no-replace, pinned dirfds both sides) ----
    if let Err(e) = fs.rename_atx(
        q_fd.as_ref(),
        &q_name_os,
        orig_fd.as_ref(),
        &dst_name,
        RenameFlags::NO_REPLACE_ANY,
    ) {
        return Err(QError::Aborted(format!("restore rename: {e}")));
    }
    // STRICT dir fsyncs both sides (§12.3/§52.4).
    let _ = fs.fullfsync_dir(q_fd.as_ref());
    let _ = fs.fullfsync_dir(orig_fd.as_ref());

    let restored_path = orig_parent_path.join(&dst_name);

    // ---- durable records: journal note + ledger quarantine_restore ----
    let mut jp = Map::new();
    jp.insert("entry_id".into(), Value::String(entry.id.clone()));
    jp.insert("result".into(), Value::String("restored".into()));
    jp.insert(
        "restored_path".into(),
        Value::String(restored_path.to_string_lossy().into_owned()),
    );
    jp.insert("collision_suffix".into(), Value::Bool(collision_suffix));
    jp.insert("moved_at".into(), Value::from(clock.wall().as_millis()));
    let _ = audit.journal_authoritative("note", jp.clone());
    let _ = audit.ledger_authoritative("quarantine_restore", jp);

    // ---- index: state=Restored ----
    entry.state = QState::Restored;
    entry.restored_at = Some(clock.wall());
    index::set_state(db, &entry.id, QState::Restored, entry.restored_at, None)?;
    // keep entry_json in sync
    index::upsert_entry(db, &entry)?;

    Ok(RestoreOutcome {
        entry,
        restored_path,
        collision_suffix,
    })
}
