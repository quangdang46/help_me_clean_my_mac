use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

use crate::clock::Timestamp;
use crate::types::{EntryKind, FsIdentity};

/// Evidence fingerprint binding a scan-time decision to exec-time reality
/// (SI-2). Versioned: `fpv3` per spec §38.1.
pub const FINGERPRINT_VERSION: &str = "fpv3";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathFingerprint {
    pub canonical_path: PathBuf,
    pub identity: Option<FsIdentity>,
    pub size_bytes: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    /// ATTR_CMNEXT_LINKID — preferred over ino for hardlink-stable identity
    pub link_id: Option<u64>,
    pub computed_at: Timestamp,
}

impl PathFingerprint {
    /// Live re-check against fresh metadata. Any drift ⇒ false.
    /// Size accepts logical OR allocated equality — sparse files and clones
    /// make either field alone unreliable.
    pub fn still_matches(&self, meta: &crate::types::FsMeta) -> bool {
        if self.canonical_path.as_os_str().is_empty() {
            return false;
        }
        if let Some(id) = &self.identity {
            if meta.ino != id.ino || meta.dev != id.dev {
                return false;
            }
        }
        let size_ok = self.size_bytes == meta.logical_data_bytes
            || self.size_bytes == meta.logical_allfork_bytes
            || self.size_bytes == meta.allocated_bytes;
        size_ok && self.mtime_ns == meta.mtime_ns && self.ctime_ns == meta.ctime_ns
    }

    /// Short stable id: sha256[..12] of canonical serialization (hex).
    pub fn short_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.canonical_path.to_string_lossy().as_bytes());
        if let Some(id) = &self.identity {
            h.update(id.dev.to_le_bytes());
            h.update(id.ino.to_le_bytes());
            h.update([id.kind as u8]);
        }
        h.update(self.size_bytes.to_le_bytes());
        h.update(self.mtime_ns.to_le_bytes());
        h.update(self.ctime_ns.to_le_bytes());
        if let Some(l) = self.link_id {
            h.update(l.to_le_bytes());
        }
        let digest = h.finalize();
        hex::encode(&digest[..6])
    }

    /// Build a fingerprint from canonical path + FsMeta at scan time.
    pub fn from_meta(canonical: PathBuf, meta: &crate::types::FsMeta, now: Timestamp) -> Self {
        PathFingerprint {
            canonical_path: canonical,
            identity: Some(FsIdentity {
                dev: meta.dev,
                ino: meta.ino,
                kind: match meta.kind {
                    EntryKind::File => EntryKind::File,
                    EntryKind::Dir => EntryKind::Dir,
                    EntryKind::Symlink => EntryKind::Symlink,
                    EntryKind::Other => EntryKind::Other,
                },
            }),
            size_bytes: meta.logical_allfork_bytes.max(meta.logical_data_bytes),
            mtime_ns: meta.mtime_ns,
            ctime_ns: meta.ctime_ns,
            link_id: if meta.file_id != 0 {
                Some(meta.file_id)
            } else {
                None
            },
            computed_at: now,
        }
    }
}
