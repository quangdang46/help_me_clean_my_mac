//! Quarantine entry path layout, sanitization, and QuarantineEntry
//! population (bead iy2; spec §8.2, §23.6, edge cases #8/#9).
//!
//! Layout: `<qroot>/<plan-id>/<NNN>-<sanitized-basename>`
//! - plan-id = `YYYYMMDD-<rand6>` (core `make_plan_id`; core has no rng —
//!   caller injects entropy).
//! - basename sanitized to `[A-Za-z0-9._-]` (core `sanitize_basename`);
//!   >100 bytes → hash-suffix scheme (never plain truncation — preserves
//!   uniqueness); total path must stay < 1024 bytes.

use std::path::{Component, Path, PathBuf};

use hmcm_core::clock::Timestamp;
use hmcm_core::error::HmcmError;
use hmcm_core::quarantine::{EntryManifest, JournalKind, QState, QuarantineEntry};
use hmcm_core::traits::FsOps;
use hmcm_core::types::FsMeta;
use hmcm_core::verdict::Tier;
use hmcm_core::volume::VolumeKey;
use sha2::{Digest, Sha256};

use crate::QError;

/// Empty [`PathFingerprint`] placeholder for manifests built before the
/// root fingerprint is known (callers may fill it post-scan).
pub fn empty_root_fingerprint() -> hmcm_core::fingerprint::PathFingerprint {
    hmcm_core::fingerprint::PathFingerprint {
        canonical_path: PathBuf::new(),
        identity: None,
        size_bytes: 0,
        mtime_ns: 0,
        ctime_ns: 0,
        link_id: None,
        computed_at: Timestamp(0),
    }
}

/// Max bytes for the sanitized basename component (spec §8.2 edge #8).
pub const MAX_BASENAME_BYTES: usize = 100;
/// Hard cap on the full quarantine path length (edge #9).
pub const MAX_PATH_BYTES: usize = 1024;
/// Entries beyond this count switch the manifest to sampled mode
/// (spec §21.6 manifest_cap default 200k).
pub const MANIFEST_CAP: u64 = 200_000;

/// plan-id: `YYYYMMDD-<rand6>` — 8 digits, '-', 6 chars of [a-z0-9].
pub fn is_valid_plan_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 15 || b[8] != b'-' {
        return false;
    }
    b[..8].iter().all(|c| c.is_ascii_digit())
        && b[9..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Sanitize + bound a basename for the entry filename.
///
/// - core `sanitize_basename` maps anything outside `[A-Za-z0-9._-]` to `_`
///   (handles arbitrary Unicode safely — emoji/CJK/space/newline all become `_`).
/// - Result that is empty, all-dots, or `.`/`..` collapses to `entry`.
/// - >100 bytes → `<first-60B>-<sha256[..12hex]>` hash-suffix scheme
///   (spec: hash-suffix INSTEAD of truncation, preserves uniqueness).
pub fn entry_basename(raw_name: &str) -> String {
    let san = hmcm_core::quarantine::sanitize_basename(raw_name);
    let san = if san.is_empty() || san.chars().all(|c| c == '.') {
        "entry".to_string()
    } else {
        san
    };
    if san.len() <= MAX_BASENAME_BYTES {
        return san;
    }
    // hash-suffix: keep a readable prefix + content hash of the FULL raw
    // name (not the sanitized form — two distinct raw names that sanitize
    // identically still get distinct suffixes).
    let digest = Sha256::digest(raw_name.as_bytes());
    let suffix = hex::encode(&digest[..6]); // 12 hex chars
    let prefix_len = MAX_BASENAME_BYTES - 1 - suffix.len();
    // truncate on a char boundary
    let mut end = prefix_len.min(san.len());
    while !san.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}-{}", &san[..end], suffix)
}

/// `<NNN>-<basename>` entry filename. `seq` is zero-padded to ≥3 digits.
pub fn entry_file_name(seq: u32, basename: &str) -> String {
    format!("{:03}-{}", seq, basename)
}

/// Relative quarantine path: `<plan-id>/<NNN>-<basename>`.
/// `basename` may be raw or pre-sanitized — [`entry_basename`] is
/// idempotent so double-sanitization is safe.
pub fn quarantine_rel_path(plan_id: &str, seq: u32, basename: &str) -> PathBuf {
    PathBuf::from(plan_id).join(entry_file_name(seq, &entry_basename(basename)))
}

/// Absolute quarantine path under a resolved root; enforces <1024 bytes.
pub fn quarantine_abs_path(
    qroot: &Path,
    plan_id: &str,
    seq: u32,
    raw_basename: &str,
) -> Result<PathBuf, QError> {
    let p = qroot.join(quarantine_rel_path(plan_id, seq, raw_basename));
    if p.as_os_str().as_encoded_bytes().len() >= MAX_PATH_BYTES {
        return Err(QError::Layout(format!(
            "quarantine path {} bytes >= {} limit",
            p.as_os_str().as_encoded_bytes().len(),
            MAX_PATH_BYTES
        )));
    }
    Ok(p)
}

/// Parsed layout components of a path RELATIVE to the qroot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutParts {
    pub plan_id: String,
    pub seq: u32,
    /// the `<basename>` portion after `NNN-`
    pub basename: String,
}

/// Parse `<plan-id>/<NNN>-<basename>` — exactly two components, plan-id
/// format-checked, seq numeric. Returns None on any mismatch.
pub fn parse_layout(rel: &Path) -> Option<LayoutParts> {
    let mut comps = rel.components();
    let plan = comps.next()?;
    let name = comps.next()?;
    if comps.next().is_some() {
        return None;
    }
    let Component::Normal(plan_os) = plan else {
        return None;
    };
    let Component::Normal(name_os) = name else {
        return None;
    };
    let plan_id = plan_os.to_str()?;
    let name = name_os.to_str()?;
    if !is_valid_plan_id(plan_id) {
        return None;
    }
    // NNN- prefix: at least 3 digits then '-'
    let dash = name.find('-')?;
    let (num, rest) = name.split_at(dash);
    if num.len() < 3 || !num.bytes().all(|b| b.is_ascii_digit()) || rest.is_empty() {
        return None;
    }
    let seq: u32 = num.parse().ok()?;
    Some(LayoutParts {
        plan_id: plan_id.to_string(),
        seq,
        basename: rest[1..].to_string(),
    })
}

/// Compute an [`EntryManifest`] for the tree rooted at `root` (a pinned
/// dir fd). Recursive bulk walk; per-entry (ino,size,mtime_ns) digests are
/// sorted (BTreeSet) then hashed → `entries_merkle`. Beyond
/// [`MANIFEST_CAP`] entries the walk stops and `sampled=true` (best-effort
/// drift detection only, spec §21.6).
///
/// GAP: manifest is computed BEFORE the move (callers pass the src fd).
/// For very large trees this is O(n) — callers should budget it.
/// GAP: `private_bytes_est` is left None — `BulkEntry` does not carry
/// ATTR_CMNEXT_PRIVATESIZE.
pub fn compute_manifest_fd(
    fs: &dyn FsOps,
    root: &hmcm_core::traits::SharedFd,
) -> Result<EntryManifest, HmcmError> {
    use hmcm_core::traits::SharedFd;
    use std::collections::BTreeSet;

    let mut file_count = 0u64;
    let mut dir_count = 0u64;
    let mut allocated = 0u64;
    let mut newest: i64 = i64::MIN;
    let mut oldest: i64 = i64::MAX;
    let mut per_entry: BTreeSet<String> = BTreeSet::new();
    let mut sampled = false;
    let mut total_seen = 0u64;

    let mut stack: Vec<SharedFd> = vec![root.clone()];
    while let Some(dirfd) = stack.pop() {
        if sampled {
            break;
        }
        // ONE bulk call per dirfd with the remaining budget as `max`.
        // NOTE: real getattrlistbulk consumes the dir offset across calls;
        // FakeFs returns the same first-N children every call, so looping
        // until empty would spin forever — a single bounded call is the
        // portable contract (pal loops internally to satisfy `max`).
        let remaining = (MANIFEST_CAP.saturating_sub(total_seen)).max(1) as usize;
        let batch = fs.bulk_entries(dirfd.as_ref(), remaining)?;
        {
            for e in batch {
                total_seen += 1;
                if total_seen > MANIFEST_CAP {
                    sampled = true;
                    break;
                }
                if e.is_symlink {
                    // symlinks are entries too (never followed)
                    file_count += 1;
                } else if e.is_dir {
                    dir_count += 1;
                    if let Ok(child) = fs.open_dir_at(dirfd.as_ref(), &e.name) {
                        stack.push(child);
                    }
                } else {
                    file_count += 1;
                }
                allocated = allocated.saturating_add(e.allocated_bytes);
                if e.mtime_ns > newest {
                    newest = e.mtime_ns;
                }
                if e.mtime_ns < oldest {
                    oldest = e.mtime_ns;
                }
                let mut h = Sha256::new();
                h.update(e.ino.to_le_bytes());
                h.update(e.logical_data_bytes.to_le_bytes());
                h.update(e.mtime_ns.to_le_bytes());
                per_entry.insert(hex::encode(&h.finalize()[..16]));
            }
        }
    }

    // include the ROOT's own mtime in the window — a dir's mtime is set
    // by child create/delete and can fall outside the descendants' range
    // (observed: root dir mtime ~6ms older than oldest child).
    if let Ok(Some(root_meta)) = fs.stat_path(root.path()) {
        if root_meta.mtime_ns > newest {
            newest = root_meta.mtime_ns;
        }
        if root_meta.mtime_ns < oldest {
            oldest = root_meta.mtime_ns;
        }
    }

    let entries_merkle = if sampled || per_entry.is_empty() {
        // sampled ⇒ merkle is partial; still emit it but flag sampled.
        let mut h = Sha256::new();
        for s in &per_entry {
            h.update(s.as_bytes());
        }
        Some(hex::encode(&h.finalize()))
    } else {
        let mut h = Sha256::new();
        for s in &per_entry {
            h.update(s.as_bytes());
        }
        Some(hex::encode(&h.finalize()))
    };

    Ok(EntryManifest {
        file_count,
        dir_count,
        allocated_bytes: allocated,
        private_bytes_est: None, // GAP: ATTR_CMNEXT_PRIVATESIZE not in BulkEntry
        newest_mtime_ns: if newest == i64::MIN { 0 } else { newest },
        oldest_mtime_ns: if oldest == i64::MAX { 0 } else { oldest },
        root_fingerprint: empty_root_fingerprint(),
        entries_merkle,
        sampled,
    })
}

/// Inputs needed to populate a [`QuarantineEntry`] at INTENT time.
#[derive(Clone, Debug)]
pub struct EntrySeed {
    pub entry_id: String,
    pub plan_id: String,
    pub seq: u32,
    pub original_path: PathBuf,
    pub quarantine_path: PathBuf,
    pub volume: VolumeKey,
    pub fs_fsid: u64,
    pub src_parent_dev: u64,
    pub src_parent_ino: u64,
    pub bytes: u64,
    pub reason: String,
    pub tier_at_scan: Tier,
    pub evidence_hash: String,
    pub manifest: EntryManifest,
    pub quarantined_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Build the QuarantineEntry value (state starts at [`QState::Intent`];
/// journal_seqs filled by the txn as records are appended).
pub fn build_entry(seed: EntrySeed) -> QuarantineEntry {
    QuarantineEntry {
        id: seed.entry_id,
        plan_id: seed.plan_id,
        seq: seed.seq,
        original_path: seed.original_path,
        quarantine_path: seed.quarantine_path,
        volume: seed.volume,
        fs_fsid: seed.fs_fsid,
        src_parent_dev: seed.src_parent_dev,
        src_parent_ino: seed.src_parent_ino,
        bytes: seed.bytes,
        reason: seed.reason,
        tier_at_scan: seed.tier_at_scan,
        evidence_hash: seed.evidence_hash,
        manifest: seed.manifest,
        state: QState::Intent,
        journal_seqs: Vec::new(),
        quarantined_at: seed.quarantined_at,
        expires_at: seed.expires_at,
        restored_at: None,
        purged_at: None,
    }
}

/// `fs_fsid` for a path via `getattrlist(ATTR_CMN_FSID)` — 8 raw bytes
/// packed to u64. Read-only metadata (not a mutation path).
/// GAP: `FsOps`/`FsMeta` do not vend fsid; uses hmcm-macos attrs FFI.
pub fn fsid_for_path(path: &Path) -> u64 {
    use hmcm_macos::attrs::{self, AttrSpec};
    let spec = AttrSpec::new().common(attrs::cmn::FSID);
    match attrs::getattrlist(path, &spec, attrs::fsopt::NOFOLLOW) {
        Ok(set) => set
            .fsid
            .map(|b| {
                let mut v = 0u64;
                for (i, byte) in b.iter().enumerate() {
                    v |= (*byte as u64) << (8 * i);
                }
                v
            })
            .unwrap_or(0),
        Err(_) => 0,
    }
}

/// Parent-dir identity (dev, ino) for restore verification (§8.2).
pub fn parent_identity(fs: &dyn FsOps, parent: &Path) -> Result<(u64, u64), HmcmError> {
    match fs.stat_path(parent)? {
        Some(FsMeta { dev, ino, .. }) => Ok((dev as u64, ino)),
        None => Err(HmcmError::NotFound(format!(
            "src parent {} does not exist",
            parent.display()
        ))),
    }
}

/// Journal-kind helpers re-exported for payload construction.
pub fn qintent_kind() -> &'static str {
    JournalKind::QIntent.as_str()
}
pub fn qcommit_kind() -> &'static str {
    JournalKind::QCommit.as_str()
}
pub fn qabort_kind() -> &'static str {
    JournalKind::QAbort.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_id_format() {
        assert!(is_valid_plan_id("20261203-a1b2c3"));
        assert!(!is_valid_plan_id("20261203-A1B2C3")); // uppercase rejected
        assert!(!is_valid_plan_id("2026120-a1b2c3")); // 7 digits
        assert!(!is_valid_plan_id("202612030-a1b2c3")); // 9 digits
        assert!(!is_valid_plan_id("20261203-a1b2c")); // 5 rand chars
        assert!(!is_valid_plan_id("20261203-a1b2c34")); // 7 rand chars
        assert!(!is_valid_plan_id("abcdefgh-a1b2c3")); // non-digit date
    }

    #[test]
    fn sanitize_ascii() {
        assert_eq!(entry_basename("normal-file.txt"), "normal-file.txt");
        assert_eq!(entry_basename("a b\tc\nd"), "a_b_c_d");
        assert_eq!(
            entry_basename("under_score-dash.dot"),
            "under_score-dash.dot"
        );
    }

    #[test]
    fn sanitize_unicode() {
        // emoji/CJK/space/newline → '_'
        let r = entry_basename(" 🚀 final.txt");
        assert!(r
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-'));
        assert!(r.contains('_'));
        let r2 = entry_basename("");
        assert_eq!(r2, "entry");
    }

    #[test]
    fn sanitize_degenerate() {
        assert_eq!(entry_basename(""), "entry");
        assert_eq!(entry_basename("..."), "entry");
        assert_eq!(entry_basename("   "), "___"); // spaces → underscores, not empty
    }

    #[test]
    fn long_basename_hash_suffix() {
        let long = "a".repeat(300);
        let r = entry_basename(&long);
        assert!(r.len() <= MAX_BASENAME_BYTES + 16, "len={}", r.len());
        assert!(r.contains('-'));
        // uniqueness: two names sharing the 60-byte prefix differ in hash
        let a = format!("{}-AAA", "x".repeat(200));
        let b = format!("{}-BBB", "x".repeat(200));
        assert_ne!(entry_basename(&a), entry_basename(&b));
        // deterministic
        assert_eq!(entry_basename(&long), entry_basename(&long));
    }

    #[test]
    fn entry_file_name_seq_padding() {
        assert_eq!(entry_file_name(7, "foo"), "007-foo");
        assert_eq!(entry_file_name(1234, "foo"), "1234-foo");
    }

    #[test]
    fn rel_and_abs_paths() {
        let rel = quarantine_rel_path("20261203-a1b2c3", 3, "my file.txt");
        assert_eq!(rel, PathBuf::from("20261203-a1b2c3/003-my_file.txt"));
        let abs = quarantine_abs_path(Path::new("/q"), "20261203-a1b2c3", 3, "x").unwrap();
        assert!(abs.ends_with("20261203-a1b2c3/003-x"));
    }

    #[test]
    fn path_length_cap() {
        let deep = format!("/{}/{}", "d".repeat(600), "e".repeat(600));
        let r = quarantine_abs_path(Path::new(&deep), "20261203-a1b2c3", 1, "f");
        assert!(matches!(r, Err(QError::Layout(_))));
    }

    #[test]
    fn parse_layout_roundtrip() {
        let p = Path::new("20261203-a1b2c3/042-report_2024.txt");
        let l = parse_layout(p).unwrap();
        assert_eq!(l.plan_id, "20261203-a1b2c3");
        assert_eq!(l.seq, 42);
        assert_eq!(l.basename, "report_2024.txt");

        assert!(parse_layout(Path::new("20261203-a1b2c3")).is_none()); // 1 comp
        assert!(parse_layout(Path::new("20261203-a1b2c3/042-x/extra")).is_none()); // 3 comps
        assert!(parse_layout(Path::new("badplan/042-x")).is_none());
        assert!(parse_layout(Path::new("20261203-a1b2c3/abc-x")).is_none()); // non-numeric seq
        assert!(parse_layout(Path::new("20261203-a1b2c3/-x")).is_none()); // empty seq
    }

    #[test]
    fn manifest_empty_dir() {
        // FakeFs: empty pinned dir → zero counts, merkle = sha256 of nothing
        let fs = hmcm_testkit::FakeFs::new();
        fs.insert_dir("/root");
        let fd = fs.open_dir_pinned(Path::new("/root")).unwrap();
        let m = compute_manifest_fd(&fs, &fd).unwrap();
        assert_eq!(m.file_count, 0);
        assert_eq!(m.dir_count, 0);
        assert!(!m.sampled);
        assert!(m.entries_merkle.is_some());
    }

    #[test]
    fn manifest_counts_and_merkle() {
        let fs = hmcm_testkit::FakeFs::new();
        fs.insert_dir("/root/sub");
        fs.insert_file("/root/a.txt", b"hello");
        fs.insert_file("/root/sub/b.txt", b"world!");
        let fd = fs.open_dir_pinned(Path::new("/root")).unwrap();
        let m = compute_manifest_fd(&fs, &fd).unwrap();
        assert_eq!(m.file_count, 2);
        assert_eq!(m.dir_count, 1);
        assert!(m.allocated_bytes >= 11);
        assert!(m.entries_merkle.is_some());
        // deterministic across runs
        let fd2 = fs.open_dir_pinned(Path::new("/root")).unwrap();
        let m2 = compute_manifest_fd(&fs, &fd2).unwrap();
        assert_eq!(m.entries_merkle, m2.entries_merkle);
    }
}
