//! Evidence assembly — spec §5.1 / §21.4 (bead q6j).
//!
//! [`assemble_evidence`] folds the per-candidate outputs of the walker
//! (E4.1), classifier (E4.3), veto evaluation (E4.4), process-evidence FFI
//! (E3.5) and git/worktree evidence (E7) into ONE complete
//! [`hmcm_core::verdict::EvidenceBundle`] ready for:
//!   (a) the tier decision function `decide()` (E4.7),
//!   (b) persistence as a `candidate` ledger record (E2.3 / §22.3),
//!   (c) serialization into a review bundle (§23.8) when dual-review fires.
//!
//! SI-11 honest accounting: every estimate field is `_est`-suffixed in the
//! type system AND in every serialized form produced here. The estimate
//! disclaimer is stamped into ledger/review payloads so logs/CLI renders
//! can never present `reclaimable_bytes_est` as a measurement.
//!
//! Pure logic only: NO I/O, NO fs, NO wall-clock. `collected_at` comes
//! from an injected [`Timestamp`] (caller obtains it via `Clock::wall()`)
//! — this module never reads the clock itself.

use std::path::{Path, PathBuf};

use hmcm_core::clock::Timestamp;
use hmcm_core::coverage::Coverage;
use hmcm_core::fingerprint::PathFingerprint;
use hmcm_core::types::{EntryKind, FsFlags};
use hmcm_core::verdict::{
    EvidenceBundle, GitEvidence, LeaseRef, ProcessRef, StructuralSignals, Verdict,
};
use hmcm_core::volume::VolumeKey;
use serde_json::{Map, Value};

use crate::classify::Classification;

/// SI-11 disclaimer stamped wherever an estimate is serialized.
pub const ESTIMATE_NOTE: &str =
    "reclaimable_bytes_est is an ESTIMATE (clone/sparse/dedup-aware upper bound); \
     measured statfs deltas are the only authoritative reclaim figures";

/// Walker output for ONE candidate (E4.1). The walker owns all I/O —
/// canonicalization, fd-relative enumeration, getattrlistbulk metadata —
/// and hands us plain data.
#[derive(Clone, Debug)]
pub struct CandidateWalk {
    /// Display/original path as discovered.
    pub path: PathBuf,
    /// Canonical path (realpath — resolves symlinks AND firmlinks).
    /// If empty, [`assemble_evidence`] falls back to `path`.
    pub canonical: PathBuf,
    pub kind: EntryKind,
    /// Aggregate/entry fs flags (walker may OR descendant flags for trees —
    /// see `descendant_audit` on Classification for the per-entry detail).
    pub fs_flags: FsFlags,
    /// derived SF_DATALESS.
    pub dataless: bool,
    /// Logical size (st_size / ATTR_FILE_TOTALSIZE summed for trees).
    pub size_bytes: u64,
    /// Allocated bytes upper bound (st_blocks*512 / ALLOCSIZE summed).
    pub allocated_bytes: u64,
    /// ESTIMATE — clone/sparse/dedup-aware reclaimable figure. Always
    /// rendered with the `_est` suffix and [`ESTIMATE_NOTE`].
    pub reclaimable_bytes_est: u64,
    /// Newest FILE mtime inside the tree (dir mtimes ignored, §23.2).
    pub newest_file_mtime: Option<Timestamp>,
    pub file_count: u64,
    /// Structural signals observed during the walk (Cargo.toml,
    /// package.json, CACHEDIR.TAG, …) — classifier step-6 inputs.
    pub structural: StructuralSignals,
    /// Volume identity — VolumeKey, NEVER st_dev (§21.2).
    pub volume: VolumeKey,
    /// Scan-time fingerprint for exec-time revalidation (SI-2).
    pub fingerprint: Option<PathFingerprint>,
}

impl CandidateWalk {
    /// Convenience constructor for file candidates from a single FsMeta.
    /// Dirs should be built by the walker's aggregation instead.
    pub fn from_meta(
        path: PathBuf,
        canonical: PathBuf,
        meta: &hmcm_core::types::FsMeta,
        volume: VolumeKey,
    ) -> Self {
        CandidateWalk {
            path,
            canonical: canonical.clone(),
            kind: meta.kind,
            fs_flags: meta.fs_flags,
            dataless: meta.dataless,
            size_bytes: meta.logical_allfork_bytes.max(meta.logical_data_bytes),
            allocated_bytes: meta.allocated_bytes,
            reclaimable_bytes_est: meta.private_bytes_est.unwrap_or(meta.allocated_bytes),
            newest_file_mtime: if meta.mtime_ns > 0 {
                Some(Timestamp::from_millis(meta.mtime_ns / 1_000_000))
            } else {
                None
            },
            file_count: 1,
            structural: StructuralSignals::default(),
            volume,
            fingerprint: Some(PathFingerprint::from_meta(
                canonical.clone(),
                meta,
                Timestamp::default(),
            )),
        }
    }
}

/// Everything [`assemble_evidence`] needs beyond the walk itself.
#[derive(Clone, Debug)]
pub struct EvidenceInputs {
    /// Walker output for this candidate.
    pub walk: CandidateWalk,
    /// Classifier output (classify::Classifier::classify).
    pub classification: Classification,
    /// Process evidence from the same-uid sweep (E3.5) — ProcessRef rows
    /// whose cwd/exe/mmap/vnode intersect the candidate.
    pub processes: Vec<ProcessRef>,
    /// Git/worktree evidence from the E7 collector, when applicable.
    pub git: Option<GitEvidence>,
    /// Active/overlapping leases on the path or ancestors.
    pub leases: Vec<LeaseRef>,
    /// Coverage object for this scan cycle (§5.1). Attached VERBATIM —
    /// decide() enforces the SI-6 ceiling via `coverage.tier_ceiling()`.
    pub coverage: Coverage,
    /// `collected_at` — injected clock output (`clock.wall()`). This
    /// module performs NO wall-clock reads.
    pub collected_at: Timestamp,
}

/// Canonical-path resolution rule (spec §5.1: canonical resolves
/// firmlinks + symlinks). The walker is authoritative; we only defend
/// against an empty canonical by falling back to `path`.
pub fn resolve_canonical(path: &Path, canonical: &Path) -> PathBuf {
    if canonical.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        canonical.to_path_buf()
    }
}

/// Assemble the complete [`EvidenceBundle`] for one candidate.
///
/// Field-completeness contract (spec §5.1/§21.4): every field of
/// EvidenceBundle is populated from exactly one named input — see the
/// match in tests. `reclaimable_bytes_est` keeps its `_est` name; the
/// estimate disclaimer travels with every serialization.
pub fn assemble_evidence(inputs: EvidenceInputs) -> EvidenceBundle {
    let EvidenceInputs {
        walk,
        classification,
        processes,
        git,
        leases,
        coverage,
        collected_at,
    } = inputs;

    let canonical = resolve_canonical(&walk.path, &walk.canonical);

    // dataless: explicit flag OR SF_DATALESS bit (belt & suspenders —
    // the walker derives `dataless` from fs_flags but we never trust a
    // single source for a never-read guarantee).
    let dataless = walk.dataless
        || walk
            .fs_flags
            .contains(hmcm_core::types::FsFlags::SF_DATALESS);

    EvidenceBundle {
        path: walk.path,
        canonical,
        fingerprint: walk.fingerprint,
        category: classification.category.clone(),
        size_bytes: walk.size_bytes,
        allocated_bytes: walk.allocated_bytes,
        reclaimable_bytes_est: walk.reclaimable_bytes_est,
        newest_file_mtime: walk.newest_file_mtime,
        file_count: walk.file_count,
        structural: walk.structural,
        git,
        processes,
        leases,
        fs_flags: walk.fs_flags,
        dataless,
        volume: walk.volume,
        coverage,
        adapter_class: classification.adapter_class,
        collected_at,
    }
}

/// Serialize an [`EvidenceBundle`] to a JSON value for review bundles
/// (§23.8 `build_evidence_bundle`). JSON-safe and bounded by serde.
/// The estimate note is embedded so reviewers see the caveat inline.
pub fn bundle_to_json(bundle: &EvidenceBundle) -> serde_json::Result<Value> {
    let mut v = serde_json::to_value(bundle)?;
    if let Value::Object(ref mut map) = v {
        map.insert(
            "estimate_note".to_string(),
            Value::String(ESTIMATE_NOTE.to_string()),
        );
    }
    Ok(v)
}

/// Build the `candidate` ledger-record PAYLOAD (spec §22.3 kind="candidate";
/// store wraps it in the {v,kind,seq,ts,mono_ms,prev_hash,crc32c} envelope).
///
/// Required fields per §22.3: id, path, canonical, category, size,
/// allocated, reclaimable_est, certainty, tier, confidence, basis, factors,
/// vetoes, evidence_hash, fs_flags, dataless.
///
/// SI-11: the estimate field is emitted as `reclaimable_est` (already
/// `_est`-suffixed) AND `estimate_note` is always present.
pub fn to_ledger_candidate(
    bundle: &EvidenceBundle,
    verdict: &Verdict,
    candidate_id: &str,
    evidence_hash: &str,
) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), Value::String(candidate_id.to_string()));
    m.insert(
        "path".into(),
        Value::String(bundle.path.to_string_lossy().to_string()),
    );
    m.insert(
        "canonical".into(),
        Value::String(bundle.canonical.to_string_lossy().to_string()),
    );
    m.insert(
        "category".into(),
        Value::String(bundle.category.as_str().to_string()),
    );
    m.insert("size".into(), Value::from(bundle.size_bytes));
    m.insert("allocated".into(), Value::from(bundle.allocated_bytes));
    // ESTIMATE — `_est` suffix is the SI-11 label; never renamed to a
    // measurement-looking key.
    m.insert(
        "reclaimable_est".into(),
        Value::from(bundle.reclaimable_bytes_est),
    );
    m.insert(
        "estimate_note".into(),
        Value::String(ESTIMATE_NOTE.to_string()),
    );
    m.insert(
        "certainty".into(),
        Value::String(verdict.certainty.as_str().to_string()),
    );
    m.insert(
        "tier".into(),
        Value::String(verdict.tier.as_str().to_string()),
    );
    m.insert("confidence".into(), serde_json::json!(verdict.confidence));
    m.insert("basis".into(), Value::String(verdict.basis.clone()));
    m.insert(
        "factors".into(),
        serde_json::to_value(&verdict.factors).unwrap_or(Value::Null),
    );
    m.insert(
        "vetoes".into(),
        Value::Array(
            verdict
                .vetoes
                .iter()
                .map(|v| Value::String(v.as_str().to_string()))
                .collect(),
        ),
    );
    m.insert(
        "evidence_hash".into(),
        Value::String(evidence_hash.to_string()),
    );
    m.insert(
        "fs_flags".into(),
        Value::String(format!("{:#x}", bundle.fs_flags.bits())),
    );
    m.insert("dataless".into(), Value::Bool(bundle.dataless));
    m.insert(
        "collected_at_ms".into(),
        Value::from(bundle.collected_at.as_millis()),
    );
    m.insert(
        "coverage".into(),
        serde_json::to_value(&bundle.coverage).unwrap_or(Value::Null),
    );
    if let Some(class) = bundle.adapter_class {
        m.insert(
            "adapter_class".into(),
            Value::String(class.as_str().to_string()),
        );
    }
    Value::Object(m)
}

/// Audit-status → ledger note helper: when a tree candidate carried a
/// descendant-audit result, stamp it so the SAFE/Never claim is traceable
/// after the fact (§23.3 v2.2: "result stamped on op").
pub fn audit_stamp(classification: &Classification) -> Option<Value> {
    classification.audit_status.map(|s| {
        serde_json::json!({
            "audit_status": format!("{:?}", s),
            "tree_audit_required": classification.tree_audit_required,
        })
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{ClassOutcome, Classification, ClassifyStep};
    use hmcm_core::clock::Timestamp;
    use hmcm_core::skipreason::SkipReason;
    use hmcm_core::verdict::{
        AdapterClass, ArtifactCategory, Certainty, ReviewLevel, Tier, Verdict,
    };
    use std::ffi::OsString;
    use std::path::PathBuf;

    fn walk() -> CandidateWalk {
        CandidateWalk {
            path: PathBuf::from("/proj/target"),
            canonical: PathBuf::from("/private/proj/target"),
            kind: EntryKind::Dir,
            fs_flags: FsFlags::empty(),
            dataless: false,
            size_bytes: 1_000_000,
            allocated_bytes: 900_000,
            reclaimable_bytes_est: 750_000,
            newest_file_mtime: Some(Timestamp::from_millis(1_700_000_000_000)),
            file_count: 42,
            structural: StructuralSignals {
                has_cargo_toml: true,
                has_cachedir_tag: true,
                ..Default::default()
            },
            volume: VolumeKey {
                fstypename: "apfs".into(),
                mount_uuid: Some("vol-uuid".into()),
                container_id: Some("ctr".into()),
                mount_point_display: Some(PathBuf::from("/")),
            },
            fingerprint: None,
        }
    }

    fn classification() -> Classification {
        Classification {
            outcome: ClassOutcome::Candidate,
            step: ClassifyStep::Adapter,
            category: ArtifactCategory::new("rust"),
            adapter_class: Some(AdapterClass::Regenerable),
            certainty: Certainty::Likely,
            deterministic: true,
            action: Some(crate::classify::AdapterAction::DeleteTree),
            v1_uncertain_only: true,
            tree_audit_required: true,
            min_idle_days: Some(7.0),
            active_process_names: vec!["cargo".into()],
            factors: vec![],
            vetoes: vec![],
            rule_id: Some("adapter:rust/target".into()),
            audit_status: Some(crate::classify::AuditStatus::Clean),
            basis: "test".into(),
        }
    }

    fn coverage() -> Coverage {
        Coverage {
            pids_seen: 10,
            pids_denied: 0,
            fd_sweep_completed: true,
            region_sweep_completed: true,
            fsevents_dropped: false,
            tcc: Default::default(),
            network_volumes_skipped: 0,
            scan_completed_at: Timestamp::from_millis(1_800_000_000_000),
            roots_covered: vec![PathBuf::from("/")],
            root_windows: vec![],
            subtrees_skipped_budget: 0,
            subtrees_scan_error: 0,
        }
    }

    fn inputs() -> EvidenceInputs {
        EvidenceInputs {
            walk: walk(),
            classification: classification(),
            processes: vec![ProcessRef {
                pid: 123,
                start_time_ns: 1,
                boot_uuid: Some("boot".into()),
                comm: "cargo".into(),
                relation: hmcm_core::verdict::ProcRelation::CwdInside,
            }],
            git: Some(GitEvidence {
                is_worktree: false,
                dirty: Some(false),
                ..Default::default()
            }),
            leases: vec![LeaseRef {
                owner: "devin".into(),
                session_id: Some("s1".into()),
                expires_at: Timestamp::from_millis(1_900_000_000_000),
                state: "active".into(),
            }],
            coverage: coverage(),
            collected_at: Timestamp::from_millis(1_800_000_000_000),
        }
    }

    #[test]
    fn assemble_populates_every_bundle_field() {
        let b = assemble_evidence(inputs());
        assert_eq!(b.path, PathBuf::from("/proj/target"));
        assert_eq!(b.canonical, PathBuf::from("/private/proj/target"));
        assert_eq!(b.category.as_str(), "rust");
        assert_eq!(b.adapter_class, Some(AdapterClass::Regenerable));
        assert_eq!(b.size_bytes, 1_000_000);
        assert_eq!(b.allocated_bytes, 900_000);
        assert_eq!(b.reclaimable_bytes_est, 750_000);
        assert_eq!(b.file_count, 42);
        assert!(b.structural.has_cargo_toml);
        assert!(b.git.is_some());
        assert_eq!(b.processes.len(), 1);
        assert_eq!(b.leases.len(), 1);
        assert_eq!(b.volume.fstypename, "apfs");
        assert_eq!(b.coverage.pids_denied, 0);
        assert_eq!(b.collected_at, Timestamp::from_millis(1_800_000_000_000));
        assert!(!b.dataless);
    }

    #[test]
    fn canonical_falls_back_to_path_when_empty() {
        let mut inp = inputs();
        inp.walk.canonical = PathBuf::new();
        let b = assemble_evidence(inp);
        assert_eq!(b.canonical, b.path);
    }

    #[test]
    fn dataless_derived_from_flag_or_bits() {
        let mut inp = inputs();
        inp.walk.dataless = false;
        inp.walk.fs_flags = FsFlags::SF_DATALESS;
        let b = assemble_evidence(inp);
        assert!(b.dataless);
    }

    #[test]
    fn ledger_candidate_has_all_required_fields_and_est_label() {
        let b = assemble_evidence(inputs());
        let v = Verdict {
            tier: Tier::Uncertain,
            certainty: Certainty::Likely,
            confidence: 0.7,
            basis: "adapter rust target; v1-narrowed".into(),
            alternatives: vec![],
            factors: vec![],
            vetoes: vec![],
            requires_review: ReviewLevel::None,
            safe_eligible: false,
            quarantine_eligible: true,
            policy_rule_id: None,
        };
        let payload = to_ledger_candidate(&b, &v, "cand-1", "hash123");
        let obj = payload.as_object().unwrap();
        for key in [
            "id",
            "path",
            "canonical",
            "category",
            "size",
            "allocated",
            "reclaimable_est",
            "certainty",
            "tier",
            "confidence",
            "basis",
            "factors",
            "vetoes",
            "evidence_hash",
            "fs_flags",
            "dataless",
        ] {
            assert!(obj.contains_key(key), "missing ledger field {key}");
        }
        // SI-11: estimate labeled — key has _est suffix AND note present
        assert!(obj.contains_key("estimate_note"));
        assert_eq!(obj["reclaimable_est"], serde_json::json!(750_000));
        assert_eq!(obj["tier"], "uncertain");
    }

    #[test]
    fn bundle_json_embeds_estimate_note() {
        let b = assemble_evidence(inputs());
        let v = bundle_to_json(&b).unwrap();
        assert_eq!(v["estimate_note"], serde_json::json!(ESTIMATE_NOTE));
        assert!(v["reclaimable_bytes_est"].is_u64());
    }

    #[test]
    fn estimate_fields_never_measurement_named() {
        // Guard against regressions: serialized bundle must not contain a
        // bare "reclaimable_bytes" key without the _est suffix.
        let b = assemble_evidence(inputs());
        let v = serde_json::to_value(&b).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert!(keys.contains(&&"reclaimable_bytes_est".to_string()));
        assert!(!keys.contains(&&"reclaimable_bytes".to_string()));
    }

    #[test]
    fn no_wall_clock_dependency() {
        // collected_at is exactly the injected Timestamp — no hidden now().
        let inp = inputs();
        let expected = inp.collected_at;
        let b = assemble_evidence(inp);
        assert_eq!(b.collected_at, expected);
    }

    #[test]
    fn audit_stamp_present_for_audited_tree() {
        let c = classification();
        let s = audit_stamp(&c).unwrap();
        assert_eq!(s["tree_audit_required"], true);
        assert!(s["audit_status"].is_string());
    }

    #[test]
    fn resolve_canonical_prefers_canonical() {
        let p = PathBuf::from("/a/b");
        let c = PathBuf::from("/x/y");
        assert_eq!(resolve_canonical(&p, &c), PathBuf::from("/x/y"));
    }

    #[test]
    fn from_meta_builds_walk() {
        let meta = hmcm_core::types::FsMeta {
            name: OsString::from("f.bin"),
            kind: EntryKind::File,
            logical_data_bytes: 100,
            logical_allfork_bytes: 120,
            allocated_bytes: 110,
            private_bytes_est: Some(50),
            fs_flags: FsFlags::empty(),
            dataless: false,
            mtime_ns: 1_700_000_000_000_000_000,
            ino: 1,
            dev: 1,
            ..Default::default()
        };
        let w = CandidateWalk::from_meta(
            PathBuf::from("/p/f.bin"),
            PathBuf::from("/p/f.bin"),
            &meta,
            VolumeKey::default(),
        );
        assert_eq!(w.reclaimable_bytes_est, 50); // private_bytes_est preferred
        assert_eq!(w.size_bytes, 120);
        assert_eq!(w.file_count, 1);
    }
}
