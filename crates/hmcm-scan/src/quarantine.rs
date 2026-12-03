//! Spec §7.5 / §23.4 / bead tnf — `quarantine_move_safe` split predicate.
//!
//! v2.1 split (P0.4 fix): "can `rename()` succeed safely at the FS level?"
//! and "will moving this break a running app?" are DIFFERENT questions —
//! a move can be mechanically possible yet operationally dangerous (or
//! vice versa). [`quarantine_move_safe`] =
//! [`filesystem_move_capable`] ∧ [`operationally_move_safe`]; BOTH are
//! required, and they are evaluated as INDEPENDENT predicates so callers
//! can report WHICH half failed (UNCERTAIN candidates failing the
//! operational half → preserve in place + report, NEVER moved "just in
//! case" — spec §7.5 literal).
//!
//! Pure logic only: NO I/O, NO fs, NO wall-clock. The PAL/scan layer
//! probes everything and fills [`FsFacts`] / [`OpsFacts`]; this module
//! only folds facts into a verdict. Field names are aligned 1:1 with
//! [`crate::veto::DecisionCtx`] so wiring `ctx.quarantine_move_safe` is
//! trivial: `OpsFacts` fields map to `mode`, `coverage`,
//! `lease_index`/`open_files`/`processes`, the move-tolerant class set,
//! and `plan_referenced`.
//!
//! SI-13 note: this predicate can only ever DEMOTE a candidate to
//! preserve-in-place; it never creates eligibility.

use hmcm_core::types::{FsFlags, HARD_VETO_FLAGS};
use hmcm_core::volume::VolumeKey;

// ---------------------------------------------------------------------------
// Constants (spec-cited; choices documented where spec gives no number)
// ---------------------------------------------------------------------------

/// fstypename values supporting `renameatx_np(RENAME_EXCL |
/// RENAME_NOFOLLOW_ANY)` same-volume atomic moves — spec §23.4
/// "fstypename in {apfs,...capable}". Conservative v1 set: APFS variants
/// only. HFS+/exfat/smbfs are NOT assumed capable — the rename probe is
/// the operational verify, but the fstype gate fails closed first.
pub const ATOMIC_MOVE_FSTYPES: &[&str] = &["apfs", "apfsx"];

/// Max canonical-path depth (components) for a movable candidate —
/// aligned with `scan.max_depth: 64` (§28). Spec gives no explicit
/// quarantine-depth limit; we reuse the walk depth budget.
pub const MAX_MOVE_PATH_DEPTH: usize = 64;

/// Max final-component byte length — NAME_MAX on APFS/HFS+ is 255.
/// Spec says "depth/len OK" without numbers; 255 is the filesystem limit.
pub const MAX_MOVE_NAME_BYTES: usize = 255;

// ---------------------------------------------------------------------------
// Facts — plain data the caller fills from the PAL
// ---------------------------------------------------------------------------

/// Filesystem-level facts for ONE candidate → quarantine-root pair.
/// Every field is a pre-probed fact; nothing here performs I/O.
#[derive(Clone, Debug)]
pub struct FsFacts {
    /// `VolumeKey` of the filesystem containing the SOURCE path
    /// (statfs + ATTR_VOL_UUID). Identity, NOT mount path — a remount
    /// can change the path while the UUID stays stable (spec §23.4).
    pub src_volume: VolumeKey,
    /// `VolumeKey` of the RESOLVED quarantine root (post-canonicalization,
    /// firmlinks resolved). Same-volume check is `src_volume ==
    /// qroot_volume` via [`VolumeKey`] equality — never path comparison.
    pub qroot_volume: VolumeKey,
    /// statfs `f_fstypename` of the source ("apfs", …) — checked against
    /// [`ATOMIC_MOVE_FSTYPES`].
    pub src_fstype: String,
    /// `MNT_RDONLY` on the source volume.
    pub src_read_only: bool,
    /// `access(W_OK)` probe on the quarantine root as euid succeeded.
    pub qroot_writable: bool,
    /// Quarantine root owner uid == euid (spec §23.4/§8.2).
    pub qroot_owner_is_euid: bool,
    /// Quarantine root mode == 0700 — v2.2: group-writable REJECTED.
    pub qroot_mode_is_0700: bool,
    /// qroot PARENT is group/world-writable WITHOUT the sticky bit —
    /// symlink-plant risk (spec §23.4, §8.2 rule 2).
    pub qroot_parent_unsafe: bool,
    /// Any symlink component in the resolved quarantine-root path.
    pub qroot_has_symlink_components: bool,
    /// `fs_flags` of the candidate entry itself — must have NO
    /// [`HARD_VETO_FLAGS`] bits (SINGLE shared const, spec v2.2 P0.2 —
    /// dataless/immutable/append/nounlink all covered here).
    pub src_fs_flags: FsFlags,
    /// ANY descendant inside the candidate tree carries a
    /// [`HARD_VETO_FLAGS`] bit — v2.1 descendant rule: trees move whole
    /// or not at all (§7.4 step 2).
    pub tree_has_hard_veto_flags: bool,
    /// Estimated bytes the move will occupy under quarantine
    /// (allocated-bytes estimate, `_est` semantics per SI-11).
    pub estimated_move_bytes: u64,
    /// Per-cycle byte cap — spec §28 `quarantine.max_bytes_per_cycle_gb`
    /// / §23.4 `est_bytes <= max_q_bytes_per_cycle`.
    pub max_bytes_per_cycle: u64,
    /// Component depth of the candidate's canonical path.
    pub src_path_depth: usize,
    /// Byte length of the candidate's final path component.
    pub src_name_len_bytes: usize,
    /// Volume headroom available for the move (effective headroom,
    /// f_bavail-derived — spec §7.1).
    pub volume_headroom_bytes: u64,
    /// Headroom reserve that must REMAIN after the move — mirrors H10
    /// (`avail - reserve >= size`, decide.rs) and §8.3 rule 0
    /// (quarantine defers under pressure; `suspend_on_critical_pressure`).
    pub volume_reserve_bytes: u64,
    /// Plan-id directory creatable via dirfd with mode 0700 (probe result,
    /// spec §23.4 "plan-id dir creatable via dirfd 0700").
    pub plan_dir_creatable: bool,
    /// Rename PROBE on a sibling tmp file actually succeeded — spec §23.4
    /// requires operational verification, not just capability flags.
    pub rename_probe_ok: bool,
}

/// Operational facts — "will moving this break a running app?" (spec
/// §7.5 `operationally_move_safe`). Caller fills from `DecisionCtx`-aligned
/// sources: `mode`, `coverage`, lease index, process/open-file evidence,
/// the move-tolerant class set, and plan references.
#[derive(Clone, Debug)]
pub struct OpsFacts {
    /// `Mode::allows_mutation()` — Observe/FallbackSafe NEVER mutate
    /// (spec §3.2 H12 / SI floor). Maps to `DecisionCtx::mode`.
    pub mode_allows_mutation: bool,
    /// `Coverage::clean_for_safe()` — pids_denied==0, no FSEvents drops,
    /// fd+region sweeps completed, TCC clean (spec §5.1/§21.3).
    /// Maps to `DecisionCtx::coverage`.
    pub coverage_clean_for_safe: bool,
    /// ANY lease with state ≠ expired/released on the path OR an ancestor
    /// (`lease_active_on` semantics, spec §14.2). Maps to
    /// `DecisionCtx::lease_index` + `EvidenceBundle::leases`.
    pub active_lease: bool,
    /// A process holds cwd/fd/mmap/rooted-inside evidence for this path —
    /// matched by DEV+INO, NEVER by path string (rename-race spoofable,
    /// bead tnf). Maps to `DecisionCtx::open_files` +
    /// `EvidenceBundle::processes`.
    pub process_inside: bool,
    /// Artifact class ∈ move_tolerant set — caches/tmp ONLY; explicitly
    /// NOT databases, agent state, or anything with absolute-path
    /// references (`.claude/projects/`, worktrees — spec §7.5).
    /// Caller derives from `ClassAssessment`/adapter class.
    pub class_move_tolerant: bool,
    /// Path referenced by an approved/pending plan item —
    /// `DecisionCtx::plan_referenced`.
    pub plan_referenced: bool,
}

// ---------------------------------------------------------------------------
// The predicates
// ---------------------------------------------------------------------------

/// `filesystem_move_capable(path)` — can `rename()` succeed safely at the
/// FS level? (spec §7.5/§23.4). EVERY clause must hold; any false → the
/// move is mechanically unsafe and the candidate preserves in place.
pub fn filesystem_move_capable(fs: &FsFacts) -> bool {
    // 1. fstype supports atomic no-replace rename (fail closed).
    if !ATOMIC_MOVE_FSTYPES.contains(&fs.src_fstype.as_str()) {
        return false;
    }
    // 2. src and resolved-qroot are the SAME VOLUME — VolumeKey equality,
    //    never mount-path comparison (remount changes path, not UUID).
    if fs.src_volume != fs.qroot_volume {
        return false;
    }
    // 3. destination writable + owned + mode 0700 + safe parent + no
    //    symlink components in qroot (spec §23.4/§8.2).
    if !fs.qroot_writable
        || !fs.qroot_owner_is_euid
        || !fs.qroot_mode_is_0700
        || fs.qroot_parent_unsafe
        || fs.qroot_has_symlink_components
    {
        return false;
    }
    // 4. src volume not read-only.
    if fs.src_read_only {
        return false;
    }
    // 5. NO hard-veto flags on entry or ANY descendant — single shared
    //    HARD_VETO_FLAGS const (covers SF_DATALESS/SF_NOUNLINK/SF_IMMUTABLE/
    //    SF_APPEND/UF_*). Clone/shared-block complications are moot for a
    //    same-volume RENAME (blocks are not copied); dataless is gated here.
    if fs.src_fs_flags.intersects(HARD_VETO_FLAGS) || fs.tree_has_hard_veto_flags {
        return false;
    }
    // 6. size caps: per-cycle byte cap + depth/name length limits.
    if fs.estimated_move_bytes > fs.max_bytes_per_cycle {
        return false;
    }
    if fs.src_path_depth > MAX_MOVE_PATH_DEPTH || fs.src_name_len_bytes > MAX_MOVE_NAME_BYTES {
        return false;
    }
    // 7. headroom: volume must keep `volume_reserve_bytes` AFTER the move
    //    (H10-consistent: avail - reserve >= size; §8.3 quarantine defers
    //    under pressure — it is NEVER emergency reclaim).
    if fs
        .volume_headroom_bytes
        .saturating_sub(fs.estimated_move_bytes)
        < fs.volume_reserve_bytes
    {
        return false;
    }
    // 8. operational FS verifies: plan-id dir creatable + rename probe OK.
    fs.plan_dir_creatable && fs.rename_probe_ok
}

/// `operationally_move_safe(path, coverage)` — will moving break a running
/// app? (spec §7.5). EVERY clause must hold; failing this half means
/// PRESERVE IN PLACE + REPORT — never moved "just in case".
pub fn operationally_move_safe(ops: &OpsFacts) -> bool {
    ops.mode_allows_mutation
        && ops.coverage_clean_for_safe
        && !ops.active_lease
        && !ops.process_inside
        && ops.class_move_tolerant
        && !ops.plan_referenced
}

/// Combined verdict parts — for diagnostics/basis strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveSafety {
    pub filesystem: bool,
    pub operational: bool,
}

impl MoveSafety {
    /// BOTH halves required (spec §7.5).
    pub fn safe(&self) -> bool {
        self.filesystem && self.operational
    }
}

/// Evaluate both halves independently.
pub fn evaluate_move_safety(fs: &FsFacts, ops: &OpsFacts) -> MoveSafety {
    MoveSafety {
        filesystem: filesystem_move_capable(fs),
        operational: operationally_move_safe(ops),
    }
}

/// `quarantine_move_safe(path)` — the bool `DecisionCtx::
/// quarantine_move_safe` consumes (decide.rs §23.4 UNCERTAIN branch).
/// = filesystem_move_capable ∧ operationally_move_safe.
pub fn quarantine_move_safe(fs: &FsFacts, ops: &OpsFacts) -> bool {
    filesystem_move_capable(fs) && operationally_move_safe(ops)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmcm_core::types::FsFlags;

    fn vol(uuid: &str) -> VolumeKey {
        VolumeKey {
            fstypename: "apfs".into(),
            mount_uuid: Some(uuid.into()),
            container_id: None,
            mount_point_display: None,
        }
    }

    /// All-clear FsFacts — every clause satisfied.
    fn ok_fs() -> FsFacts {
        FsFacts {
            src_volume: vol("vol-a"),
            qroot_volume: vol("vol-a"),
            src_fstype: "apfs".into(),
            src_read_only: false,
            qroot_writable: true,
            qroot_owner_is_euid: true,
            qroot_mode_is_0700: true,
            qroot_parent_unsafe: false,
            qroot_has_symlink_components: false,
            src_fs_flags: FsFlags::empty(),
            tree_has_hard_veto_flags: false,
            estimated_move_bytes: 1 << 30,
            max_bytes_per_cycle: 50 << 30,
            src_path_depth: 5,
            src_name_len_bytes: 12,
            volume_headroom_bytes: 100 << 30,
            volume_reserve_bytes: 10 << 30,
            plan_dir_creatable: true,
            rename_probe_ok: true,
        }
    }

    /// All-clear OpsFacts.
    fn ok_ops() -> OpsFacts {
        OpsFacts {
            mode_allows_mutation: true,
            coverage_clean_for_safe: true,
            active_lease: false,
            process_inside: false,
            class_move_tolerant: true,
            plan_referenced: false,
        }
    }

    #[test]
    fn all_clear_is_safe() {
        assert!(quarantine_move_safe(&ok_fs(), &ok_ops()));
        let m = evaluate_move_safety(&ok_fs(), &ok_ops());
        assert!(m.safe() && m.filesystem && m.operational);
    }

    #[test]
    fn filesystem_half_truth_table() {
        // each single-fault FsFacts must fail filesystem_move_capable
        let cases: Vec<(&str, Box<dyn Fn(&mut FsFacts)>)> = vec![
            (
                "fstype",
                Box::new(|f: &mut FsFacts| f.src_fstype = "smbfs".into()),
            ),
            (
                "cross-volume",
                Box::new(|f: &mut FsFacts| f.qroot_volume = vol("vol-b")),
            ),
            (
                "readonly",
                Box::new(|f: &mut FsFacts| f.src_read_only = true),
            ),
            (
                "qroot-not-writable",
                Box::new(|f: &mut FsFacts| f.qroot_writable = false),
            ),
            (
                "qroot-not-euid",
                Box::new(|f: &mut FsFacts| f.qroot_owner_is_euid = false),
            ),
            (
                "qroot-mode",
                Box::new(|f: &mut FsFacts| f.qroot_mode_is_0700 = false),
            ),
            (
                "qroot-parent",
                Box::new(|f: &mut FsFacts| f.qroot_parent_unsafe = true),
            ),
            (
                "qroot-symlink",
                Box::new(|f: &mut FsFacts| f.qroot_has_symlink_components = true),
            ),
            (
                "dataless",
                Box::new(|f: &mut FsFacts| f.src_fs_flags |= FsFlags::SF_DATALESS),
            ),
            (
                "immutable",
                Box::new(|f: &mut FsFacts| f.src_fs_flags |= FsFlags::UF_IMMUTABLE),
            ),
            (
                "over-cycle-cap",
                Box::new(|f: &mut FsFacts| f.estimated_move_bytes = 100 << 30),
            ),
            (
                "too-deep",
                Box::new(|f: &mut FsFacts| f.src_path_depth = MAX_MOVE_PATH_DEPTH + 1),
            ),
            (
                "name-too-long",
                Box::new(|f: &mut FsFacts| f.src_name_len_bytes = MAX_MOVE_NAME_BYTES + 1),
            ),
            (
                "headroom",
                Box::new(|f: &mut FsFacts| f.volume_headroom_bytes = 5 << 30),
            ),
            (
                "no-plan-dir",
                Box::new(|f: &mut FsFacts| f.plan_dir_creatable = false),
            ),
            (
                "rename-probe-fail",
                Box::new(|f: &mut FsFacts| f.rename_probe_ok = false),
            ),
        ];
        for (name, mutate) in cases {
            let mut f = ok_fs();
            mutate(&mut f);
            assert!(!filesystem_move_capable(&f), "case {name} should fail");
            // ops half still fine → combined false, and we can tell why
            let m = evaluate_move_safety(&f, &ok_ops());
            assert!(!m.filesystem && m.operational, "case {name}");
        }
        // descendant veto flag (v2.1 descendant rule)
        let mut f = ok_fs();
        f.tree_has_hard_veto_flags = true;
        assert!(!filesystem_move_capable(&f));
    }

    #[test]
    fn operational_half_truth_table() {
        let cases: Vec<(&str, Box<dyn Fn(&mut OpsFacts)>)> = vec![
            (
                "observe-mode",
                Box::new(|o: &mut OpsFacts| o.mode_allows_mutation = false),
            ),
            (
                "coverage-degraded",
                Box::new(|o: &mut OpsFacts| o.coverage_clean_for_safe = false),
            ),
            (
                "active-lease",
                Box::new(|o: &mut OpsFacts| o.active_lease = true),
            ),
            (
                "process-inside",
                Box::new(|o: &mut OpsFacts| o.process_inside = true),
            ),
            (
                "class-not-tolerant",
                Box::new(|o: &mut OpsFacts| o.class_move_tolerant = false),
            ),
            (
                "plan-referenced",
                Box::new(|o: &mut OpsFacts| o.plan_referenced = true),
            ),
        ];
        for (name, mutate) in cases {
            let mut o = ok_ops();
            mutate(&mut o);
            assert!(!operationally_move_safe(&o), "case {name} should fail");
            let m = evaluate_move_safety(&ok_fs(), &o);
            assert!(m.filesystem && !m.operational, "case {name}");
            assert!(!quarantine_move_safe(&ok_fs(), &o));
        }
    }

    #[test]
    fn cross_product_both_required() {
        // fs-fail × ops-fail matrix spot checks — combined is AND.
        let mut f = ok_fs();
        f.src_fstype = "exfat".into();
        let mut o = ok_ops();
        o.active_lease = true;
        let m = evaluate_move_safety(&f, &o);
        assert!(!m.safe());
        assert!(!m.filesystem && !m.operational);
        // fs ok + ops fail → false (operational half is a HARD stop:
        // preserve in place + report, never moved "just in case")
        assert!(!quarantine_move_safe(&ok_fs(), &o));
        // fs fail + ops ok → false
        assert!(!quarantine_move_safe(&f, &ok_ops()));
    }

    #[test]
    fn volume_key_equality_not_mount_path() {
        // Same uuid, DIFFERENT display mount path → still same volume.
        let mut f = ok_fs();
        let mut qv = vol("vol-a");
        qv.mount_point_display = Some("/Volumes/Remounted".into());
        f.qroot_volume = qv;
        assert!(filesystem_move_capable(&f), "mount path must not matter");
        // Same mount path display but different uuid → different volume.
        let mut f2 = ok_fs();
        let mut qv2 = vol("vol-b");
        qv2.mount_point_display = Some("/same/path".into());
        f2.src_volume.mount_point_display = Some("/same/path".into());
        f2.qroot_volume = qv2;
        assert!(!filesystem_move_capable(&f2));
    }

    #[test]
    fn headroom_reserve_boundary() {
        let mut f = ok_fs();
        // headroom - est == reserve exactly → OK (>=)
        f.volume_headroom_bytes = (10 << 30) + (1 << 30);
        f.volume_reserve_bytes = 10 << 30;
        f.estimated_move_bytes = 1 << 30;
        assert!(filesystem_move_capable(&f));
        // one byte less → fail
        f.volume_headroom_bytes -= 1;
        assert!(!filesystem_move_capable(&f));
    }
}
