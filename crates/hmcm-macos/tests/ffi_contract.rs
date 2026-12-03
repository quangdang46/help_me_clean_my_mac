//! Non-live contract tests for hmcm-macos (bead 158):
//! FFI bit-value assertions and cross-crate invariants that must hold
//! without touching real hardware.
//!
//! - HARD_VETO_FLAGS bit values vs sys/stat.h (E1.2/E0.3 compile-time
//!   assertion, exercised through the macOS crate's flag surface)
//! - FsMeta::has_hard_veto agreement with the walker-facing helpers

use hmcm_core::traits::FsOps;
use hmcm_core::types::{EntryKind, FsFlags, FsIdentity, FsMeta, HARD_VETO_FLAGS};
use hmcm_core::volume::VolumeId;

/// The exact bit pattern HARD_VETO_FLAGS must carry — pinned against
/// XNU sys/stat.h values declared in hmcm_core::types::FsFlags.
/// If someone reorders or drops a veto bit, this fails at compile/test
/// time rather than silently changing cleaner behavior.
#[test]
fn hard_veto_flags_exact_bit_pattern() {
    const EXPECTED: u32 = FsFlags::SF_DATALESS.bits()
        | FsFlags::SF_NOUNLINK.bits()
        | FsFlags::SF_IMMUTABLE.bits()
        | FsFlags::SF_APPEND.bits()
        | FsFlags::UF_IMMUTABLE.bits()
        | FsFlags::UF_APPEND.bits();
    assert_eq!(HARD_VETO_FLAGS.bits(), EXPECTED);
    // and the literal values, so a typo in FsFlags itself is caught:
    // SF_DATALESS 0x4000_0000, SF_NOUNLINK 0x0010_0000,
    // SF_IMMUTABLE 0x0002_0000, SF_APPEND 0x0004_0000,
    // UF_IMMUTABLE 0x2, UF_APPEND 0x4
    assert_eq!(HARD_VETO_FLAGS.bits(), 0x4016_0006);
}

#[test]
fn hard_veto_excludes_informational_flags() {
    // SF_FIRMLINK resolves-then-rechecks (NOT a veto), SF_RESTRICTED /
    // SF_SNAPSHOT / SF_ARCHIVED are informational per spec §21.1.
    for f in [
        FsFlags::SF_FIRMLINK,
        FsFlags::SF_RESTRICTED,
        FsFlags::SF_SNAPSHOT,
        FsFlags::SF_ARCHIVED,
        FsFlags::UF_NODUMP,
        FsFlags::UF_HIDDEN,
        FsFlags::UF_COMPRESSED,
    ] {
        assert!(
            !HARD_VETO_FLAGS.contains(f),
            "{f:?} must not be a hard veto"
        );
    }
}

fn meta_with_flags(bits: u32) -> FsMeta {
    FsMeta {
        fs_flags: FsFlags::from_bits_truncate(bits),
        ..FsMeta::default()
    }
}

#[test]
fn has_hard_veto_matrix() {
    // every veto bit alone triggers
    for bit in [
        FsFlags::SF_DATALESS.bits(),
        FsFlags::SF_NOUNLINK.bits(),
        FsFlags::SF_IMMUTABLE.bits(),
        FsFlags::SF_APPEND.bits(),
        FsFlags::UF_IMMUTABLE.bits(),
        FsFlags::UF_APPEND.bits(),
    ] {
        assert!(
            meta_with_flags(bit).has_hard_veto(),
            "bit {bit:#x} must veto"
        );
    }
    // clean file does not
    assert!(!meta_with_flags(0).has_hard_veto());
    // informational-only does not
    assert!(
        !meta_with_flags(FsFlags::SF_FIRMLINK.bits() | FsFlags::SF_SNAPSHOT.bits()).has_hard_veto()
    );
}

#[test]
fn pal_type_surface_is_object_safe() {
    // Compile-time proof the PAL traits stay object-safe for the daemon's
    // dyn dispatch (FsOps/ProcOps/VolumeOps are used as trait objects).
    fn _assert<T: FsOps + ?Sized>() {}
    _assert::<dyn FsOps>();
    let _ = EntryKind::File;
    let _ = FsIdentity::default();
    let _ = VolumeId::default();
}
