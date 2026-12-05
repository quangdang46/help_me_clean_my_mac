// Test doubles mirror production signatures and keep small helpers for future cases.
#![allow(clippy::len_without_is_empty, clippy::should_implement_trait)]
#![allow(clippy::type_complexity)]

//! hmcm-testkit — shared test infrastructure (bead gyn, spec S29/S49).
//!
//! DEV-DEPENDENCY ONLY — never linked into release builds. Provides:
//! - `FakeFs`: in-memory FsOps impl (symlinks, hardlinks, SF_DATALESS,
//!   failpoints, mid-op mutation injector)
//! - `ManualClock`: deterministic Clock for TTL/lease/quarantine tests
//! - `MockVolumeOps`/`SampleScript`: scripted volume samples for forecast
//! - `MockProcOps`: ProcOps with controllable EPERM injection (coverage)
//! - `MockFsEventOps`/`MockNotifyOps`/`MockLaunchdOps`
//! - `GitFixture`: real-git disposable repo/worktree builder
//! - `MockReviewPanel`: scripted reviewer outcomes for quorum tests
//!
//! fixtures/: S49 catalog + gen.sh for programmatic construction.

pub mod benchutil;
pub mod fakeclock;
pub mod fakefs;
pub mod guard;
pub mod mockgit;
pub mod mockreview;
pub mod mocks;
pub mod replay;

pub use fakeclock::{manual_clock, ManualClock, SharedManualClock};
pub use fakefs::{FailPoint, FakeFs, FakeFsInner, FakeNode};
pub use guard::{
    assert_hmcm_env_root_isolated, assert_isolated_test_root, check_isolated_test_root,
    is_real_install_path, isolated_temp_root, real_install_root, resolved_data_root,
    REAL_INSTALL_SUFFIX,
};
pub use mockgit::GitFixture;
pub use mockreview::{MockReviewOutcome, MockReviewPanel, MockReviewer};
pub use mocks::{
    MockEventStream, MockFsEventOps, MockLaunchdOps, MockNotifyOps, MockPal, MockProcOps,
    MockVolumeOps, SampleScript,
};
pub use replay::{
    fixture_from_ledger_records, load_fixture, replay, CaseDecider, CaseOutcome, FieldDiff,
    FixtureMeta, Recorder, ReplayCase, ReplayError, ReplayFixture, ReplayOptions, ReplayReport,
    TierMove, CASE_KIND, FIXTURE_FORMAT_VERSION, HEADER_KIND,
};
