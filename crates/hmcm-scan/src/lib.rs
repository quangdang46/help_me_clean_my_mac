// Spec-shaped planner/reviewer signatures and hand-formatted spec notes are
// intentional; keep clippy focused on correctness.
#![allow(clippy::doc_lazy_continuation, clippy::too_many_arguments)]
#![allow(clippy::type_complexity)]
#![cfg_attr(test, allow(clippy::field_reassign_with_default))]

// scaffold — implementation in progress
pub mod adapter_toml;
pub mod adapters;
pub mod classify;
pub mod conformal;
pub mod decide;
pub mod evidence;
pub mod forecast;
pub mod pressure;
pub mod quarantine;
pub mod replayctx;
pub mod review;
pub mod stowaway;
pub mod veto;
pub mod walker;
pub mod walkfd;
pub mod worktree;
pub mod worktree_fsm;
