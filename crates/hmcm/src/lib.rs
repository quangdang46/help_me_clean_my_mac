// Spec-note formatting and test-fixture shapes are intentional; keep clippy
// focused on correctness in the daemon and safety gates.
#![allow(clippy::doc_lazy_continuation, clippy::doc_overindented_list_items)]
#![allow(clippy::needless_range_loop, clippy::len_without_is_empty)]
#![cfg_attr(
    test,
    allow(clippy::cloned_ref_to_slice_refs, clippy::field_reassign_with_default)
)]

//! hmcm — HMCM binary crate: daemon, CLI, IPC server/client, hooks, doctor.
//!
//! Spec §159 places the agent/lease/hooks subsystem under `hmcm::agent`.
//! `src/main.rs` remains the thin binary entrypoint; all reusable logic
//! lives here so hooks/daemon/tests can link the library.

pub mod agent;
pub mod ipc;
pub mod paths;
pub mod policy;
pub mod scheduler;
pub mod verify_pass;
pub mod worktree_ops;
