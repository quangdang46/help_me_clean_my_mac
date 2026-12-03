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
