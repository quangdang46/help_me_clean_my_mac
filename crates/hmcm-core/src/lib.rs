//! HMCM core: types, traits, pure logic only.
//! NO I/O, NO fs access, NO process access, NO wall-clock
//! (time flows through the `Clock` trait so tests can use `FakeClock`).
//! Only `hmcm-macos` is allowed `unsafe`; nothing here may contain `unsafe`.

pub mod cleaop;
pub mod clock;
pub mod coverage;
pub mod error;
pub mod fingerprint;
pub mod floor;
pub mod forecast;
pub mod lease;
pub mod phrase;
pub mod plan;
pub mod quarantine;
pub mod skipreason;
pub mod traits;
pub mod types;
pub mod verdict;
pub mod volume;
pub mod worktree;

pub use cleaop::*;
pub use clock::*;
pub use coverage::*;
pub use error::*;
pub use fingerprint::*;
pub use floor::*;
pub use forecast::*;
pub use lease::*;
pub use phrase::*;
pub use plan::*;
pub use quarantine::*;
pub use skipreason::*;
// traits::ProcRelation is the process-index relation; verdict::ProcRelation
// is the veto-layer relation. Callers import the module they mean explicitly.
#[allow(ambiguous_glob_reexports)]
pub use traits::*;
pub use types::*;
pub use verdict::*;
pub use volume::*;
pub use worktree::*;
