//! Executable transition semantics of SAG: the authority core.
//!
//! This crate is the executable specification of how authority moves
//! (RFC-0001 section 5; requirements R2, R7 and R8). A [`State`] holds the
//! contexts that exist and the effects that have been admitted. An
//! [`Event`] is something a participant attempts. [`step`] either returns
//! the next state or a [`Violation`] saying why the attempt was refused.
//!
//! # The agent is arbitrary
//!
//! Nothing here assumes a well-behaved guest. Every event may be attempted
//! at any time with any arguments: a continuation over a channel the sender
//! is not on, a request for more authority than the sender holds, a join of
//! unrelated lineages, an action outside every bound. The model's job is to
//! refuse those, and the properties in [`properties`] must hold in every
//! state reachable by any sequence of events.
//!
//! # One predicate for continuation
//!
//! [`accept`] decides whether a continuation may proceed. It is a pure
//! function of three inputs: the netlist, the predecessor context and the
//! candidate. It reads no other state. That is what allows a later change to
//! evaluate the same predicate over signed artifacts (requirement R8).
//! Whether the predecessor is still *valid* (unexpired, not revoked, from
//! this incarnation) is a separate, stateful question answered by
//! [`State::is_valid`].
//!
//! # What this slice does not model yet
//!
//! - Gates are abstract: an invocation states which gates it claims are
//!   satisfied. Approvals, nonces and their single use are not modeled.
//! - There is one atomic `Invoke`. The effect lifecycle of requirement R3
//!   (reserve, dispatch, complete, uncertain) is not modeled.
//! - Labels, declassification and budgets (R4, R5) are not modeled.
//!
//! Those arrive in later changes. Until then this crate supports claims
//! about containment, escalation and attribution only.
//!
//! `no_std + alloc`. No networking, WASM, database or credential code.

#![no_std]

extern crate alloc;

mod accept;
pub mod properties;
mod state;

pub use accept::{accept, Candidate, Reject};
pub use state::{step, Context, ContextId, Effect, Event, LineageId, State, Via, Violation};
