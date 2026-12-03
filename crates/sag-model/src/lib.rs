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
//! # Approvals and the effect lifecycle
//!
//! An action is not performed in one step (requirement R3). `Reserve`
//! admits it and takes hold of one approval for each gate that needs one.
//! `Dispatch` sends it and spends those approvals. `Complete` records what
//! the resource reported, which may be that nobody knows. `Reconcile`
//! settles an uncertain effect. `Release` gives up a reservation.
//!
//! An approval names one gate, one root request and one exact action, and
//! has a deadline. It is spent by at most one dispatched effect. An
//! uncertain effect keeps its approval spent: uncertainty is never treated
//! as "did not happen".
//!
//! # Who approved
//!
//! An approval is a signed statement. The model accepts one only if the
//! signature verifies, under the key the netlist declares for the named
//! approver, over a statement that names the netlist's digest, the gate,
//! the approver, the root request, the exact action, the deadline and a
//! nonce. A statement presented twice is one approval.
//!
//! The key carries its scheme. The one scheme today is a hybrid of Ed25519
//! and ML-DSA-65 (FIPS 204), where both signatures must verify, so that a
//! forger has to break both the elliptic curve and the lattice scheme.
//!
//! The model holds no cryptography: the verifier is passed in
//! ([`State::with_verifier`]), and a state made without one accepts no
//! approval at all. What remains assumed is that the approver's key is
//! held only by the approver and that the verifier is sound.
//!
//! # Signed contexts
//!
//! [`artifact`] is the same derivation rules as signed evidence: each step
//! of a request is a statement signed by the one principal entitled to
//! take it, naming the step before by digest. A verifier holding only the
//! netlist decides whether a context was validly derived. See
//! `docs/rfc/0002-signed-artifacts.md`.
//!
//! # Integrity
//!
//! A domain is what reads and can be misled: a principal on one request,
//! or a long-lived principal across all of them. A request starts its
//! entry domain at the highest integrity level. A domain falls to the
//! level of what it takes in: the result of an operation that yields a
//! level, or a message, which is as trusted as its sender unless the
//! channel vouches for more. It never rises. A gate that demands a level
//! is checked against the domain when an effect is reserved and again when
//! it is sent. Nothing about a gate is taken on the caller's word.
//!
//! # Confidentiality and budgets
//!
//! The same domain also has a confidentiality level: the most confidential
//! thing it has taken in. It starts at the bottom, rises with what it
//! reads and with the messages it receives, and never falls. A channel and
//! an operation each accept data up to a level. A domain that holds more
//! may send there only through a declassifier the netlist declares for
//! that principal and that sink, covering that level, and at most as many
//! times per root request as the declassifier allows. A release that takes
//! an approval adds its gate to the action. A reservation holds its
//! release; cancelling returns it; once sent it stays spent, whatever the
//! outcome. The flow is checked at reservation and again at dispatch.
//!
//! The bound is per root request and counts releases. It does not bound
//! what a system discloses over many requests, and it does not check that
//! one release of a typed field discloses only the bits its declassifier
//! declares: that is the declassifier's own code, which is trusted.
//!
//! # Ending things
//!
//! Terminating a context ends every context derived from it. Revoking a
//! root request ends all of its contexts. Only the context that reserved
//! an effect may release it, until that context is no longer valid.
//!
//! # What this slice does not model yet
//!
//! - The model's own contexts are records, not signed evidence. Signed
//!   contexts are in [`artifact`], which a verifier checks without this
//!   state; the tests hold the two to the same rules. Nothing yet stands
//!   between an agent and a resource and uses both.
//! - Approvals name a request by this model's counter, not by the name of
//!   its signed origin.
//! - Budgets other than release counts (spend, rate, tokens) are not
//!   modeled.
//! - Covert channels: timing, the choice of which action to take, the
//!   existence of a message. A domain that holds ledger data can still
//!   signal through anything it is allowed to do publicly before it reads.
//!
//! This crate supports claims about containment, escalation, injection
//! containment, bounded release, approval integrity and attribution.
//!
//! `no_std + alloc`. No networking, WASM, database or credential code.

#![no_std]

extern crate alloc;

mod accept;
pub mod artifact;
pub mod properties;
mod state;

pub use accept::{accept, Candidate, Reject};
pub use state::{
    approval_statement, step, Approval, ApprovalId, ApprovalUse, Context, ContextId, Domain,
    Effect, EffectId, EffectStatus, Event, LineageId, Outcome, Stamp, State, Verify, Via,
    Violation, APPROVAL_DOMAIN,
};
