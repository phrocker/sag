//! Authority algebra: privileges, parameter constraints and gates, with their
//! order, meet and subset operations (RFC-0001 section 5, requirement R1).
//!
//! `no_std + alloc`. No dependencies inside or outside the workspace.
//!
//! # The algebra
//!
//! A [`Privilege`] is a resource, an operation, a parameter [`Constraint`]
//! and a set of gates that must all be satisfied:
//!
//! ```text
//! p = (r, o, C, G)
//! p1 <= p2   iff  r1 = r2, o1 = o2, C1 is a subset of C2, G1 is a superset of G2
//! p1 meet p2  =   (r, o, C1 intersect C2, G1 union G2)
//! ```
//!
//! Adding a gate attenuates. A meet whose constraint is empty yields no
//! privilege. An [`Authority`] holds at most one privilege per resource and
//! operation, so intersection and subset are pointwise.
//!
//! # What the order means
//!
//! [`Constraint::meet`] is exact: it denotes precisely the intersection.
//! [`Constraint::le`] is sound: when it returns `true`, every concrete action
//! permitted by the left side is permitted by the right. It is conservative
//! in one direction only, which is the safe one: it may return `false` for a
//! pair that is in fact a subset, and it never returns `true` for a pair that
//! is not.
//!
//! # No comparison operators
//!
//! [`Atom`], [`Constraint`], [`Privilege`] and [`Authority`] deliberately do
//! not implement `PartialOrd`. A derived ordering would compare field by
//! field and have nothing to do with authority, and `a <= b` would compile
//! and silently mean the wrong thing. The authority order is spelled `le`.
//!
//! # What the algebra does not do
//!
//! Values are compared as raw integers and raw strings. A string prefix is a
//! byte prefix: it does not resolve `..`, normalize Unicode or fold case.
//! There are no floating-point constraints. An action argument that no
//! constraint mentions is unconstrained; rejecting unknown parameters is the
//! job of the typed resource interface, not of this crate.
//!
//! Status: algebra implemented. Nothing in this crate grants, stores or
//! checks authority at runtime; that is `sag-model` and `sag-runtime`.

#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

mod authority;
mod constraint;
mod privilege;
mod value;

pub use authority::{Authority, DuplicatePrivilege};
pub use constraint::{Atom, Constraint};
pub use privilege::{Action, GateId, OperationId, Privilege, ResourceId};
pub use value::Value;
