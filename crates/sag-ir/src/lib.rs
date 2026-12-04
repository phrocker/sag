//! The authority netlist: the normalized, versioned description of a system
//! that everything else in SAG consumes (RFC-0001 section 8, requirement R6).
//!
//! A netlist states who exists, what each principal can invoke, what each
//! channel may carry, where lineages begin and with what authority, which
//! gates guard which rights, how labels are ordered, and which invariants
//! the system claims. It holds the invariant declarations themselves, not a
//! record that they passed, so a verifier can re-derive every result from
//! the netlist alone.
//!
//! # Two types, on purpose
//!
//! [`Netlist`] is plain data with public fields: it can be built by hand, by
//! a compiler, or by a test that wants to break it. It promises nothing.
//!
//! [`ValidNetlist`] can only be obtained from [`Netlist::validate`]. Every
//! name in it resolves, every constraint fits its parameter's type, and the
//! structural rules below hold. Code that enforces or analyses authority
//! takes a `ValidNetlist`, so it never has to ask whether a reference
//! dangles.
//!
//! # What validation does not do
//!
//! Validation is well-formedness. It does not check the declared invariants,
//! compute reachability or analyse information flow; that is `sag-analysis`.
//! A valid netlist can still describe an unsafe system.
//!
//! # Encoding and digest
//!
//! [`encode`] defines the canonical byte encoding of a netlist and of the
//! authority values in it. [`Netlist::digest`] and [`ValidNetlist::digest`]
//! are SHA-256 of that encoding. There is no decoder.
//!
//! `no_std + alloc`.

#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

mod digest;
pub mod encode;
mod example_key;
pub mod examples;
mod netlist;
mod validate;

pub use digest::{sha256, Digest};
pub use netlist::{
    Channel, ChannelId, Declassifier, DeclassifierId, DeclassifierKind, FlowTarget, Gate,
    GatePredicate, Identity, Instance, Invariant, Join, Labels, Netlist, Operation, Origin,
    OriginId, ParamType, Principal, PrincipalId, Resource, Sink, VerifyingKey, ML_DSA_65_KEY_LEN,
    SCHEMA_VERSION,
};
pub use validate::{NetlistError, ValidNetlist, Where, MAX_FIELD_BITS};
