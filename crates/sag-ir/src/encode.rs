//! Canonical binary encoding.
//!
//! A digest or a signature is only as good as the bytes it covers. This
//! module turns a [`Netlist`], and the authority values inside it, into one
//! fixed byte string, so that equal values give equal bytes and different
//! values give different bytes. The second half is the security property:
//! if two different netlists could encode to the same bytes, a signature
//! over one would also be a signature over the other.
//!
//! # The format
//!
//! SAG defines this format itself. It is not self-describing and has no
//! decoder; it exists to be hashed and signed.
//!
//! * Integers are fixed-width and big-endian: `u8`, `u32`, `u64`, `i64`
//!   (two's complement).
//! * A `bool` is one byte, `0` or `1`.
//! * A byte string or a string is a `u64` length followed by the bytes.
//!   Strings are their UTF-8 bytes, not normalized.
//! * An option is one byte, `0` for none or `1` for some, then the value.
//! * A sequence, set or map is a `u64` count followed by its elements. Sets
//!   and maps are written in their iteration order, which for the ordered
//!   collections used here is sorted. A map entry is its key, then its
//!   value.
//! * A struct is its fields in a fixed order. An enum is a one-byte tag,
//!   different for each variant, then that variant's fields.
//!
//! Nothing of variable length is written without a length or a count in
//! front of it, so the reader of a byte string always knows where each part
//! ends. The one exception is [`Encoder::domain`], which writes a constant.
//! It follows that, within one type, no value's encoding is the beginning
//! of another value's encoding; the tests check this as well.
//!
//! # Keeping it complete
//!
//! Each struct is taken apart with a pattern that names every field, and
//! each enum is matched with no wildcard arm. Adding a field or a variant
//! to the netlist therefore stops this module compiling until the encoding
//! handles it. Two types in `sag-authority` keep their fields private
//! ([`Privilege`] and [`Authority`]) and are encoded through their
//! accessors instead; a field added to either needs a matching change here
//! by hand.
//!
//! That different values encode differently is tested, not proved: see
//! `tests/encode.rs`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use sag_authority::{
    Action, Atom, Authority, Constraint, GateId, OperationId, Privilege, ResourceId, Value,
};

use crate::netlist::{
    Channel, ChannelId, Declassifier, DeclassifierId, DeclassifierKind, FlowTarget, Gate,
    GatePredicate, Identity, Instance, Invariant, Join, Labels, Netlist, Operation, Origin,
    OriginId, ParamType, Principal, PrincipalId, Resource, Sink, VerifyingKey,
};

/// The bytes every encoded netlist starts with. They keep a netlist's
/// encoding from being mistaken for the encoding of any other kind of
/// statement.
pub const NETLIST_DOMAIN: &[u8] = b"SAG-NETLIST\0";

/// Writes values in the canonical encoding.
///
/// Other crates use this to encode their own statements. To stay
/// unambiguous, a statement should start with its own [`domain`] constant,
/// write its fields in a fixed order, and never write variable-length data
/// except through [`bytes`], [`str`], [`seq`] or [`map`].
///
/// [`domain`]: Encoder::domain
/// [`bytes`]: Encoder::bytes
/// [`str`]: Encoder::str
/// [`seq`]: Encoder::seq
/// [`map`]: Encoder::map
#[derive(Clone, Debug, Default)]
pub struct Encoder {
    out: Vec<u8>,
}

impl Encoder {
    /// An encoder with nothing written.
    pub fn new() -> Self {
        Encoder::default()
    }

    /// Writes a domain-separation constant as it is, with no length.
    ///
    /// Use it once, first, with a constant that no other kind of statement
    /// uses and that is not a prefix of another domain constant. Never pass
    /// it data that varies.
    pub fn domain(&mut self, constant: &[u8]) {
        self.out.extend_from_slice(constant);
    }

    /// Writes one byte.
    pub fn u8(&mut self, v: u8) {
        self.out.push(v);
    }

    /// Writes four bytes, big-endian.
    pub fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    /// Writes eight bytes, big-endian.
    pub fn u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    /// Writes eight bytes, big-endian two's complement.
    pub fn i64(&mut self, v: i64) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    /// Writes one byte: `1` for true, `0` for false.
    pub fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    /// Writes a `u64` length, then the bytes.
    pub fn bytes(&mut self, v: &[u8]) {
        self.u64(v.len() as u64);
        self.out.extend_from_slice(v);
    }

    /// Writes a string as its UTF-8 bytes, with a `u64` length first.
    pub fn str(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }

    /// Writes an option: the byte `0` for `None`, or the byte `1` and then
    /// whatever `some` writes for the value.
    pub fn option<T>(&mut self, v: Option<T>, some: impl FnOnce(&mut Encoder, T)) {
        match v {
            None => self.u8(0),
            Some(inner) => {
                self.u8(1);
                some(self, inner);
            }
        }
    }

    /// Writes a sequence: a `u64` count, then whatever `each` writes for
    /// every item, in iteration order.
    ///
    /// The count is the number of items actually written.
    pub fn seq<T>(
        &mut self,
        items: impl IntoIterator<Item = T>,
        mut each: impl FnMut(&mut Encoder, T),
    ) {
        let at = self.out.len();
        self.u64(0);
        let mut count: u64 = 0;
        for item in items {
            each(self, item);
            count += 1;
        }
        self.out[at..at + 8].copy_from_slice(&count.to_be_bytes());
    }

    /// Writes a map: a `u64` count, then whatever `each` writes for every
    /// entry, in iteration order. `each` must write the key and then the
    /// value.
    pub fn map<K, V>(
        &mut self,
        entries: impl IntoIterator<Item = (K, V)>,
        mut each: impl FnMut(&mut Encoder, K, V),
    ) {
        self.seq(entries, |e, (k, v)| each(e, k, v));
    }

    /// Writes any value that has a canonical encoding.
    pub fn value<T: Encode + ?Sized>(&mut self, v: &T) {
        v.encode_into(self);
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.out
    }

    /// Ends the encoding and returns the bytes.
    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

/// A value with a canonical encoding.
///
/// Implementations must be injective: two values that are not equal must
/// write different bytes, and what one value writes must not depend on
/// anything but the value.
pub trait Encode {
    /// Writes this value to `e`.
    fn encode_into(&self, e: &mut Encoder);
}

/// The canonical encoding of one value, with no domain prefix.
///
/// A [`Netlist`] writes its own prefix; for anything else, a caller that
/// hashes or signs the result should build the statement with an
/// [`Encoder`] and start it with [`Encoder::domain`].
pub fn to_bytes<T: Encode + ?Sized>(v: &T) -> Vec<u8> {
    let mut e = Encoder::new();
    v.encode_into(&mut e);
    e.finish()
}

// ---- primitives and collections ----

impl Encode for u32 {
    fn encode_into(&self, e: &mut Encoder) {
        e.u32(*self);
    }
}

impl Encode for u64 {
    fn encode_into(&self, e: &mut Encoder) {
        e.u64(*self);
    }
}

impl Encode for i64 {
    fn encode_into(&self, e: &mut Encoder) {
        e.i64(*self);
    }
}

impl Encode for bool {
    fn encode_into(&self, e: &mut Encoder) {
        e.bool(*self);
    }
}

impl Encode for str {
    fn encode_into(&self, e: &mut Encoder) {
        e.str(self);
    }
}

impl Encode for String {
    fn encode_into(&self, e: &mut Encoder) {
        e.str(self);
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode_into(&self, e: &mut Encoder) {
        e.option(self.as_ref(), |e, v| v.encode_into(e));
    }
}

impl<T: Encode> Encode for Vec<T> {
    fn encode_into(&self, e: &mut Encoder) {
        e.seq(self, |e, v| v.encode_into(e));
    }
}

impl<T: Encode> Encode for BTreeSet<T> {
    fn encode_into(&self, e: &mut Encoder) {
        e.seq(self, |e, v| v.encode_into(e));
    }
}

impl<K: Encode, V: Encode> Encode for BTreeMap<K, V> {
    fn encode_into(&self, e: &mut Encoder) {
        e.map(self, |e, k, v| {
            k.encode_into(e);
            v.encode_into(e);
        });
    }
}

// ---- names ----

macro_rules! encode_name {
    ($($name:ident),* $(,)?) => {$(
        impl Encode for $name {
            fn encode_into(&self, e: &mut Encoder) {
                let $name(name) = self;
                e.str(name);
            }
        }
    )*};
}

encode_name!(
    ResourceId,
    OperationId,
    GateId,
    PrincipalId,
    ChannelId,
    OriginId,
    DeclassifierId,
);

// ---- sag-authority ----

impl Encode for Value {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            Value::Int(i) => {
                e.u8(0);
                e.i64(*i);
            }
            Value::Str(s) => {
                e.u8(1);
                e.str(s);
            }
        }
    }
}

impl Encode for Action {
    fn encode_into(&self, e: &mut Encoder) {
        let Action {
            resource,
            operation,
            args,
        } = self;
        resource.encode_into(e);
        operation.encode_into(e);
        args.encode_into(e);
    }
}

impl Encode for Atom {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            Atom::Set(values) => {
                e.u8(0);
                values.encode_into(e);
            }
            Atom::Range { lo, hi } => {
                e.u8(1);
                e.i64(*lo);
                e.i64(*hi);
            }
            Atom::Prefix(prefix) => {
                e.u8(2);
                e.str(prefix);
            }
        }
    }
}

/// The empty constraint is the byte `0`. Any other constraint is the byte
/// `1` and then its atoms as a map from parameter name to atom, so the
/// constraint every action satisfies is `1` followed by a count of zero.
impl Encode for Constraint {
    fn encode_into(&self, e: &mut Encoder) {
        match self.atoms() {
            None => e.u8(0),
            Some(atoms) => {
                e.u8(1);
                e.map(atoms, |e, param, atom| {
                    e.str(param);
                    atom.encode_into(e);
                });
            }
        }
    }
}

/// Resource, operation, constraint, gates. The fields are private, so this
/// goes through the accessors.
impl Encode for Privilege {
    fn encode_into(&self, e: &mut Encoder) {
        self.resource().encode_into(e);
        self.operation().encode_into(e);
        self.constraint().encode_into(e);
        self.gates().encode_into(e);
    }
}

/// The privileges, in order of resource and operation. Each privilege
/// carries its own resource and operation, so the map key is not repeated.
impl Encode for Authority {
    fn encode_into(&self, e: &mut Encoder) {
        e.seq(self.privileges(), |e, p| p.encode_into(e));
    }
}

// ---- the netlist ----

impl Encode for Labels {
    fn encode_into(&self, e: &mut Encoder) {
        let Labels {
            confidentiality,
            integrity,
        } = self;
        confidentiality.encode_into(e);
        integrity.encode_into(e);
    }
}

impl Encode for Identity {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            Identity::Measured => e.u8(0),
            Identity::External { root } => {
                e.u8(1);
                e.str(root);
            }
        }
    }
}

impl Encode for Instance {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            Instance::PerRequest => e.u8(0),
            Instance::LongLived => e.u8(1),
        }
    }
}

impl Encode for VerifyingKey {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            VerifyingKey::Ed25519MlDsa65 { ed25519, ml_dsa_65 } => {
                e.u8(0);
                e.bytes(ed25519);
                e.bytes(ml_dsa_65);
            }
        }
    }
}

impl Encode for Principal {
    fn encode_into(&self, e: &mut Encoder) {
        let Principal {
            identity,
            instance,
            key,
        } = self;
        identity.encode_into(e);
        instance.encode_into(e);
        key.encode_into(e);
    }
}

impl Encode for ParamType {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            ParamType::Int => e.u8(0),
            ParamType::Str => e.u8(1),
            ParamType::Opaque => e.u8(2),
        }
    }
}

impl Encode for Operation {
    fn encode_into(&self, e: &mut Encoder) {
        let Operation {
            params,
            accepts,
            yields_confidentiality,
            yields_integrity,
        } = self;
        params.encode_into(e);
        accepts.encode_into(e);
        yields_confidentiality.encode_into(e);
        yields_integrity.encode_into(e);
    }
}

impl Encode for Resource {
    fn encode_into(&self, e: &mut Encoder) {
        let Resource { operations } = self;
        operations.encode_into(e);
    }
}

impl Encode for GatePredicate {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            GatePredicate::ApprovalBoundToAction => e.u8(0),
            GatePredicate::ApprovalRenderedTrusted => e.u8(1),
            GatePredicate::IntegrityAtLeast(level) => {
                e.u8(2);
                e.str(level);
            }
        }
    }
}

impl Encode for Gate {
    fn encode_into(&self, e: &mut Encoder) {
        let Gate {
            requires,
            consumes_approval,
            approval_lifetime_secs,
            approvers,
        } = self;
        requires.encode_into(e);
        consumes_approval.encode_into(e);
        approval_lifetime_secs.encode_into(e);
        approvers.encode_into(e);
    }
}

impl Encode for Origin {
    fn encode_into(&self, e: &mut Encoder) {
        let Origin {
            principal,
            entry,
            grant,
        } = self;
        principal.encode_into(e);
        entry.encode_into(e);
        grant.encode_into(e);
    }
}

impl Encode for Channel {
    fn encode_into(&self, e: &mut Encoder) {
        let Channel {
            from,
            to,
            allow,
            carry,
            accepts,
            endorses,
        } = self;
        from.encode_into(e);
        to.encode_into(e);
        allow.encode_into(e);
        carry.encode_into(e);
        accepts.encode_into(e);
        endorses.encode_into(e);
    }
}

impl Encode for Join {
    fn encode_into(&self, e: &mut Encoder) {
        let Join { at, channels } = self;
        at.encode_into(e);
        channels.encode_into(e);
    }
}

impl Encode for Sink {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            Sink::Operation(resource, operation) => {
                e.u8(0);
                resource.encode_into(e);
                operation.encode_into(e);
            }
            Sink::Channel(channel) => {
                e.u8(1);
                channel.encode_into(e);
            }
        }
    }
}

impl Encode for DeclassifierKind {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            DeclassifierKind::TypedField { bits_per_release } => {
                e.u8(0);
                e.u32(*bits_per_release);
            }
            DeclassifierKind::Human { gate } => {
                e.u8(1);
                gate.encode_into(e);
            }
        }
    }
}

impl Encode for Declassifier {
    fn encode_into(&self, e: &mut Encoder) {
        let Declassifier {
            principal,
            from_label,
            to,
            kind,
            releases_per_lineage,
        } = self;
        principal.encode_into(e);
        from_label.encode_into(e);
        to.encode_into(e);
        kind.encode_into(e);
        releases_per_lineage.encode_into(e);
    }
}

impl Encode for FlowTarget {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            FlowTarget::Resource(resource) => {
                e.u8(0);
                resource.encode_into(e);
            }
            FlowTarget::AcceptingAtMost(label) => {
                e.u8(1);
                e.str(label);
            }
        }
    }
}

impl Encode for Invariant {
    fn encode_into(&self, e: &mut Encoder) {
        match self {
            Invariant::NeverDirect {
                principal,
                resource,
                operation,
            } => {
                e.u8(0);
                principal.encode_into(e);
                resource.encode_into(e);
                operation.encode_into(e);
            }
            Invariant::NeverCausesWithout {
                principal,
                resource,
                operation,
                gate,
            } => {
                e.u8(1);
                principal.encode_into(e);
                resource.encode_into(e);
                operation.encode_into(e);
                gate.encode_into(e);
            }
            Invariant::NeverFlowsTo { label, to } => {
                e.u8(2);
                e.str(label);
                to.encode_into(e);
            }
        }
    }
}

/// [`NETLIST_DOMAIN`], then every field in declaration order, `schema`
/// first.
impl Encode for Netlist {
    fn encode_into(&self, e: &mut Encoder) {
        let Netlist {
            schema,
            system,
            version,
            labels,
            principals,
            resources,
            gates,
            origins,
            channels,
            binds,
            joins,
            declassifiers,
            invariants,
        } = self;
        e.domain(NETLIST_DOMAIN);
        schema.encode_into(e);
        system.encode_into(e);
        version.encode_into(e);
        labels.encode_into(e);
        principals.encode_into(e);
        resources.encode_into(e);
        gates.encode_into(e);
        origins.encode_into(e);
        channels.encode_into(e);
        binds.encode_into(e);
        joins.encode_into(e);
        declassifiers.encode_into(e);
        invariants.encode_into(e);
    }
}

impl Netlist {
    /// The canonical encoding of this netlist: [`NETLIST_DOMAIN`], the
    /// schema version, then every other field.
    ///
    /// Equal netlists give equal bytes. Different netlists are meant to
    /// give different bytes; that is tested, not proved.
    pub fn encode(&self) -> Vec<u8> {
        to_bytes(self)
    }
}
