//! The netlist data model. Plain data; see [`crate::ValidNetlist`] for the
//! checked form.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use sag_authority::{Authority, GateId, OperationId, ResourceId};

/// Version of the netlist schema defined by this crate.
pub const SCHEMA_VERSION: u32 = 1;

macro_rules! name_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub String);

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                $name(String::from(s))
            }
        }
    };
}

name_type!(
    /// Names a principal.
    PrincipalId
);
name_type!(
    /// Names a channel between two principals.
    ChannelId
);
name_type!(
    /// Names an origin: a place where lineages begin.
    OriginId
);
name_type!(
    /// Names a declassifier.
    DeclassifierId
);

/// A system description in normalized form.
///
/// All collections are ordered maps or sets, so two netlists that declare
/// the same things are equal regardless of declaration order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Netlist {
    /// Schema version this netlist was written for.
    pub schema: u32,
    /// System name.
    pub system: String,
    /// System version, chosen by its author.
    pub version: u32,
    /// The two label orders.
    pub labels: Labels,
    /// Every principal.
    pub principals: BTreeMap<PrincipalId, Principal>,
    /// Every resource and its operations.
    pub resources: BTreeMap<ResourceId, Resource>,
    /// Every gate.
    pub gates: BTreeMap<GateId, Gate>,
    /// Where lineages begin, and with what authority: `G(o)`.
    pub origins: BTreeMap<OriginId, Origin>,
    /// Channels and what each may carry: `K(c)`.
    pub channels: BTreeMap<ChannelId, Channel>,
    /// What each principal can itself invoke: `I(p)`. A principal with no
    /// entry can invoke nothing.
    pub binds: BTreeMap<PrincipalId, Authority>,
    /// Declared join points. A join anywhere else is rejected by the model.
    pub joins: BTreeSet<Join>,
    /// Declared releases of labeled data.
    pub declassifiers: BTreeMap<DeclassifierId, Declassifier>,
    /// The invariants the system claims, in normalized form.
    pub invariants: BTreeSet<Invariant>,
}

/// The two label dimensions. Each is a total order, lowest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Labels {
    /// Confidentiality levels, least confidential first.
    pub confidentiality: Vec<String>,
    /// Integrity levels, least trusted first.
    pub integrity: Vec<String>,
}

/// How a principal's identity is established.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Identity {
    /// Identified by a measurement of its code.
    Measured,
    /// Authenticated by an external root, named here.
    External {
        /// The identity root.
        root: String,
    },
}

/// How long a principal instance lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Instance {
    /// A fresh instance, with fresh labels, per request.
    PerRequest,
    /// One instance serves many requests; its labels are sticky.
    LongLived,
}

/// A principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// How its identity is established.
    pub identity: Identity,
    /// Its instance lifetime.
    pub instance: Instance,
    /// The Ed25519 public key its signatures verify under, if it signs
    /// anything. Every approver must have one.
    pub key: Option<[u8; 32]>,
}

/// The type of an operation parameter, as far as constraints care.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParamType {
    /// A signed 64-bit integer.
    Int,
    /// A string.
    Str,
    /// A value constraints cannot inspect. No atom may be placed on it.
    Opaque,
}

/// One operation on a resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Operation {
    /// Parameter names and types.
    pub params: BTreeMap<String, ParamType>,
    /// The highest confidentiality label this operation may receive.
    /// `None` means it may receive only the lowest.
    pub accepts: Option<String>,
    /// The confidentiality label of what it returns, if it returns data.
    pub yields_confidentiality: Option<String>,
    /// The integrity label of what it returns, if it returns data.
    pub yields_integrity: Option<String>,
}

/// A resource: a named set of operations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resource {
    /// Its operations.
    pub operations: BTreeMap<OperationId, Operation>,
}

/// A built-in gate predicate. v0 has no user-defined predicates.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GatePredicate {
    /// An approval bound to exactly this action is present.
    ApprovalBoundToAction,
    /// That approval was produced through the trusted renderer.
    ApprovalRenderedTrusted,
    /// The proposing domain's integrity is at least this level.
    IntegrityAtLeast(String),
}

/// A gate: conditions that must all hold before a gated effect.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gate {
    /// The predicates that must all hold.
    pub requires: BTreeSet<GatePredicate>,
    /// Whether passing the gate consumes the approval.
    pub consumes_approval: bool,
    /// The longest an approval for this gate may live, in seconds.
    pub approval_lifetime_secs: Option<u64>,
    /// Principals allowed to approve at this gate.
    pub approvers: BTreeSet<PrincipalId>,
}

impl Gate {
    /// Whether this gate involves an approval at all.
    pub fn uses_approval(&self) -> bool {
        self.consumes_approval
            || self
                .requires
                .contains(&GatePredicate::ApprovalBoundToAction)
            || self
                .requires
                .contains(&GatePredicate::ApprovalRenderedTrusted)
    }
}

/// Where lineages begin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    /// The authenticated principal that originates requests.
    pub principal: PrincipalId,
    /// The principal that first executes on the lineage.
    pub entry: PrincipalId,
    /// The authority every lineage from this origin starts with: `G(o)`.
    pub grant: Authority,
}

/// A channel from one principal to another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    /// Sender.
    pub from: PrincipalId,
    /// Receiver.
    pub to: PrincipalId,
    /// Message verbs the channel allows.
    pub allow: BTreeSet<String>,
    /// The rights a continuation over this channel may carry: `K(c)`.
    pub carry: Authority,
    /// The highest confidentiality label the channel may carry. `None`
    /// means only the lowest.
    pub accepts: Option<String>,
    /// The integrity level the sender vouches for. What arrives over this
    /// channel counts as at least this trusted, whatever the sender has
    /// read. Declaring it is a statement of trust in the sender: it is the
    /// only way integrity rises. `None` means the channel vouches for
    /// nothing and passes on the sender's own level.
    pub endorses: Option<String>,
}

/// A declared join: one principal merging contexts that arrive on several
/// of its incoming channels.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Join {
    /// The principal that joins.
    pub at: PrincipalId,
    /// The incoming channels whose contexts may be joined.
    pub channels: BTreeSet<ChannelId>,
}

/// Where released or flowing data ends up.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sink {
    /// An operation on a resource.
    Operation(ResourceId, OperationId),
    /// A channel.
    Channel(ChannelId),
}

/// The two kinds of declassifier v0 ships.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclassifierKind {
    /// Releases named fields of bounded types. The bound is in bits.
    TypedField {
        /// Bits disclosed by one release.
        bits_per_release: u32,
    },
    /// Releases any payload through an approval gate.
    Human {
        /// The gate whose approval authorizes each release.
        gate: GateId,
    },
}

/// A declared, budgeted release of labeled data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declassifier {
    /// The principal allowed to use it.
    pub principal: PrincipalId,
    /// The confidentiality label being released.
    pub from_label: String,
    /// Where the released data goes.
    pub to: Sink,
    /// How it releases.
    pub kind: DeclassifierKind,
    /// Releases allowed per root lineage.
    pub releases_per_lineage: u32,
}

/// What a flow invariant forbids data from reaching.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlowTarget {
    /// Any operation of this resource.
    Resource(ResourceId),
    /// Any sink that accepts at most this confidentiality label.
    AcceptingAtMost(String),
}

/// An invariant the system claims. Checked by `sag-analysis`, not here.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Invariant {
    /// The principal is never bound to the operation.
    NeverDirect {
        /// The principal.
        principal: PrincipalId,
        /// The resource.
        resource: ResourceId,
        /// The operation.
        operation: OperationId,
    },
    /// No lineage through the principal causes the operation unless the
    /// gate is passed.
    NeverCausesWithout {
        /// The principal.
        principal: PrincipalId,
        /// The resource.
        resource: ResourceId,
        /// The operation.
        operation: OperationId,
        /// The gate that must be passed.
        gate: GateId,
    },
    /// Data with the label never reaches the target.
    NeverFlowsTo {
        /// The confidentiality label.
        label: String,
        /// The forbidden target.
        to: FlowTarget,
    },
}
