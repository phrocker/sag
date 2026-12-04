//! Well-formedness checks and the checked netlist type.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use sag_authority::{Atom, Authority, GateId, OperationId, ResourceId, Value};

use crate::netlist::{
    ChannelId, DeclassifierId, DeclassifierKind, FlowTarget, GatePredicate, Invariant, Netlist,
    OriginId, ParamType, PrincipalId, Sink, VerifyingKey, ML_DSA_65_KEY_LEN, SCHEMA_VERSION,
};

/// Which authority set an error was found in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Where {
    /// The grant of an origin.
    Origin(OriginId),
    /// The carry set of a channel.
    Channel(ChannelId),
    /// The capabilities bound to a principal.
    Bind(PrincipalId),
}

/// The widest field a release may be declared to carry, in bits. A field
/// is a non-negative 64-bit integer below two to this power.
pub const MAX_FIELD_BITS: u32 = 62;

/// One way a netlist is malformed. `site` says where, in words, for
/// diagnostics; tests should match on the variant and its named fields.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NetlistError {
    /// The schema version is not the one this crate implements.
    UnsupportedSchema(u32),
    /// A label is declared twice in one dimension, or is empty.
    BadLabelDeclaration {
        /// The offending label.
        label: String,
    },
    /// A confidentiality label is used but not declared.
    UnknownConfidentialityLabel {
        /// The label.
        label: String,
        /// Where it is used.
        site: String,
    },
    /// An integrity label is used but not declared.
    UnknownIntegrityLabel {
        /// The label.
        label: String,
        /// Where it is used.
        site: String,
    },
    /// A principal is referenced but not declared.
    UnknownPrincipal {
        /// The principal.
        principal: PrincipalId,
        /// Where it is used.
        site: String,
    },
    /// A resource is referenced but not declared.
    UnknownResource {
        /// The resource.
        resource: ResourceId,
        /// Where it is used.
        site: String,
    },
    /// An operation is referenced but its resource does not declare it.
    UnknownOperation {
        /// The resource.
        resource: ResourceId,
        /// The operation.
        operation: OperationId,
        /// Where it is used.
        site: String,
    },
    /// A gate is referenced but not declared.
    UnknownGate {
        /// The gate.
        gate: GateId,
        /// Where it is used.
        site: String,
    },
    /// A channel is referenced but not declared.
    UnknownChannel {
        /// The channel.
        channel: ChannelId,
        /// Where it is used.
        site: String,
    },
    /// A constraint names a parameter the operation does not have.
    UnknownParameter {
        /// The authority set holding the constraint.
        location: Where,
        /// The resource.
        resource: ResourceId,
        /// The operation.
        operation: OperationId,
        /// The parameter.
        param: String,
    },
    /// A constraint's atom cannot apply to the parameter's type.
    ConstraintTypeMismatch {
        /// The authority set holding the constraint.
        location: Where,
        /// The resource.
        resource: ResourceId,
        /// The operation.
        operation: OperationId,
        /// The parameter.
        param: String,
    },
    /// A channel connects a principal to itself.
    SelfChannel(ChannelId),
    /// A join names fewer than two channels.
    JoinTooSmall(PrincipalId),
    /// A join names a channel that does not arrive at the joining principal.
    JoinChannelNotIncoming {
        /// The joining principal.
        at: PrincipalId,
        /// The channel.
        channel: ChannelId,
    },
    /// A gate uses an approval but names no approver.
    ApprovalGateWithoutApprover(GateId),
    /// An approver has no key, so nothing it approves could be checked.
    ApproverWithoutKey {
        /// The gate.
        gate: GateId,
        /// The approver.
        principal: PrincipalId,
    },
    /// Two principals declare the same key, or the same half of a hybrid
    /// key, so a signature would not say which of them made it.
    SharedKey(PrincipalId, PrincipalId),
    /// A key is not the length its scheme requires.
    MalformedKey(PrincipalId),
    /// A gate uses an approval but states no positive maximum lifetime.
    ApprovalGateWithoutLifetime(GateId),
    /// A gate names approvers but never uses an approval.
    ApproversWithoutApproval(GateId),
    /// A field release whose declared width could not be enforced: its
    /// sink is not an operation of one integer parameter, or a channel
    /// with one verb that forwards nothing and a width of one bit, or the
    /// width is more than [`MAX_FIELD_BITS`].
    FieldWidthNotEnforceable(DeclassifierId),
    /// A gate gives approvals a lifetime but never uses an approval.
    LifetimeWithoutApproval(GateId),
    /// A gate requires nothing, so every action passes it.
    GateRequiresNothing(GateId),
    /// A principal may approve at a gate that guards a right the same
    /// principal can invoke: it could approve its own action.
    ApproverCanInvokeGatedRight {
        /// The gate.
        gate: GateId,
        /// The principal.
        principal: PrincipalId,
    },
    /// A human declassifier names a gate that does not use an approval.
    DeclassifierGateWithoutApproval {
        /// The declassifier.
        declassifier: DeclassifierId,
        /// The gate.
        gate: GateId,
    },
    /// A declassifier allows zero releases or discloses zero bits.
    EmptyDeclassifier(DeclassifierId),
}

/// A netlist that has passed [`Netlist::validate`].
///
/// The only way to obtain one is validation, and the netlist inside cannot
/// be changed afterwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidNetlist(Netlist);

impl ValidNetlist {
    /// The validated netlist.
    pub fn netlist(&self) -> &Netlist {
        &self.0
    }

    /// `G(o)`: the authority a lineage from this origin starts with.
    pub fn grant(&self, origin: &OriginId) -> Option<&Authority> {
        self.0.origins.get(origin).map(|o| &o.grant)
    }

    /// `K(c)`: what a continuation over this channel may carry.
    pub fn carry(&self, channel: &ChannelId) -> Option<&Authority> {
        self.0.channels.get(channel).map(|c| &c.carry)
    }

    /// `I(p)`: what this principal can itself invoke. A declared principal
    /// with no binding can invoke nothing.
    pub fn invoke(&self, principal: &PrincipalId) -> Authority {
        self.0.binds.get(principal).cloned().unwrap_or_default()
    }

    /// Position of a confidentiality label, lowest first.
    pub fn confidentiality_rank(&self, label: &str) -> Option<usize> {
        self.0
            .labels
            .confidentiality
            .iter()
            .position(|l| l == label)
    }

    /// Position of an integrity label, lowest first.
    pub fn integrity_rank(&self, label: &str) -> Option<usize> {
        self.0.labels.integrity.iter().position(|l| l == label)
    }
}

impl Netlist {
    /// Checks well-formedness. On success the netlist is returned wrapped;
    /// on failure every problem found is returned, in a stable order.
    pub fn validate(self) -> Result<ValidNetlist, Vec<NetlistError>> {
        let mut errors = BTreeSet::new();
        Checker {
            n: &self,
            errors: &mut errors,
        }
        .run();
        if errors.is_empty() {
            Ok(ValidNetlist(self))
        } else {
            Err(errors.into_iter().collect())
        }
    }
}

struct Checker<'a> {
    n: &'a Netlist,
    errors: &'a mut BTreeSet<NetlistError>,
}

impl Checker<'_> {
    fn run(&mut self) {
        if self.n.schema != SCHEMA_VERSION {
            self.errors
                .insert(NetlistError::UnsupportedSchema(self.n.schema));
        }
        self.labels();
        self.resources();
        self.keys();
        self.gates();
        self.origins();
        self.channels();
        self.binds();
        self.joins();
        self.declassifiers();
        self.invariants();
    }

    // ---- reference helpers ----

    fn principal(&mut self, p: &PrincipalId, site: &str) {
        if !self.n.principals.contains_key(p) {
            self.errors.insert(NetlistError::UnknownPrincipal {
                principal: p.clone(),
                site: site.into(),
            });
        }
    }

    fn confidentiality(&mut self, label: &str, site: &str) {
        if !self.n.labels.confidentiality.iter().any(|l| l == label) {
            self.errors
                .insert(NetlistError::UnknownConfidentialityLabel {
                    label: label.into(),
                    site: site.into(),
                });
        }
    }

    fn integrity(&mut self, label: &str, site: &str) {
        if !self.n.labels.integrity.iter().any(|l| l == label) {
            self.errors.insert(NetlistError::UnknownIntegrityLabel {
                label: label.into(),
                site: site.into(),
            });
        }
    }

    fn gate(&mut self, g: &GateId, site: &str) {
        if !self.n.gates.contains_key(g) {
            self.errors.insert(NetlistError::UnknownGate {
                gate: g.clone(),
                site: site.into(),
            });
        }
    }

    /// Returns whether the operation resolves, reporting it if not.
    fn operation(&mut self, r: &ResourceId, o: &OperationId, site: &str) -> bool {
        match self.n.resources.get(r) {
            None => {
                self.errors.insert(NetlistError::UnknownResource {
                    resource: r.clone(),
                    site: site.into(),
                });
                false
            }
            Some(res) if !res.operations.contains_key(o) => {
                self.errors.insert(NetlistError::UnknownOperation {
                    resource: r.clone(),
                    operation: o.clone(),
                    site: site.into(),
                });
                false
            }
            Some(_) => true,
        }
    }

    fn authority(&mut self, location: Where, site: &str, authority: &Authority) {
        for p in authority.privileges() {
            for g in p.gates() {
                self.gate(g, site);
            }
            if !self.operation(p.resource(), p.operation(), site) {
                continue;
            }
            let op = &self.n.resources[p.resource()].operations[p.operation()];
            let Some(atoms) = p.constraint().atoms() else {
                continue;
            };
            for (param, atom) in atoms {
                let error = match op.params.get(param) {
                    None => Some(NetlistError::UnknownParameter {
                        location: location.clone(),
                        resource: p.resource().clone(),
                        operation: p.operation().clone(),
                        param: param.into(),
                    }),
                    Some(ty) if !atom_fits(atom, *ty) => {
                        Some(NetlistError::ConstraintTypeMismatch {
                            location: location.clone(),
                            resource: p.resource().clone(),
                            operation: p.operation().clone(),
                            param: param.into(),
                        })
                    }
                    Some(_) => None,
                };
                if let Some(e) = error {
                    self.errors.insert(e);
                }
            }
        }
    }

    // ---- sections ----

    fn labels(&mut self) {
        for dimension in [&self.n.labels.confidentiality, &self.n.labels.integrity] {
            let mut seen = BTreeSet::new();
            for label in dimension {
                if label.is_empty() || !seen.insert(label) {
                    self.errors.insert(NetlistError::BadLabelDeclaration {
                        label: label.clone(),
                    });
                }
            }
        }
    }

    fn resources(&mut self) {
        for (rid, res) in &self.n.resources {
            for (oid, op) in &res.operations {
                let site = format!("operation {}.{}", rid.0, oid.0);
                if let Some(l) = &op.accepts {
                    self.confidentiality(l, &site);
                }
                if let Some(l) = &op.yields_confidentiality {
                    self.confidentiality(l, &site);
                }
                if let Some(l) = &op.yields_integrity {
                    self.integrity(l, &site);
                }
            }
        }
    }

    fn keys(&mut self) {
        // Each half of a hybrid key is checked on its own: sharing either
        // half means one party holds part of another's key.
        let mut seen: BTreeMap<&[u8], &PrincipalId> = BTreeMap::new();
        for (pid, principal) in &self.n.principals {
            let Some(key) = &principal.key else { continue };
            let VerifyingKey::Ed25519MlDsa65 { ed25519, ml_dsa_65 } = key;
            if ml_dsa_65.len() != ML_DSA_65_KEY_LEN {
                self.errors.insert(NetlistError::MalformedKey(pid.clone()));
            }
            for half in [ed25519.as_slice(), ml_dsa_65.as_slice()] {
                if let Some(first) = seen.insert(half, pid) {
                    if first != pid {
                        self.errors
                            .insert(NetlistError::SharedKey(first.clone(), pid.clone()));
                    }
                }
            }
        }
    }

    fn gates(&mut self) {
        for (gid, gate) in &self.n.gates {
            let site = format!("gate {}", gid.0);
            for predicate in &gate.requires {
                if let GatePredicate::IntegrityAtLeast(l) = predicate {
                    self.integrity(l, &site);
                }
            }
            for approver in &gate.approvers {
                self.principal(approver, &site);
                // Separation of duty: an executing principal must not be
                // able to approve an action it can itself perform.
                let can_invoke_gated = self
                    .n
                    .binds
                    .get(approver)
                    .is_some_and(|bound| bound.privileges().any(|p| p.gates().contains(gid)));
                if can_invoke_gated {
                    self.errors
                        .insert(NetlistError::ApproverCanInvokeGatedRight {
                            gate: gid.clone(),
                            principal: approver.clone(),
                        });
                }
            }
            for approver in &gate.approvers {
                if self
                    .n
                    .principals
                    .get(approver)
                    .is_some_and(|p| p.key.is_none())
                {
                    self.errors.insert(NetlistError::ApproverWithoutKey {
                        gate: gid.clone(),
                        principal: approver.clone(),
                    });
                }
            }
            if gate.uses_approval() {
                if gate.approvers.is_empty() {
                    self.errors
                        .insert(NetlistError::ApprovalGateWithoutApprover(gid.clone()));
                }
                if !gate.approval_lifetime_secs.is_some_and(|secs| secs > 0) {
                    self.errors
                        .insert(NetlistError::ApprovalGateWithoutLifetime(gid.clone()));
                }
            } else {
                if !gate.approvers.is_empty() {
                    self.errors
                        .insert(NetlistError::ApproversWithoutApproval(gid.clone()));
                }
                // A gate that reads as a check and checks nothing is worse
                // than no gate: whoever reviews the system counts on it.
                if gate.approval_lifetime_secs.is_some() {
                    self.errors
                        .insert(NetlistError::LifetimeWithoutApproval(gid.clone()));
                }
                if gate.requires.is_empty() {
                    self.errors
                        .insert(NetlistError::GateRequiresNothing(gid.clone()));
                }
            }
        }
    }

    fn origins(&mut self) {
        for (oid, origin) in &self.n.origins {
            let site = format!("origin {}", oid.0);
            self.principal(&origin.principal, &site);
            self.principal(&origin.entry, &site);
            self.authority(Where::Origin(oid.clone()), &site, &origin.grant);
        }
    }

    fn channels(&mut self) {
        for (cid, channel) in &self.n.channels {
            let site = format!("channel {}", cid.0);
            self.principal(&channel.from, &site);
            self.principal(&channel.to, &site);
            if channel.from == channel.to {
                self.errors.insert(NetlistError::SelfChannel(cid.clone()));
            }
            if let Some(l) = &channel.accepts {
                self.confidentiality(l, &site);
            }
            if let Some(l) = &channel.endorses {
                self.integrity(l, &site);
            }
            self.authority(Where::Channel(cid.clone()), &site, &channel.carry);
        }
    }

    fn binds(&mut self) {
        for (pid, authority) in &self.n.binds {
            let site = format!("bind {}", pid.0);
            self.principal(pid, &site);
            self.authority(Where::Bind(pid.clone()), &site, authority);
        }
    }

    fn joins(&mut self) {
        for join in &self.n.joins {
            let site = format!("join at {}", join.at.0);
            self.principal(&join.at, &site);
            if join.channels.len() < 2 {
                self.errors
                    .insert(NetlistError::JoinTooSmall(join.at.clone()));
            }
            for cid in &join.channels {
                match self.n.channels.get(cid) {
                    None => {
                        self.errors.insert(NetlistError::UnknownChannel {
                            channel: cid.clone(),
                            site: site.clone(),
                        });
                    }
                    Some(channel) if channel.to != join.at => {
                        self.errors.insert(NetlistError::JoinChannelNotIncoming {
                            at: join.at.clone(),
                            channel: cid.clone(),
                        });
                    }
                    Some(_) => {}
                }
            }
        }
    }

    fn sink(&mut self, sink: &Sink, site: &str) {
        match sink {
            Sink::Operation(r, o) => {
                self.operation(r, o, site);
            }
            Sink::Channel(c) => {
                if !self.n.channels.contains_key(c) {
                    self.errors.insert(NetlistError::UnknownChannel {
                        channel: c.clone(),
                        site: site.into(),
                    });
                }
            }
        }
    }

    fn declassifiers(&mut self) {
        for (did, d) in &self.n.declassifiers {
            let site = format!("declassifier {}", did.0);
            self.principal(&d.principal, &site);
            self.confidentiality(&d.from_label, &site);
            self.sink(&d.to, &site);
            let discloses_nothing = match &d.kind {
                DeclassifierKind::TypedField { bits_per_release } => {
                    // A width is a promise about how much one release can
                    // carry. It can be kept only where everything the
                    // release carries is the field itself.
                    let kept = match &d.to {
                        // One integer parameter and nothing else: any other
                        // parameter would be a second way out.
                        Sink::Operation(resource, operation) => {
                            *bits_per_release <= MAX_FIELD_BITS
                                && self
                                    .n
                                    .resources
                                    .get(resource)
                                    .and_then(|r| r.operations.get(operation))
                                    .is_none_or(|op| {
                                        op.params.len() == 1
                                            && op.params.values().all(|ty| *ty == ParamType::Int)
                                    })
                        }
                        // A message that can say one thing only: one verb,
                        // no authority. That it was sent is the one bit.
                        Sink::Channel(channel) => {
                            *bits_per_release <= 1
                                && self.n.channels.get(channel).is_none_or(|c| {
                                    c.allow.len() == 1 && c.carry.privileges().next().is_none()
                                })
                        }
                    };
                    if !kept {
                        self.errors
                            .insert(NetlistError::FieldWidthNotEnforceable(did.clone()));
                    }
                    *bits_per_release == 0
                }
                DeclassifierKind::Human { gate } => {
                    self.gate(gate, &site);
                    if self.n.gates.get(gate).is_some_and(|g| !g.uses_approval()) {
                        self.errors
                            .insert(NetlistError::DeclassifierGateWithoutApproval {
                                declassifier: did.clone(),
                                gate: gate.clone(),
                            });
                    }
                    false
                }
            };
            if d.releases_per_lineage == 0 || discloses_nothing {
                self.errors
                    .insert(NetlistError::EmptyDeclassifier(did.clone()));
            }
        }
    }

    fn invariants(&mut self) {
        for invariant in &self.n.invariants {
            let site = "invariant";
            match invariant {
                Invariant::NeverDirect {
                    principal,
                    resource,
                    operation,
                } => {
                    self.principal(principal, site);
                    self.operation(resource, operation, site);
                }
                Invariant::NeverCausesWithout {
                    principal,
                    resource,
                    operation,
                    gate,
                } => {
                    self.principal(principal, site);
                    self.operation(resource, operation, site);
                    self.gate(gate, site);
                }
                Invariant::NeverFlowsTo { label, to } => {
                    self.confidentiality(label, site);
                    match to {
                        FlowTarget::Resource(r) => {
                            if !self.n.resources.contains_key(r) {
                                self.errors.insert(NetlistError::UnknownResource {
                                    resource: r.clone(),
                                    site: site.into(),
                                });
                            }
                        }
                        FlowTarget::AcceptingAtMost(l) => self.confidentiality(l, site),
                    }
                }
            }
        }
    }
}

/// Whether an atom can constrain a parameter of this type.
fn atom_fits(atom: &Atom, ty: ParamType) -> bool {
    match (ty, atom) {
        (ParamType::Opaque, _) => false,
        (ParamType::Int, Atom::Range { .. }) | (ParamType::Str, Atom::Prefix(_)) => true,
        (ParamType::Int, Atom::Set(values)) => values.iter().all(|v| matches!(v, Value::Int(_))),
        (ParamType::Str, Atom::Set(values)) => values.iter().all(|v| matches!(v, Value::Str(_))),
        (ParamType::Int, Atom::Prefix(_)) | (ParamType::Str, Atom::Range { .. }) => false,
    }
}

impl core::fmt::Display for Where {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Where::Origin(id) => write!(f, "the grant of origin `{}`", id.0),
            Where::Channel(id) => write!(f, "what channel `{}` forwards", id.0),
            Where::Bind(id) => write!(f, "what is bound to `{}`", id.0),
        }
    }
}

impl core::fmt::Display for NetlistError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use NetlistError as E;
        match self {
            E::UnsupportedSchema(v) => write!(f, "schema version {v} is not supported"),
            E::BadLabelDeclaration { label } => write!(
                f,
                "the label `{label}` is empty or appears twice in its order"
            ),
            E::UnknownConfidentialityLabel { label, site } => {
                write!(f, "`{label}` is not a confidentiality label ({site})")
            }
            E::UnknownIntegrityLabel { label, site } => {
                write!(f, "`{label}` is not an integrity label ({site})")
            }
            E::UnknownPrincipal { principal, site } => {
                write!(f, "`{}` is not a declared principal ({site})", principal.0)
            }
            E::UnknownResource { resource, site } => {
                write!(f, "`{}` is not a declared resource ({site})", resource.0)
            }
            E::UnknownOperation {
                resource,
                operation,
                site,
            } => write!(
                f,
                "`{}.{}` is not a declared operation ({site})",
                resource.0, operation.0
            ),
            E::UnknownGate { gate, site } => {
                write!(f, "`{}` is not a declared gate ({site})", gate.0)
            }
            E::UnknownChannel { channel, site } => {
                write!(f, "`{}` is not a declared channel ({site})", channel.0)
            }
            E::UnknownParameter {
                location,
                resource,
                operation,
                param,
            } => write!(
                f,
                "{location} constrains `{param}`, which `{}.{}` does not take",
                resource.0, operation.0
            ),
            E::ConstraintTypeMismatch {
                location,
                resource,
                operation,
                param,
            } => write!(
                f,
                "{location} constrains `{param}` of `{}.{}` with values of the wrong type",
                resource.0, operation.0
            ),
            E::SelfChannel(id) => write!(f, "channel `{}` leads back to where it starts", id.0),
            E::JoinTooSmall(at) => {
                write!(f, "a join at `{}` names fewer than two channels", at.0)
            }
            E::JoinChannelNotIncoming { at, channel } => write!(
                f,
                "a join at `{}` names channel `{}`, which does not lead there",
                at.0, channel.0
            ),
            E::ApprovalGateWithoutApprover(gate) => write!(
                f,
                "gate `{}` needs an approval, and nobody may approve at it",
                gate.0
            ),
            E::ApproverWithoutKey { gate, principal } => write!(
                f,
                "`{}` approves at gate `{}` and has no key, so its approvals could not be checked",
                principal.0, gate.0
            ),
            E::SharedKey(a, b) => {
                write!(f, "`{}` and `{}` share a key, or one half of one", a.0, b.0)
            }
            E::MalformedKey(principal) => {
                write!(f, "the key of `{}` is not a key", principal.0)
            }
            E::ApprovalGateWithoutLifetime(gate) => write!(
                f,
                "gate `{}` needs an approval and gives approvals no lifetime",
                gate.0
            ),
            E::ApproversWithoutApproval(gate) => write!(
                f,
                "gate `{}` has approvers and requires no approval",
                gate.0
            ),
            E::FieldWidthNotEnforceable(id) => write!(
                f,
                "declassifier `{}` declares a width that could not be enforced: a field release goes to an operation that takes one Int parameter and nothing else (at most {MAX_FIELD_BITS} bits), or over a channel with one verb that forwards nothing (1 bit)",
                id.0
            ),
            E::LifetimeWithoutApproval(gate) => write!(
                f,
                "gate `{}` gives approvals a lifetime and requires no approval, so nothing would ever be approved at it",
                gate.0
            ),
            E::GateRequiresNothing(gate) => write!(
                f,
                "gate `{}` requires nothing, so every action would pass it",
                gate.0
            ),
            E::ApproverCanInvokeGatedRight { gate, principal } => write!(
                f,
                "`{}` approves at gate `{}` and can also invoke what the gate guards",
                principal.0, gate.0
            ),
            E::DeclassifierGateWithoutApproval { declassifier, gate } => write!(
                f,
                "declassifier `{}` releases through gate `{}`, which requires no approval",
                declassifier.0, gate.0
            ),
            E::EmptyDeclassifier(id) => {
                write!(f, "declassifier `{}` can never release anything", id.0)
            }
        }
    }
}
