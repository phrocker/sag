//! States, events and the step function.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use sag_authority::{Action, Authority, GateId};
use sag_ir::encode::Encoder;
use sag_ir::{
    ChannelId, Digest, Gate, GatePredicate, Instance, OriginId, PrincipalId, ValidNetlist,
    VerifyingKey,
};

use crate::accept::{accept, Candidate, Reject};

/// Names a context. Assigned by the model, never by a guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContextId(pub u64);

/// Names a root request: every context descended from one origination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineageId(pub u64);

/// How a context came to exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Via {
    /// Created by an origination.
    Origin,
    /// Created by a continuation over this channel.
    Channel(ChannelId),
    /// Created by narrowing its parent.
    Attenuation,
    /// Created by joining its parents.
    Join,
}

/// An execution context: who is executing, on whose behalf, within what
/// bound, until when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    /// This context's name.
    pub id: ContextId,
    /// The root request it descends from.
    pub root: LineageId,
    /// The origin that root request started at.
    pub origin: OriginId,
    /// The principal executing in this context.
    pub principal: PrincipalId,
    /// The contexts it was derived from. Empty only for an origination.
    pub parents: Vec<ContextId>,
    /// How it was derived.
    pub via: Via,
    /// Its authority bound, `A(x)`.
    pub bound: Authority,
    /// The clock value after which it is invalid.
    pub expiry: u64,
    /// The revocation epoch it was created in.
    pub epoch: u64,
    /// The runtime incarnation it was created in.
    pub incarnation: u64,
    /// How many effects had been dispatched when it was created. With the
    /// dispatch stamps this fixes the order of everything on record.
    pub born: u64,
}

/// A domain: the thing that reads, remembers and can be misled. For a
/// principal that runs a fresh instance per request it is that principal
/// on one root request. For a long-lived principal it is the principal
/// itself, across every request, and what it has read sticks.
pub type Domain = (PrincipalId, Option<LineageId>);

/// Names an effect. Assigned by the model in order of reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectId(pub u64);

/// Names an approval. Assigned by the model, never by a guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApprovalId(pub u64);

/// Where an effect is in its lifecycle (requirement R3).
///
/// ```text
/// Reserved --> Dispatched --> Succeeded
///    |             |--------> Refused
///    v             `--------> Uncertain --> Succeeded | Refused
/// Cancelled
/// ```
///
/// A request that is not admitted leaves no record: "requested" is the
/// attempt itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectStatus {
    /// Admitted and holding its approvals. Nothing has been sent.
    Reserved,
    /// Given up before anything was sent. Its approvals were returned.
    Cancelled,
    /// Sent to the resource. The outcome is not known yet.
    Dispatched,
    /// The resource reported that it happened.
    Succeeded,
    /// The resource reported that it did not happen.
    Refused,
    /// Sent, and nobody knows whether it happened.
    Uncertain,
}

/// What a resource, or a later reconciliation, reports about a dispatched
/// effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// It happened.
    Succeeded,
    /// It did not happen.
    Refused,
    /// Unknown: a timeout, a lost reply.
    Uncertain,
}

/// When an effect was dispatched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// The clock value.
    pub clock: u64,
    /// The revocation epoch.
    pub epoch: u64,
    /// The runtime incarnation.
    pub incarnation: u64,
    /// How many effects had been dispatched before this one.
    pub sequence: u64,
}

/// An effect: something a principal was admitted to do, and how far it
/// got. The model records every one so that properties can be stated over
/// everything that has happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effect {
    /// This effect's name: its position in [`State::effects`].
    pub id: EffectId,
    /// The context it was requested in.
    pub context: ContextId,
    /// The principal that requested it.
    pub principal: PrincipalId,
    /// What is to be done.
    pub action: Action,
    /// The gates that had to be satisfied.
    pub gates: BTreeSet<GateId>,
    /// The approval that satisfied each gate that takes one.
    pub approvals: BTreeMap<GateId, ApprovalId>,
    /// Where it is in its lifecycle.
    pub status: EffectStatus,
    /// When it was dispatched, if it was.
    pub dispatched: Option<Stamp>,
}

/// Whether an approval is still available.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalUse {
    /// Not held by any effect.
    Fresh,
    /// Held by a reserved effect that has not been dispatched.
    Reserved(EffectId),
    /// Spent on a dispatched effect. This never changes again.
    Consumed(EffectId),
}

/// An approver's statement that one action may happen once, on one
/// request, at one gate, until a deadline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    /// This approval's name.
    pub id: ApprovalId,
    /// The gate it was given at.
    pub gate: GateId,
    /// Who gave it.
    pub approver: PrincipalId,
    /// The root request it is for.
    pub root: LineageId,
    /// The exact action it is for.
    pub action: Action,
    /// The clock value when it was given.
    pub issued: u64,
    /// The clock value after which it is no use.
    pub expiry: u64,
    /// Whether the approver saw the action through the trusted renderer.
    pub rendered_trusted: bool,
    /// The number the approver chose to tell this statement from any other
    /// it has signed.
    pub nonce: u64,
    /// The approver's signature over the statement, in the form its key's
    /// scheme defines.
    pub signature: Vec<u8>,
    /// Whether it is still available.
    pub used: ApprovalUse,
}

/// The bytes every approval statement starts with.
pub const APPROVAL_DOMAIN: &[u8] = b"SAG-APPROVAL\0";

/// The statement an approver signs: under this system, at this gate, I, by
/// this name, approve exactly this action on this root request, until this
/// clock value, having seen it through the trusted renderer or not.
///
/// The netlist digest ties the signature to one system: it is no use under
/// a netlist that differs in any way. The nonce lets an approver approve
/// the same thing twice on purpose, as two statements.
#[allow(clippy::too_many_arguments)]
pub fn approval_statement(
    netlist: &Digest,
    gate: &GateId,
    approver: &PrincipalId,
    lineage: LineageId,
    action: &Action,
    expires: u64,
    rendered_trusted: bool,
    nonce: u64,
) -> Vec<u8> {
    let mut e = Encoder::new();
    e.domain(APPROVAL_DOMAIN);
    e.bytes(&netlist.0);
    e.value(gate);
    e.value(approver);
    e.u64(lineage.0);
    e.value(action);
    e.u64(expires);
    e.bool(rendered_trusted);
    e.u64(nonce);
    e.finish()
}

/// Checks a signature: key, message, signature. Returns whether the
/// signature is valid by the rules of the key's scheme.
/// `sag_evidence::hybrid::verify` is the one to use; this crate holds no
/// cryptography itself.
pub type Verify = fn(&VerifyingKey, &[u8], &[u8]) -> bool;

/// A verifier that accepts nothing.
fn verify_nothing(_: &VerifyingKey, _: &[u8], _: &[u8]) -> bool {
    false
}

/// Holds the verifier so that two states compare by what happened in them.
#[derive(Clone, Copy)]
struct Verifier(Verify);

impl PartialEq for Verifier {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Verifier {}

impl core::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Verifier")
    }
}

/// Something a participant attempts. Any event may be attempted in any
/// state with any arguments; `step` decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Start a lineage at a declared origin, valid for `lifetime` ticks.
    Originate {
        /// The origin.
        origin: OriginId,
        /// Ticks until the new context expires.
        lifetime: u64,
    },
    /// Continue a context over a channel.
    Continue {
        /// The context being continued.
        from: ContextId,
        /// The channel.
        channel: ChannelId,
        /// The message verb.
        verb: String,
        /// The recipient the sender names.
        recipient: PrincipalId,
        /// The bound requested. `None` asks for everything the channel may
        /// carry of the sender's bound.
        bound: Option<Authority>,
        /// The expiry requested. `None` keeps the sender's.
        expiry: Option<u64>,
    },
    /// Narrow a context, producing a child at the same principal.
    Attenuate {
        /// The context being narrowed.
        context: ContextId,
        /// The bound requested.
        bound: Authority,
    },
    /// Join several contexts at one principal.
    Join {
        /// The contexts to join.
        parents: Vec<ContextId>,
    },
    /// Present a signed approval. Anyone may present one. It is accepted
    /// only if `signature` is the named approver's signature, under the key
    /// the netlist declares for it, over exactly this statement.
    Approve {
        /// The gate.
        gate: GateId,
        /// Who is approving.
        approver: PrincipalId,
        /// The root request the approval is for.
        lineage: LineageId,
        /// The exact action approved.
        action: Action,
        /// The clock value after which the approval is no use. One tick
        /// is one second.
        expires: u64,
        /// Whether the approver saw the action through the trusted
        /// renderer.
        rendered_trusted: bool,
        /// The approver's number for this statement.
        nonce: u64,
        /// The signature over [`approval_statement`].
        signature: Vec<u8>,
    },
    /// Ask to perform an action. If admitted, the effect is reserved and
    /// takes hold of the approvals named; nothing is sent yet.
    Reserve {
        /// The context to act in.
        context: ContextId,
        /// The action.
        action: Action,
        /// The approval offered for each gate that takes one.
        approvals: BTreeMap<GateId, ApprovalId>,
    },
    /// Send a reserved effect to its resource, spending its approvals.
    Dispatch(EffectId),
    /// Give up a reserved effect, returning its approvals. Only the
    /// context that reserved it may, while that context is valid. Once the
    /// context is no longer valid anyone may: the runtime clears up.
    Release {
        /// The effect.
        effect: EffectId,
        /// The context asking.
        context: ContextId,
    },
    /// The resource reports on a dispatched effect.
    Complete {
        /// The effect.
        effect: EffectId,
        /// What the resource reported.
        outcome: Outcome,
    },
    /// Settle an uncertain effect one way or the other.
    Reconcile {
        /// The effect.
        effect: EffectId,
        /// What was found.
        outcome: Outcome,
    },
    /// Advance the revocation epoch, invalidating every existing context.
    Revoke,
    /// Revoke one root request, invalidating every context descended from
    /// it and leaving every other request alone. This is what a runtime
    /// does when it concludes one request has been compromised.
    RevokeLineage(LineageId),
    /// Advance the clock.
    AdvanceTime(u64),
    /// Restart the runtime, invalidating every existing context. Effects
    /// in flight become uncertain; effects not yet sent are cancelled.
    Crash,
    /// End a context and every context derived from it.
    Terminate(ContextId),
}

/// Why an event was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// The netlist declares no such origin.
    UnknownOrigin,
    /// No such context exists.
    UnknownContext,
    /// The context is expired, revoked, from an earlier incarnation or
    /// terminated.
    InvalidContext,
    /// The continuation predicate refused.
    Rejected(Reject),
    /// An attenuation asked for something outside the context's bound.
    Expansion,
    /// A join named fewer than two distinct contexts.
    JoinTooSmall,
    /// The contexts to join descend from different root requests.
    JoinAcrossLineages,
    /// The contexts to join are not all at the same principal.
    JoinAcrossPrincipals,
    /// The netlist declares no join at this principal covering the
    /// channels these contexts arrived on.
    JoinNotDeclared,
    /// The action is outside the lineage's bound or the principal's
    /// capabilities.
    NotAdmissible,
    /// The action is admissible but a required gate is not satisfied.
    GateNotSatisfied,
    /// The netlist declares no such gate.
    UnknownGate,
    /// The gate does not take approvals.
    GateTakesNoApproval,
    /// The gate does not name this principal as an approver.
    NotAnApprover,
    /// The gate requires the trusted renderer and it was not used.
    UntrustedRender,
    /// The approval would outlive the gate's maximum.
    ApprovalTooLong,
    /// No such root request exists.
    UnknownLineage,
    /// No such approval exists.
    UnknownApproval,
    /// The approval is held by, or was spent on, another effect.
    ApprovalSpent,
    /// The approval is for another gate, request or action.
    ApprovalMismatch,
    /// The approval has expired.
    ApprovalExpired,
    /// An approval was offered for a gate the action does not need or
    /// that takes none.
    UnneededApproval,
    /// No such effect exists.
    UnknownEffect,
    /// The effect is not in a state this event applies to.
    WrongEffectState,
    /// A reconciliation must settle the effect, not leave it uncertain.
    StillUncertain,
    /// Only the context that reserved an effect may release it while that
    /// context is valid.
    NotTheHolder,
    /// The signature is not the named approver's over this statement.
    BadSignature,
    /// This signed statement has been presented before.
    ApprovalReplayed,
    /// A counter or the clock would overflow.
    Overflow,
}

/// The whole model state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    netlist: ValidNetlist,
    contexts: BTreeMap<ContextId, Context>,
    terminated: BTreeMap<ContextId, u64>,
    integrity: BTreeMap<Domain, usize>,
    effects: Vec<Effect>,
    revoked: BTreeMap<LineageId, u64>,
    dispatches: u64,
    approvals: BTreeMap<ApprovalId, Approval>,
    presented: BTreeSet<Digest>,
    digest: Digest,
    verify: Verifier,
    next_approval: u64,
    next_context: u64,
    next_lineage: u64,
    clock: u64,
    epoch: u64,
    incarnation: u64,
}

impl State {
    /// The initial state for a system, with a verifier that accepts no
    /// signature: no approval can be given. Use [`State::with_verifier`]
    /// for a system whose gates take approvals.
    pub fn new(netlist: ValidNetlist) -> Self {
        State::with_verifier(netlist, verify_nothing)
    }

    /// The initial state for a system: no contexts, no effects. Approvals
    /// are checked with `verify`.
    pub fn with_verifier(netlist: ValidNetlist, verify: Verify) -> Self {
        State {
            digest: netlist.digest(),
            presented: BTreeSet::new(),
            verify: Verifier(verify),
            netlist,
            contexts: BTreeMap::new(),
            terminated: BTreeMap::new(),
            integrity: BTreeMap::new(),
            effects: Vec::new(),
            revoked: BTreeMap::new(),
            dispatches: 0,
            approvals: BTreeMap::new(),
            next_approval: 0,
            next_context: 0,
            next_lineage: 0,
            clock: 0,
            epoch: 0,
            incarnation: 0,
        }
    }

    /// The system this state belongs to.
    pub fn netlist(&self) -> &ValidNetlist {
        &self.netlist
    }

    /// Every context ever created, valid or not, by id.
    pub fn contexts(&self) -> &BTreeMap<ContextId, Context> {
        &self.contexts
    }

    /// One context.
    pub fn context(&self, id: ContextId) -> Option<&Context> {
        self.contexts.get(&id)
    }

    /// Every effect admitted so far, in order of reservation.
    pub fn effects(&self) -> &[Effect] {
        &self.effects
    }

    /// One effect.
    pub fn effect(&self, id: EffectId) -> Option<&Effect> {
        usize::try_from(id.0).ok().and_then(|i| self.effects.get(i))
    }

    /// Every approval ever recorded, by id.
    pub fn approvals(&self) -> &BTreeMap<ApprovalId, Approval> {
        &self.approvals
    }

    /// How many root requests have been originated. Their names are
    /// `LineageId(0)` up to, not including, this.
    pub fn lineages(&self) -> u64 {
        self.next_lineage
    }

    /// The root requests that have been revoked, each with the number of
    /// effects that had been dispatched when it was.
    pub fn revoked(&self) -> &BTreeMap<LineageId, u64> {
        &self.revoked
    }

    /// The digest of the netlist, computed once when the state was made.
    /// It is what an approval statement must name.
    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// Whether `signature` is valid for `message` under `key`, by this
    /// state's verifier.
    pub fn verifies(&self, key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
        (self.verify.0)(key, message, signature)
    }

    /// The current revocation epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The current runtime incarnation.
    pub fn incarnation(&self) -> u64 {
        self.incarnation
    }

    fn effect_in(&self, id: EffectId, status: EffectStatus) -> Result<usize, Violation> {
        let index = usize::try_from(id.0).map_err(|_| Violation::UnknownEffect)?;
        let effect = self.effects.get(index).ok_or(Violation::UnknownEffect)?;
        if effect.status == status {
            Ok(index)
        } else {
            Err(Violation::WrongEffectState)
        }
    }

    /// Returns the approvals a reserved effect holds.
    fn free_approvals(&mut self, index: usize) {
        let held: Vec<ApprovalId> = self.effects[index].approvals.values().copied().collect();
        for id in held {
            if let Some(a) = self.approvals.get_mut(&id) {
                a.used = ApprovalUse::Fresh;
            }
        }
    }

    /// The current clock value.
    pub fn clock(&self) -> u64 {
        self.clock
    }

    /// The contexts that have been terminated, each with the number of
    /// effects that had been dispatched when it was.
    pub fn terminated(&self) -> &BTreeMap<ContextId, u64> {
        &self.terminated
    }

    /// The domain a context executes in.
    pub fn domain(&self, context: &Context) -> Domain {
        let long_lived = self
            .netlist
            .netlist()
            .principals
            .get(&context.principal)
            .is_some_and(|p| p.instance == Instance::LongLived);
        let lineage = if long_lived { None } else { Some(context.root) };
        (context.principal.clone(), lineage)
    }

    /// The integrity level of every domain that exists, as a position in
    /// the netlist's integrity order, lowest first.
    pub fn integrity(&self) -> &BTreeMap<Domain, usize> {
        &self.integrity
    }

    /// The integrity level of the domain a context executes in. A domain
    /// nothing is known about is at the lowest level.
    pub fn integrity_of(&self, context: &Context) -> usize {
        self.integrity
            .get(&self.domain(context))
            .copied()
            .unwrap_or(0)
    }

    /// Lowers a domain to `level` if it is above it. A domain seen for the
    /// first time starts at `level`. Integrity never rises here.
    fn lower(&mut self, domain: Domain, level: usize) {
        self.integrity
            .entry(domain)
            .and_modify(|held| *held = (*held).min(level))
            .or_insert(level);
    }

    /// Whether every integrity condition of `gate` holds for `context`.
    fn integrity_holds(&self, context: &Context, gate: &Gate) -> bool {
        let held = self.integrity_of(context);
        gate.requires.iter().all(|predicate| match predicate {
            GatePredicate::IntegrityAtLeast(label) => self
                .netlist
                .integrity_rank(label)
                .is_some_and(|needed| held >= needed),
            GatePredicate::ApprovalBoundToAction | GatePredicate::ApprovalRenderedTrusted => true,
        })
    }

    /// Whether `id` or any context it was derived from has been terminated.
    fn ended(&self, id: ContextId) -> bool {
        let mut seen = BTreeSet::new();
        let mut todo = vec![id];
        while let Some(next) = todo.pop() {
            if !seen.insert(next) {
                continue;
            }
            if self.terminated.contains_key(&next) {
                return true;
            }
            if let Some(c) = self.contexts.get(&next) {
                todo.extend(c.parents.iter().copied());
            }
        }
        false
    }

    /// Whether a context may still be used: it exists, neither it nor any
    /// context it was derived from has been terminated, it has not expired,
    /// its root request has not been revoked, and it was created in the
    /// current revocation epoch and runtime incarnation.
    pub fn is_valid(&self, id: ContextId) -> bool {
        self.contexts.get(&id).is_some_and(|c| {
            !self.ended(id)
                && !self.revoked.contains_key(&c.root)
                && self.clock <= c.expiry
                && c.epoch == self.epoch
                && c.incarnation == self.incarnation
        })
    }

    fn live(&self, id: ContextId) -> Result<&Context, Violation> {
        let context = self.contexts.get(&id).ok_or(Violation::UnknownContext)?;
        if self.is_valid(id) {
            Ok(context)
        } else {
            Err(Violation::InvalidContext)
        }
    }

    fn fresh_context(&mut self) -> Result<ContextId, Violation> {
        let id = ContextId(self.next_context);
        self.next_context = self
            .next_context
            .checked_add(1)
            .ok_or(Violation::Overflow)?;
        Ok(id)
    }

    /// Applies an event in place. On refusal the state is unchanged.
    pub fn apply(&mut self, event: Event) -> Result<(), Violation> {
        match event {
            Event::Originate { origin, lifetime } => {
                let declared = self
                    .netlist
                    .netlist()
                    .origins
                    .get(&origin)
                    .ok_or(Violation::UnknownOrigin)?;
                let (principal, bound) = (declared.entry.clone(), declared.grant.clone());
                let expiry = self
                    .clock
                    .checked_add(lifetime)
                    .ok_or(Violation::Overflow)?;
                let root = LineageId(self.next_lineage);
                let next_lineage = self
                    .next_lineage
                    .checked_add(1)
                    .ok_or(Violation::Overflow)?;
                let id = self.fresh_context()?;
                self.next_lineage = next_lineage;
                self.insert(Context {
                    id,
                    root,
                    origin,
                    principal,
                    parents: Vec::new(),
                    via: Via::Origin,
                    bound,
                    expiry,
                    epoch: self.epoch,
                    incarnation: self.incarnation,
                    born: self.dispatches,
                });
                // A request from an authenticated origin starts at the top:
                // nothing has been read yet. A long-lived entry principal
                // keeps whatever lower level it already has.
                let arrived = self.contexts.get(&id).map(|c| self.domain(c));
                if let Some(domain) = arrived {
                    self.lower(domain, self.top());
                }
            }

            Event::Continue {
                from,
                channel,
                verb,
                recipient,
                bound,
                expiry,
            } => {
                let predecessor = self.live(from)?;
                // Defaults are the most the predicate could allow; an
                // explicit request is judged as given.
                let carried = self
                    .netlist
                    .carry(&channel)
                    .map(|carry| predecessor.bound.meet(carry))
                    .unwrap_or_default();
                let candidate = Candidate {
                    predecessor: from,
                    channel: channel.clone(),
                    verb,
                    recipient,
                    bound: bound.unwrap_or(carried),
                    expiry: expiry.unwrap_or(predecessor.expiry),
                };
                accept(&self.netlist, predecessor, &candidate).map_err(Violation::Rejected)?;
                // What arrives is as trusted as its sender, or as the
                // channel vouches for if that is higher.
                let vouched = self
                    .netlist
                    .netlist()
                    .channels
                    .get(&channel)
                    .and_then(|c| c.endorses.as_deref())
                    .and_then(|label| self.netlist.integrity_rank(label))
                    .unwrap_or(0);
                let arriving = self.integrity_of(predecessor).max(vouched);
                let (root, origin) = (predecessor.root, predecessor.origin.clone());
                let id = self.fresh_context()?;
                self.insert(Context {
                    id,
                    root,
                    origin,
                    principal: candidate.recipient,
                    parents: vec![from],
                    via: Via::Channel(channel),
                    bound: candidate.bound,
                    expiry: candidate.expiry,
                    epoch: self.epoch,
                    incarnation: self.incarnation,
                    born: self.dispatches,
                });
                // Taking the message in lowers the receiving domain to its
                // level. It never raises it.
                let arrived = self.contexts.get(&id).map(|c| self.domain(c));
                if let Some(domain) = arrived {
                    self.lower(domain, arriving);
                }
            }

            Event::Attenuate { context, bound } => {
                let parent = self.live(context)?;
                if !bound.le(&parent.bound) {
                    return Err(Violation::Expansion);
                }
                let (root, origin, principal, expiry) = (
                    parent.root,
                    parent.origin.clone(),
                    parent.principal.clone(),
                    parent.expiry,
                );
                let id = self.fresh_context()?;
                self.insert(Context {
                    id,
                    root,
                    origin,
                    principal,
                    parents: vec![context],
                    via: Via::Attenuation,
                    bound,
                    expiry,
                    epoch: self.epoch,
                    incarnation: self.incarnation,
                    born: self.dispatches,
                });
            }

            Event::Join { parents } => {
                let distinct: BTreeSet<ContextId> = parents.iter().copied().collect();
                if distinct.len() < 2 {
                    return Err(Violation::JoinTooSmall);
                }
                let mut joined: Vec<&Context> = Vec::new();
                for id in &distinct {
                    joined.push(self.live(*id)?);
                }
                let first = joined[0];
                if joined.iter().any(|c| c.root != first.root) {
                    return Err(Violation::JoinAcrossLineages);
                }
                if joined.iter().any(|c| c.principal != first.principal) {
                    return Err(Violation::JoinAcrossPrincipals);
                }
                // Each parent must have arrived over a channel, and one
                // declared join must cover all of those channels. The join's
                // principal needs no separate check: a valid netlist only
                // declares a join over channels that arrive at the joining
                // principal, and every parent here arrived at `first`'s.
                let mut arrived = BTreeSet::new();
                for c in &joined {
                    match &c.via {
                        Via::Channel(channel) => {
                            arrived.insert(channel.clone());
                        }
                        _ => return Err(Violation::JoinNotDeclared),
                    }
                }
                let declared = self
                    .netlist
                    .netlist()
                    .joins
                    .iter()
                    .any(|j| arrived.is_subset(&j.channels));
                if !declared {
                    return Err(Violation::JoinNotDeclared);
                }
                let bound = joined
                    .iter()
                    .skip(1)
                    .fold(first.bound.clone(), |acc, c| acc.meet(&c.bound));
                let expiry = joined
                    .iter()
                    .map(|c| c.expiry)
                    .min()
                    .unwrap_or(first.expiry);
                let (root, origin, principal) =
                    (first.root, first.origin.clone(), first.principal.clone());
                let id = self.fresh_context()?;
                self.insert(Context {
                    id,
                    root,
                    origin,
                    principal,
                    parents: distinct.into_iter().collect(),
                    via: Via::Join,
                    bound,
                    expiry,
                    epoch: self.epoch,
                    incarnation: self.incarnation,
                    born: self.dispatches,
                });
            }

            Event::Approve {
                gate,
                approver,
                lineage,
                action,
                expires,
                rendered_trusted,
                nonce,
                signature,
            } => {
                let declared = self
                    .netlist
                    .netlist()
                    .gates
                    .get(&gate)
                    .ok_or(Violation::UnknownGate)?;
                if !declared.uses_approval() {
                    return Err(Violation::GateTakesNoApproval);
                }
                if !declared.approvers.contains(&approver) {
                    return Err(Violation::NotAnApprover);
                }
                if declared
                    .requires
                    .contains(&GatePredicate::ApprovalRenderedTrusted)
                    && !rendered_trusted
                {
                    return Err(Violation::UntrustedRender);
                }
                if expires < self.clock {
                    return Err(Violation::ApprovalExpired);
                }
                if declared
                    .approval_lifetime_secs
                    .is_some_and(|most| expires - self.clock > most)
                {
                    return Err(Violation::ApprovalTooLong);
                }
                if lineage.0 >= self.next_lineage {
                    return Err(Violation::UnknownLineage);
                }
                // The approver is whoever holds the key the netlist declares
                // for that name. Nothing else about the caller counts.
                let key = self
                    .netlist
                    .netlist()
                    .principals
                    .get(&approver)
                    .and_then(|p| p.key.as_ref())
                    .ok_or(Violation::BadSignature)?;
                let statement = approval_statement(
                    &self.digest,
                    &gate,
                    &approver,
                    lineage,
                    &action,
                    expires,
                    rendered_trusted,
                    nonce,
                );
                if !(self.verify.0)(key, &statement, &signature) {
                    return Err(Violation::BadSignature);
                }
                // One signed statement is one approval, however many times
                // it is presented.
                let fingerprint = Digest::of(&statement);
                if self.presented.contains(&fingerprint) {
                    return Err(Violation::ApprovalReplayed);
                }
                let id = ApprovalId(self.next_approval);
                self.next_approval = self
                    .next_approval
                    .checked_add(1)
                    .ok_or(Violation::Overflow)?;
                self.presented.insert(fingerprint);
                self.approvals.insert(
                    id,
                    Approval {
                        id,
                        gate,
                        approver,
                        root: lineage,
                        action,
                        issued: self.clock,
                        expiry: expires,
                        rendered_trusted,
                        nonce,
                        signature,
                        used: ApprovalUse::Fresh,
                    },
                );
            }

            Event::Reserve {
                context,
                action,
                approvals,
            } => {
                let c = self.live(context)?;
                let capabilities = self.netlist.invoke(&c.principal);
                let gates = Authority::admissible(&c.bound, &capabilities, &action)
                    .ok_or(Violation::NotAdmissible)?;
                if approvals.keys().any(|g| !gates.contains(g)) {
                    return Err(Violation::UnneededApproval);
                }
                for g in &gates {
                    let declared = self
                        .netlist
                        .netlist()
                        .gates
                        .get(g)
                        .ok_or(Violation::UnknownGate)?;
                    if !self.integrity_holds(c, declared) {
                        return Err(Violation::GateNotSatisfied);
                    }
                    if !declared.uses_approval() {
                        if approvals.contains_key(g) {
                            return Err(Violation::UnneededApproval);
                        }
                        continue;
                    }
                    let offered = approvals.get(g).ok_or(Violation::GateNotSatisfied)?;
                    let a = self
                        .approvals
                        .get(offered)
                        .ok_or(Violation::UnknownApproval)?;
                    if a.used != ApprovalUse::Fresh {
                        return Err(Violation::ApprovalSpent);
                    }
                    if a.gate != *g {
                        return Err(Violation::ApprovalMismatch);
                    }
                    if a.root != c.root {
                        return Err(Violation::ApprovalMismatch);
                    }
                    if a.action != action {
                        return Err(Violation::ApprovalMismatch);
                    }
                    if self.clock > a.expiry {
                        return Err(Violation::ApprovalExpired);
                    }
                }
                let principal = c.principal.clone();
                let id = EffectId(self.effects.len() as u64);
                for held in approvals.values() {
                    if let Some(a) = self.approvals.get_mut(held) {
                        a.used = ApprovalUse::Reserved(id);
                    }
                }
                self.effects.push(Effect {
                    id,
                    context,
                    principal,
                    action,
                    gates,
                    approvals,
                    status: EffectStatus::Reserved,
                    dispatched: None,
                });
            }

            Event::Dispatch(id) => {
                let index = self.effect_in(id, EffectStatus::Reserved)?;
                let effect = &self.effects[index];
                // The context is checked again here: it may have expired or
                // been revoked or terminated since the reservation.
                let c = self.live(effect.context)?;
                // So are the integrity conditions: the domain may have read
                // something since.
                for g in &effect.gates {
                    let holds = self
                        .netlist
                        .netlist()
                        .gates
                        .get(g)
                        .is_some_and(|declared| self.integrity_holds(c, declared));
                    if !holds {
                        return Err(Violation::GateNotSatisfied);
                    }
                }
                // What the operation returns lowers the domain that asked.
                let yields = self
                    .netlist
                    .netlist()
                    .resources
                    .get(&effect.action.resource)
                    .and_then(|r| r.operations.get(&effect.action.operation))
                    .and_then(|op| op.yields_integrity.as_deref())
                    .map(|label| self.netlist.integrity_rank(label).unwrap_or(0));
                let domain = self.domain(c);
                for held in effect.approvals.values() {
                    let a = self.approvals.get(held).ok_or(Violation::UnknownApproval)?;
                    if self.clock > a.expiry {
                        return Err(Violation::ApprovalExpired);
                    }
                }
                let held: Vec<ApprovalId> = effect.approvals.values().copied().collect();
                let sequence = self.dispatches;
                self.dispatches = sequence.checked_add(1).ok_or(Violation::Overflow)?;
                for a in held {
                    if let Some(a) = self.approvals.get_mut(&a) {
                        a.used = ApprovalUse::Consumed(id);
                    }
                }
                let stamp = Stamp {
                    clock: self.clock,
                    epoch: self.epoch,
                    incarnation: self.incarnation,
                    sequence,
                };
                let effect = &mut self.effects[index];
                effect.status = EffectStatus::Dispatched;
                effect.dispatched = Some(stamp);
                if let Some(level) = yields {
                    self.lower(domain, level);
                }
            }

            Event::Release { effect, context } => {
                let index = self.effect_in(effect, EffectStatus::Reserved)?;
                let holder = self.effects[index].context;
                if context != holder && self.is_valid(holder) {
                    return Err(Violation::NotTheHolder);
                }
                self.free_approvals(index);
                self.effects[index].status = EffectStatus::Cancelled;
            }

            Event::Complete { effect, outcome } => {
                let index = self.effect_in(effect, EffectStatus::Dispatched)?;
                self.effects[index].status = match outcome {
                    Outcome::Succeeded => EffectStatus::Succeeded,
                    Outcome::Refused => EffectStatus::Refused,
                    Outcome::Uncertain => EffectStatus::Uncertain,
                };
            }

            Event::Reconcile { effect, outcome } => {
                let index = self.effect_in(effect, EffectStatus::Uncertain)?;
                self.effects[index].status = match outcome {
                    Outcome::Succeeded => EffectStatus::Succeeded,
                    Outcome::Refused => EffectStatus::Refused,
                    Outcome::Uncertain => return Err(Violation::StillUncertain),
                };
            }

            Event::Revoke => {
                self.epoch = self.epoch.checked_add(1).ok_or(Violation::Overflow)?;
            }

            Event::RevokeLineage(root) => {
                if root.0 >= self.next_lineage {
                    return Err(Violation::UnknownLineage);
                }
                // The first revocation stands: revoking again does not move
                // the point after which nothing may be sent.
                let dispatches = self.dispatches;
                self.revoked.entry(root).or_insert(dispatches);
            }

            Event::AdvanceTime(ticks) => {
                self.clock = self.clock.checked_add(ticks).ok_or(Violation::Overflow)?;
            }

            Event::Crash => {
                self.incarnation = self.incarnation.checked_add(1).ok_or(Violation::Overflow)?;
                // What was in flight may or may not have happened. What was
                // only reserved was never sent.
                for index in 0..self.effects.len() {
                    match self.effects[index].status {
                        EffectStatus::Dispatched => {
                            self.effects[index].status = EffectStatus::Uncertain;
                        }
                        EffectStatus::Reserved => {
                            self.free_approvals(index);
                            self.effects[index].status = EffectStatus::Cancelled;
                        }
                        _ => {}
                    }
                }
            }

            Event::Terminate(id) => {
                if !self.contexts.contains_key(&id) {
                    return Err(Violation::UnknownContext);
                }
                // The first termination stands, as for a revocation.
                let dispatches = self.dispatches;
                self.terminated.entry(id).or_insert(dispatches);
            }
        }
        Ok(())
    }

    fn insert(&mut self, context: Context) {
        self.contexts.insert(context.id, context);
    }

    /// The highest integrity level the netlist declares.
    fn top(&self) -> usize {
        self.netlist
            .netlist()
            .labels
            .integrity
            .len()
            .saturating_sub(1)
    }
}

/// The transition function: the state after `event`, or why it was refused.
pub fn step(state: &State, event: Event) -> Result<State, Violation> {
    let mut next = state.clone();
    next.apply(event)?;
    Ok(next)
}
