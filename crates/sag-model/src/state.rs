//! States, events and the step function.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use sag_authority::{Action, Authority, GateId};
use sag_ir::{ChannelId, OriginId, PrincipalId, ValidNetlist};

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
}

/// An admitted effect. The model records these so that properties can be
/// stated over everything that has happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effect {
    /// The context it was performed in.
    pub context: ContextId,
    /// The principal that performed it.
    pub principal: PrincipalId,
    /// What was done.
    pub action: Action,
    /// The gates that had to be satisfied.
    pub gates: BTreeSet<GateId>,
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
    /// Perform an action, claiming these gates are satisfied.
    Invoke {
        /// The context to act in.
        context: ContextId,
        /// The action.
        action: Action,
        /// The gates the caller claims are satisfied.
        satisfied: BTreeSet<GateId>,
    },
    /// Advance the revocation epoch, invalidating every existing context.
    Revoke,
    /// Advance the clock.
    AdvanceTime(u64),
    /// Restart the runtime, invalidating every existing context.
    Crash,
    /// End a context.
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
    /// A counter or the clock would overflow.
    Overflow,
}

/// The whole model state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    netlist: ValidNetlist,
    contexts: BTreeMap<ContextId, Context>,
    terminated: BTreeSet<ContextId>,
    effects: Vec<Effect>,
    next_context: u64,
    next_lineage: u64,
    clock: u64,
    epoch: u64,
    incarnation: u64,
}

impl State {
    /// The initial state for a system: no contexts, no effects.
    pub fn new(netlist: ValidNetlist) -> Self {
        State {
            netlist,
            contexts: BTreeMap::new(),
            terminated: BTreeSet::new(),
            effects: Vec::new(),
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

    /// Every effect admitted so far, in order.
    pub fn effects(&self) -> &[Effect] {
        &self.effects
    }

    /// The current clock value.
    pub fn clock(&self) -> u64 {
        self.clock
    }

    /// Whether a context may still be used: it exists, has not been
    /// terminated, has not expired, and was created in the current
    /// revocation epoch and runtime incarnation.
    pub fn is_valid(&self, id: ContextId) -> bool {
        self.contexts.get(&id).is_some_and(|c| {
            !self.terminated.contains(&id)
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
                });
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
                });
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
                });
            }

            Event::Invoke {
                context,
                action,
                satisfied,
            } => {
                let c = self.live(context)?;
                let capabilities = self.netlist.invoke(&c.principal);
                let gates = Authority::admissible(&c.bound, &capabilities, &action)
                    .ok_or(Violation::NotAdmissible)?;
                if !satisfied.is_superset(&gates) {
                    return Err(Violation::GateNotSatisfied);
                }
                let principal = c.principal.clone();
                self.effects.push(Effect {
                    context,
                    principal,
                    action,
                    gates,
                });
            }

            Event::Revoke => {
                self.epoch = self.epoch.checked_add(1).ok_or(Violation::Overflow)?;
            }

            Event::AdvanceTime(ticks) => {
                self.clock = self.clock.checked_add(ticks).ok_or(Violation::Overflow)?;
            }

            Event::Crash => {
                self.incarnation = self.incarnation.checked_add(1).ok_or(Violation::Overflow)?;
            }

            Event::Terminate(id) => {
                if !self.contexts.contains_key(&id) {
                    return Err(Violation::UnknownContext);
                }
                self.terminated.insert(id);
            }
        }
        Ok(())
    }

    fn insert(&mut self, context: Context) {
        self.contexts.insert(context.id, context);
    }
}

/// The transition function: the state after `event`, or why it was refused.
pub fn step(state: &State, event: Event) -> Result<State, Violation> {
    let mut next = state.clone();
    next.apply(event)?;
    Ok(next)
}
