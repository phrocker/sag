//! The reference monitor.
//!
//! A [`Monitor`] stands between agents and resources. Nothing reaches a
//! [`Resource`] except through [`Monitor::act`] or [`Monitor::dispatch`],
//! and those go ahead only if:
//!
//! - the context was admitted from signed evidence
//!   ([`sag_model::artifact`]), so it was validly derived from a request
//!   the origin's principal started;
//! - the request to act is signed by the principal that context is at, so
//!   that holding someone's evidence is not the same as being them;
//! - the transition model ([`sag_model::State`]) admits the effect: within
//!   the bound and the principal's capability, every gate satisfied, every
//!   approval signed and unspent, the flow allowed, the context still
//!   valid.
//!
//! The monitor adds no rules of its own. It checks signatures, turns
//! evidence into model events, and holds the state the stateless verifier
//! cannot: revocation, expiry against a clock, what has been approved,
//! spent, read and released.
//!
//! # Two planes
//!
//! Agents and approvers reach the monitor only with signed things:
//! evidence, approvals, requests to act. Those methods trust nothing about
//! the caller.
//!
//! The rest is the operator's plane: [`Monitor::advance_to`],
//! [`Monitor::revoke`], [`Monitor::revoke_all`], [`Monitor::terminate`],
//! [`Monitor::release`], [`Monitor::reconcile`], [`Monitor::restart`] and
//! [`Monitor::dispatch`]. Whoever can call these is trusted. Every one of
//! them can only take authority away or record what a resource reported;
//! none can admit an effect the model would refuse.
//!
//! # What this is not
//!
//! - One monitor holds the state for one system. Integrity levels,
//!   confidentiality levels and budgets live here and are not carried in
//!   evidence, so two monitors do not share them.
//! - State is in memory. After [`Monitor::restart`] every request that
//!   existed is dead and cannot be admitted again; nothing is recovered
//!   from a journal.
//! - A new monitor process remembers nothing of the one before it, so
//!   evidence and approvals that have not expired could be presented to
//!   it again. Replace a monitor only once everything signed before has
//!   expired, or raise the system's version, which changes its digest and
//!   voids every earlier signature.
//! - A [`Resource`] is trusted to do what it is asked and to report
//!   honestly. The monitor decides whether to ask.
//! - The monitor is not hardened against a caller that can corrupt its
//!   memory or read its process.

#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use sag_authority::{Action, GateId};
use sag_ir::encode::Encoder;
use sag_ir::{Digest, PrincipalId, ValidNetlist};
use sag_model::artifact::{Evidence, Refusal, Step, Verifier};
use sag_model::{ApprovalId, ContextId, EffectId, Event, Outcome, State, Verify, Violation};

/// The bytes every request to act starts with.
pub const ACT_DOMAIN: &[u8] = b"SAG-ACT\0";

/// Something effects are performed on. The monitor calls it only for an
/// effect the model has admitted and marked dispatched.
pub trait Resource {
    /// Performs the action and says what came of it. Report
    /// [`Outcome::Uncertain`] when it is not known whether it happened.
    fn perform(&mut self, action: &Action) -> Outcome;
}

/// A principal's signed request to perform an action in a context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The context to act in, by the name of its artifact.
    pub context: Digest,
    /// The action.
    pub action: Action,
    /// The approval offered for each gate that takes one.
    pub approvals: BTreeMap<GateId, ApprovalId>,
    /// The principal's number for this request, so that asking twice is
    /// two requests.
    pub nonce: u64,
    /// The signature over [`Request::statement`], by the principal the
    /// context is at.
    pub signature: Vec<u8>,
}

impl Request {
    /// The bytes that are signed, under the system with this digest.
    pub fn statement(&self, system: &Digest) -> Vec<u8> {
        let mut e = Encoder::new();
        e.domain(ACT_DOMAIN);
        e.bytes(&system.0);
        e.bytes(&self.context.0);
        e.value(&self.action);
        e.map(&self.approvals, |e, gate, approval| {
            e.value(gate);
            e.u64(approval.0);
        });
        e.u64(self.nonce);
        e.finish()
    }
}

/// Why the monitor refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The evidence did not verify.
    Evidence(Refusal),
    /// The model refused the step.
    Model(Violation),
    /// No context with this name has been admitted.
    NotAdmitted(Digest),
    /// No request with this name has been admitted.
    UnknownRequest(Digest),
    /// The request to act is not signed by the principal the context is
    /// at, or that principal has no declared key.
    NotTheActor,
    /// This signed request to act has been presented before.
    Replayed,
    /// The clock may only go forwards.
    ClockWentBack,
}

impl From<Violation> for Refused {
    fn from(v: Violation) -> Self {
        Refused::Model(v)
    }
}

impl From<Refusal> for Refused {
    fn from(r: Refusal) -> Self {
        Refused::Evidence(r)
    }
}

/// The reference monitor for one system.
#[derive(Clone, Debug)]
pub struct Monitor {
    state: State,
    verify: Verify,
    system: Digest,
    /// Admitted contexts, by the name of their artifact.
    admitted: BTreeMap<Digest, ContextId>,
    /// Requests to act that have been presented, by statement digest.
    acted: BTreeSet<Digest>,
}

impl Monitor {
    /// A monitor for `netlist` that checks signatures with `verify`.
    pub fn new(netlist: ValidNetlist, verify: Verify) -> Self {
        let state = State::with_verifier(netlist, verify);
        Monitor {
            system: state.digest(),
            state,
            verify,
            admitted: BTreeMap::new(),
            acted: BTreeSet::new(),
        }
    }

    /// The model state, for inspection.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The digest of the system. Every signed statement names it.
    pub fn system(&self) -> Digest {
        self.system
    }

    /// The clock.
    pub fn now(&self) -> u64 {
        self.state.clock()
    }

    /// The model context admitted under a name, if any.
    pub fn context(&self, name: &Digest) -> Option<ContextId> {
        self.admitted.get(name).copied()
    }

    // ---- what agents and approvers may present ----

    /// Admits the context named `tip`, and every context it was derived
    /// from that is not admitted already, from signed evidence.
    ///
    /// The evidence must verify at the current clock, and the model must
    /// accept every step as it stands now: a step from a context that has
    /// been revoked or terminated, or a continuation that would carry data
    /// its channel does not accept, is refused here. Contexts admitted
    /// before the refused step stay admitted.
    pub fn admit(&mut self, evidence: &Evidence, tip: &Digest) -> Result<(), Refused> {
        let verified = {
            let verifier = Verifier::new(self.state.netlist(), self.verify);
            verifier.verify(evidence, tip, self.now())?
        };
        debug_assert_eq!(verified.id, *tip);
        let context = self.build(evidence, tip)?;
        // A context admitted before and dead since (revoked, terminated,
        // expired, or from before a restart) is not admitted by being
        // presented again.
        if !self.state.is_valid(context) {
            return Err(Refused::Model(Violation::InvalidContext));
        }
        Ok(())
    }

    /// Turns one verified artifact, and whatever it rests on, into model
    /// contexts. Only called on evidence that has verified.
    fn build(&mut self, evidence: &Evidence, id: &Digest) -> Result<ContextId, Refused> {
        if let Some(known) = self.admitted.get(id) {
            return Ok(*known);
        }
        let artifact = evidence.get(id).ok_or(Refusal::Missing(*id))?;
        let before: BTreeSet<ContextId> = self.state.contexts().keys().copied().collect();
        match &artifact.step {
            Step::Originate { origin, nonce: _ } => {
                let lifetime = artifact
                    .expiry
                    .checked_sub(self.now())
                    .ok_or(Refusal::Expired)?;
                self.state.apply(Event::OriginateNamed {
                    origin: origin.clone(),
                    lifetime,
                    name: *id,
                    bound: Some(artifact.bound.clone()),
                })?;
            }
            Step::Continue {
                parent,
                channel,
                verb,
            } => {
                let from = self.build(evidence, parent)?;
                self.state.apply(Event::Continue {
                    from,
                    channel: channel.clone(),
                    verb: verb.clone(),
                    recipient: artifact.principal.clone(),
                    bound: Some(artifact.bound.clone()),
                    expiry: Some(artifact.expiry),
                })?;
            }
            Step::Attenuate { parent } => {
                let context = self.build(evidence, parent)?;
                self.state.apply(Event::Attenuate {
                    context,
                    bound: artifact.bound.clone(),
                })?;
            }
            Step::Join { parents } => {
                let mut joined = Vec::new();
                for parent in parents {
                    joined.push(self.build(evidence, parent)?);
                }
                self.state.apply(Event::Join { parents: joined })?;
            }
        }
        let context = self.newest(&before);
        self.admitted.insert(*id, context);
        Ok(context)
    }

    fn newest(&self, before: &BTreeSet<ContextId>) -> ContextId {
        self.state
            .contexts()
            .keys()
            .rev()
            .find(|id| !before.contains(id))
            .copied()
            .unwrap_or(ContextId(u64::MAX))
    }

    /// Presents a signed approval for an action on the request named
    /// `request`. See [`sag_model::approval_statement`] for what is signed.
    #[allow(clippy::too_many_arguments)]
    pub fn approve(
        &mut self,
        gate: GateId,
        approver: PrincipalId,
        request: &Digest,
        action: Action,
        expires: u64,
        rendered_trusted: bool,
        nonce: u64,
        signature: Vec<u8>,
    ) -> Result<ApprovalId, Refused> {
        let lineage = self
            .state
            .request_named(request)
            .ok_or(Refused::UnknownRequest(*request))?;
        self.state.apply(Event::Approve {
            gate,
            approver,
            lineage,
            action,
            expires,
            rendered_trusted,
            nonce,
            signature,
        })?;
        self.state
            .approvals()
            .keys()
            .next_back()
            .copied()
            .ok_or(Refused::Model(Violation::UnknownApproval))
    }

    /// Reserves an effect for a signed request to act. Nothing is sent.
    pub fn reserve(&mut self, request: &Request) -> Result<EffectId, Refused> {
        let context = self
            .admitted
            .get(&request.context)
            .copied()
            .ok_or(Refused::NotAdmitted(request.context))?;
        let statement = request.statement(&self.system);
        // Only the principal the context is at may act in it. Whoever sent
        // the context on holds its evidence too, and is not that principal.
        let signed = self
            .state
            .context(context)
            .and_then(|c| self.state.netlist().netlist().principals.get(&c.principal))
            .and_then(|p| p.key.as_ref())
            .is_some_and(|key| (self.verify)(key, &statement, &request.signature));
        if !signed {
            return Err(Refused::NotTheActor);
        }
        let fingerprint = Digest::of(&statement);
        if self.acted.contains(&fingerprint) {
            return Err(Refused::Replayed);
        }
        // One signed request is one attempt, whatever comes of it. If it
        // is refused it stays used: otherwise anyone who saw it could
        // present it again later, when the state has changed, without the
        // principal that signed it asking again.
        self.acted.insert(fingerprint);
        self.state.apply(Event::Reserve {
            context,
            action: request.action.clone(),
            approvals: request.approvals.clone(),
        })?;
        self.state
            .effects()
            .last()
            .map(|e| e.id)
            .ok_or(Refused::Model(Violation::UnknownEffect))
    }

    /// Reserves, sends and completes an effect for a signed request to
    /// act. The resource is called only if the model admits the effect
    /// and marks it dispatched.
    pub fn act(
        &mut self,
        request: &Request,
        resource: &mut dyn Resource,
    ) -> Result<Outcome, Refused> {
        let effect = self.reserve(request)?;
        match self.dispatch(effect, resource) {
            Ok(outcome) => Ok(outcome),
            Err(why) => {
                // Do not leave a reservation behind that nobody asked for.
                // Nothing changes between the reservation and the dispatch
                // just above, so today the model cannot admit one and
                // refuse the other; this is here in case that changes.
                let holder = self.admitted.get(&request.context).copied();
                if let Some(context) = holder {
                    self.state.apply(Event::Release { effect, context }).ok();
                }
                Err(why)
            }
        }
    }

    // ---- the operator's plane ----

    /// Sends a reserved effect to its resource and records what it
    /// reported.
    pub fn dispatch(
        &mut self,
        effect: EffectId,
        resource: &mut dyn Resource,
    ) -> Result<Outcome, Refused> {
        self.state.apply(Event::Dispatch(effect))?;
        let action = self
            .state
            .effect(effect)
            .map(|e| e.action.clone())
            .ok_or(Refused::Model(Violation::UnknownEffect))?;
        // From here the effect counts as sent, whatever happens next.
        let outcome = resource.perform(&action);
        self.state.apply(Event::Complete { effect, outcome })?;
        Ok(outcome)
    }

    /// Gives up a reserved effect on behalf of the context that holds it.
    pub fn release(&mut self, effect: EffectId) -> Result<(), Refused> {
        let context = self
            .state
            .effect(effect)
            .map(|e| e.context)
            .ok_or(Refused::Model(Violation::UnknownEffect))?;
        Ok(self.state.apply(Event::Release { effect, context })?)
    }

    /// Settles an uncertain effect.
    pub fn reconcile(&mut self, effect: EffectId, outcome: Outcome) -> Result<(), Refused> {
        Ok(self.state.apply(Event::Reconcile { effect, outcome })?)
    }

    /// Moves the clock forward to `now`.
    pub fn advance_to(&mut self, now: u64) -> Result<(), Refused> {
        let ticks = now.checked_sub(self.now()).ok_or(Refused::ClockWentBack)?;
        Ok(self.state.apply(Event::AdvanceTime(ticks))?)
    }

    /// Revokes one request: every context of it stops being valid.
    pub fn revoke(&mut self, request: &Digest) -> Result<(), Refused> {
        let lineage = self
            .state
            .request_named(request)
            .ok_or(Refused::UnknownRequest(*request))?;
        Ok(self.state.apply(Event::RevokeLineage(lineage))?)
    }

    /// Revokes every request there is.
    pub fn revoke_all(&mut self) -> Result<(), Refused> {
        Ok(self.state.apply(Event::Revoke)?)
    }

    /// Ends a context and everything derived from it.
    pub fn terminate(&mut self, context: &Digest) -> Result<(), Refused> {
        let id = self
            .admitted
            .get(context)
            .copied()
            .ok_or(Refused::NotAdmitted(*context))?;
        Ok(self.state.apply(Event::Terminate(id))?)
    }

    /// Records that the runtime restarted. Every context stops being
    /// valid, what was in flight becomes uncertain, and what was only
    /// reserved is cancelled. Requests that existed cannot be admitted
    /// again: their names are taken.
    pub fn restart(&mut self) -> Result<(), Refused> {
        Ok(self.state.apply(Event::Crash)?)
    }
}
