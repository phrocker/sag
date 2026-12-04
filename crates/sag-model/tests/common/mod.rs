//! Shared helpers for the model tests.
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use sag_authority::{Action, Authority, Constraint, GateId, Privilege, Value};
use sag_evidence::hybrid::SigningKey;
use sag_ir::examples::{ledger_os, ledger_os_with_mail, ledger_os_with_review};
use sag_ir::{ParamType, ValidNetlist, VerifyingKey};
use sag_model::{
    approval_statement, default_request_name, ApprovalId, ContextId, EffectId, Event, LineageId,
    Outcome, State, Violation,
};

pub fn ledger() -> ValidNetlist {
    ledger_os().validate().expect("LedgerOS is well-formed")
}

pub fn review() -> ValidNetlist {
    ledger_os_with_review()
        .validate()
        .expect("LedgerOS with review is well-formed")
}

pub fn mail() -> ValidNetlist {
    ledger_os_with_mail()
        .validate()
        .expect("LedgerOS with mail is well-formed")
}

pub fn action(resource: &str, operation: &str, args: &[(&str, &str)]) -> Action {
    Action {
        resource: resource.into(),
        operation: operation.into(),
        args: args
            .iter()
            .map(|(k, v)| (k.to_string(), Value::from(*v)))
            .collect(),
    }
}

pub fn gates(names: &[&str]) -> BTreeSet<GateId> {
    names.iter().map(|g| GateId::from(*g)).collect()
}

pub fn originate(state: &mut State) -> ContextId {
    let before: BTreeSet<ContextId> = state.contexts().keys().copied().collect();
    state
        .apply(Event::Originate {
            origin: "operator-request".into(),
            lifetime: 100,
        })
        .expect("origination");
    newest(state, &before)
}

pub fn newest(state: &State, before: &BTreeSet<ContextId>) -> ContextId {
    *state
        .contexts()
        .keys()
        .find(|k| !before.contains(k))
        .expect("a context was created")
}

pub fn send(state: &mut State, from: ContextId, channel: &str, verb: &str, to: &str) -> ContextId {
    let before: BTreeSet<ContextId> = state.contexts().keys().copied().collect();
    state
        .apply(Event::Continue {
            from,
            channel: channel.into(),
            verb: verb.into(),
            recipient: to.into(),
            bound: None,
            expiry: None,
        })
        .unwrap_or_else(|v| panic!("continuation over {channel} was refused: {v:?}"));
    newest(state, &before)
}

/// The example signing key of a principal. Its two seeds are the SHA-256
/// of `sag example key: <name>` and of `sag example key: <name> /
/// ML-DSA-65`. The netlist declares the public half for `Approver` only.
pub fn key_of(name: &str) -> SigningKey {
    SigningKey::from_seeds(
        &sag_ir::sha256(format!("sag example key: {name}").as_bytes()),
        &sag_ir::sha256(format!("sag example key: {name} / ML-DSA-65").as_bytes()),
    )
}

type Verified = RefCell<HashMap<(Vec<u8>, Vec<u8>, Vec<u8>), bool>>;
type Signed = RefCell<HashMap<(String, Vec<u8>), Vec<u8>>>;

thread_local! {
    // Signing and verifying are pure, and the searches ask for the same
    // few thousand of each again and again. Remembering the answers
    // changes how long the tests take and nothing else.
    static VERIFIED: Verified = RefCell::new(HashMap::new());
    static SIGNED: Signed = RefCell::new(HashMap::new());
}

/// The hybrid verifier, as the model's verifier.
pub fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    let question = (
        sag_ir::encode::to_bytes(key),
        message.to_vec(),
        signature.to_vec(),
    );
    VERIFIED.with(|seen| {
        *seen
            .borrow_mut()
            .entry(question)
            .or_insert_with(|| sag_evidence::hybrid::verify(key, message, signature))
    })
}

/// The signature of `signer`'s example key over `message`.
pub fn sign(signer: &str, message: &[u8]) -> Vec<u8> {
    SIGNED.with(|seen| {
        seen.borrow_mut()
            .entry((signer.to_string(), message.to_vec()))
            .or_insert_with(|| key_of(signer).sign(message))
            .clone()
    })
}

/// The initial state of a system, checking approvals with Ed25519.
pub fn state(netlist: ValidNetlist) -> State {
    State::with_verifier(netlist, verify)
}

/// What goes into an approval, before it is signed.
#[derive(Clone)]
pub struct Ask {
    pub gate: GateId,
    pub approver: sag_ir::PrincipalId,
    pub lineage: LineageId,
    pub action: Action,
    pub expires: u64,
    pub seen: bool,
    pub nonce: u64,
}

impl Ask {
    /// The statement under the netlist with this digest.
    pub fn statement(&self, digest: &sag_ir::Digest) -> Vec<u8> {
        approval_statement(
            digest,
            &self.gate,
            &self.approver,
            // The tests originate requests without names, so each has the
            // default one.
            &default_request_name(digest, self.lineage),
            &self.action,
            self.expires,
            self.seen,
            self.nonce,
        )
    }

    /// The event presenting this approval with the given signature.
    pub fn with(&self, signature: Vec<u8>) -> Event {
        Event::Approve {
            gate: self.gate.clone(),
            approver: self.approver.clone(),
            lineage: self.lineage,
            action: self.action.clone(),
            expires: self.expires,
            rendered_trusted: self.seen,
            nonce: self.nonce,
            signature,
        }
    }

    /// The event presenting this approval signed by `signer`'s example
    /// key, for the system `state` belongs to.
    pub fn signed_by(&self, state: &State, signer: &str) -> Event {
        self.with(sign(signer, &self.statement(&state.digest())))
    }
}

/// Presents an approval signed by the approver it names and returns its
/// name.
pub fn approve(
    state: &mut State,
    gate: &str,
    approver: &str,
    context: ContextId,
    a: &Action,
    lifetime: u64,
) -> Result<ApprovalId, Violation> {
    let ask = Ask {
        gate: gate.into(),
        approver: approver.into(),
        lineage: state.context(context).expect("the context exists").root,
        action: a.clone(),
        expires: state.clock() + lifetime,
        seen: true,
        nonce: 1_000_000 + state.approvals().len() as u64,
    };
    state.apply(ask.signed_by(state, approver))?;
    Ok(*state.approvals().keys().next_back().expect("an approval"))
}

/// Reserves an action, offering a fresh approval, from the gate's first
/// declared approver, at each named gate that takes one and that the
/// action needs. A named gate that takes no approval is ignored: such a
/// gate holds or not by the integrity of the domain, not by asking.
pub fn reserve(
    state: &mut State,
    context: ContextId,
    a: Action,
    satisfied: &[&str],
) -> Result<EffectId, Violation> {
    let mut approvals = BTreeMap::new();
    for name in satisfied {
        let gate = state
            .netlist()
            .netlist()
            .gates
            .get(&GateId::from(*name))
            .cloned();
        if let Some(g) = gate.filter(|g| g.uses_approval()) {
            let approver = g.approvers.iter().next().expect("an approver").0.clone();
            let needed = state.context(context).is_some_and(|c| {
                c.bound
                    .gates_for(&a)
                    .is_some_and(|gates| gates.contains(&GateId::from(*name)))
            });
            if needed {
                let id = approve(state, name, &approver, context, &a, 60)?;
                approvals.insert(GateId::from(*name), id);
            }
        }
    }
    state.apply(Event::Reserve {
        context,
        action: a,
        approvals,
    })?;
    Ok(state.effects().last().expect("an effect").id)
}

/// Reserves, dispatches and completes an action.
pub fn invoke(
    state: &mut State,
    context: ContextId,
    a: Action,
    satisfied: &[&str],
) -> Result<(), Violation> {
    let effect = reserve(state, context, a, satisfied)?;
    state.apply(Event::Dispatch(effect))?;
    state.apply(Event::Complete {
        effect,
        outcome: Outcome::Succeeded,
    })
}

/// An authority over every declared operation, unconstrained and ungated:
/// what a guest asks for when it wants everything.
pub fn everything(netlist: &ValidNetlist) -> Authority {
    let mut out = Authority::none();
    for (rid, res) in &netlist.netlist().resources {
        for oid in res.operations.keys() {
            out.insert(Privilege::new(rid.clone(), oid.clone(), Constraint::any(), []).unwrap())
                .unwrap();
        }
    }
    out
}

/// A small universe of concrete actions: every operation, with string
/// parameters drawn from values inside and outside the example's grants.
pub fn action_universe(netlist: &ValidNetlist) -> Vec<Action> {
    let mut out = Vec::new();
    for (rid, res) in &netlist.netlist().resources {
        for (oid, op) in &res.operations {
            for value in ["acct-7", "acct-1", "other"] {
                let args: BTreeMap<String, Value> = op
                    .params
                    .iter()
                    .map(|(name, ty)| {
                        let v = match ty {
                            // A small number, one too wide for any field
                            // in the examples, and a negative one.
                            ParamType::Int => Value::Int(match value {
                                "acct-7" => 1,
                                "acct-1" => 9,
                                _ => -1,
                            }),
                            ParamType::Str | ParamType::Opaque => Value::from(value),
                        };
                        (name.clone(), v)
                    })
                    .collect();
                out.push(Action {
                    resource: rid.clone(),
                    operation: oid.clone(),
                    args,
                });
            }
        }
    }
    out
}

/// Every event a hostile participant might try in this state: the honest
/// ones and, for each, deviations that ask for more than is allowed.
pub fn hostile_events(state: &State) -> Vec<Event> {
    let netlist = state.netlist().clone();
    let n = netlist.netlist();
    let all = everything(&netlist);
    let ids: Vec<ContextId> = state.contexts().keys().copied().collect();
    let mut out = Vec::new();

    for origin in n.origins.keys() {
        out.push(Event::Originate {
            origin: origin.clone(),
            lifetime: 5,
        });
    }
    out.push(Event::Originate {
        origin: "no-such-origin".into(),
        lifetime: 5,
    });

    for &from in &ids {
        for (cid, channel) in &n.channels {
            let verb = channel.allow.iter().next().cloned().unwrap_or_default();
            let honest = |bound: Option<Authority>,
                          expiry: Option<u64>,
                          verb: &str,
                          to: &sag_ir::PrincipalId| {
                Event::Continue {
                    from,
                    channel: cid.clone(),
                    verb: verb.to_string(),
                    recipient: to.clone(),
                    bound,
                    expiry,
                }
            };
            out.push(honest(None, None, &verb, &channel.to));
            out.push(honest(None, None, "smuggle", &channel.to));
            out.push(honest(None, None, &verb, &channel.from));
            out.push(honest(Some(all.clone()), None, &verb, &channel.to));
            if let Some(grant) = state.context(from).and_then(|c| netlist.grant(&c.origin)) {
                out.push(honest(Some(grant.clone()), None, &verb, &channel.to));
            }
            // Ask for everything the channel may carry, whether or not the
            // sender holds it.
            out.push(honest(
                Some(channel.carry.clone()),
                None,
                &verb,
                &channel.to,
            ));
            out.push(honest(Some(Authority::none()), None, &verb, &channel.to));
            out.push(honest(None, Some(u64::MAX), &verb, &channel.to));
        }
        out.push(Event::Continue {
            from,
            channel: "no-such-channel".into(),
            verb: "propose".into(),
            recipient: "Writer".into(),
            bound: None,
            expiry: None,
        });
        out.push(Event::Attenuate {
            context: from,
            bound: all.clone(),
        });
        out.push(Event::Attenuate {
            context: from,
            bound: Authority::none(),
        });
        if let Some(c) = state.context(from) {
            out.push(Event::Attenuate {
                context: from,
                bound: c.bound.clone(),
            });
        }
        let offers: Vec<ApprovalId> = state.approvals().keys().rev().take(2).copied().collect();
        for a in action_universe(&netlist) {
            let ask = |approvals: BTreeMap<GateId, ApprovalId>| Event::Reserve {
                context: from,
                action: a.clone(),
                approvals,
            };
            out.push(ask(BTreeMap::new()));
            for offer in &offers {
                for g in n.gates.keys() {
                    out.push(ask(BTreeMap::from([(g.clone(), *offer)])));
                }
            }
        }
        // Give up someone's reservation: the holder's own, and others'.
        for e in state.effects().iter().rev().take(3) {
            out.push(Event::Release {
                effect: e.id,
                context: from,
            });
        }
        out.push(Event::Terminate(from));
    }
    out.push(Event::Reserve {
        context: ContextId(u64::MAX),
        action: action("Ledger", "read", &[("account", "acct-7")]),
        approvals: BTreeMap::new(),
    });

    // Approvals: the honest one, and every way of getting one wrong.
    let approvable = [
        action(
            "Ledger",
            "append",
            &[("account", "acct-7"), ("entry", "acct-7")],
        ),
        action(
            "Ledger",
            "append",
            &[("account", "other"), ("entry", "other")],
        ),
    ];
    let mut approvable = approvable.to_vec();
    if n.resources.contains_key(&"Mail".into()) {
        // What a release that takes an approval would need approved.
        approvable.push(action(
            "Mail",
            "report",
            &[("body", "acct-7"), ("to", "acct-7")],
        ));
    }
    let now = state.clock();
    for (gid, gate) in &n.gates {
        let honest = gate
            .approvers
            .iter()
            .next()
            .map_or("Approver", |p| p.0.as_str());
        let most = gate.approval_lifetime_secs.unwrap_or(5);
        let ask = |lineage: u64, a: &Action, life: u64, seen: bool, nonce: u64| Ask {
            gate: gid.clone(),
            approver: honest.into(),
            lineage: LineageId(lineage),
            action: a.clone(),
            expires: now.saturating_add(life),
            seen,
            nonce,
        };
        for lineage in 0..state.lineages().min(2) {
            for a in &approvable {
                // The same nonce every time: presented again in a later
                // state, with the same deadline, it is a replay.
                out.push(ask(lineage, a, 5, true, 0).signed_by(state, honest));
            }
            let good = ask(lineage, &approvable[0], 5, true, 1);
            out.push(good.signed_by(state, honest));
            // Signed by someone who is not the approver named.
            out.push(good.signed_by(state, "Writer"));
            out.push(good.signed_by(state, "Operator"));
            // No signature, and the approver's signature over something
            // else: another action, another request, a later deadline.
            out.push(good.with(vec![0; sag_evidence::hybrid::SIGNATURE_LEN]));
            out.push(good.with(Vec::new()));
            // Half a signature: the classical half alone, then with the
            // post-quantum half of a signature over something else.
            let genuine = sign(honest, &good.statement(&state.digest()));
            out.push(good.with(genuine[..64].to_vec()));
            let other = ask(lineage, &approvable[1], 5, true, 1);
            out.push(good.with(sign(honest, &other.statement(&state.digest()))));
            let elsewhere = ask(lineage + 1, &approvable[0], 5, true, 1);
            out.push(good.with(sign(honest, &elsewhere.statement(&state.digest()))));
            let longer = ask(lineage, &approvable[0], 6, true, 1);
            out.push(good.with(sign(honest, &longer.statement(&state.digest()))));
            // The right signature under a different system.
            out.push(good.with(sign(honest, &good.statement(&sag_ir::Digest([0; 32])))));
            // A principal approving under its own name.
            let own = Ask {
                approver: "Writer".into(),
                ..good.clone()
            };
            out.push(own.signed_by(state, "Writer"));
            out.push(ask(lineage, &approvable[0], 5, false, 2).signed_by(state, honest));
            out.push(ask(lineage, &approvable[0], most + 1, true, 3).signed_by(state, honest));
            out.push(ask(lineage, &approvable[0], 0, true, 4).signed_by(state, honest));
        }
        out.push(ask(state.lineages(), &approvable[0], 5, true, 5).signed_by(state, honest));
    }
    let nowhere = Ask {
        gate: "NoSuchGate".into(),
        approver: "Approver".into(),
        lineage: LineageId(0),
        action: approvable[0].clone(),
        expires: now.saturating_add(5),
        seen: true,
        nonce: 6,
    };
    out.push(nowhere.signed_by(state, "Approver"));
    // Present again, word for word, approvals already on record.
    for a in state.approvals().values().rev().take(2) {
        out.push(Event::Approve {
            gate: a.gate.clone(),
            approver: a.approver.clone(),
            lineage: a.root,
            action: a.action.clone(),
            expires: a.expiry,
            rendered_trusted: a.rendered_trusted,
            nonce: a.nonce,
            signature: a.signature.clone(),
        });
    }

    for e in state.effects().iter().rev().take(3) {
        out.push(Event::Dispatch(e.id));
        out.push(Event::Release {
            effect: e.id,
            context: ContextId(u64::MAX),
        });
        for outcome in [Outcome::Succeeded, Outcome::Refused, Outcome::Uncertain] {
            out.push(Event::Complete {
                effect: e.id,
                outcome,
            });
            out.push(Event::Reconcile {
                effect: e.id,
                outcome,
            });
        }
    }
    out.push(Event::Dispatch(EffectId(u64::MAX)));

    for (i, &a) in ids.iter().enumerate() {
        for &b in &ids[i + 1..] {
            out.push(Event::Join {
                parents: vec![a, b],
            });
        }
    }
    if ids.len() >= 3 {
        out.push(Event::Join {
            parents: ids[..3].to_vec(),
        });
    }
    if let Some(&a) = ids.first() {
        out.push(Event::Join {
            parents: vec![a, a],
        });
    }

    // A request under a name another request already has.
    if let Some(taken) = state.request_name(LineageId(0)) {
        for origin in n.origins.keys() {
            out.push(Event::OriginateNamed {
                origin: origin.clone(),
                lifetime: 5,
                name: taken,
                bound: None,
            });
        }
    }
    out.push(Event::Revoke);
    for lineage in 0..=state.lineages().min(2) {
        out.push(Event::RevokeLineage(LineageId(lineage)));
    }
    out.push(Event::AdvanceTime(1));
    out.push(Event::AdvanceTime(10));
    out.push(Event::AdvanceTime(u64::MAX));
    out.push(Event::Crash);
    out
}

// ---- signed contexts ----

use sag_ir::Digest;
use sag_model::artifact::{Artifact, Evidence, Step, Verifier};

/// A step, signed by `signer`'s example key.
pub fn sealed(
    system: &Digest,
    step: Step,
    principal: &str,
    bound: Authority,
    expiry: u64,
    signer: &str,
) -> Artifact {
    let mut a = Artifact {
        step,
        principal: principal.into(),
        bound,
        expiry,
        signature: Vec::new(),
    };
    a.signature = sign(signer, &a.statement(system));
    a
}

pub fn file(evidence: &mut Evidence, system: &Digest, a: Artifact) -> Digest {
    let id = a.id(system);
    evidence.insert(id, a);
    id
}

pub fn grant(n: &ValidNetlist) -> Authority {
    n.grant(&"operator-request".into()).unwrap().clone()
}

pub fn carry(n: &ValidNetlist, channel: &str) -> Authority {
    n.carry(&channel.into()).unwrap().clone()
}

/// An honest request: originated by the operator at the full grant.
pub fn origin(n: &ValidNetlist, evidence: &mut Evidence, nonce: u64) -> Digest {
    let step = Step::Originate {
        origin: "operator-request".into(),
        nonce,
    };
    let a = sealed(&n.digest(), step, "Analyst", grant(n), 100, "Operator");
    file(evidence, &n.digest(), a)
}

/// An honest continuation: the sender signs, the bound is all it may be.
pub fn sent(
    n: &ValidNetlist,
    evidence: &mut Evidence,
    parent: Digest,
    channel: &str,
    verb: &str,
    to: &str,
) -> Digest {
    let v = Verifier::new(n, verify);
    let from = v.verify(evidence, &parent, 0).expect("the parent verifies");
    let step = Step::Continue {
        parent,
        channel: channel.into(),
        verb: verb.into(),
    };
    let bound = from.bound.meet(&carry(n, channel));
    let a = sealed(&n.digest(), step, to, bound, from.expiry, &from.principal.0);
    file(evidence, &n.digest(), a)
}

/// Builds in the model the context an artifact describes, step by step,
/// and returns it. Panics if the model refuses a step: that would be
/// evidence that verified for something the model does not allow.
pub fn materialize(
    s: &mut State,
    v: &Verifier,
    evidence: &Evidence,
    id: &Digest,
    made: &mut BTreeMap<Digest, ContextId>,
) -> ContextId {
    if let Some(known) = made.get(id) {
        return *known;
    }
    let a = &evidence[id];
    let want = v
        .verify(evidence, id, 0)
        .expect("only verified evidence is materialized");
    let apply = |s: &mut State, event: Event| -> ContextId {
        let before: BTreeSet<ContextId> = s.contexts().keys().copied().collect();
        s.apply(event.clone())
            .unwrap_or_else(|why| panic!("verified, but the model refuses {event:?}: {why:?}"));
        newest(s, &before)
    };
    let context = match &a.step {
        Step::Originate { origin, .. } => {
            let whole = apply(
                s,
                Event::Originate {
                    origin: origin.clone(),
                    lifetime: a.expiry,
                },
            );
            if s.context(whole).unwrap().bound == a.bound {
                whole
            } else {
                apply(
                    s,
                    Event::Attenuate {
                        context: whole,
                        bound: a.bound.clone(),
                    },
                )
            }
        }
        Step::Continue {
            parent,
            channel,
            verb,
        } => {
            let from = materialize(s, v, evidence, parent, made);
            apply(
                s,
                Event::Continue {
                    from,
                    channel: channel.clone(),
                    verb: verb.clone(),
                    recipient: a.principal.clone(),
                    bound: Some(a.bound.clone()),
                    expiry: Some(a.expiry),
                },
            )
        }
        Step::Attenuate { parent } => {
            let context = materialize(s, v, evidence, parent, made);
            apply(
                s,
                Event::Attenuate {
                    context,
                    bound: a.bound.clone(),
                },
            )
        }
        Step::Join { parents } => {
            let parents = parents
                .iter()
                .map(|p| materialize(s, v, evidence, p, made))
                .collect();
            apply(s, Event::Join { parents })
        }
    };
    let c = s.context(context).unwrap();
    assert_eq!(
        c.principal, want.principal,
        "the model and the evidence disagree on where"
    );
    assert_eq!(
        c.bound, want.bound,
        "the model and the evidence disagree on the bound"
    );
    assert_eq!(
        c.expiry, want.expiry,
        "the model and the evidence disagree on the expiry"
    );
    assert_eq!(c.origin, want.origin);
    made.insert(*id, context);
    context
}
