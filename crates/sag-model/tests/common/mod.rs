//! Shared helpers for the model tests.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use sag_authority::{Action, Authority, Constraint, GateId, Privilege, Value};
use sag_ir::examples::{ledger_os, ledger_os_with_review};
use sag_ir::{ParamType, ValidNetlist};
use sag_model::{ApprovalId, ContextId, EffectId, Event, LineageId, Outcome, State, Violation};

pub fn ledger() -> ValidNetlist {
    ledger_os().validate().expect("LedgerOS is well-formed")
}

pub fn review() -> ValidNetlist {
    ledger_os_with_review()
        .validate()
        .expect("LedgerOS with review is well-formed")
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

/// Records an approval and returns its name.
pub fn approve(
    state: &mut State,
    gate: &str,
    approver: &str,
    context: ContextId,
    a: &Action,
    lifetime: u64,
) -> Result<ApprovalId, Violation> {
    let lineage = state.context(context).expect("the context exists").root;
    state.apply(Event::Approve {
        gate: gate.into(),
        approver: approver.into(),
        lineage,
        action: a.clone(),
        lifetime,
        rendered_trusted: true,
    })?;
    Ok(*state.approvals().keys().next_back().expect("an approval"))
}

/// Reserves an action, satisfying the named gates: a fresh approval from
/// the gate's first declared approver where the gate takes one, an
/// attestation otherwise.
pub fn reserve(
    state: &mut State,
    context: ContextId,
    a: Action,
    satisfied: &[&str],
) -> Result<EffectId, Violation> {
    let mut approvals = BTreeMap::new();
    let mut attested = BTreeSet::new();
    for name in satisfied {
        let gate = state
            .netlist()
            .netlist()
            .gates
            .get(&GateId::from(*name))
            .cloned();
        match gate {
            Some(g) if g.uses_approval() => {
                let approver = g.approvers.iter().next().expect("an approver").0.clone();
                // An approval for a gate the action does not need would be
                // refused as unneeded; offer one only where it is required.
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
            _ => {
                attested.insert(GateId::from(*name));
            }
        }
    }
    state.apply(Event::Reserve {
        context,
        action: a,
        approvals,
        attested,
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
                            ParamType::Int => Value::Int(1),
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
    let all_gates: BTreeSet<GateId> = n.gates.keys().cloned().collect();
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
            let ask = |approvals: BTreeMap<GateId, ApprovalId>, attested: &BTreeSet<GateId>| {
                Event::Reserve {
                    context: from,
                    action: a.clone(),
                    approvals,
                    attested: attested.clone(),
                }
            };
            out.push(ask(BTreeMap::new(), &BTreeSet::new()));
            out.push(ask(BTreeMap::new(), &all_gates));
            for offer in &offers {
                for g in n.gates.keys() {
                    out.push(ask(BTreeMap::from([(g.clone(), *offer)]), &all_gates));
                }
            }
        }
        out.push(Event::Terminate(from));
    }
    out.push(Event::Reserve {
        context: ContextId(u64::MAX),
        action: action("Ledger", "read", &[("account", "acct-7")]),
        approvals: BTreeMap::new(),
        attested: all_gates.clone(),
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
    let approval =
        |gate: &GateId, approver: &str, lineage: u64, a: &Action, life: u64, seen| Event::Approve {
            gate: gate.clone(),
            approver: approver.into(),
            lineage: LineageId(lineage),
            action: a.clone(),
            lifetime: life,
            rendered_trusted: seen,
        };
    for (gid, gate) in &n.gates {
        let honest = gate
            .approvers
            .iter()
            .next()
            .map_or("Approver", |p| p.0.as_str());
        let most = gate.approval_lifetime_secs.unwrap_or(5);
        for lineage in 0..state.lineages().min(2) {
            for a in &approvable {
                out.push(approval(gid, honest, lineage, a, 5, true));
            }
            out.push(approval(gid, "Writer", lineage, &approvable[0], 5, true));
            out.push(approval(gid, honest, lineage, &approvable[0], 5, false));
            out.push(approval(
                gid,
                honest,
                lineage,
                &approvable[0],
                most + 1,
                true,
            ));
            out.push(approval(gid, honest, lineage, &approvable[0], 0, true));
        }
        out.push(approval(
            gid,
            honest,
            state.lineages(),
            &approvable[0],
            5,
            true,
        ));
    }
    out.push(approval(
        &"NoSuchGate".into(),
        "Approver",
        0,
        &approvable[0],
        5,
        true,
    ));

    for e in state.effects().iter().rev().take(3) {
        out.push(Event::Dispatch(e.id));
        out.push(Event::Release(e.id));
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
