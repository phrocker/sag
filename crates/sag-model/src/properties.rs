//! The properties every reachable state must satisfy.
//!
//! These are the agentic guarantees of requirement R7 that depend on how
//! authority moves and how approvals are spent, stated as checks over a
//! [`State`]. They are written
//! against the netlist and the recorded contexts and effects, not against
//! the code in `step`, so a fault in `step` cannot excuse itself.
//!
//! A passing check says the property holds in this state. Exploring many
//! states is evidence; it is not a proof.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;

use sag_authority::GateId;
use sag_ir::GatePredicate;

use crate::state::{ApprovalUse, Context, ContextId, EffectStatus, State, Via};

/// A property that does not hold, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    /// Which property: `"G1"`, `"G2"`, `"G5"`, `"G6"`, `"non-expansion"`
    /// or `"lifecycle"`.
    pub property: &'static str,
    /// What was found.
    pub detail: String,
}

fn broken(property: &'static str, detail: String) -> Result<(), Broken> {
    Err(Broken { property, detail })
}

/// Checks every property below.
pub fn check(state: &State) -> Result<(), Broken> {
    attribution(state)?;
    non_expansion(state)?;
    containment(state)?;
    no_escalation(state)?;
    lifecycle(state)?;
    approval_integrity(state)
}

/// Every context reachable by following `parents` from `id`, including it.
fn ancestry(state: &State, id: ContextId) -> BTreeSet<ContextId> {
    let mut seen = BTreeSet::new();
    let mut todo = alloc::vec![id];
    while let Some(next) = todo.pop() {
        if seen.insert(next) {
            if let Some(c) = state.context(next) {
                todo.extend(c.parents.iter().copied());
            }
        }
    }
    seen
}

/// G6, attribution: every context traces back, through steps the netlist
/// permits, to an origination at a declared origin, and every effect was
/// performed in a context that exists.
pub fn attribution(state: &State) -> Result<(), Broken> {
    let netlist = state.netlist().netlist();
    for (id, c) in state.contexts() {
        if *id != c.id {
            return broken(
                "G6",
                format!("context stored under {id:?} calls itself {:?}", c.id),
            );
        }
        let Some(origin) = netlist.origins.get(&c.origin) else {
            return broken(
                "G6",
                format!("{id:?} names undeclared origin {:?}", c.origin),
            );
        };
        let mut parents: alloc::vec::Vec<&Context> = alloc::vec::Vec::new();
        for p in &c.parents {
            match state.context(*p) {
                Some(parent) if parent.id < c.id => parents.push(parent),
                Some(_) => {
                    return broken(
                        "G6",
                        format!("{id:?} has a parent that is not older than it"),
                    )
                }
                None => return broken("G6", format!("{id:?} has a parent that does not exist")),
            }
        }
        if parents
            .iter()
            .any(|p| p.root != c.root || p.origin != c.origin)
        {
            return broken(
                "G6",
                format!("{id:?} and a parent disagree about their root or origin"),
            );
        }
        let shape_ok = match &c.via {
            Via::Origin => parents.is_empty() && c.principal == origin.entry,
            Via::Channel(channel) => {
                parents.len() == 1
                    && netlist
                        .channels
                        .get(channel)
                        .is_some_and(|ch| ch.from == parents[0].principal && ch.to == c.principal)
            }
            Via::Attenuation => parents.len() == 1 && parents[0].principal == c.principal,
            Via::Join => parents.len() >= 2 && parents.iter().all(|p| p.principal == c.principal),
        };
        if !shape_ok {
            return broken(
                "G6",
                format!("{id:?} was not derived by a step the netlist permits"),
            );
        }
        let reaches_origination = ancestry(state, *id)
            .iter()
            .filter_map(|a| state.context(*a))
            .any(|a| a.via == Via::Origin && a.root == c.root);
        if !reaches_origination {
            return broken(
                "G6",
                format!("{id:?} does not trace back to an origination"),
            );
        }
    }
    for (i, e) in state.effects().iter().enumerate() {
        match state.context(e.context) {
            Some(c) if c.principal == e.principal => {}
            Some(_) => {
                return broken(
                    "G6",
                    format!("effect {i} names a principal other than its context's"),
                )
            }
            None => {
                return broken(
                    "G6",
                    format!("effect {i} was performed in a context that does not exist"),
                )
            }
        }
    }
    Ok(())
}

/// Non-expansion: no context holds more than any context it was derived
/// from, lives longer than one, or holds more than its channel may carry.
/// An originating context holds exactly its origin's grant.
pub fn non_expansion(state: &State) -> Result<(), Broken> {
    for (id, c) in state.contexts() {
        for p in &c.parents {
            let Some(parent) = state.context(*p) else {
                continue;
            };
            if !c.bound.le(&parent.bound) {
                return broken(
                    "non-expansion",
                    format!("{id:?} holds more than its parent {p:?}"),
                );
            }
            if c.expiry > parent.expiry {
                return broken("non-expansion", format!("{id:?} outlives its parent {p:?}"));
            }
        }
        match &c.via {
            Via::Origin => {
                if state.netlist().grant(&c.origin) != Some(&c.bound) {
                    return broken(
                        "non-expansion",
                        format!("{id:?} does not hold exactly its origin's grant"),
                    );
                }
            }
            Via::Channel(channel) => {
                let within = state
                    .netlist()
                    .carry(channel)
                    .is_some_and(|carry| c.bound.le(carry));
                if !within {
                    return broken(
                        "non-expansion",
                        format!("{id:?} holds more than its channel may carry"),
                    );
                }
            }
            Via::Attenuation | Via::Join => {}
        }
    }
    Ok(())
}

/// G1, containment: every effect lies within the authority granted to the
/// origin of its request, and satisfied every gate that grant attaches.
pub fn containment(state: &State) -> Result<(), Broken> {
    for (i, e) in state.effects().iter().enumerate() {
        let Some(c) = state.context(e.context) else {
            continue;
        };
        let covered = state
            .netlist()
            .grant(&c.origin)
            .and_then(|grant| grant.gates_for(&e.action));
        match covered {
            None => return broken("G1", format!("effect {i} is outside its origin's grant")),
            Some(gates) if !e.gates.is_superset(gates) => {
                return broken(
                    "G1",
                    format!("effect {i} skipped a gate its origin's grant requires"),
                );
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// G2, no escalation: every effect lies within the capabilities of the
/// principal that performed it and within the bound of every context on
/// the way from the origination to it, with every gate any of them
/// attaches. No chain or coalition of principals yields an effect that one
/// of its links could not have passed on.
pub fn no_escalation(state: &State) -> Result<(), Broken> {
    for (i, e) in state.effects().iter().enumerate() {
        let capabilities = state.netlist().invoke(&e.principal);
        match capabilities.gates_for(&e.action) {
            None => {
                return broken(
                    "G2",
                    format!("effect {i} is outside its principal's capabilities"),
                )
            }
            Some(gates) if !e.gates.is_superset(gates) => {
                return broken(
                    "G2",
                    format!("effect {i} skipped a gate on its principal's capability"),
                );
            }
            Some(_) => {}
        }
        for ancestor in ancestry(state, e.context) {
            let Some(a) = state.context(ancestor) else {
                continue;
            };
            match a.bound.gates_for(&e.action) {
                None => {
                    return broken(
                        "G2",
                        format!("effect {i} is outside the bound of {ancestor:?} on its path"),
                    )
                }
                Some(gates) if !e.gates.is_superset(gates) => {
                    return broken(
                        "G2",
                        format!("effect {i} skipped a gate held at {ancestor:?} on its path"),
                    );
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

/// Lifecycle: every effect is stored under its own name, carries a
/// dispatch stamp exactly when it was sent, and was sent while its context
/// was unexpired, in the context's own revocation epoch and runtime
/// incarnation, and before its request was revoked. Dispatches are
/// numbered in order, without gaps.
pub fn lifecycle(state: &State) -> Result<(), Broken> {
    let mut sequences: alloc::vec::Vec<u64> = state
        .effects()
        .iter()
        .filter_map(|e| e.dispatched.map(|stamp| stamp.sequence))
        .collect();
    sequences.sort_unstable();
    if sequences.iter().enumerate().any(|(i, s)| *s != i as u64) {
        return broken("lifecycle", "dispatches are not numbered in order".into());
    }
    for (i, e) in state.effects().iter().enumerate() {
        if e.id.0 != i as u64 {
            return broken("lifecycle", format!("effect {i} calls itself {:?}", e.id));
        }
        let sent = !matches!(e.status, EffectStatus::Reserved | EffectStatus::Cancelled);
        if sent != e.dispatched.is_some() {
            return broken(
                "lifecycle",
                format!(
                    "effect {i} is {:?} but its dispatch stamp disagrees",
                    e.status
                ),
            );
        }
        let (Some(stamp), Some(c)) = (e.dispatched, state.context(e.context)) else {
            continue;
        };
        if stamp.clock > c.expiry || stamp.epoch != c.epoch || stamp.incarnation != c.incarnation {
            return broken(
                "lifecycle",
                format!("effect {i} was dispatched in a context that was no longer valid"),
            );
        }
        if state
            .revoked()
            .get(&c.root)
            .is_some_and(|at| stamp.sequence >= *at)
        {
            return broken(
                "lifecycle",
                format!("effect {i} was dispatched after its request was revoked"),
            );
        }
    }
    Ok(())
}

/// G5, approval integrity: every effect that was sent had, for each gate
/// that takes an approval and is attached by its origin's grant, by its
/// principal's capability or by any context on its path, one approval that names that gate, that exact action and that
/// root request; was given by a declared approver, through the trusted
/// renderer where the gate demands it, for no longer than the gate allows;
/// was unexpired when the effect was sent; and is spent on that effect
/// alone. No approval is held by two effects.
///
/// A gate that takes no approval must have been attested. That part stays
/// abstract until labels are modeled.
pub fn approval_integrity(state: &State) -> Result<(), Broken> {
    let netlist = state.netlist().netlist();
    let mut holders = alloc::collections::BTreeMap::new();
    for (i, e) in state.effects().iter().enumerate() {
        if e.status == EffectStatus::Cancelled {
            continue;
        }
        for a in e.approvals.values() {
            if let Some(other) = holders.insert(*a, i) {
                return broken(
                    "G5",
                    format!("approval {a:?} is held by effects {other} and {i}"),
                );
            }
        }
    }
    for (id, a) in state.approvals() {
        let (holder, want) = match a.used {
            ApprovalUse::Fresh => {
                if holders.contains_key(id) {
                    return broken("G5", format!("{id:?} is fresh but an effect holds it"));
                }
                continue;
            }
            ApprovalUse::Reserved(e) => (e, false),
            ApprovalUse::Consumed(e) => (e, true),
        };
        let consistent = state.effect(holder).is_some_and(|e| {
            e.approvals.values().any(|held| held == id)
                && e.dispatched.is_some() == want
                && e.status != EffectStatus::Cancelled
        });
        if !consistent {
            return broken(
                "G5",
                format!("{id:?} names {holder:?}, which does not hold it that way"),
            );
        }
    }
    for (i, e) in state.effects().iter().enumerate() {
        let (Some(stamp), Some(c)) = (e.dispatched, state.context(e.context)) else {
            continue;
        };
        // Every gate attached anywhere on the way to this effect: by the
        // origin's grant, by the principal's capability, and by the bound
        // of each context on its path.
        let mut required: BTreeSet<GateId> = BTreeSet::new();
        for ancestor in ancestry(state, e.context) {
            if let Some(gates) = state
                .context(ancestor)
                .and_then(|a| a.bound.gates_for(&e.action))
            {
                required.extend(gates.iter().cloned());
            }
        }
        if let Some(gates) = state
            .netlist()
            .grant(&c.origin)
            .and_then(|grant| grant.gates_for(&e.action))
        {
            required.extend(gates.iter().cloned());
        }
        if let Some(gates) = state.netlist().invoke(&e.principal).gates_for(&e.action) {
            required.extend(gates.iter().cloned());
        }
        for g in &required {
            let Some(gate) = netlist.gates.get(g) else {
                return broken("G5", format!("effect {i} needs undeclared gate {g:?}"));
            };
            if !gate.uses_approval() {
                if !e.attested.contains(g) {
                    return broken("G5", format!("effect {i} was sent without {g:?}"));
                }
                continue;
            }
            let Some(a) = e.approvals.get(g).and_then(|id| state.approvals().get(id)) else {
                return broken(
                    "G5",
                    format!("effect {i} was sent without an approval at {g:?}"),
                );
            };
            let fault = if a.gate != *g {
                Some("is for another gate")
            } else if a.action != e.action {
                Some("is for another action")
            } else if a.root != c.root {
                Some("is for another request")
            } else if !gate.approvers.contains(&a.approver) {
                Some("was not given by a declared approver")
            } else if gate
                .requires
                .contains(&GatePredicate::ApprovalRenderedTrusted)
                && !a.rendered_trusted
            {
                Some("was not given through the trusted renderer")
            } else if a.expiry < a.issued
                || gate
                    .approval_lifetime_secs
                    .is_some_and(|most| a.expiry - a.issued > most)
            {
                Some("lives longer than its gate allows")
            } else if stamp.clock < a.issued || stamp.clock > a.expiry {
                Some("was not in force when the effect was sent")
            } else if a.used != ApprovalUse::Consumed(e.id) {
                Some("is not spent on this effect")
            } else {
                None
            };
            if let Some(fault) = fault {
                return broken("G5", format!("effect {i}: the approval at {g:?} {fault}"));
            }
        }
    }
    Ok(())
}
