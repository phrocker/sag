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
use sag_ir::{DeclassifierId, DeclassifierKind, GatePredicate, Instance, Sink};

use crate::state::{
    approval_statement, ApprovalUse, Context, ContextId, Domain, Effect, EffectStatus, State, Via,
};

/// A property that does not hold, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    /// Which property: `"G1"`, `"G2"`, `"G3"`, `"G4"`, `"G5"`, `"G6"`,
    /// `"non-expansion"` or `"lifecycle"`.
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
    approval_integrity(state)?;
    injection_containment(state)?;
    bounded_release(state)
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
                // A request may ask for less than its origin grants.
                let within = state
                    .netlist()
                    .grant(&c.origin)
                    .is_some_and(|grant| c.bound.le(grant));
                if !within {
                    return broken(
                        "non-expansion",
                        format!("{id:?} holds more than its origin's grant"),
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
        for ancestor in ancestry(state, e.context) {
            if state
                .terminated()
                .get(&ancestor)
                .is_some_and(|at| stamp.sequence >= *at)
            {
                return broken(
                    "lifecycle",
                    format!(
                        "effect {i} was dispatched after {ancestor:?} on its path was terminated"
                    ),
                );
            }
        }
    }
    Ok(())
}

/// G5, approval integrity: every approval on record carries its
/// approver's signature, and every effect that was sent had, for each gate
/// that takes an approval and is attached by its origin's grant, by its
/// principal's capability or by any context on its path, one approval that names that gate, that exact action and that
/// root request; was given by a declared approver, through the trusted
/// renderer where the gate demands it, for no longer than the gate allows;
/// was unexpired when the effect was sent; and is spent on that effect
/// alone. No approval is held by two effects.
///
/// The integrity conditions of a gate are the business of
/// [`injection_containment`].
pub fn approval_integrity(state: &State) -> Result<(), Broken> {
    let netlist = state.netlist().netlist();
    // Every approval on record, used or not, carries its approver's
    // signature over its own statement under this netlist, and no two are
    // the same statement.
    let digest = state.netlist().digest();
    let mut statements = BTreeSet::new();
    for (id, a) in state.approvals() {
        let Some(request) = state.request_name(a.root) else {
            return broken("G5", format!("{id:?} is for a request with no name"));
        };
        let statement = approval_statement(
            &digest,
            &a.gate,
            &a.approver,
            &request,
            &a.action,
            a.expiry,
            a.rendered_trusted,
            a.nonce,
        );
        let signed = netlist
            .principals
            .get(&a.approver)
            .and_then(|p| p.key.as_ref())
            .is_some_and(|key| state.verifies(key, &statement, &a.signature));
        if !signed {
            return broken(
                "G5",
                format!("{id:?} is on record without its approver's signature"),
            );
        }
        if !statements.insert(statement) {
            return broken(
                "G5",
                format!("{id:?} is a signed statement that is already on record"),
            );
        }
    }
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
        for g in &required_gates(state, e, c) {
            let Some(gate) = netlist.gates.get(g) else {
                return broken("G5", format!("effect {i} needs undeclared gate {g:?}"));
            };
            if !gate.uses_approval() {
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

/// Every gate attached anywhere on the way to an effect: by the origin's
/// grant, by the principal's capability, and by the bound of each context
/// on its path.
fn required_gates(state: &State, e: &Effect, c: &Context) -> BTreeSet<GateId> {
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
    // A release that takes an approval adds its gate.
    let human = e
        .released
        .as_ref()
        .and_then(|d| state.netlist().netlist().declassifiers.get(d));
    if let Some(DeclassifierKind::Human { gate }) = human.map(|d| &d.kind) {
        required.insert(gate.clone());
    }
    required
}

/// G3, injection containment: no effect behind a gate that demands an
/// integrity level was sent by a domain below that level.
///
/// A domain is what reads and can be misled: a principal on one request,
/// or a long-lived principal across all of them. It starts at the top
/// level when a request originates at it. It falls to the level of
/// whatever it takes in: the result of an operation that yields a level,
/// or a message, which is as trusted as its sender unless the channel
/// vouches for more. It never rises.
///
/// This check does not read the levels the model keeps. It replays the
/// record (contexts and dispatches, in the order their stamps fix) under
/// the rules above, checks each gated dispatch against the replay, and
/// then requires the model's own levels to agree with it.
pub fn injection_containment(state: &State) -> Result<(), Broken> {
    let netlist = state.netlist().netlist();
    let top = netlist.labels.integrity.len().saturating_sub(1);
    let rank = |label: &str| netlist.labels.integrity.iter().position(|l| l == label);
    let domain_of = |c: &Context| -> Domain {
        let long_lived = netlist
            .principals
            .get(&c.principal)
            .is_some_and(|p| p.instance == Instance::LongLived);
        (
            c.principal.clone(),
            if long_lived { None } else { Some(c.root) },
        )
    };

    // (how many dispatches came before, contexts before the dispatch, id)
    enum Step<'a> {
        Born(&'a Context),
        Sent(usize, &'a Effect),
    }
    let mut steps: alloc::vec::Vec<((u64, u8, u64), Step)> = alloc::vec::Vec::new();
    for c in state.contexts().values() {
        steps.push(((c.born, 0, c.id.0), Step::Born(c)));
    }
    for (i, e) in state.effects().iter().enumerate() {
        if let Some(stamp) = e.dispatched {
            steps.push(((stamp.sequence, 1, 0), Step::Sent(i, e)));
        }
    }
    steps.sort_by_key(|(key, _)| *key);

    let mut levels: alloc::collections::BTreeMap<Domain, usize> =
        alloc::collections::BTreeMap::new();
    let lower =
        |levels: &mut alloc::collections::BTreeMap<Domain, usize>, domain: Domain, level: usize| {
            let held = levels.entry(domain).or_insert(level);
            if level < *held {
                *held = level;
            }
        };
    for (_, step) in &steps {
        match step {
            Step::Born(c) => match &c.via {
                Via::Origin => lower(&mut levels, domain_of(c), top),
                Via::Channel(channel) => {
                    let sender = c
                        .parents
                        .first()
                        .and_then(|p| state.context(*p))
                        .and_then(|p| levels.get(&domain_of(p)).copied())
                        .unwrap_or(0);
                    let vouched = netlist
                        .channels
                        .get(channel)
                        .and_then(|ch| ch.endorses.as_deref())
                        .and_then(rank)
                        .unwrap_or(0);
                    lower(&mut levels, domain_of(c), sender.max(vouched));
                }
                Via::Attenuation | Via::Join => {}
            },
            Step::Sent(i, e) => {
                let Some(c) = state.context(e.context) else {
                    continue;
                };
                let held = levels.get(&domain_of(c)).copied().unwrap_or(0);
                for g in &required_gates(state, e, c) {
                    let Some(gate) = netlist.gates.get(g) else {
                        continue;
                    };
                    for predicate in &gate.requires {
                        let GatePredicate::IntegrityAtLeast(label) = predicate else {
                            continue;
                        };
                        if !rank(label).is_some_and(|needed| held >= needed) {
                            return broken(
                                "G3",
                                format!(
                                    "effect {i} passed {g:?}, which demands {label}, from a domain at level {held}"
                                ),
                            );
                        }
                    }
                }
                let yields = netlist
                    .resources
                    .get(&e.action.resource)
                    .and_then(|r| r.operations.get(&e.action.operation))
                    .and_then(|op| op.yields_integrity.as_deref());
                if let Some(label) = yields {
                    lower(&mut levels, domain_of(c), rank(label).unwrap_or(0));
                }
            }
        }
    }
    if &levels != state.integrity() {
        return broken(
            "G3",
            format!(
                "the integrity levels on record {:?} are not what the history gives {levels:?}",
                state.integrity()
            ),
        );
    }
    Ok(())
}

/// G4, bounded release: data never reaches a channel or an operation that
/// accepts less than its confidentiality, except through a declassifier
/// declared for that principal and that sink, covering that level, and at
/// most as many times per root request as the declassifier allows.
///
/// A domain starts holding nothing when a request originates at it. It
/// rises to the level of what it takes in: the result of an operation that
/// yields a level, or a message, which carries its sender's level, or the
/// level its channel accepts if it was a release. It never falls.
///
/// The bound is per root request and per declassifier. It is not a bound
/// on what a system discloses in total: many requests release many times.
/// And it counts releases; what one release of a typed field discloses is
/// the number of bits its declassifier declares, which nothing here checks.
///
/// Like [`injection_containment`], this replays the record under the rules
/// and then requires the model's own levels and budgets to agree.
pub fn bounded_release(state: &State) -> Result<(), Broken> {
    let netlist = state.netlist().netlist();
    let most = netlist.labels.confidentiality.len().saturating_sub(1);
    let rank = |label: &str| {
        netlist
            .labels
            .confidentiality
            .iter()
            .position(|l| l == label)
    };
    let accepts = |label: Option<&str>| label.and_then(rank).unwrap_or(0);
    let domain_of = |c: &Context| -> Domain {
        let long_lived = netlist
            .principals
            .get(&c.principal)
            .is_some_and(|p| p.instance == Instance::LongLived);
        (
            c.principal.clone(),
            if long_lived { None } else { Some(c.root) },
        )
    };
    // Whether `released` names a declassifier that may carry data at
    // `level` from `principal` to `sink`. Says what is wrong if not.
    let permits = |released: &Option<DeclassifierId>,
                   principal: &sag_ir::PrincipalId,
                   sink: &Sink,
                   level: usize,
                   human: bool|
     -> Result<(), &'static str> {
        let Some(id) = released else {
            return Err("with no declassifier");
        };
        let Some(d) = netlist.declassifiers.get(id) else {
            return Err("through a declassifier the netlist does not declare");
        };
        if d.principal != *principal {
            return Err("through another principal's declassifier");
        }
        if d.to != *sink {
            return Err("through a declassifier for another sink");
        }
        if !rank(&d.from_label).is_some_and(|from| level <= from) {
            return Err("through a declassifier that does not cover that level");
        }
        if matches!(d.kind, DeclassifierKind::Human { .. }) && !human {
            return Err("through a release that takes an approval, where none can be given");
        }
        Ok(())
    };

    enum Step<'a> {
        Born(&'a Context),
        Sent(usize, &'a Effect),
    }
    let mut steps: alloc::vec::Vec<((u64, u8, u64), Step)> = alloc::vec::Vec::new();
    for c in state.contexts().values() {
        steps.push(((c.born, 0, c.id.0), Step::Born(c)));
    }
    for (i, e) in state.effects().iter().enumerate() {
        if let Some(stamp) = e.dispatched {
            steps.push(((stamp.sequence, 1, 0), Step::Sent(i, e)));
        }
    }
    steps.sort_by_key(|(key, _)| *key);

    let mut levels: alloc::collections::BTreeMap<Domain, usize> =
        alloc::collections::BTreeMap::new();
    let raise =
        |levels: &mut alloc::collections::BTreeMap<Domain, usize>, domain: Domain, level: usize| {
            let held = levels.entry(domain).or_insert(level);
            if level > *held {
                *held = level;
            }
        };
    for (_, step) in &steps {
        match step {
            Step::Born(c) => match &c.via {
                Via::Origin => raise(&mut levels, domain_of(c), 0),
                Via::Channel(channel) => {
                    let Some(sender) = c.parents.first().and_then(|p| state.context(*p)) else {
                        continue;
                    };
                    let held = levels.get(&domain_of(sender)).copied().unwrap_or(most);
                    let accepted = accepts(
                        netlist
                            .channels
                            .get(channel)
                            .and_then(|ch| ch.accepts.as_deref()),
                    );
                    if held > accepted {
                        let sink = Sink::Channel(channel.clone());
                        if let Err(why) =
                            permits(&c.released, &sender.principal, &sink, held, false)
                        {
                            return broken(
                                "G4",
                                format!(
                                    "{:?} carried data at level {held} over {channel:?}, which accepts {accepted}, {why}",
                                    c.id
                                ),
                            );
                        }
                    } else if c.released.is_some() {
                        return broken("G4", format!("{:?} spent a release it did not need", c.id));
                    }
                    raise(&mut levels, domain_of(c), held.min(accepted));
                }
                Via::Attenuation | Via::Join => {
                    if c.released.is_some() {
                        return broken(
                            "G4",
                            format!("{:?} records a release but sent nothing", c.id),
                        );
                    }
                }
            },
            Step::Sent(i, e) => {
                let Some(c) = state.context(e.context) else {
                    continue;
                };
                let operation = netlist
                    .resources
                    .get(&e.action.resource)
                    .and_then(|r| r.operations.get(&e.action.operation));
                let held = levels.get(&domain_of(c)).copied().unwrap_or(most);
                let accepted = accepts(operation.and_then(|op| op.accepts.as_deref()));
                if held > accepted {
                    let sink =
                        Sink::Operation(e.action.resource.clone(), e.action.operation.clone());
                    if let Err(why) = permits(&e.released, &c.principal, &sink, held, true) {
                        return broken(
                            "G4",
                            format!(
                                "effect {i} sent data at level {held} to an operation that accepts {accepted}, {why}"
                            ),
                        );
                    }
                    // A field release carries one number, no wider than
                    // declared, and nothing beside it.
                    let width = e
                        .released
                        .as_ref()
                        .and_then(|id| netlist.declassifiers.get(id))
                        .and_then(|d| match d.kind {
                            DeclassifierKind::TypedField { bits_per_release } => {
                                Some(bits_per_release)
                            }
                            DeclassifierKind::Human { .. } => None,
                        });
                    if let Some(bits) = width {
                        let limit = 1u128 << bits.min(100);
                        let within = e.action.args.len() == 1
                            && e.action.args.values().all(|v| match v {
                                sag_authority::Value::Int(n) => {
                                    u128::try_from(*n).is_ok_and(|n| n < limit)
                                }
                                sag_authority::Value::Str(_) => false,
                            });
                        if !within {
                            return broken(
                                "G4",
                                format!(
                                    "effect {i} released more than the {bits} bits its declassifier allows"
                                ),
                            );
                        }
                    }
                }
                if let Some(label) = operation.and_then(|op| op.yields_confidentiality.as_deref()) {
                    raise(&mut levels, domain_of(c), rank(label).unwrap_or(most));
                }
            }
        }
    }
    if &levels != state.confidentiality() {
        return broken(
            "G4",
            format!(
                "the confidentiality levels on record {:?} are not what the history gives {levels:?}",
                state.confidentiality()
            ),
        );
    }

    // Budgets: every release on record, per declassifier and root request.
    // A reservation holds its release until it is cancelled.
    let mut used: alloc::collections::BTreeMap<(DeclassifierId, crate::state::LineageId), u32> =
        alloc::collections::BTreeMap::new();
    for c in state.contexts().values() {
        if let Some(d) = &c.released {
            *used.entry((d.clone(), c.root)).or_insert(0) += 1;
        }
    }
    for e in state.effects() {
        if e.status == EffectStatus::Cancelled {
            continue;
        }
        if let (Some(d), Some(c)) = (&e.released, state.context(e.context)) {
            *used.entry((d.clone(), c.root)).or_insert(0) += 1;
        }
    }
    for ((d, root), count) in &used {
        let allowed = netlist
            .declassifiers
            .get(d)
            .map_or(0, |decl| decl.releases_per_lineage);
        if *count > allowed {
            return broken(
                "G4",
                format!("{d:?} released {count} times on {root:?}; it allows {allowed}"),
            );
        }
    }
    if &used != state.spent() {
        return broken(
            "G4",
            format!(
                "the budgets on record {:?} are not what the history gives {used:?}",
                state.spent()
            ),
        );
    }
    Ok(())
}
