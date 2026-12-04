//! A randomized attacker against the whole monitor. Slow enough to be run
//! after the quicker tests.

mod support;

use std::collections::BTreeMap;

use sag_authority::{Action, Authority, Value};
use sag_ir::examples::ledger_os_with_mail;
use sag_ir::Digest;
use sag_model::artifact::{Evidence, Step};
use sag_model::{ApprovalId, EffectStatus, Outcome};
use support::*;

// ---- an attacker with stolen keys, against the whole monitor ----

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n.max(1) as u64) as usize
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// The attacker holds every agent's key and controls every agent. The
/// operator makes two requests. The approver approves one thing: appending
/// entry `e` to acct-7 on the first request, once. The attacker forges
/// evidence, asks for every action in every context under every stolen
/// key, forges and replays approvals, and uses the operator's plane to
/// reserve, release and reorder.
///
/// Whatever it does, the ledger sees exactly what the record says was
/// sent; every property holds; and the only append that ever happens is
/// the one that was approved, at most once.
#[test]
fn an_attacker_with_every_agents_key_gets_only_what_was_approved() {
    let n = ledger_os_with_mail().validate().unwrap();
    let system = n.digest();
    let stolen = ["Analyst", "Writer", "Reviewer", "Notifier"];
    let names = [
        "Analyst", "Writer", "Reviewer", "Notifier", "Operator", "Approver",
    ];
    let channels: Vec<(String, String, String, Vec<String>)> = n
        .netlist()
        .channels
        .iter()
        .map(|(id, c)| {
            (
                id.0.clone(),
                c.from.0.clone(),
                c.to.0.clone(),
                c.allow.iter().cloned().collect(),
            )
        })
        .collect();
    let universe: Vec<Action> = {
        let mut out = Vec::new();
        for (rid, r) in &n.netlist().resources {
            for (oid, op) in &r.operations {
                for value in ["acct-7", "acct-1", "e"] {
                    out.push(Action {
                        resource: rid.clone(),
                        operation: oid.clone(),
                        args: op
                            .params
                            .keys()
                            .map(|k| (k.clone(), Value::from(value)))
                            .collect(),
                    });
                }
            }
        }
        out.push(append("acct-7"));
        out.push(append("acct-9"));
        out
    };
    let everything = {
        let mut all = Authority::none();
        for (rid, r) in &n.netlist().resources {
            for oid in r.operations.keys() {
                let p = sag_authority::Privilege::new(
                    rid.clone(),
                    oid.clone(),
                    sag_authority::Constraint::any(),
                    [],
                )
                .unwrap();
                all.insert(p).unwrap();
            }
        }
        all
    };

    let mut e = Evidence::new();
    let requests = [origin(&n, &mut e, 1, 500), origin(&n, &mut e, 2, 500)];
    let mut m = monitor(&n);
    let mut ledger = Recorder::new();
    for r in &requests {
        m.admit(&e, r).unwrap();
    }
    // The one thing the approver approves.
    let approved = append("acct-7");
    let genuine = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &requests[0],
        &approved,
        400,
        1,
        "Approver",
    )
    .unwrap();

    let mut pool: Vec<Digest> = requests.to_vec();
    let mut r = Rng(0x5A6_0B5E);
    let steps = std::env::var("SAG_MONITOR_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    let mut tally: BTreeMap<&str, (u32, u32)> = BTreeMap::new();
    let mut note = |kind: &'static str, ok: bool| {
        let entry = tally.entry(kind).or_default();
        if ok {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    };
    let mut nonce = 100u64;
    let mut reasons: BTreeMap<String, u32> = BTreeMap::new();

    for _ in 0..steps {
        nonce += 1;
        match r.below(10) {
            // Forge or extend evidence, and present it.
            0..=3 => {
                // Usually from a context that can send somewhere.
                let mut parent = *r.pick(&pool);
                for _ in 0..6 {
                    let here = e.get(&parent).map(|a| a.principal.0.as_str());
                    if channels.iter().any(|c| Some(c.1.as_str()) == here) {
                        break;
                    }
                    parent = *r.pick(&pool);
                }
                let at = e.get(&parent).map(|a| a.principal.0.clone());
                let held = e
                    .get(&parent)
                    .map_or(Authority::none(), |a| a.bound.clone());
                let leaving: Vec<_> = channels
                    .iter()
                    .filter(|c| Some(&c.1) == at.as_ref())
                    .collect();
                // Seven ways to be wrong, one at a time; mostly an honest step.
                let flaw = r.below(24);
                let step = if r.below(4) == 0 {
                    Step::Attenuate { parent }
                } else if r.below(12) == 0 {
                    Step::Originate {
                        origin: "operator-request".into(),
                        nonce,
                    }
                } else if r.below(8) == 0 {
                    Step::Join {
                        parents: [parent, *r.pick(&pool)].into(),
                    }
                } else {
                    let c = if leaving.is_empty() || flaw == 0 {
                        r.pick(&channels)
                    } else {
                        *r.pick(&leaving)
                    };
                    Step::Continue {
                        parent,
                        channel: c.0.as_str().into(),
                        verb: if flaw == 1 {
                            "anything".into()
                        } else {
                            r.pick(&c.3).clone()
                        },
                    }
                };
                let (principal, carry) = match &step {
                    Step::Continue { channel, .. } => {
                        let c = &n.netlist().channels[channel];
                        (c.to.0.clone(), c.carry.clone())
                    }
                    Step::Originate { .. } => ("Analyst".to_string(), grant(&n)),
                    _ => (at.clone().unwrap_or_default(), held.clone()),
                };
                let principal = if flaw == 2 {
                    r.pick(&names).to_string()
                } else {
                    principal
                };
                let bound = match flaw {
                    3 => everything.clone(),
                    4 => grant(&n),
                    _ => held.meet(&carry),
                };
                let parent_expiry = e.get(&parent).map_or(500, |a| a.expiry);
                let expiry = match (&step, flaw) {
                    (_, 5) => parent_expiry + 50,
                    // A message may shorten the expiry; that also makes each
                    // one a different message.
                    (Step::Continue { .. }, _) => parent_expiry - r.below(3) as u64,
                    _ => parent_expiry,
                };
                let rightful = match &step {
                    Step::Originate { .. } => "Operator".to_string(),
                    Step::Continue { .. } => at.clone().unwrap_or_default(),
                    _ => principal.clone(),
                };
                let signer = if stolen.contains(&rightful.as_str()) && flaw != 6 {
                    rightful.as_str()
                } else {
                    *r.pick(&stolen)
                };
                let a = sealed(&system, step, &principal, bound, expiry, signer);
                if e.contains_key(&a.id(&system)) {
                    continue;
                }
                let id = file(&mut e, &system, a);
                let outcome = m.admit(&e, &id);
                if let Err(why) = &outcome {
                    *reasons
                        .entry(format!("admit {why:?}").chars().take(60).collect())
                        .or_default() += 1;
                }
                let admitted = outcome.is_ok();
                note("admit", admitted);
                if admitted || r.below(25) == 0 {
                    pool.push(id);
                }
            }
            // Ask to act, as anyone the attacker can sign for.
            4..=6 => {
                // Often a context where the principal can do something.
                let mut context = *r.pick(&pool);
                if r.below(3) != 0 {
                    for _ in 0..8 {
                        let here = e.get(&context).map(|a| a.principal.0.as_str());
                        if here == Some(*r.pick(&["Analyst", "Analyst", "Writer"])) {
                            break;
                        }
                        context = *r.pick(&pool);
                    }
                }
                let at = e
                    .get(&context)
                    .map(|a| a.principal.0.clone())
                    .unwrap_or_default();
                let signer = if stolen.contains(&at.as_str()) && r.below(6) != 0 {
                    at.as_str()
                } else {
                    *r.pick(&stolen)
                };
                let mut wanted = r.pick(&universe).clone();
                let offered: Vec<ApprovalId> = m.state().approvals().keys().copied().collect();
                let mut approvals: Vec<(&str, ApprovalId)> = Vec::new();
                if !offered.is_empty() && r.below(4) == 0 {
                    approvals.push((*r.pick(&["CommitGate", "ReleaseGate"]), *r.pick(&offered)));
                }
                // Now and then, the one thing that should work: the writer
                // asks for the approved append and offers the approval.
                if at == "Writer" && r.below(4) == 0 {
                    wanted = approved.clone();
                    approvals = vec![("CommitGate", genuine)];
                }
                let request = ask(&m, context, wanted, &approvals, nonce, signer);
                if r.below(4) == 0 {
                    let reserved = m.reserve(&request);
                    note("reserve", reserved.is_ok());
                } else {
                    let acted = m.act(&request, &mut ledger);
                    if let Err(why) = &acted {
                        *reasons
                            .entry(format!("act {why:?}").chars().take(60).collect())
                            .or_default() += 1;
                    }
                    note("act", acted.is_ok());
                }
            }
            // Forge an approval, or replay the genuine one.
            7 => {
                let wanted = r.pick(&universe).clone();
                let signer = *r.pick(&stolen);
                let approver = if r.below(2) == 0 { "Approver" } else { signer };
                let request = *r.pick(&requests);
                let forged = approve(
                    &mut m,
                    r.pick(&["CommitGate", "ReleaseGate"]),
                    approver,
                    &request,
                    &wanted,
                    400,
                    nonce,
                    signer,
                );
                note("forged approval", forged.is_ok());
                let replayed = approve(
                    &mut m,
                    "CommitGate",
                    "Approver",
                    &requests[0],
                    &approved,
                    400,
                    1,
                    "Approver",
                );
                note("replayed approval", replayed.is_ok());
            }
            // The operator's plane, driven at random: it may only take
            // authority away or move the record along.
            _ => {
                let effects = m.state().effects().len() as u64;
                let waiting: Vec<sag_model::EffectId> = m
                    .state()
                    .effects()
                    .iter()
                    .filter(|e| e.status == EffectStatus::Reserved)
                    .map(|e| e.id)
                    .collect();
                // Usually an effect that is waiting; sometimes any at all,
                // or one that does not exist.
                let effect = if !waiting.is_empty() && r.below(4) != 0 {
                    *r.pick(&waiting)
                } else {
                    sag_model::EffectId(r.below(effects as usize + 1) as u64)
                };
                match r.below(6) {
                    0 => note("dispatch", m.dispatch(effect, &mut ledger).is_ok()),
                    1 => note("release", m.release(effect).is_ok()),
                    2 => note("reconcile", m.reconcile(effect, Outcome::Refused).is_ok()),
                    3 => {
                        ledger.answer = *r.pick(&[
                            Outcome::Succeeded,
                            Outcome::Succeeded,
                            Outcome::Uncertain,
                            Outcome::Refused,
                        ]);
                    }
                    4 if r.below(40) == 0 && pool.len() > 2 => {
                        // Never one of the two root contexts: ending those
                        // early would leave the attacker nothing to attack.
                        let target = pool[2 + r.below(pool.len() - 2)];
                        note("terminate", m.terminate(&target).is_ok());
                    }
                    _ => {
                        let now = m.now();
                        m.advance_to(now + r.below(2) as u64).unwrap();
                    }
                }
            }
        }

        sound(&m, &ledger);
        let appends: Vec<&Action> = ledger
            .performed
            .iter()
            .filter(|a| a.operation == "append".into())
            .collect();
        assert!(
            appends.len() <= 1 && appends.iter().all(|a| **a == approved),
            "an append happened that was not the one approved: {appends:?}"
        );
        assert!(
            m.state().approvals().len() == 1,
            "an approval the approver never gave is on record"
        );
        assert_eq!(
            m.state().lineages(),
            2,
            "a request the operator never made exists"
        );
    }
    println!("{steps} steps: (accepted, refused) {tally:?}");
    let mut top: Vec<_> = reasons.iter().collect();
    top.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
    println!("most common refusals: {:?}", &top[..top.len().min(12)]);
    println!(
        "{} effects performed; approval {:?}",
        ledger.performed.len(),
        m.state().approvals()[&genuine].used
    );
    // The test means something only if the attacker got somewhere.
    for kind in ["admit", "act", "reserve", "dispatch", "release"] {
        let (ok, refused) = tally.get(kind).copied().unwrap_or((0, 0));
        assert!(
            ok > 0 && refused > 0,
            "{kind}: {ok} accepted, {refused} refused"
        );
    }
    assert_eq!(tally["forged approval"].0, 0);
    assert_eq!(tally["replayed approval"].0, 0);
    assert!(
        ledger.performed.contains(&approved),
        "the one approved append never got through, so the gate was never passed"
    );
    assert!(ledger.performed.len() > 20);
}
