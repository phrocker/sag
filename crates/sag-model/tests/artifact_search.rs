//! A randomized attacker against the signed-context verifier, checked
//! against the model. Slow enough to be run after the quicker tests.

mod common;

use std::collections::BTreeMap;

use common::*;
use sag_authority::Authority;
use sag_ir::Digest;
use sag_model::artifact::{Evidence, Step, Verified, Verifier};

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

/// An attacker who holds the keys of every agent, and of neither the
/// operator nor the approver, signs whatever it likes on top of two
/// honest requests. Whatever verifies must be something the model allows,
/// with the same bound, and must descend from one of the two requests the
/// operator actually made.
#[test]
fn stolen_agent_keys_buy_nothing_the_model_does_not_allow() {
    let n = review();
    let system = n.digest();
    let v = Verifier::new(&n, verify);
    let stolen = ["Analyst", "Writer", "Reviewer", "Notifier"];
    let names = ["Analyst", "Writer", "Reviewer", "Operator", "Approver"];
    let channels: Vec<(String, Vec<String>)> = n
        .netlist()
        .channels
        .iter()
        .map(|(id, c)| (id.0.clone(), c.allow.iter().cloned().collect()))
        .collect();

    let mut e = Evidence::new();
    let requests = [origin(&n, &mut e, 1), origin(&n, &mut e, 2)];
    let mut pool: Vec<Digest> = requests.to_vec();
    let mut r = Rng(0x5A6_A27F);
    let attempts = std::env::var("SAG_ARTIFACT_ATTEMPTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    let (mut verified, mut refused) = (0u32, BTreeMap::<String, u32>::new());
    let mut s = state(n.clone());
    let mut made = BTreeMap::new();
    let mut arrivals: Vec<Verified> = Vec::new();

    for _ in 0..attempts {
        let parent = *r.pick(&pool);
        let known = v.verify(&e, &parent, 0).ok();
        // At most one thing wrong per attempt, so that each rule is
        // reached: 0 the verb, 1 the principal, 2 the bound, 3 the expiry,
        // 4 the signer, 5 the channel. Anything higher is an honest step.
        let flaw = r.below(12);
        let leaving: Vec<(String, Vec<String>)> = channels
            .iter()
            .filter(|(id, _)| {
                let from = &n.netlist().channels[&id.as_str().into()].from;
                known.as_ref().is_some_and(|k| k.principal == *from)
            })
            .cloned()
            .collect();
        let (channel, verbs) = if flaw == 5 || leaving.is_empty() {
            r.pick(&channels).clone()
        } else {
            r.pick(&leaving).clone()
        };
        let declared = &n.netlist().channels[&channel.as_str().into()];
        let step = match r.below(6) {
            0..=2 => Step::Continue {
                parent,
                channel: channel.as_str().into(),
                verb: if flaw != 0 {
                    r.pick(&verbs).clone()
                } else {
                    "anything".into()
                },
            },
            3 => Step::Attenuate { parent },
            4 => {
                // Mostly a join that could be real: another context of the
                // same request that arrived at the same principal.
                let partners: Vec<Digest> = arrivals
                    .iter()
                    .filter(|k| {
                        known.as_ref().is_some_and(|p| {
                            p.arrived.is_some()
                                && k.id != p.id
                                && k.root == p.root
                                && k.principal == p.principal
                        })
                    })
                    .map(|k| k.id)
                    .collect();
                if partners.is_empty() || r.below(4) == 0 {
                    Step::Join {
                        parents: [parent, *r.pick(&pool), *r.pick(&pool)].into(),
                    }
                } else {
                    Step::Join {
                        parents: [parent, *r.pick(&partners)].into(),
                    }
                }
            }
            _ => Step::Originate {
                origin: "operator-request".into(),
                nonce: 3 + r.below(3) as u64,
            },
        };
        let principal: String = match (&step, flaw != 1) {
            (Step::Continue { .. }, true) => declared.to.0.clone(),
            (Step::Attenuate { .. } | Step::Join { .. }, true) => known
                .as_ref()
                .map_or("Writer".to_string(), |k| k.principal.0.clone()),
            (Step::Originate { .. }, true) => "Analyst".into(),
            _ => r.pick(&names).to_string(),
        };
        let held = known
            .as_ref()
            .map_or(Authority::none(), |k| k.bound.clone());
        let bounds = [
            held.clone(),
            held.meet(&declared.carry),
            declared.carry.clone(),
            grant(&n),
            everything(&n),
            Authority::none(),
        ];
        let mut bound = match (&step, flaw != 2) {
            (Step::Continue { .. }, true) => bounds[1].clone(),
            (_, true) => bounds[0].clone(),
            _ => r.pick(&bounds).clone(),
        };
        if let (Step::Join { parents }, true) = (&step, flaw != 2) {
            let all: Vec<Authority> = parents
                .iter()
                .filter_map(|p| v.verify(&e, p, 0).ok())
                .map(|k| k.bound)
                .collect();
            if let Some((first, rest)) = all.split_first() {
                bound = rest.iter().fold(first.clone(), |acc, b| acc.meet(b));
            }
        }
        let parent_expiry = known.as_ref().map_or(100, |k| k.expiry);
        let expiry = if flaw != 3 {
            parent_expiry
        } else {
            *r.pick(&[parent_expiry, parent_expiry + 1, 50, u64::MAX])
        };
        // The attacker signs with a key it holds: the right one if it
        // holds it, any other if it does not.
        let rightful = match &step {
            Step::Originate { .. } => "Operator".to_string(),
            Step::Continue { .. } => known
                .as_ref()
                .map_or("Analyst".to_string(), |k| k.principal.0.clone()),
            _ => principal.clone(),
        };
        let signer = if stolen.contains(&rightful.as_str()) && flaw != 4 {
            rightful.as_str()
        } else {
            *r.pick(&stolen)
        };
        let a = sealed(&system, step, &principal, bound, expiry, signer);
        // A name covers the statement, not the signature. The same
        // statement again, perhaps signed differently, is the same
        // artifact: it adds nothing, and filing it would replace the
        // signature already on file.
        if e.contains_key(&a.id(&system)) {
            continue;
        }
        let id = file(&mut e, &system, a);
        match v.verify(&e, &id, 0) {
            Ok(k) => {
                verified += 1;
                assert!(
                    requests.contains(&k.root),
                    "a request the operator never made verified: {:?}",
                    e[&id]
                );
                assert!(k.bound.le(&grant(&n)), "more than the grant verified");
                // The model accepts the same derivation, with the same
                // bound, or `materialize` panics.
                materialize(&mut s, &v, &e, &id, &mut made);
                pool.push(id);
                if k.arrived.is_some() {
                    arrivals.push(k);
                }
            }
            Err(why) => {
                let kind = format!("{why:?}");
                let kind = kind.split(['(', ' ']).next().unwrap_or("").to_string();
                *refused.entry(kind).or_default() += 1;
                // Unverifiable artifacts stay in the pool now and then, as
                // parents for later attempts.
                if r.below(10) == 0 {
                    pool.push(id);
                }
            }
        }
    }
    println!("{attempts} attempts: {verified} verified; refused {refused:?}");
    sag_model::properties::check(&s).unwrap();
    assert!(verified > 200, "too few verified for the test to mean much");
    for kind in [
        "BadSignature",
        "Expansion",
        "ExpiryExtended",
        "NotTheSender",
        "WrongRecipient",
        "VerbNotAllowed",
        "WrongPrincipal",
        "JoinNotDeclared",
        "JoinNotTheMeet",
    ] {
        assert!(
            refused.get(kind).copied().unwrap_or(0) > 0,
            "nothing was ever refused as {kind}: {refused:?}"
        );
    }
    // Nothing the operator did not originate ever verified.
    assert!(made.keys().all(|id| {
        let k = v.verify(&e, id, 0).unwrap();
        requests.contains(&k.root)
    }));
}
