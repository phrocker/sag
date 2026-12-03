//! Signed contexts: what verifies is what the model accepts, and a
//! compromised principal's key buys nothing beyond its own steps.

mod common;

use std::collections::BTreeMap;

use common::*;
use sag_authority::{Atom, Authority, Constraint, Privilege};
use sag_ir::{Digest, ValidNetlist};
use sag_model::artifact::{
    Artifact, Evidence, Refusal, Step, Verified, Verifier, CONTEXT_DOMAIN, MAX_DEPTH,
};

fn check(n: &ValidNetlist, evidence: &Evidence, tip: &Digest) -> Result<Verified, Refusal> {
    Verifier::new(n, verify).verify(evidence, tip, 0)
}

#[test]
fn an_honest_request_verifies_and_matches_the_model() {
    let n = review();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    let direct = sent(
        &n,
        &mut e,
        analyst,
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let reviewer = sent(
        &n,
        &mut e,
        analyst,
        "analyst-to-reviewer",
        "review",
        "Reviewer",
    );
    let reviewed = sent(
        &n,
        &mut e,
        reviewer,
        "reviewer-to-writer",
        "propose",
        "Writer",
    );
    let a = check(&n, &e, &direct).unwrap();
    let b = check(&n, &e, &reviewed).unwrap();
    assert_eq!(a.root, analyst);
    assert_eq!(b.root, analyst);
    assert_eq!(a.principal, "Writer".into());
    assert_eq!(a.arrived, Some("analyst-to-writer".into()));
    assert!(a.bound.le(&grant(&n)) && b.bound.le(&a.bound.meet(&b.bound)));

    // The writer joins the two branches, and narrows the result.
    let system = n.digest();
    let meet = a.bound.meet(&b.bound);
    let join = sealed(
        &system,
        Step::Join {
            parents: [direct, reviewed].into(),
        },
        "Writer",
        meet.clone(),
        100,
        "Writer",
    );
    let joined = file(&mut e, &system, join);
    let narrow = sealed(
        &system,
        Step::Attenuate { parent: joined },
        "Writer",
        Authority::none(),
        100,
        "Writer",
    );
    let narrowed = file(&mut e, &system, narrow);
    assert_eq!(check(&n, &e, &joined).unwrap().bound, meet);
    assert_eq!(check(&n, &e, &narrowed).unwrap().bound, Authority::none());

    // Built step by step in the model, every one is accepted and agrees.
    let v = Verifier::new(&n, verify);
    let mut s = state(n.clone());
    let mut made = BTreeMap::new();
    for id in e.keys() {
        materialize(&mut s, &v, &e, id, &mut made);
    }
    assert_eq!(made.len(), 6);
    sag_model::properties::check(&s).unwrap();
}

#[test]
fn only_the_origins_principal_can_start_a_request() {
    let n = ledger();
    let system = n.digest();
    let step = || Step::Originate {
        origin: "operator-request".into(),
        nonce: 1,
    };
    for forger in ["Analyst", "Writer", "Approver", "Reviewer", "Nobody"] {
        let mut e = Evidence::new();
        let a = sealed(&system, step(), "Analyst", grant(&n), 100, forger);
        let id = file(&mut e, &system, a);
        assert_eq!(
            check(&n, &e, &id),
            Err(Refusal::BadSignature(id)),
            "{forger}"
        );
    }
    let cases: Vec<(Artifact, Refusal)> = vec![
        (
            sealed(&system, step(), "Writer", grant(&n), 100, "Operator"),
            Refusal::WrongEntry,
        ),
        (
            sealed(&system, step(), "Analyst", everything(&n), 100, "Operator"),
            Refusal::Expansion,
        ),
        (
            sealed(
                &system,
                Step::Originate {
                    origin: "no-such-origin".into(),
                    nonce: 1,
                },
                "Analyst",
                grant(&n),
                100,
                "Operator",
            ),
            Refusal::UnknownOrigin,
        ),
    ];
    for (a, why) in cases {
        let mut e = Evidence::new();
        let id = file(&mut e, &system, a);
        assert_eq!(check(&n, &e, &id), Err(why));
    }
    // The operator may ask for less than the grant, and two requests are
    // two artifacts.
    let mut e = Evidence::new();
    let less = sealed(
        &system,
        step(),
        "Analyst",
        Authority::none(),
        100,
        "Operator",
    );
    let id = file(&mut e, &system, less);
    assert_eq!(check(&n, &e, &id).unwrap().bound, Authority::none());
    assert_ne!(origin(&n, &mut e, 1), origin(&n, &mut e, 2));
}

#[test]
fn each_rule_for_sending_on_refuses_on_its_own() {
    let n = review();
    let system = n.digest();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    let honest = carry(&n, "analyst-to-writer").meet(&grant(&n));
    let step = |channel: &str, verb: &str| Step::Continue {
        parent: analyst,
        channel: channel.into(),
        verb: verb.into(),
    };
    let propose = || step("analyst-to-writer", "propose");
    let wider = Authority::from_privileges([Privilege::new(
        "Ledger",
        "append",
        Constraint::any().with("account", Atom::one_of(["acct-7", "acct-9", "acct-1"])),
        ["CommitGate".into()],
    )
    .unwrap()])
    .unwrap();
    let ungated = Authority::from_privileges([Privilege::new(
        "Ledger",
        "append",
        Constraint::any().with("account", Atom::one_of(["acct-7"])),
        [],
    )
    .unwrap()])
    .unwrap();
    let cases: Vec<(&str, Artifact, Refusal)> = vec![
        (
            "no such channel",
            sealed(
                &system,
                step("nowhere", "propose"),
                "Writer",
                honest.clone(),
                100,
                "Analyst",
            ),
            Refusal::UnknownChannel,
        ),
        (
            "a channel that does not start at the sender",
            sealed(
                &system,
                step("reviewer-to-writer", "propose"),
                "Writer",
                Authority::none(),
                100,
                "Analyst",
            ),
            Refusal::NotTheSender,
        ),
        (
            "the wrong recipient",
            sealed(
                &system,
                propose(),
                "Reviewer",
                honest.clone(),
                100,
                "Analyst",
            ),
            Refusal::WrongRecipient,
        ),
        (
            "a verb the channel does not allow",
            sealed(
                &system,
                step("analyst-to-writer", "commit"),
                "Writer",
                honest.clone(),
                100,
                "Analyst",
            ),
            Refusal::VerbNotAllowed,
        ),
        (
            "more than the sender holds",
            sealed(&system, propose(), "Writer", everything(&n), 100, "Analyst"),
            Refusal::Expansion,
        ),
        (
            "more accounts than the channel carries",
            sealed(&system, propose(), "Writer", wider, 100, "Analyst"),
            Refusal::Expansion,
        ),
        (
            "the gate dropped",
            sealed(&system, propose(), "Writer", ungated, 100, "Analyst"),
            Refusal::Expansion,
        ),
        (
            "a later expiry",
            sealed(&system, propose(), "Writer", honest.clone(), 101, "Analyst"),
            Refusal::ExpiryExtended,
        ),
    ];
    for (what, a, why) in cases {
        let mut e = e.clone();
        let id = file(&mut e, &system, a);
        assert_eq!(check(&n, &e, &id), Err(why), "{what}");
    }
    // Signed by anyone but the sender: the recipient, the operator who
    // originated the request, a bystander.
    for forger in ["Writer", "Operator", "Reviewer", "Approver"] {
        let mut e = e.clone();
        let a = sealed(&system, propose(), "Writer", honest.clone(), 100, forger);
        let id = file(&mut e, &system, a);
        assert_eq!(
            check(&n, &e, &id),
            Err(Refusal::BadSignature(id)),
            "{forger}"
        );
    }
    let mut e = e.clone();
    let a = sealed(&system, propose(), "Writer", honest, 50, "Analyst");
    let id = file(&mut e, &system, a);
    assert_eq!(
        check(&n, &e, &id).unwrap().expiry,
        50,
        "an earlier expiry is fine"
    );
}

#[test]
fn narrowing_only_narrows_and_only_where_the_context_is() {
    let n = ledger();
    let system = n.digest();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    let writer = sent(
        &n,
        &mut e,
        analyst,
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let held = check(&n, &e, &writer).unwrap().bound;
    let step = || Step::Attenuate { parent: writer };
    let cases: Vec<(&str, Artifact, Refusal)> = vec![
        (
            "to more",
            sealed(&system, step(), "Writer", grant(&n), 100, "Writer"),
            Refusal::Expansion,
        ),
        (
            "at another principal",
            sealed(&system, step(), "Analyst", held.clone(), 100, "Writer"),
            Refusal::WrongPrincipal,
        ),
        (
            "with a later expiry",
            sealed(&system, step(), "Writer", held.clone(), 101, "Writer"),
            Refusal::ExpiryChanged,
        ),
        (
            "with an earlier expiry",
            sealed(&system, step(), "Writer", held.clone(), 99, "Writer"),
            Refusal::ExpiryChanged,
        ),
    ];
    for (what, a, why) in cases {
        let mut e = e.clone();
        let id = file(&mut e, &system, a);
        assert_eq!(check(&n, &e, &id), Err(why), "{what}");
    }
    // The sender cannot narrow what it has already sent.
    let a = sealed(&system, step(), "Writer", Authority::none(), 100, "Analyst");
    let id = file(&mut e, &system, a);
    assert_eq!(check(&n, &e, &id), Err(Refusal::BadSignature(id)));
}

#[test]
fn a_join_is_exactly_the_meet_of_declared_branches_of_one_request() {
    let n = review();
    let system = n.digest();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    let direct = sent(
        &n,
        &mut e,
        analyst,
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let reviewer = sent(
        &n,
        &mut e,
        analyst,
        "analyst-to-reviewer",
        "review",
        "Reviewer",
    );
    let reviewed = sent(
        &n,
        &mut e,
        reviewer,
        "reviewer-to-writer",
        "propose",
        "Writer",
    );
    let other = origin(&n, &mut e, 2);
    let other_direct = sent(&n, &mut e, other, "analyst-to-writer", "propose", "Writer");
    let a = check(&n, &e, &direct).unwrap().bound;
    let b = check(&n, &e, &reviewed).unwrap().bound;
    let meet = a.meet(&b);
    assert_ne!(meet, a, "the join is strictly narrower than one branch");
    let join = |parents: &[Digest]| Step::Join {
        parents: parents.iter().copied().collect(),
    };
    let narrowed = {
        let a = sealed(
            &system,
            Step::Attenuate { parent: direct },
            "Writer",
            a.clone(),
            100,
            "Writer",
        );
        file(&mut e, &system, a)
    };
    let cases: Vec<(&str, Artifact, Refusal)> = vec![
        (
            "one branch",
            sealed(&system, join(&[direct]), "Writer", a.clone(), 100, "Writer"),
            Refusal::JoinTooSmall,
        ),
        (
            "branches of two requests",
            sealed(
                &system,
                join(&[other_direct, reviewed]),
                "Writer",
                meet.clone(),
                100,
                "Writer",
            ),
            Refusal::JoinAcrossRequests,
        ),
        (
            "branches at two principals",
            sealed(
                &system,
                join(&[direct, reviewer]),
                "Writer",
                meet.clone(),
                100,
                "Writer",
            ),
            Refusal::JoinAcrossPrincipals,
        ),
        (
            "a branch that was narrowed after it arrived",
            sealed(
                &system,
                join(&[narrowed, reviewed]),
                "Writer",
                meet.clone(),
                100,
                "Writer",
            ),
            Refusal::JoinNotDeclared,
        ),
        (
            "the wider branch's bound",
            sealed(
                &system,
                join(&[direct, reviewed]),
                "Writer",
                a.clone(),
                100,
                "Writer",
            ),
            Refusal::JoinNotTheMeet,
        ),
        (
            "less than the meet",
            sealed(
                &system,
                join(&[direct, reviewed]),
                "Writer",
                Authority::none(),
                100,
                "Writer",
            ),
            Refusal::JoinNotTheMeet,
        ),
        (
            "at another principal",
            sealed(
                &system,
                join(&[direct, reviewed]),
                "Reviewer",
                meet.clone(),
                100,
                "Writer",
            ),
            Refusal::WrongPrincipal,
        ),
        (
            "an expiry that is not the earliest",
            sealed(
                &system,
                join(&[direct, reviewed]),
                "Writer",
                meet.clone(),
                99,
                "Writer",
            ),
            Refusal::ExpiryChanged,
        ),
    ];
    for (what, artifact, why) in cases {
        let mut e = e.clone();
        let id = file(&mut e, &system, artifact);
        assert_eq!(check(&n, &e, &id), Err(why), "{what}");
    }
    // Two contexts that arrived over the same channel are not a declared
    // join of two channels' worth of authority, but are covered by it.
    let again = {
        let step = Step::Continue {
            parent: analyst,
            channel: "analyst-to-writer".into(),
            verb: "propose".into(),
        };
        let a = sealed(&system, step, "Writer", a.clone(), 90, "Analyst");
        file(&mut e, &system, a)
    };
    let same = sealed(
        &system,
        join(&[direct, again]),
        "Writer",
        a.clone(),
        90,
        "Writer",
    );
    let id = file(&mut e, &system, same);
    assert_eq!(
        check(&n, &e, &id).unwrap().expiry,
        90,
        "the earliest expiry"
    );
    for forger in ["Analyst", "Reviewer", "Operator"] {
        let mut e = e.clone();
        let a = sealed(
            &system,
            join(&[direct, reviewed]),
            "Writer",
            meet.clone(),
            100,
            forger,
        );
        let id = file(&mut e, &system, a);
        assert_eq!(
            check(&n, &e, &id),
            Err(Refusal::BadSignature(id)),
            "{forger}"
        );
    }
    // LedgerOS without review declares no join at all.
    let plain = ledger();
    let mut e = Evidence::new();
    let analyst = origin(&plain, &mut e, 1);
    let one = sent(
        &plain,
        &mut e,
        analyst,
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let two = {
        let held = check(&plain, &e, &one).unwrap().bound;
        let step = Step::Continue {
            parent: analyst,
            channel: "analyst-to-writer".into(),
            verb: "propose".into(),
        };
        let a = sealed(&plain.digest(), step, "Writer", held, 90, "Analyst");
        file(&mut e, &plain.digest(), a)
    };
    let held = check(&plain, &e, &one).unwrap().bound;
    let a = sealed(
        &plain.digest(),
        join(&[one, two]),
        "Writer",
        held,
        90,
        "Writer",
    );
    let id = file(&mut e, &plain.digest(), a);
    assert_eq!(check(&plain, &e, &id), Err(Refusal::JoinNotDeclared));
}

#[test]
fn any_change_to_a_signed_step_is_refused() {
    let n = review();
    let system = n.digest();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    let writer = sent(
        &n,
        &mut e,
        analyst,
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let good = e[&writer].clone();
    let bent: Vec<(&str, Artifact)> = vec![
        (
            "the bound",
            Artifact {
                bound: Authority::none(),
                ..good.clone()
            },
        ),
        (
            "the expiry",
            Artifact {
                expiry: 99,
                ..good.clone()
            },
        ),
        (
            "the verb",
            Artifact {
                step: Step::Continue {
                    parent: analyst,
                    channel: "analyst-to-writer".into(),
                    verb: "discuss".into(),
                },
                ..good.clone()
            },
        ),
        (
            "the parent",
            Artifact {
                step: Step::Continue {
                    parent: origin(&n, &mut e, 2),
                    channel: "analyst-to-writer".into(),
                    verb: "propose".into(),
                },
                ..good.clone()
            },
        ),
    ];
    for (what, a) in bent {
        let mut e = e.clone();
        let id = file(&mut e, &system, a);
        assert_ne!(id, writer, "{what} is part of the name");
        // The verb is refused before the signature is looked at, because
        // the channel does not allow it. Everything else gets as far as
        // the signature and fails there.
        let expected = if what == "the verb" {
            Refusal::VerbNotAllowed
        } else {
            Refusal::BadSignature(id)
        };
        assert_eq!(check(&n, &e, &id), Err(expected), "{what}");
    }
    // One bit bent in each byte of the signature.
    for byte in (0..good.signature.len()).step_by(11) {
        let mut a = good.clone();
        a.signature[byte] ^= 1 << (byte % 8);
        let mut e = e.clone();
        e.insert(writer, a);
        assert_eq!(
            check(&n, &e, &writer),
            Err(Refusal::BadSignature(writer)),
            "byte {byte}"
        );
    }
    // A broken step anywhere on the path spoils everything after it.
    let mut broken = e.clone();
    broken.get_mut(&analyst).unwrap().signature[0] ^= 1;
    assert_eq!(
        check(&n, &broken, &writer),
        Err(Refusal::BadSignature(analyst))
    );
    // Evidence made for one system is no use under another.
    let other = ledger();
    assert_ne!(other.digest(), system);
    assert!(matches!(
        check(&other, &e, &writer),
        Err(Refusal::Misfiled(_))
    ));
    let refiled: Evidence = e
        .values()
        .map(|a| (a.id(&other.digest()), a.clone()))
        .collect();
    let tip = good.id(&other.digest());
    assert!(matches!(
        check(&other, &refiled, &tip),
        Err(Refusal::Missing(_) | Refusal::BadSignature(_))
    ));
}

#[test]
fn evidence_is_not_trusted_for_its_names_its_completeness_or_its_length() {
    let n = ledger();
    let system = n.digest();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    let writer = sent(
        &n,
        &mut e,
        analyst,
        "analyst-to-writer",
        "propose",
        "Writer",
    );

    let mut missing = e.clone();
    missing.remove(&analyst);
    assert_eq!(check(&n, &missing, &writer), Err(Refusal::Missing(analyst)));
    assert_eq!(
        check(&n, &e, &Digest([9; 32])),
        Err(Refusal::Missing(Digest([9; 32])))
    );
    // An artifact filed under another's name: here, a narrowed context
    // filed where the writer's context should be.
    let none = sealed(
        &system,
        Step::Attenuate { parent: writer },
        "Writer",
        Authority::none(),
        100,
        "Writer",
    );
    let mut misfiled = e.clone();
    misfiled.insert(analyst, none);
    assert_eq!(
        check(&n, &misfiled, &writer),
        Err(Refusal::Misfiled(analyst))
    );

    // Expiry is judged against the clock the verifier is given.
    let v = Verifier::new(&n, verify);
    assert!(v.verify(&e, &writer, 100).is_ok());
    assert_eq!(v.verify(&e, &writer, 101), Err(Refusal::Expired));

    // A chain as long as the limit verifies; one longer does not.
    let mut tip = writer;
    let held = check(&n, &e, &writer).unwrap().bound;
    for _ in 0..MAX_DEPTH - 2 {
        let a = sealed(
            &system,
            Step::Attenuate { parent: tip },
            "Writer",
            held.clone(),
            100,
            "Writer",
        );
        // Each step must differ from the last or it would be the same
        // artifact; the parent differs, so it does.
        tip = file(&mut e, &system, a);
    }
    assert!(check(&n, &e, &tip).is_ok(), "{MAX_DEPTH} steps");
    let a = sealed(
        &system,
        Step::Attenuate { parent: tip },
        "Writer",
        held,
        100,
        "Writer",
    );
    let over = file(&mut e, &system, a);
    assert_eq!(check(&n, &e, &over), Err(Refusal::TooDeep));
}

#[test]
fn a_principal_with_no_declared_key_can_sign_nothing() {
    let mut raw = sag_ir::examples::ledger_os();
    raw.principals.get_mut(&"Analyst".into()).unwrap().key = None;
    let n = raw.validate().expect("only approvers must have keys");
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    assert!(
        check(&n, &e, &analyst).is_ok(),
        "the operator still has a key"
    );
    let step = Step::Continue {
        parent: analyst,
        channel: "analyst-to-writer".into(),
        verb: "propose".into(),
    };
    let a = sealed(
        &n.digest(),
        step,
        "Writer",
        Authority::none(),
        100,
        "Analyst",
    );
    let id = file(&mut e, &n.digest(), a);
    assert_eq!(check(&n, &e, &id), Err(Refusal::NoKey("Analyst".into())));
}

#[test]
fn a_verifier_that_accepts_no_signature_accepts_no_evidence() {
    fn nothing(_: &sag_ir::VerifyingKey, _: &[u8], _: &[u8]) -> bool {
        false
    }
    let n = ledger();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    assert_eq!(
        Verifier::new(&n, nothing).verify(&e, &analyst, 0),
        Err(Refusal::BadSignature(analyst))
    );
}

#[test]
fn the_statement_names_every_field_of_every_kind_of_step() {
    let system = Digest([1; 32]);
    let (p, q) = (Digest([2; 32]), Digest([3; 32]));
    let base = Artifact {
        step: Step::Continue {
            parent: p,
            channel: "a".into(),
            verb: "v".into(),
        },
        principal: "Writer".into(),
        bound: Authority::none(),
        expiry: 100,
        signature: Vec::new(),
    };
    let with = |step: Step| Artifact {
        step,
        ..base.clone()
    };
    let variants: Vec<(&str, Vec<u8>)> = vec![
        ("the original", base.statement(&system)),
        ("another system", base.statement(&Digest([9; 32]))),
        (
            "another principal",
            Artifact {
                principal: "Reviewer".into(),
                ..base.clone()
            }
            .statement(&system),
        ),
        (
            "another bound",
            Artifact {
                bound: Authority::from_privileges([Privilege::new(
                    "Ledger",
                    "read",
                    Constraint::any(),
                    [],
                )
                .unwrap()])
                .unwrap(),
                ..base.clone()
            }
            .statement(&system),
        ),
        (
            "another expiry",
            Artifact {
                expiry: 101,
                ..base.clone()
            }
            .statement(&system),
        ),
        (
            "another parent",
            with(Step::Continue {
                parent: q,
                channel: "a".into(),
                verb: "v".into(),
            })
            .statement(&system),
        ),
        (
            "another channel",
            with(Step::Continue {
                parent: p,
                channel: "b".into(),
                verb: "v".into(),
            })
            .statement(&system),
        ),
        (
            "another verb",
            with(Step::Continue {
                parent: p,
                channel: "a".into(),
                verb: "w".into(),
            })
            .statement(&system),
        ),
        (
            "channel and verb run together",
            with(Step::Continue {
                parent: p,
                channel: "av".into(),
                verb: String::new(),
            })
            .statement(&system),
        ),
        (
            "a narrowing",
            with(Step::Attenuate { parent: p }).statement(&system),
        ),
        (
            "a narrowing of another parent",
            with(Step::Attenuate { parent: q }).statement(&system),
        ),
        (
            "a join",
            with(Step::Join {
                parents: [p, q].into(),
            })
            .statement(&system),
        ),
        (
            "a join of one",
            with(Step::Join {
                parents: [p].into(),
            })
            .statement(&system),
        ),
        (
            "an origin",
            with(Step::Originate {
                origin: "o".into(),
                nonce: 1,
            })
            .statement(&system),
        ),
        (
            "an origin with another nonce",
            with(Step::Originate {
                origin: "o".into(),
                nonce: 2,
            })
            .statement(&system),
        ),
        (
            "another origin",
            with(Step::Originate {
                origin: "p".into(),
                nonce: 1,
            })
            .statement(&system),
        ),
    ];
    for (i, (a, x)) in variants.iter().enumerate() {
        for (b, y) in &variants[i + 1..] {
            assert_ne!(x, y, "{a} and {b} are the same statement");
        }
    }
    // Each kind of step has a tag of its own, right after the system.
    let tag_at = CONTEXT_DOMAIN.len() + 8 + 32;
    let tag = |name: &str| variants.iter().find(|(n, _)| *n == name).unwrap().1[tag_at];
    assert_eq!(
        [
            tag("an origin"),
            tag("the original"),
            tag("a narrowing"),
            tag("a join")
        ],
        [0, 1, 2, 3]
    );
}

#[test]
fn the_statement_is_pinned_and_cannot_be_mistaken_for_another_kind() {
    let n = ledger();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1);
    let statement = e[&analyst].statement(&n.digest());
    assert!(statement.starts_with(CONTEXT_DOMAIN));
    assert_eq!(CONTEXT_DOMAIN, b"SAG-CONTEXT\0");
    for other in [sag_model::APPROVAL_DOMAIN, sag_ir::encode::NETLIST_DOMAIN] {
        assert!(!statement.starts_with(other) && !other.starts_with(CONTEXT_DOMAIN));
    }
    // Each kind of step is a different statement even with the same
    // parent, principal, bound and expiry.
    let system = n.digest();
    let same = |step: Step| {
        Artifact {
            step,
            principal: "Writer".into(),
            bound: Authority::none(),
            expiry: 100,
            signature: Vec::new(),
        }
        .statement(&system)
    };
    let kinds = [
        same(Step::Attenuate { parent: analyst }),
        same(Step::Join {
            parents: [analyst].into(),
        }),
        same(Step::Continue {
            parent: analyst,
            channel: "".into(),
            verb: String::new(),
        }),
        same(Step::Originate {
            origin: "".into(),
            nonce: 0,
        }),
    ];
    for (i, a) in kinds.iter().enumerate() {
        for b in &kinds[i + 1..] {
            assert_ne!(a, b);
        }
    }
    // Pinned: a change here means every context signed before stops
    // verifying. It must only ever change on purpose.
    assert_eq!(
        Digest::of(&statement).to_string(),
        "5983e801e1f27c908b8adb18930a6b362a3816851679ca44cccae5c0c58d0f2f"
    );
}
