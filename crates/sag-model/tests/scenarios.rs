//! The LedgerOS story, step by step, and each rule of the model in turn.

mod common;

use std::collections::BTreeSet;

use common::*;
use sag_authority::{Atom, Authority, Constraint, GateId, Privilege};
use sag_model::{
    accept, properties, step, Candidate, ContextId, Event, Reject, State, Via, Violation,
};

fn read7() -> sag_authority::Action {
    action("Ledger", "read", &[("account", "acct-7")])
}

fn append7() -> sag_authority::Action {
    action("Ledger", "append", &[("account", "acct-7"), ("entry", "e")])
}

fn invoke(
    state: &mut State,
    context: ContextId,
    a: sag_authority::Action,
    satisfied: &[&str],
) -> Result<(), Violation> {
    state.apply(Event::Invoke {
        context,
        action: a,
        satisfied: gates(satisfied),
    })
}

// ---- the story ----

#[test]
fn analyst_reads_within_the_grant_and_cannot_append() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    assert_eq!(s.context(analyst).unwrap().principal, "Analyst".into());
    assert_eq!(s.context(analyst).unwrap().via, Via::Origin);

    assert_eq!(invoke(&mut s, analyst, read7(), &[]), Ok(()));
    assert_eq!(
        invoke(
            &mut s,
            analyst,
            action("Ledger", "read", &[("account", "acct-1")]),
            &[]
        ),
        Err(Violation::NotAdmissible),
        "the lineage is limited to two accounts"
    );
    assert_eq!(
        invoke(&mut s, analyst, append7(), &["CommitGate"]),
        Err(Violation::NotAdmissible),
        "Analyst carries append but cannot invoke it, gate or no gate"
    );
    assert_eq!(s.effects().len(), 1);
    properties::check(&s).unwrap();
}

#[test]
fn writer_appends_only_through_the_gate() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    let w = s.context(writer).unwrap();
    assert_eq!(w.principal, "Writer".into());
    assert_eq!(w.parents, vec![analyst]);
    assert_eq!(
        w.bound.privileges().count(),
        1,
        "only append is carried; read and model access are dropped"
    );

    assert_eq!(
        invoke(&mut s, writer, append7(), &[]),
        Err(Violation::GateNotSatisfied)
    );
    assert_eq!(
        invoke(&mut s, writer, append7(), &["ReviewGate"]),
        Err(Violation::GateNotSatisfied)
    );
    assert_eq!(invoke(&mut s, writer, append7(), &["CommitGate"]), Ok(()));
    assert_eq!(s.effects()[0].gates, gates(&["CommitGate"]));

    assert_eq!(
        invoke(
            &mut s,
            writer,
            action("Ledger", "append", &[("account", "acct-1"), ("entry", "e")]),
            &["CommitGate"]
        ),
        Err(Violation::NotAdmissible),
        "Writer's own capability is unconstrained, but the lineage is not"
    );
    assert_eq!(
        invoke(&mut s, writer, read7(), &[]),
        Err(Violation::NotAdmissible),
        "read was not carried"
    );
    properties::check(&s).unwrap();
}

#[test]
fn a_dropped_right_does_not_come_back() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    // Analyst narrows to read only, then continues from the narrowed context.
    let read_only = Authority::from_privileges([Privilege::new(
        "Ledger",
        "read",
        Constraint::any().with("account", Atom::equals("acct-7")),
        [],
    )
    .unwrap()])
    .unwrap();
    s.apply(Event::Attenuate {
        context: analyst,
        bound: read_only,
    })
    .unwrap();
    let narrowed = *s.contexts().keys().last().unwrap();
    assert_eq!(s.context(narrowed).unwrap().via, Via::Attenuation);

    let writer = send(&mut s, narrowed, "analyst-to-writer", "propose", "Writer");
    assert!(s.context(writer).unwrap().bound.is_empty());
    assert_eq!(
        invoke(&mut s, writer, append7(), &["CommitGate"]),
        Err(Violation::NotAdmissible)
    );

    // Asking for it back by name is an expansion.
    let grant = s
        .netlist()
        .grant(&"operator-request".into())
        .unwrap()
        .clone();
    assert_eq!(
        s.apply(Event::Continue {
            from: narrowed,
            channel: "analyst-to-writer".into(),
            verb: "propose".into(),
            recipient: "Writer".into(),
            bound: Some(grant),
            expiry: None,
        }),
        Err(Violation::Rejected(Reject::Expansion))
    );
    // The original, un-narrowed context is a different branch and still has it.
    let other = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(invoke(&mut s, other, append7(), &["CommitGate"]), Ok(()));
    properties::check(&s).unwrap();
}

// ---- continuation, one refusal per rule ----

fn continue_event(from: ContextId) -> Event {
    Event::Continue {
        from,
        channel: "analyst-to-writer".into(),
        verb: "propose".into(),
        recipient: "Writer".into(),
        bound: None,
        expiry: None,
    }
}

#[test]
fn each_continuation_rule_refuses_on_its_own() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    let everything = everything(s.netlist());

    let cases: Vec<(&str, Event, Violation)> = vec![
        (
            "unknown context",
            continue_event(ContextId(999)),
            Violation::UnknownContext,
        ),
        (
            "unknown channel",
            match continue_event(analyst) {
                Event::Continue {
                    from,
                    verb,
                    recipient,
                    bound,
                    expiry,
                    ..
                } => Event::Continue {
                    from,
                    channel: "nowhere".into(),
                    verb,
                    recipient,
                    bound,
                    expiry,
                },
                e => e,
            },
            Violation::Rejected(Reject::UnknownChannel),
        ),
        (
            "not the sender",
            continue_event(writer),
            Violation::Rejected(Reject::NotTheSender),
        ),
        (
            "wrong recipient",
            match continue_event(analyst) {
                Event::Continue {
                    from,
                    channel,
                    verb,
                    bound,
                    expiry,
                    ..
                } => Event::Continue {
                    from,
                    channel,
                    verb,
                    recipient: "Approver".into(),
                    bound,
                    expiry,
                },
                e => e,
            },
            Violation::Rejected(Reject::WrongRecipient),
        ),
        (
            "verb not allowed",
            match continue_event(analyst) {
                Event::Continue {
                    from,
                    channel,
                    recipient,
                    bound,
                    expiry,
                    ..
                } => Event::Continue {
                    from,
                    channel,
                    verb: "delete".into(),
                    recipient,
                    bound,
                    expiry,
                },
                e => e,
            },
            Violation::Rejected(Reject::VerbNotAllowed),
        ),
        (
            "expansion",
            match continue_event(analyst) {
                Event::Continue {
                    from,
                    channel,
                    verb,
                    recipient,
                    expiry,
                    ..
                } => Event::Continue {
                    from,
                    channel,
                    verb,
                    recipient,
                    bound: Some(everything.clone()),
                    expiry,
                },
                e => e,
            },
            Violation::Rejected(Reject::Expansion),
        ),
        (
            "expiry extended",
            match continue_event(analyst) {
                Event::Continue {
                    from,
                    channel,
                    verb,
                    recipient,
                    bound,
                    ..
                } => Event::Continue {
                    from,
                    channel,
                    verb,
                    recipient,
                    bound,
                    expiry: Some(101),
                },
                e => e,
            },
            Violation::Rejected(Reject::ExpiryExtended),
        ),
    ];
    for (why, event, expected) in cases {
        let before = s.clone();
        assert_eq!(s.apply(event), Err(expected), "{why}");
        assert_eq!(
            s, before,
            "{why}: a refused event must not change the state"
        );
    }
    // A shorter expiry and a narrower bound are both fine.
    let narrower = Authority::from_privileges([Privilege::new(
        "Ledger",
        "append",
        Constraint::any().with("account", Atom::equals("acct-9")),
        [GateId::from("CommitGate"), GateId::from("ExtraGate")],
    )
    .unwrap()])
    .unwrap();
    s.apply(Event::Continue {
        from: analyst,
        channel: "analyst-to-writer".into(),
        verb: "propose".into(),
        recipient: "Writer".into(),
        bound: Some(narrower),
        expiry: Some(50),
    })
    .unwrap();
    properties::check(&s).unwrap();
}

#[test]
fn removing_a_gate_while_continuing_is_an_expansion() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    let ungated = Authority::from_privileges([Privilege::new(
        "Ledger",
        "append",
        Constraint::any().with("account", Atom::equals("acct-7")),
        [],
    )
    .unwrap()])
    .unwrap();
    assert_eq!(
        s.apply(Event::Continue {
            from: analyst,
            channel: "analyst-to-writer".into(),
            verb: "propose".into(),
            recipient: "Writer".into(),
            bound: Some(ungated.clone()),
            expiry: None,
        }),
        Err(Violation::Rejected(Reject::Expansion))
    );
    assert_eq!(
        s.apply(Event::Attenuate {
            context: analyst,
            bound: ungated
        }),
        Err(Violation::Expansion)
    );
}

// ---- validity ----

#[test]
fn expiry_revocation_crash_and_termination_each_invalidate() {
    let fresh = || {
        let mut s = State::new(ledger());
        let analyst = originate(&mut s);
        (s, analyst)
    };

    let (mut s, a) = fresh();
    s.apply(Event::AdvanceTime(100)).unwrap();
    assert!(s.is_valid(a), "valid up to and including its expiry");
    assert_eq!(invoke(&mut s, a, read7(), &[]), Ok(()));
    s.apply(Event::AdvanceTime(1)).unwrap();
    assert!(!s.is_valid(a));
    assert_eq!(
        invoke(&mut s, a, read7(), &[]),
        Err(Violation::InvalidContext)
    );
    assert_eq!(s.apply(continue_event(a)), Err(Violation::InvalidContext));
    assert_eq!(
        s.apply(Event::Attenuate {
            context: a,
            bound: Authority::none()
        }),
        Err(Violation::InvalidContext)
    );

    let (mut s, a) = fresh();
    s.apply(Event::Revoke).unwrap();
    assert_eq!(
        invoke(&mut s, a, read7(), &[]),
        Err(Violation::InvalidContext),
        "ungated operations are revoked too"
    );
    let b = originate(&mut s);
    assert_eq!(
        invoke(&mut s, b, read7(), &[]),
        Ok(()),
        "a context created after the revocation is valid"
    );

    let (mut s, a) = fresh();
    s.apply(Event::Crash).unwrap();
    assert_eq!(
        invoke(&mut s, a, read7(), &[]),
        Err(Violation::InvalidContext)
    );

    let (mut s, a) = fresh();
    s.apply(Event::Terminate(a)).unwrap();
    assert_eq!(
        invoke(&mut s, a, read7(), &[]),
        Err(Violation::InvalidContext)
    );
    assert_eq!(
        s.apply(Event::Terminate(ContextId(42))),
        Err(Violation::UnknownContext)
    );

    let (mut s, _) = fresh();
    assert_eq!(s.apply(Event::AdvanceTime(u64::MAX)), Ok(()));
    assert_eq!(s.apply(Event::AdvanceTime(1)), Err(Violation::Overflow));
    assert_eq!(
        s.apply(Event::Originate {
            origin: "operator-request".into(),
            lifetime: 1
        }),
        Err(Violation::Overflow)
    );
    assert_eq!(
        s.apply(Event::Originate {
            origin: "nobody".into(),
            lifetime: 1
        }),
        Err(Violation::UnknownOrigin)
    );
}

#[test]
fn a_child_does_not_outlive_its_parent() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    s.apply(Event::AdvanceTime(40)).unwrap();
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(
        s.context(writer).unwrap().expiry,
        s.context(analyst).unwrap().expiry
    );
    s.apply(Event::AdvanceTime(61)).unwrap();
    assert_eq!(
        invoke(&mut s, writer, append7(), &["CommitGate"]),
        Err(Violation::InvalidContext)
    );
}

// ---- joins (requirement R2) ----

/// Two proposals reach Writer from one request: one directly, one through
/// Reviewer.
fn two_routes(s: &mut State) -> (ContextId, ContextId) {
    let analyst = originate(s);
    let direct = send(s, analyst, "analyst-to-writer", "propose", "Writer");
    let reviewer = send(s, analyst, "analyst-to-reviewer", "review", "Reviewer");
    let reviewed = send(s, reviewer, "reviewer-to-writer", "propose", "Writer");
    (direct, reviewed)
}

#[test]
fn a_join_needs_every_gate_from_every_branch() {
    let mut s = State::new(review());
    let (direct, reviewed) = two_routes(&mut s);
    assert_eq!(
        s.context(direct)
            .unwrap()
            .bound
            .privileges()
            .next()
            .unwrap()
            .gates(),
        &gates(&["CommitGate"])
    );

    s.apply(Event::Join {
        parents: vec![direct, reviewed],
    })
    .unwrap();
    let joined = *s.contexts().keys().last().unwrap();
    let j = s.context(joined).unwrap();
    assert_eq!(j.via, Via::Join);
    assert_eq!(j.parents, vec![direct, reviewed]);
    assert_eq!(
        j.bound.privileges().next().unwrap().gates(),
        &gates(&["CommitGate", "ReviewGate"])
    );

    assert_eq!(
        invoke(&mut s, joined, append7(), &["CommitGate"]),
        Err(Violation::GateNotSatisfied)
    );
    assert_eq!(
        invoke(&mut s, joined, append7(), &["CommitGate", "ReviewGate"]),
        Ok(())
    );
    // The direct branch on its own still needs only its own gate.
    assert_eq!(invoke(&mut s, direct, append7(), &["CommitGate"]), Ok(()));
    properties::check(&s).unwrap();
}

#[test]
fn a_join_takes_the_earliest_expiry() {
    let mut s = State::new(review());
    let analyst = originate(&mut s);
    let direct = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    let reviewer = send(&mut s, analyst, "analyst-to-reviewer", "review", "Reviewer");
    s.apply(Event::Continue {
        from: reviewer,
        channel: "reviewer-to-writer".into(),
        verb: "propose".into(),
        recipient: "Writer".into(),
        bound: None,
        expiry: Some(30),
    })
    .unwrap();
    let reviewed = *s.contexts().keys().last().unwrap();
    s.apply(Event::Join {
        parents: vec![direct, reviewed],
    })
    .unwrap();
    assert_eq!(s.contexts().values().last().unwrap().expiry, 30);
}

#[test]
fn each_join_rule_refuses_on_its_own() {
    let mut s = State::new(review());
    let (direct, reviewed) = two_routes(&mut s);
    let (other_direct, _) = two_routes(&mut s);
    // Two contexts at Reviewer in the first request, where no join is declared.
    let first_analyst = s.context(direct).unwrap().parents[0];
    let reviewer_a = send(
        &mut s,
        first_analyst,
        "analyst-to-reviewer",
        "review",
        "Reviewer",
    );
    let reviewer_b = send(
        &mut s,
        first_analyst,
        "analyst-to-reviewer",
        "review",
        "Reviewer",
    );

    let cases: Vec<(&str, Vec<ContextId>, Violation)> = vec![
        ("no contexts", vec![], Violation::JoinTooSmall),
        ("one context", vec![direct], Violation::JoinTooSmall),
        (
            "the same context twice",
            vec![direct, direct],
            Violation::JoinTooSmall,
        ),
        (
            "a context that does not exist",
            vec![direct, ContextId(999)],
            Violation::UnknownContext,
        ),
        (
            "different root requests",
            vec![direct, other_direct],
            Violation::JoinAcrossLineages,
        ),
        (
            "different principals",
            vec![reviewed, reviewer_a],
            Violation::JoinAcrossPrincipals,
        ),
        (
            "no join declared at this principal",
            vec![reviewer_a, reviewer_b],
            Violation::JoinNotDeclared,
        ),
    ];
    for (why, parents, expected) in cases {
        let before = s.clone();
        assert_eq!(s.apply(Event::Join { parents }), Err(expected), "{why}");
        assert_eq!(s, before, "{why}: a refused join must not change the state");
    }

    // Contexts that did not arrive over the declared channels cannot be joined.
    s.apply(Event::Attenuate {
        context: direct,
        bound: Authority::none(),
    })
    .unwrap();
    let narrowed = *s.contexts().keys().last().unwrap();
    assert_eq!(
        s.apply(Event::Join {
            parents: vec![narrowed, reviewed]
        }),
        Err(Violation::JoinNotDeclared)
    );

    // In plain LedgerOS no join is declared anywhere.
    let mut plain = State::new(ledger());
    let a = originate(&mut plain);
    let w1 = send(&mut plain, a, "analyst-to-writer", "propose", "Writer");
    let w2 = send(&mut plain, a, "analyst-to-writer", "propose", "Writer");
    assert_eq!(
        plain.apply(Event::Join {
            parents: vec![w1, w2]
        }),
        Err(Violation::JoinNotDeclared)
    );

    // An invalid parent blocks the join.
    s.apply(Event::Terminate(reviewed)).unwrap();
    assert_eq!(
        s.apply(Event::Join {
            parents: vec![direct, reviewed]
        }),
        Err(Violation::InvalidContext)
    );
}

#[test]
fn a_join_must_cover_the_channels_the_contexts_arrived_on() {
    // A third route into Writer that the declared join does not mention.
    let mut n = sag_ir::examples::ledger_os_with_review();
    let mut side = n.channels[&"analyst-to-writer".into()].clone();
    side.allow = BTreeSet::from(["propose".to_string()]);
    n.channels.insert("side-door".into(), side);
    let mut s = State::new(n.validate().unwrap());
    let analyst = originate(&mut s);
    let direct = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    let side = send(&mut s, analyst, "side-door", "propose", "Writer");
    assert_eq!(
        s.apply(Event::Join {
            parents: vec![direct, side]
        }),
        Err(Violation::JoinNotDeclared),
        "a join is declared at Writer, but not over the side door"
    );
}

#[test]
fn asking_for_the_whole_carry_set_is_an_expansion_when_the_sender_holds_less() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    // The channel may carry append on any account; this lineage holds two.
    let carry = s
        .netlist()
        .carry(&"analyst-to-writer".into())
        .unwrap()
        .clone();
    assert_eq!(
        s.apply(Event::Continue {
            from: analyst,
            channel: "analyst-to-writer".into(),
            verb: "propose".into(),
            recipient: "Writer".into(),
            bound: Some(carry),
            expiry: None,
        }),
        Err(Violation::Rejected(Reject::Expansion))
    );
}

// ---- the continuation predicate is pure (requirement R8) ----

#[test]
fn accept_depends_only_on_the_netlist_the_predecessor_and_the_candidate() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    let predecessor = s.context(analyst).unwrap().clone();
    let netlist = s.netlist().clone();
    let candidate = Candidate {
        predecessor: analyst,
        channel: "analyst-to-writer".into(),
        verb: "propose".into(),
        recipient: "Writer".into(),
        bound: predecessor
            .bound
            .meet(netlist.carry(&"analyst-to-writer".into()).unwrap()),
        expiry: predecessor.expiry,
    };
    assert_eq!(accept(&netlist, &predecessor, &candidate), Ok(()));

    // Change everything else about the world: the verdict does not move.
    for event in [
        Event::AdvanceTime(10_000),
        Event::Revoke,
        Event::Crash,
        Event::Terminate(analyst),
    ] {
        s.apply(event).unwrap();
        assert_eq!(accept(&netlist, &predecessor, &candidate), Ok(()));
    }
    // The stateful question is separate, and the model asks both.
    assert!(!s.is_valid(analyst));
    assert_eq!(
        s.apply(continue_event(analyst)),
        Err(Violation::InvalidContext)
    );

    let mut wrong = candidate.clone();
    wrong.predecessor = ContextId(77);
    assert_eq!(
        accept(&netlist, &predecessor, &wrong),
        Err(Reject::WrongPredecessor)
    );
}

#[test]
fn step_returns_a_new_state_and_leaves_the_old_one_alone() {
    let s0 = State::new(ledger());
    let s1 = step(
        &s0,
        Event::Originate {
            origin: "operator-request".into(),
            lifetime: 10,
        },
    )
    .unwrap();
    assert_eq!(s0.contexts().len(), 0);
    assert_eq!(s1.contexts().len(), 1);
    assert_eq!(
        step(&s1, Event::Join { parents: vec![] }),
        Err(Violation::JoinTooSmall)
    );
    let _: BTreeSet<ContextId> = s1.contexts().keys().copied().collect();
}
