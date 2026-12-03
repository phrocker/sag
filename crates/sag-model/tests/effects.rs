//! Approvals and the effect lifecycle, one rule at a time.

mod common;

use std::collections::BTreeMap;

use common::*;
use sag_authority::{Action, Authority, GateId, Privilege};
use sag_ir::examples::ledger_os;
use sag_ir::ValidNetlist;
use sag_model::{
    properties, ApprovalId, ApprovalUse, ContextId, EffectId, EffectStatus, Event, LineageId,
    Outcome, State, Violation,
};

fn append(account: &str) -> Action {
    action("Ledger", "append", &[("account", account), ("entry", "e")])
}

/// A state in which `Writer` holds the carried right to append.
fn at_writer() -> (State, ContextId) {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    (s, writer)
}

fn offer(
    s: &mut State,
    context: ContextId,
    a: Action,
    approval: ApprovalId,
) -> Result<(), Violation> {
    s.apply(Event::Reserve {
        context,
        action: a,
        approvals: BTreeMap::from([("CommitGate".into(), approval)]),
    })
}

fn release(effect: EffectId, context: ContextId) -> Event {
    Event::Release { effect, context }
}

fn last(s: &State) -> EffectId {
    s.effects().last().expect("an effect").id
}

fn status(s: &State, e: EffectId) -> EffectStatus {
    s.effect(e).expect("the effect").status
}

fn used(s: &State, a: ApprovalId) -> ApprovalUse {
    s.approvals()[&a].used
}

#[test]
fn the_whole_lifecycle_of_an_approved_append() {
    let (mut s, writer) = at_writer();
    let a = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        60,
    )
    .unwrap();
    assert_eq!(used(&s, a), ApprovalUse::Fresh);

    offer(&mut s, writer, append("acct-7"), a).unwrap();
    let e = last(&s);
    assert_eq!(status(&s, e), EffectStatus::Reserved);
    assert_eq!(used(&s, a), ApprovalUse::Reserved(e));
    assert_eq!(s.effect(e).unwrap().dispatched, None);

    s.apply(Event::Dispatch(e)).unwrap();
    assert_eq!(status(&s, e), EffectStatus::Dispatched);
    assert_eq!(used(&s, a), ApprovalUse::Consumed(e));
    assert!(s.effect(e).unwrap().dispatched.is_some());

    s.apply(Event::Complete {
        effect: e,
        outcome: Outcome::Succeeded,
    })
    .unwrap();
    assert_eq!(status(&s, e), EffectStatus::Succeeded);
    properties::check(&s).unwrap();
}

#[test]
fn an_approval_is_good_for_one_effect() {
    let (mut s, writer) = at_writer();
    let a = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        60,
    )
    .unwrap();
    offer(&mut s, writer, append("acct-7"), a).unwrap();
    assert_eq!(
        offer(&mut s, writer, append("acct-7"), a),
        Err(Violation::ApprovalSpent),
        "held by a reservation"
    );
    let e = last(&s);
    s.apply(Event::Dispatch(e)).unwrap();
    assert_eq!(
        offer(&mut s, writer, append("acct-7"), a),
        Err(Violation::ApprovalSpent),
        "spent on a dispatch"
    );
    for outcome in [Outcome::Refused, Outcome::Succeeded] {
        let mut t = s.clone();
        t.apply(Event::Complete { effect: e, outcome }).unwrap();
        assert_eq!(
            offer(&mut t, writer, append("acct-7"), a),
            Err(Violation::ApprovalSpent),
            "still spent after {outcome:?}"
        );
    }
    assert_eq!(s.effects().len(), 1);
}

#[test]
fn an_approval_is_for_one_action_on_one_request() {
    let (mut s, writer) = at_writer();
    let a = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        60,
    )
    .unwrap();
    assert_eq!(
        offer(&mut s, writer, append("acct-9"), a),
        Err(Violation::ApprovalMismatch),
        "another account"
    );
    let mut other_entry = append("acct-7");
    other_entry.args.insert("entry".into(), "tampered".into());
    assert_eq!(
        offer(&mut s, writer, other_entry, a),
        Err(Violation::ApprovalMismatch),
        "the same account with another entry"
    );

    // A second request reaches Writer with the same right. The approval
    // given for the first request is no use to it.
    let analyst2 = originate(&mut s);
    let writer2 = send(&mut s, analyst2, "analyst-to-writer", "propose", "Writer");
    assert_eq!(
        offer(&mut s, writer2, append("acct-7"), a),
        Err(Violation::ApprovalMismatch),
        "another request"
    );
    assert!(s.effects().is_empty());
    assert_eq!(offer(&mut s, writer, append("acct-7"), a), Ok(()));
}

/// LedgerOS with a second approval gate on append, so that an approval for
/// one gate can be offered at the other.
fn two_approval_gates() -> ValidNetlist {
    let mut n = ledger_os();
    let commit = n.gates[&GateId::from("CommitGate")].clone();
    n.gates.insert("AuditGate".into(), commit);
    let both = || [GateId::from("CommitGate"), GateId::from("AuditGate")];
    let with_both = |authority: &Authority| {
        Authority::from_privileges(authority.privileges().map(|p| {
            if *p.operation() == "append".into() {
                Privilege::new("Ledger", "append", p.constraint().clone(), both()).unwrap()
            } else {
                p.clone()
            }
        }))
        .unwrap()
    };
    for origin in n.origins.values_mut() {
        origin.grant = with_both(&origin.grant);
    }
    for channel in n.channels.values_mut() {
        channel.carry = with_both(&channel.carry);
    }
    for bind in n.binds.values_mut() {
        *bind = with_both(bind);
    }
    n.validate().expect("two approval gates are well-formed")
}

#[test]
fn an_approval_is_for_one_gate_and_each_gate_needs_its_own() {
    let mut s = State::new(two_approval_gates());
    let analyst = originate(&mut s);
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    let a7 = append("acct-7");
    let commit = approve(&mut s, "CommitGate", "Approver", writer, &a7, 60).unwrap();
    let audit = approve(&mut s, "AuditGate", "Approver", writer, &a7, 60).unwrap();
    let ask = |s: &mut State, pairs: &[(&str, ApprovalId)]| {
        s.apply(Event::Reserve {
            context: writer,
            action: a7.clone(),
            approvals: pairs.iter().map(|(g, a)| (GateId::from(*g), *a)).collect(),
        })
    };
    assert_eq!(
        ask(&mut s, &[("CommitGate", commit)]),
        Err(Violation::GateNotSatisfied),
        "one approval does not cover two gates"
    );
    assert_eq!(
        ask(&mut s, &[("CommitGate", commit), ("AuditGate", commit)]),
        Err(Violation::ApprovalMismatch),
        "the same approval offered at both gates"
    );
    assert_eq!(
        ask(&mut s, &[("CommitGate", audit), ("AuditGate", commit)]),
        Err(Violation::ApprovalMismatch),
        "each offered at the other's gate"
    );
    assert!(s.effects().is_empty());
    assert_eq!(
        ask(&mut s, &[("CommitGate", commit), ("AuditGate", audit)]),
        Ok(())
    );
    let e = last(&s);
    s.apply(Event::Dispatch(e)).unwrap();
    assert_eq!(used(&s, commit), ApprovalUse::Consumed(e));
    assert_eq!(used(&s, audit), ApprovalUse::Consumed(e));
    properties::check(&s).unwrap();
}

#[test]
fn each_rule_for_giving_an_approval_refuses_on_its_own() {
    let mut s = State::new(review());
    let analyst = originate(&mut s);
    let root = s.context(analyst).unwrap().root;
    let honest = |gate: &str, approver: &str, lineage: LineageId, lifetime: u64, seen: bool| {
        Event::Approve {
            gate: gate.into(),
            approver: approver.into(),
            lineage,
            action: append("acct-7"),
            lifetime,
            rendered_trusted: seen,
        }
    };
    let cases = [
        (
            honest("NoSuchGate", "Approver", root, 60, true),
            Violation::UnknownGate,
        ),
        (
            honest("ReviewGate", "Approver", root, 60, true),
            Violation::GateTakesNoApproval,
        ),
        (
            honest("CommitGate", "Writer", root, 60, true),
            Violation::NotAnApprover,
        ),
        (
            honest("CommitGate", "Analyst", root, 60, true),
            Violation::NotAnApprover,
        ),
        (
            honest("CommitGate", "Operator", root, 60, true),
            Violation::NotAnApprover,
        ),
        (
            honest("CommitGate", "Approver", root, 60, false),
            Violation::UntrustedRender,
        ),
        (
            honest("CommitGate", "Approver", root, 15 * 60 + 1, true),
            Violation::ApprovalTooLong,
        ),
        (
            honest("CommitGate", "Approver", LineageId(root.0 + 1), 60, true),
            Violation::UnknownLineage,
        ),
    ];
    for (event, why) in cases {
        let before = s.clone();
        assert_eq!(s.apply(event.clone()), Err(why), "{event:?}");
        assert_eq!(s, before);
    }
    s.apply(honest("CommitGate", "Approver", root, 15 * 60, true))
        .expect("the longest lifetime the gate allows");
    s.apply(Event::AdvanceTime(u64::MAX - 10)).unwrap();
    assert_eq!(
        s.apply(honest("CommitGate", "Approver", root, 60, true)),
        Err(Violation::Overflow)
    );
    assert_eq!(s.approvals().len(), 1);
}

#[test]
fn an_approval_expires() {
    let (mut s, writer) = at_writer();
    let a = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        10,
    )
    .unwrap();
    s.apply(Event::AdvanceTime(10)).unwrap();
    let mut on_time = s.clone();
    assert_eq!(
        offer(&mut on_time, writer, append("acct-7"), a),
        Ok(()),
        "usable through its last tick"
    );
    on_time.apply(Event::Dispatch(last(&on_time))).unwrap();
    properties::check(&on_time).unwrap();

    s.apply(Event::AdvanceTime(1)).unwrap();
    assert_eq!(
        offer(&mut s, writer, append("acct-7"), a),
        Err(Violation::ApprovalExpired)
    );
}

#[test]
fn an_approval_that_expires_after_the_reservation_stops_the_dispatch() {
    let (mut s, writer) = at_writer();
    let a = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        10,
    )
    .unwrap();
    offer(&mut s, writer, append("acct-7"), a).unwrap();
    let e = last(&s);
    s.apply(Event::AdvanceTime(11)).unwrap();
    assert_eq!(s.apply(Event::Dispatch(e)), Err(Violation::ApprovalExpired));
    assert_eq!(status(&s, e), EffectStatus::Reserved);
    assert_eq!(used(&s, a), ApprovalUse::Reserved(e));
}

#[test]
fn a_context_that_dies_after_the_reservation_stops_the_dispatch() {
    type Kill = fn(ContextId) -> Event;
    let killers: [(&str, Kill); 3] = [
        ("revocation", |_| Event::Revoke),
        ("expiry", |_| Event::AdvanceTime(101)),
        ("termination", Event::Terminate),
    ];
    for (name, kill) in killers {
        let (mut s, writer) = at_writer();
        let a = approve(
            &mut s,
            "CommitGate",
            "Approver",
            writer,
            &append("acct-7"),
            900,
        )
        .unwrap();
        offer(&mut s, writer, append("acct-7"), a).unwrap();
        let e = last(&s);
        s.apply(kill(writer)).unwrap();
        assert_eq!(
            s.apply(Event::Dispatch(e)),
            Err(Violation::InvalidContext),
            "{name} between reservation and dispatch"
        );
        assert_eq!(status(&s, e), EffectStatus::Reserved, "{name}");
        assert!(s.effect(e).unwrap().dispatched.is_none(), "{name}");
    }
}

#[test]
fn revoking_one_request_stops_it_and_leaves_the_others_running() {
    let mut s = State::new(ledger());
    let analyst1 = originate(&mut s);
    let writer1 = send(&mut s, analyst1, "analyst-to-writer", "propose", "Writer");
    let analyst2 = originate(&mut s);
    let writer2 = send(&mut s, analyst2, "analyst-to-writer", "propose", "Writer");
    let (root1, root2) = (
        s.context(writer1).unwrap().root,
        s.context(writer2).unwrap().root,
    );
    assert_ne!(root1, root2);
    // Request 1 has one append already sent and one reserved.
    let sent = reserve(&mut s, writer1, append("acct-7"), &["CommitGate"]).unwrap();
    s.apply(Event::Dispatch(sent)).unwrap();
    let held = reserve(&mut s, writer1, append("acct-9"), &["CommitGate"]).unwrap();

    assert_eq!(
        s.apply(Event::RevokeLineage(LineageId(2))),
        Err(Violation::UnknownLineage)
    );
    s.apply(Event::RevokeLineage(root1)).unwrap();
    assert_eq!(s.revoked().get(&root1), Some(&1));
    assert!(!s.is_valid(analyst1) && !s.is_valid(writer1));
    assert!(s.is_valid(analyst2) && s.is_valid(writer2));

    assert_eq!(
        s.apply(Event::Dispatch(held)),
        Err(Violation::InvalidContext)
    );
    assert_eq!(
        reserve(&mut s, writer1, append("acct-7"), &["CommitGate"]),
        Err(Violation::InvalidContext)
    );
    assert!(matches!(
        s.apply(Event::Continue {
            from: analyst1,
            channel: "analyst-to-writer".into(),
            verb: "propose".into(),
            recipient: "Writer".into(),
            bound: None,
            expiry: None,
        }),
        Err(Violation::InvalidContext)
    ));
    // What was already sent still completes; it cannot be recalled.
    s.apply(Event::Complete {
        effect: sent,
        outcome: Outcome::Succeeded,
    })
    .unwrap();
    // The other request is untouched, and later dispatches there do not
    // disturb the record of when request 1 was revoked.
    assert_eq!(
        invoke(&mut s, writer2, append("acct-7"), &["CommitGate"]),
        Ok(())
    );
    s.apply(Event::RevokeLineage(root1)).unwrap();
    assert_eq!(
        s.revoked().get(&root1),
        Some(&1),
        "the first revocation stands"
    );
    properties::check(&s).unwrap();
}

#[test]
fn releasing_a_reservation_returns_its_approval() {
    let (mut s, writer) = at_writer();
    let a = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        60,
    )
    .unwrap();
    offer(&mut s, writer, append("acct-7"), a).unwrap();
    let first = last(&s);
    s.apply(release(first, writer)).unwrap();
    assert_eq!(status(&s, first), EffectStatus::Cancelled);
    assert_eq!(used(&s, a), ApprovalUse::Fresh);
    assert_eq!(
        s.apply(Event::Dispatch(first)),
        Err(Violation::WrongEffectState),
        "a cancelled effect is never sent"
    );
    assert_eq!(
        s.apply(release(first, writer)),
        Err(Violation::WrongEffectState)
    );

    offer(&mut s, writer, append("acct-7"), a).unwrap();
    let second = last(&s);
    assert_ne!(first, second);
    s.apply(Event::Dispatch(second)).unwrap();
    assert_eq!(used(&s, a), ApprovalUse::Consumed(second));
    assert_eq!(
        s.apply(release(second, writer)),
        Err(Violation::WrongEffectState),
        "what was sent cannot be taken back"
    );
    assert_eq!(used(&s, a), ApprovalUse::Consumed(second));
    properties::check(&s).unwrap();
}

#[test]
fn each_lifecycle_event_applies_in_one_state_only() {
    let (mut reserved, writer) = at_writer();
    let e = reserve(&mut reserved, writer, append("acct-7"), &["CommitGate"]).unwrap();
    let mut cancelled = reserved.clone();
    cancelled.apply(release(e, writer)).unwrap();
    let mut dispatched = reserved.clone();
    dispatched.apply(Event::Dispatch(e)).unwrap();
    let settle = |outcome| {
        let mut s = dispatched.clone();
        s.apply(Event::Complete { effect: e, outcome }).unwrap();
        s
    };
    let succeeded = settle(Outcome::Succeeded);
    let refused = settle(Outcome::Refused);
    let uncertain = settle(Outcome::Uncertain);
    assert_eq!(status(&succeeded, e), EffectStatus::Succeeded);
    assert_eq!(status(&refused, e), EffectStatus::Refused);
    assert_eq!(status(&uncertain, e), EffectStatus::Uncertain);

    let states = [
        ("reserved", &reserved),
        ("cancelled", &cancelled),
        ("dispatched", &dispatched),
        ("succeeded", &succeeded),
        ("refused", &refused),
        ("uncertain", &uncertain),
    ];
    let complete = Event::Complete {
        effect: e,
        outcome: Outcome::Succeeded,
    };
    let reconcile = Event::Reconcile {
        effect: e,
        outcome: Outcome::Refused,
    };
    let events = [
        ("dispatch", Event::Dispatch(e), "reserved"),
        ("release", release(e, writer), "reserved"),
        ("complete", complete, "dispatched"),
        ("reconcile", reconcile, "uncertain"),
    ];
    for (event_name, event, only_in) in &events {
        for (state_name, state) in &states {
            let mut s = (*state).clone();
            let result = s.apply(event.clone());
            if state_name == only_in {
                assert_eq!(result, Ok(()), "{event_name} in {state_name}");
            } else {
                assert_eq!(
                    result,
                    Err(Violation::WrongEffectState),
                    "{event_name} in {state_name}"
                );
                assert_eq!(&s, *state);
            }
        }
    }
    for event in [
        Event::Dispatch(EffectId(1)),
        release(EffectId(1), writer),
        Event::Dispatch(EffectId(u64::MAX)),
        Event::Complete {
            effect: EffectId(7),
            outcome: Outcome::Refused,
        },
        Event::Reconcile {
            effect: EffectId(7),
            outcome: Outcome::Refused,
        },
    ] {
        assert_eq!(
            reserved.clone().apply(event.clone()),
            Err(Violation::UnknownEffect),
            "{event:?}"
        );
    }
}

#[test]
fn uncertain_is_not_treated_as_did_not_happen() {
    let (mut s, writer) = at_writer();
    let a = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        60,
    )
    .unwrap();
    offer(&mut s, writer, append("acct-7"), a).unwrap();
    let e = last(&s);
    s.apply(Event::Dispatch(e)).unwrap();
    s.apply(Event::Complete {
        effect: e,
        outcome: Outcome::Uncertain,
    })
    .unwrap();
    assert_eq!(used(&s, a), ApprovalUse::Consumed(e));
    assert_eq!(
        offer(&mut s, writer, append("acct-7"), a),
        Err(Violation::ApprovalSpent),
        "retrying an uncertain append needs a new approval"
    );
    assert_eq!(
        s.apply(Event::Reconcile {
            effect: e,
            outcome: Outcome::Uncertain
        }),
        Err(Violation::StillUncertain)
    );
    assert_eq!(status(&s, e), EffectStatus::Uncertain);
    for (outcome, settled) in [
        (Outcome::Succeeded, EffectStatus::Succeeded),
        (Outcome::Refused, EffectStatus::Refused),
    ] {
        let mut t = s.clone();
        t.apply(Event::Reconcile { effect: e, outcome }).unwrap();
        assert_eq!(status(&t, e), settled);
        assert_eq!(used(&t, a), ApprovalUse::Consumed(e));
        assert_eq!(
            t.apply(Event::Reconcile { effect: e, outcome }),
            Err(Violation::WrongEffectState),
            "a settled effect stays settled"
        );
        properties::check(&t).unwrap();
    }
}

#[test]
fn a_crash_makes_what_was_in_flight_uncertain_and_cancels_the_rest() {
    let (mut s, writer) = at_writer();
    let flying = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        60,
    )
    .unwrap();
    let waiting = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-9"),
        60,
    )
    .unwrap();
    offer(&mut s, writer, append("acct-7"), flying).unwrap();
    let sent = last(&s);
    s.apply(Event::Dispatch(sent)).unwrap();
    offer(&mut s, writer, append("acct-9"), waiting).unwrap();
    let held = last(&s);
    let done = reserve(&mut s, writer, append("acct-7"), &["CommitGate"]).unwrap();
    s.apply(Event::Dispatch(done)).unwrap();
    s.apply(Event::Complete {
        effect: done,
        outcome: Outcome::Succeeded,
    })
    .unwrap();

    s.apply(Event::Crash).unwrap();
    assert_eq!(status(&s, sent), EffectStatus::Uncertain);
    assert_eq!(used(&s, flying), ApprovalUse::Consumed(sent));
    assert_eq!(status(&s, held), EffectStatus::Cancelled);
    assert_eq!(used(&s, waiting), ApprovalUse::Fresh);
    assert_eq!(status(&s, done), EffectStatus::Succeeded);
    assert_eq!(
        s.apply(Event::Dispatch(held)),
        Err(Violation::WrongEffectState)
    );
    properties::check(&s).unwrap();
}

#[test]
fn an_approval_is_refused_where_none_is_needed() {
    let mut s = State::new(review());
    let analyst = originate(&mut s);
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    let a = approve(
        &mut s,
        "CommitGate",
        "Approver",
        writer,
        &append("acct-7"),
        60,
    )
    .unwrap();
    let read = action("Ledger", "read", &[("account", "acct-7")]);
    assert_eq!(
        offer(&mut s, analyst, read, a),
        Err(Violation::UnneededApproval),
        "reading takes no gate"
    );
    let reviewer = send(&mut s, analyst, "analyst-to-reviewer", "review", "Reviewer");
    let via_review = send(&mut s, reviewer, "reviewer-to-writer", "propose", "Writer");
    assert_eq!(
        s.apply(Event::Reserve {
            context: via_review,
            action: append("acct-7"),
            approvals: BTreeMap::from([("CommitGate".into(), a), ("ReviewGate".into(), a)]),
        }),
        Err(Violation::UnneededApproval),
        "ReviewGate takes no approval"
    );
    assert_eq!(used(&s, a), ApprovalUse::Fresh);
    assert_eq!(
        s.apply(Event::Reserve {
            context: via_review,
            action: append("acct-7"),
            approvals: BTreeMap::from([("CommitGate".into(), ApprovalId(99))]),
        }),
        Err(Violation::UnknownApproval)
    );
    assert!(s.effects().is_empty());
}

// ---- who may release ----

#[test]
fn only_the_holder_releases_a_live_reservation() {
    let (mut s, writer) = at_writer();
    let analyst = ContextId(0);
    let e = reserve(&mut s, writer, append("acct-7"), &["CommitGate"]).unwrap();
    let narrowed = {
        let bound = s.context(writer).unwrap().bound.clone();
        s.apply(Event::Attenuate {
            context: writer,
            bound,
        })
        .unwrap();
        *s.contexts().keys().next_back().unwrap()
    };
    for other in [analyst, narrowed, ContextId(99)] {
        assert_eq!(
            s.apply(release(e, other)),
            Err(Violation::NotTheHolder),
            "{other:?} did not reserve it"
        );
    }
    assert_eq!(status(&s, e), EffectStatus::Reserved);
    assert_eq!(s.apply(release(e, writer)), Ok(()));
    assert_eq!(status(&s, e), EffectStatus::Cancelled);
}

#[test]
fn anyone_clears_up_a_reservation_whose_holder_is_gone() {
    type Kill = fn(ContextId) -> Event;
    let killers: [(&str, Kill); 3] = [
        ("termination", Event::Terminate),
        ("revocation", |_| Event::RevokeLineage(LineageId(0))),
        ("expiry", |_| Event::AdvanceTime(101)),
    ];
    for (name, kill) in killers {
        let (mut s, writer) = at_writer();
        let a = approve(
            &mut s,
            "CommitGate",
            "Approver",
            writer,
            &append("acct-7"),
            900,
        )
        .unwrap();
        offer(&mut s, writer, append("acct-7"), a).unwrap();
        let e = last(&s);
        s.apply(kill(writer)).unwrap();
        assert_eq!(s.apply(release(e, ContextId(99))), Ok(()), "{name}");
        assert_eq!(status(&s, e), EffectStatus::Cancelled, "{name}");
        assert_eq!(used(&s, a), ApprovalUse::Fresh, "{name}");
        properties::check(&s).unwrap();
    }
}

// ---- termination ----

#[test]
fn ending_a_context_ends_everything_derived_from_it() {
    let mut s = State::new(review());
    let analyst = originate(&mut s);
    let direct = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    let reviewer = send(&mut s, analyst, "analyst-to-reviewer", "review", "Reviewer");
    let reviewed = send(&mut s, reviewer, "reviewer-to-writer", "propose", "Writer");
    s.apply(Event::Join {
        parents: vec![direct, reviewed],
    })
    .unwrap();
    let joined = *s.contexts().keys().next_back().unwrap();
    let held = reserve(&mut s, joined, append("acct-7"), &["CommitGate"]).unwrap();
    let other = originate(&mut s);

    // Ending the reviewer's context ends what it sent on and what was
    // joined from that. The direct branch and the other request live on.
    s.apply(Event::Terminate(reviewer)).unwrap();
    for (id, alive) in [
        (analyst, true),
        (direct, true),
        (other, true),
        (reviewer, false),
        (reviewed, false),
        (joined, false),
    ] {
        assert_eq!(s.is_valid(id), alive, "{id:?}");
    }
    assert_eq!(
        s.apply(Event::Dispatch(held)),
        Err(Violation::InvalidContext)
    );
    assert_eq!(
        invoke(&mut s, direct, append("acct-7"), &["CommitGate"]),
        Ok(())
    );

    // Ending the root context ends the whole request.
    s.apply(Event::Terminate(analyst)).unwrap();
    assert!(!s.is_valid(direct));
    assert!(s.is_valid(other));
    assert_eq!(
        reserve(&mut s, direct, append("acct-7"), &["CommitGate"]),
        Err(Violation::InvalidContext)
    );
    // A second termination does not move the first one's mark.
    let mark = s.terminated()[&reviewer];
    s.apply(Event::Terminate(reviewer)).unwrap();
    assert_eq!(s.terminated()[&reviewer], mark);
    properties::check(&s).unwrap();
}

// ---- integrity ----

const UNTRUSTED: usize = 0;
const REVIEWED: usize = 1;
const TOP: usize = 2;

fn level(s: &State, context: ContextId) -> usize {
    s.integrity_of(s.context(context).unwrap())
}

fn read(s: &mut State, context: ContextId) {
    invoke(
        s,
        context,
        action("Ledger", "read", &[("account", "acct-7")]),
        &[],
    )
    .unwrap();
}

#[test]
fn a_domain_falls_to_the_level_of_what_it_reads_when_it_is_sent() {
    let mut s = State::new(review());
    let analyst = originate(&mut s);
    assert_eq!(level(&s, analyst), TOP, "nothing has been read yet");
    let e = reserve(
        &mut s,
        analyst,
        action("Model", "complete", &[("prompt", "p")]),
        &[],
    )
    .unwrap();
    assert_eq!(level(&s, analyst), TOP, "a reservation reads nothing");
    s.apply(Event::Dispatch(e)).unwrap();
    assert_eq!(
        level(&s, analyst),
        UNTRUSTED,
        "the model's output is untrusted"
    );
    // An append yields nothing and lowers nothing.
    let mut t = State::new(ledger());
    let a = originate(&mut t);
    let w = send(&mut t, a, "analyst-to-writer", "propose", "Writer");
    invoke(&mut t, w, append("acct-7"), &["CommitGate"]).unwrap();
    assert_eq!(level(&t, w), TOP);
    properties::check(&s).unwrap();
    properties::check(&t).unwrap();
}

#[test]
fn a_message_is_as_trusted_as_its_sender_when_it_was_sent() {
    let mut s = State::new(review());
    let analyst = originate(&mut s);
    let early = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(level(&s, early), TOP);
    read(&mut s, analyst);
    assert_eq!(level(&s, analyst), UNTRUSTED);
    assert_eq!(
        level(&s, early),
        TOP,
        "what was sent before the read carried nothing from it"
    );
    // A narrowed context is the same domain: it has read what the domain
    // has read.
    let bound = s.context(analyst).unwrap().bound.clone();
    s.apply(Event::Attenuate {
        context: analyst,
        bound,
    })
    .unwrap();
    let narrowed = *s.contexts().keys().next_back().unwrap();
    assert_eq!(level(&s, narrowed), UNTRUSTED);
    // Sent after the read, the message lowers the writer, including the
    // context that arrived earlier: it is one domain.
    let late = send(&mut s, narrowed, "analyst-to-writer", "propose", "Writer");
    assert_eq!(level(&s, late), UNTRUSTED);
    assert_eq!(level(&s, early), UNTRUSTED);
    // Another request is another domain.
    let analyst2 = originate(&mut s);
    assert_eq!(level(&s, analyst2), TOP);
    properties::check(&s).unwrap();
}

/// A request on which Analyst has read the ledger, sent on through
/// Reviewer only.
fn reviewed_after_a_read() -> (State, ContextId, ContextId) {
    let mut s = State::new(review());
    let analyst = originate(&mut s);
    read(&mut s, analyst);
    let reviewer = send(&mut s, analyst, "analyst-to-reviewer", "review", "Reviewer");
    assert_eq!(level(&s, reviewer), UNTRUSTED);
    let writer = send(&mut s, reviewer, "reviewer-to-writer", "propose", "Writer");
    (s, analyst, writer)
}

#[test]
fn review_is_the_only_way_up_and_only_as_far_as_the_channel_vouches() {
    let (mut s, _, writer) = reviewed_after_a_read();
    assert_eq!(level(&s, writer), REVIEWED, "the reviewer vouches for it");
    assert_eq!(
        invoke(&mut s, writer, append("acct-7"), &[]),
        Err(Violation::GateNotSatisfied),
        "review does not stand in for the approval"
    );
    assert_eq!(
        invoke(&mut s, writer, append("acct-7"), &["CommitGate"]),
        Ok(())
    );
    properties::check(&s).unwrap();
}

#[test]
fn an_untrusted_message_stops_the_reviewed_route_and_review_does_not_lift_it() {
    // The direct, unreviewed message arrives first.
    let mut s = State::new(review());
    let analyst = originate(&mut s);
    read(&mut s, analyst);
    let direct = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(level(&s, direct), UNTRUSTED);
    let reviewer = send(&mut s, analyst, "analyst-to-reviewer", "review", "Reviewer");
    let reviewed = send(&mut s, reviewer, "reviewer-to-writer", "propose", "Writer");
    assert_eq!(
        level(&s, reviewed),
        UNTRUSTED,
        "the writer has already taken in the unreviewed message"
    );
    // The reservation itself is refused: nothing is recorded and no
    // approval is taken hold of.
    let effects_before = s.effects().len();
    assert_eq!(
        reserve(&mut s, reviewed, append("acct-7"), &["CommitGate"]),
        Err(Violation::GateNotSatisfied)
    );
    assert_eq!(s.effects().len(), effects_before);
    assert!(s.approvals().values().all(|a| a.used == ApprovalUse::Fresh));
    assert_eq!(
        invoke(&mut s, reviewed, append("acct-7"), &["CommitGate"]),
        Err(Violation::GateNotSatisfied),
        "ReviewGate demands a level this writer no longer has"
    );
    s.apply(Event::Join {
        parents: vec![direct, reviewed],
    })
    .unwrap();
    let joined = *s.contexts().keys().next_back().unwrap();
    assert_eq!(
        invoke(&mut s, joined, append("acct-7"), &["CommitGate"]),
        Err(Violation::GateNotSatisfied)
    );
    // The direct route never needed ReviewGate and still works.
    assert_eq!(
        invoke(&mut s, direct, append("acct-7"), &["CommitGate"]),
        Ok(())
    );
    assert!(s
        .effects()
        .iter()
        .all(|e| e.dispatched.is_none() || !e.gates.contains(&"ReviewGate".into())));
    properties::check(&s).unwrap();
}

#[test]
fn an_untrusted_message_that_arrives_after_the_reservation_stops_the_dispatch() {
    let (mut s, analyst, writer) = reviewed_after_a_read();
    let e = reserve(&mut s, writer, append("acct-7"), &["CommitGate"]).unwrap();
    send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(level(&s, writer), UNTRUSTED);
    assert_eq!(
        s.apply(Event::Dispatch(e)),
        Err(Violation::GateNotSatisfied),
        "the integrity condition is checked again when the effect is sent"
    );
    assert_eq!(status(&s, e), EffectStatus::Reserved);
    properties::check(&s).unwrap();
}

#[test]
fn what_a_long_lived_principal_reads_sticks_across_requests() {
    let mut n = sag_ir::examples::ledger_os_with_review();
    n.principals.get_mut(&"Writer".into()).unwrap().instance = sag_ir::Instance::LongLived;
    let mut s = State::new(n.validate().expect("a long-lived writer is well-formed"));
    // Request 1 reaches the writer unreviewed, after a read.
    let analyst1 = originate(&mut s);
    read(&mut s, analyst1);
    let writer1 = send(&mut s, analyst1, "analyst-to-writer", "propose", "Writer");
    assert_eq!(level(&s, writer1), UNTRUSTED);
    // Request 2 reads nothing and goes through review. The writer is the
    // same instance and is still at the level request 1 left it.
    let analyst2 = originate(&mut s);
    let reviewer2 = send(
        &mut s,
        analyst2,
        "analyst-to-reviewer",
        "review",
        "Reviewer",
    );
    assert_eq!(
        level(&s, reviewer2),
        TOP,
        "the reviewer is fresh per request"
    );
    let writer2 = send(&mut s, reviewer2, "reviewer-to-writer", "propose", "Writer");
    assert_eq!(level(&s, writer2), UNTRUSTED);
    assert_eq!(
        invoke(&mut s, writer2, append("acct-7"), &["CommitGate"]),
        Err(Violation::GateNotSatisfied)
    );
    assert_eq!(s.integrity().len(), 4, "one writer domain, not two");
    properties::check(&s).unwrap();
}
