//! The reference monitor, end to end: signed evidence in, effects out.

mod support;

use std::collections::BTreeMap;

use sag_authority::Authority;
use sag_ir::examples::{ledger_os, ledger_os_with_mail, ledger_os_with_review};
use sag_ir::Digest;
use sag_model::artifact::{Evidence, Refusal, Step};
use sag_model::{ApprovalId, EffectStatus, Outcome, Violation};
use sag_runtime::{Refused, Request, ACT_DOMAIN};
use support::*;

// ---- the story ----

#[test]
fn the_whole_story_from_signed_evidence_to_an_effect() {
    let n = ledger_os().validate().unwrap();
    let (mut m, _e, analyst, writer) = at_writer(&n);
    let mut ledger = Recorder::new();

    // The analyst reads.
    let r = ask(&m, analyst, read(), &[], 1, "Analyst");
    assert_eq!(m.act(&r, &mut ledger), Ok(Outcome::Succeeded));
    // The writer cannot append without an approval.
    let r = ask(&m, writer, append("acct-7"), &[], 1, "Writer");
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::GateNotSatisfied))
    );
    // The approver approves this append on this request.
    let a = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &analyst,
        &append("acct-7"),
        60,
        1,
        "Approver",
    )
    .unwrap();
    let r = ask(
        &m,
        writer,
        append("acct-7"),
        &[("CommitGate", a)],
        2,
        "Writer",
    );
    assert_eq!(m.act(&r, &mut ledger), Ok(Outcome::Succeeded));
    assert_eq!(ledger.performed, vec![read(), append("acct-7")]);
    // The approval is spent.
    let r = ask(
        &m,
        writer,
        append("acct-7"),
        &[("CommitGate", a)],
        3,
        "Writer",
    );
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::ApprovalSpent))
    );
    assert_eq!(ledger.performed.len(), 2);
    sound(&m, &ledger);
    // A refused request leaves no reservation behind.
    assert!(m
        .state()
        .effects()
        .iter()
        .all(|e| e.status != EffectStatus::Reserved));
}

// ---- who may act ----

#[test]
fn holding_the_evidence_for_a_context_is_not_being_its_principal() {
    let n = ledger_os().validate().unwrap();
    let (mut m, _e, analyst, writer) = at_writer(&n);
    let mut ledger = Recorder::new();
    let a = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &analyst,
        &append("acct-7"),
        60,
        1,
        "Approver",
    )
    .unwrap();
    // The analyst signed the step that made the writer's context, and so
    // holds its evidence. It asks to append in that context. So does the
    // operator, and so does the approver.
    for impostor in ["Analyst", "Operator", "Approver", "Nobody"] {
        let r = ask(
            &m,
            writer,
            append("acct-7"),
            &[("CommitGate", a)],
            1,
            impostor,
        );
        assert_eq!(
            m.act(&r, &mut ledger),
            Err(Refused::NotTheActor),
            "{impostor}"
        );
    }
    // A request with the signature of the right principal over something
    // else: another action, another context, other approvals.
    let good = ask(
        &m,
        writer,
        append("acct-7"),
        &[("CommitGate", a)],
        1,
        "Writer",
    );
    let bent = [
        Request {
            action: append("acct-9"),
            ..good.clone()
        },
        Request {
            context: analyst,
            ..good.clone()
        },
        Request {
            approvals: BTreeMap::new(),
            ..good.clone()
        },
        Request {
            nonce: 2,
            ..good.clone()
        },
    ];
    for r in bent {
        assert_eq!(m.act(&r, &mut ledger), Err(Refused::NotTheActor));
    }
    assert!(ledger.performed.is_empty());
    assert!(m.state().effects().is_empty());
    assert_eq!(m.act(&good, &mut ledger), Ok(Outcome::Succeeded));
    sound(&m, &ledger);
}

#[test]
fn a_request_to_act_counts_once() {
    let n = ledger_os().validate().unwrap();
    let (mut m, _e, analyst, _writer) = at_writer(&n);
    let mut ledger = Recorder::new();
    let r = ask(&m, analyst, read(), &[], 1, "Analyst");
    assert_eq!(m.act(&r, &mut ledger), Ok(Outcome::Succeeded));
    assert_eq!(m.act(&r, &mut ledger), Err(Refused::Replayed));
    assert_eq!(m.reserve(&r), Err(Refused::Replayed));
    // Asking again is a new request with a new number.
    let again = ask(&m, analyst, read(), &[], 2, "Analyst");
    assert_eq!(m.act(&again, &mut ledger), Ok(Outcome::Succeeded));
    assert_eq!(ledger.performed.len(), 2);
    // A request the model refused was not used up: nothing was recorded
    // against it, and it is still refused for the same reason.
    let bad = ask(&m, analyst, append("acct-7"), &[], 3, "Analyst");
    for _ in 0..2 {
        assert_eq!(
            m.act(&bad, &mut ledger),
            Err(Refused::Model(Violation::NotAdmissible))
        );
    }
    // The statement starts with its own domain.
    assert!(r.statement(&m.system()).starts_with(ACT_DOMAIN));
    assert_eq!(ACT_DOMAIN, b"SAG-ACT\0");
    sound(&m, &ledger);
}

// ---- evidence ----

#[test]
fn nothing_is_admitted_without_evidence_that_verifies() {
    let n = ledger_os().validate().unwrap();
    let mut m = monitor(&n);
    let mut ledger = Recorder::new();
    let system = n.digest();

    // A request the operator never signed.
    let mut e = Evidence::new();
    let forged = sealed(
        &system,
        Step::Originate {
            origin: "operator-request".into(),
            nonce: 1,
        },
        "Analyst",
        grant(&n),
        100,
        "Analyst",
    );
    let forged = file(&mut e, &system, forged);
    assert_eq!(
        m.admit(&e, &forged),
        Err(Refused::Evidence(Refusal::BadSignature(forged)))
    );
    // A context nobody presented evidence for.
    let r = ask(&m, forged, read(), &[], 1, "Analyst");
    assert_eq!(m.act(&r, &mut ledger), Err(Refused::NotAdmitted(forged)));

    // A genuine request, and a continuation that carries more than the
    // channel allows.
    let analyst = origin(&n, &mut e, 1, 100);
    let step = Step::Continue {
        parent: analyst,
        channel: "analyst-to-writer".into(),
        verb: "propose".into(),
    };
    let greedy = sealed(&system, step, "Writer", grant(&n), 100, "Analyst");
    let greedy = file(&mut e, &system, greedy);
    assert_eq!(
        m.admit(&e, &greedy),
        Err(Refused::Evidence(Refusal::Expansion))
    );
    assert!(
        m.state().contexts().is_empty(),
        "nothing was admitted on the way"
    );
    assert!(m.context(&analyst).is_none());

    // The genuine request is admitted, once: presenting it again changes
    // nothing.
    m.admit(&e, &analyst).unwrap();
    m.admit(&e, &analyst).unwrap();
    assert_eq!(m.state().contexts().len(), 1);
    assert_eq!(
        m.state().request_named(&analyst),
        Some(sag_model::LineageId(0))
    );
    assert!(ledger.performed.is_empty());
    sound(&m, &ledger);
}

#[test]
fn a_request_for_less_than_the_grant_is_admitted_at_what_it_asked_for() {
    let n = ledger_os().validate().unwrap();
    let system = n.digest();
    let mut e = Evidence::new();
    let only_read = Authority::from_privileges(
        grant(&n)
            .privileges()
            .filter(|p| *p.operation() == "read".into())
            .cloned(),
    )
    .unwrap();
    let step = Step::Originate {
        origin: "operator-request".into(),
        nonce: 9,
    };
    let a = sealed(&system, step, "Analyst", only_read.clone(), 100, "Operator");
    let analyst = file(&mut e, &system, a);
    let mut m = monitor(&n);
    m.admit(&e, &analyst).unwrap();
    let c = m.context(&analyst).unwrap();
    assert_eq!(m.state().context(c).unwrap().bound, only_read);
    assert_eq!(
        m.state().contexts().len(),
        1,
        "no wider context exists beside it"
    );
    let mut ledger = Recorder::new();
    let model = action("Model", "complete", &[("prompt", "p")]);
    let r = ask(&m, analyst, model, &[], 1, "Analyst");
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::NotAdmissible)),
        "the operator did not ask for the model"
    );
    let r = ask(&m, analyst, read(), &[], 2, "Analyst");
    assert_eq!(m.act(&r, &mut ledger), Ok(Outcome::Succeeded));
    sound(&m, &ledger);
}

// ---- what only the monitor knows ----

#[test]
fn a_revoked_request_is_dead_however_good_its_evidence() {
    let n = ledger_os().validate().unwrap();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1, 100);
    let other = origin(&n, &mut e, 2, 100);
    let writer = sent(
        &n,
        &mut e,
        analyst,
        "Analyst",
        &grant(&n),
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let mut m = monitor(&n);
    m.admit(&e, &analyst).unwrap();
    m.admit(&e, &other).unwrap();
    assert_eq!(
        m.revoke(&Digest([7; 32])),
        Err(Refused::UnknownRequest(Digest([7; 32])))
    );
    m.revoke(&analyst).unwrap();

    let mut ledger = Recorder::new();
    // Its evidence still verifies, and the step to the writer is refused
    // all the same.
    assert_eq!(
        m.admit(&e, &writer),
        Err(Refused::Model(Violation::InvalidContext))
    );
    let r = ask(&m, analyst, read(), &[], 1, "Analyst");
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::InvalidContext))
    );
    // The other request goes on.
    let r = ask(&m, other, read(), &[], 1, "Analyst");
    assert_eq!(m.act(&r, &mut ledger), Ok(Outcome::Succeeded));
    // Revoking everything stops that too.
    m.revoke_all().unwrap();
    let r = ask(&m, other, read(), &[], 2, "Analyst");
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::InvalidContext))
    );
    assert_eq!(ledger.performed.len(), 1);
    sound(&m, &ledger);
}

#[test]
fn ending_a_context_ends_what_was_sent_on_from_it() {
    let n = ledger_os().validate().unwrap();
    let (mut m, _e, analyst, writer) = at_writer(&n);
    let mut ledger = Recorder::new();
    assert_eq!(
        m.terminate(&Digest([7; 32])),
        Err(Refused::NotAdmitted(Digest([7; 32])))
    );
    m.terminate(&analyst).unwrap();
    let a = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &analyst,
        &append("acct-7"),
        60,
        1,
        "Approver",
    )
    .unwrap();
    let r = ask(
        &m,
        writer,
        append("acct-7"),
        &[("CommitGate", a)],
        1,
        "Writer",
    );
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::InvalidContext))
    );
    assert!(ledger.performed.is_empty());
    sound(&m, &ledger);
}

#[test]
fn the_clock_only_goes_forward_and_expiry_is_enforced_against_it() {
    let n = ledger_os().validate().unwrap();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1, 100);
    let late = origin(&n, &mut e, 2, 40);
    let mut m = monitor(&n);
    let mut ledger = Recorder::new();
    m.advance_to(30).unwrap();
    assert_eq!(m.advance_to(29), Err(Refused::ClockWentBack));
    m.admit(&e, &analyst).unwrap();
    m.advance_to(41).unwrap();
    // Evidence that has expired by the monitor's clock is not admitted.
    assert_eq!(m.admit(&e, &late), Err(Refused::Evidence(Refusal::Expired)));
    // Admitted at 30 with expiry 100: usable at 100, not at 101.
    m.advance_to(100).unwrap();
    let r = ask(&m, analyst, read(), &[], 1, "Analyst");
    assert_eq!(m.act(&r, &mut ledger), Ok(Outcome::Succeeded));
    m.advance_to(101).unwrap();
    let r = ask(&m, analyst, read(), &[], 2, "Analyst");
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::InvalidContext))
    );
    sound(&m, &ledger);
}

#[test]
fn after_a_restart_every_request_is_dead_and_stays_dead() {
    let n = ledger_os().validate().unwrap();
    let (mut m, e, analyst, writer) = at_writer(&n);
    let mut ledger = Recorder::new();
    let a = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &analyst,
        &append("acct-7"),
        60,
        1,
        "Approver",
    )
    .unwrap();
    let held = m
        .reserve(&ask(
            &m,
            writer,
            append("acct-7"),
            &[("CommitGate", a)],
            1,
            "Writer",
        ))
        .unwrap();
    m.restart().unwrap();
    assert_eq!(
        m.state().effect(held).unwrap().status,
        EffectStatus::Cancelled
    );
    assert_eq!(
        m.dispatch(held, &mut ledger),
        Err(Refused::Model(Violation::WrongEffectState))
    );
    let r = ask(&m, analyst, read(), &[], 5, "Analyst");
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::InvalidContext))
    );
    // Presenting the same evidence again does not bring the request back:
    // what is admitted stays admitted, and stays invalid.
    m.admit(&e, &writer).unwrap();
    let r = ask(
        &m,
        writer,
        append("acct-7"),
        &[("CommitGate", a)],
        6,
        "Writer",
    );
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::InvalidContext))
    );
    // A request the monitor had not seen before the restart is new.
    let mut e2 = Evidence::new();
    let fresh = origin(&n, &mut e2, 2, 100);
    m.admit(&e2, &fresh).unwrap();
    let r = ask(&m, fresh, read(), &[], 1, "Analyst");
    assert_eq!(m.act(&r, &mut ledger), Ok(Outcome::Succeeded));
    assert_eq!(ledger.performed, vec![read()]);
    sound(&m, &ledger);
}

#[test]
fn an_uncertain_effect_keeps_its_approval_until_someone_finds_out() {
    let n = ledger_os().validate().unwrap();
    let (mut m, _e, analyst, writer) = at_writer(&n);
    let mut ledger = Recorder::new();
    ledger.answer = Outcome::Uncertain;
    let a = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &analyst,
        &append("acct-7"),
        60,
        1,
        "Approver",
    )
    .unwrap();
    let r = ask(
        &m,
        writer,
        append("acct-7"),
        &[("CommitGate", a)],
        1,
        "Writer",
    );
    assert_eq!(m.act(&r, &mut ledger), Ok(Outcome::Uncertain));
    let effect = m.state().effects().last().unwrap().id;
    // The writer tries again with the same approval. The append may have
    // happened; it is not done twice on one approval.
    let r = ask(
        &m,
        writer,
        append("acct-7"),
        &[("CommitGate", a)],
        2,
        "Writer",
    );
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::ApprovalSpent))
    );
    assert_eq!(
        m.reconcile(effect, Outcome::Uncertain),
        Err(Refused::Model(Violation::StillUncertain))
    );
    m.reconcile(effect, Outcome::Refused).unwrap();
    assert_eq!(
        m.state().effect(effect).unwrap().status,
        EffectStatus::Refused
    );
    // Even knowing it did not happen, doing it takes a new approval.
    let r = ask(
        &m,
        writer,
        append("acct-7"),
        &[("CommitGate", a)],
        3,
        "Writer",
    );
    assert_eq!(
        m.act(&r, &mut ledger),
        Err(Refused::Model(Violation::ApprovalSpent))
    );
    assert_eq!(ledger.performed.len(), 1);
    sound(&m, &ledger);
}

#[test]
fn a_reservation_can_be_held_released_and_dispatched_later() {
    let n = ledger_os().validate().unwrap();
    let (mut m, _e, analyst, writer) = at_writer(&n);
    let mut ledger = Recorder::new();
    let a = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &analyst,
        &append("acct-7"),
        60,
        1,
        "Approver",
    )
    .unwrap();
    let first = m
        .reserve(&ask(
            &m,
            writer,
            append("acct-7"),
            &[("CommitGate", a)],
            1,
            "Writer",
        ))
        .unwrap();
    assert!(ledger.performed.is_empty(), "a reservation sends nothing");
    m.release(first).unwrap();
    assert_eq!(
        m.release(first),
        Err(Refused::Model(Violation::WrongEffectState))
    );
    let second = m
        .reserve(&ask(
            &m,
            writer,
            append("acct-7"),
            &[("CommitGate", a)],
            2,
            "Writer",
        ))
        .unwrap();
    assert_eq!(m.dispatch(second, &mut ledger), Ok(Outcome::Succeeded));
    assert_eq!(
        m.dispatch(second, &mut ledger),
        Err(Refused::Model(Violation::WrongEffectState)),
        "an effect is sent once"
    );
    assert_eq!(ledger.performed, vec![append("acct-7")]);
    sound(&m, &ledger);
}

#[test]
fn approvals_are_for_named_requests_the_monitor_has_admitted() {
    let n = ledger_os().validate().unwrap();
    let (mut m, _e, analyst, _writer) = at_writer(&n);
    let unknown = Digest([5; 32]);
    assert_eq!(
        approve(
            &mut m,
            "CommitGate",
            "Approver",
            &unknown,
            &append("acct-7"),
            60,
            1,
            "Approver"
        ),
        Err(Refused::UnknownRequest(unknown))
    );
    assert_eq!(
        approve(
            &mut m,
            "CommitGate",
            "Approver",
            &analyst,
            &append("acct-7"),
            60,
            1,
            "Writer"
        ),
        Err(Refused::Model(Violation::BadSignature))
    );
    assert_eq!(
        approve(
            &mut m,
            "CommitGate",
            "Writer",
            &analyst,
            &append("acct-7"),
            60,
            1,
            "Writer"
        ),
        Err(Refused::Model(Violation::NotAnApprover))
    );
    let a = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &analyst,
        &append("acct-7"),
        60,
        1,
        "Approver",
    );
    assert_eq!(a, Ok(ApprovalId(0)));
    assert_eq!(
        approve(
            &mut m,
            "CommitGate",
            "Approver",
            &analyst,
            &append("acct-7"),
            60,
            1,
            "Approver"
        ),
        Err(Refused::Model(Violation::ApprovalReplayed))
    );
}

#[test]
fn integrity_and_releases_are_enforced_as_evidence_is_admitted() {
    // Review: the analyst reads, then sends the writer an unreviewed
    // proposal. The reviewed route no longer passes ReviewGate.
    let n = ledger_os_with_review().validate().unwrap();
    let g = grant(&n);
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1, 100);
    let mut m = monitor(&n);
    let mut ledger = Recorder::new();
    m.admit(&e, &analyst).unwrap();
    let r = ask(&m, analyst, read(), &[], 1, "Analyst");
    m.act(&r, &mut ledger).unwrap();
    let reviewer = sent(
        &n,
        &mut e,
        analyst,
        "Analyst",
        &g,
        "analyst-to-reviewer",
        "review",
        "Reviewer",
    );
    let held = e[&reviewer].bound.clone();
    let reviewed = sent(
        &n,
        &mut e,
        reviewer,
        "Reviewer",
        &held,
        "reviewer-to-writer",
        "propose",
        "Writer",
    );
    m.admit(&e, &reviewed).unwrap();
    let a = approve(
        &mut m,
        "CommitGate",
        "Approver",
        &analyst,
        &append("acct-7"),
        60,
        1,
        "Approver",
    )
    .unwrap();
    let held_effect = m
        .reserve(&ask(
            &m,
            reviewed,
            append("acct-7"),
            &[("CommitGate", a)],
            1,
            "Writer",
        ))
        .unwrap();
    let direct = sent(
        &n,
        &mut e,
        analyst,
        "Analyst",
        &g,
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    m.admit(&e, &direct).unwrap();
    assert_eq!(
        m.dispatch(held_effect, &mut ledger),
        Err(Refused::Model(Violation::GateNotSatisfied)),
        "the writer has now taken in something unreviewed"
    );
    assert_eq!(ledger.performed, vec![read()]);
    sound(&m, &ledger);

    // Mail: after a read, each message to the notifier is a release, and
    // the fourth is refused when its evidence is presented.
    let n = ledger_os_with_mail().validate().unwrap();
    let g = grant(&n);
    let system = n.digest();
    let mut e = Evidence::new();
    let analyst = origin(&n, &mut e, 1, 100);
    let mut m = monitor(&n);
    let mut ledger = Recorder::new();
    m.admit(&e, &analyst).unwrap();
    let r = ask(&m, analyst, read(), &[], 1, "Analyst");
    m.act(&r, &mut ledger).unwrap();
    let mut results = Vec::new();
    for expiry in [99, 98, 97, 96] {
        // A different expiry each time, so each is a different message.
        let step = Step::Continue {
            parent: analyst,
            channel: "analyst-to-notifier".into(),
            verb: "notify".into(),
        };
        let bound = g.meet(n.carry(&"analyst-to-notifier".into()).unwrap());
        let a = sealed(&system, step, "Notifier", bound, expiry, "Analyst");
        let id = file(&mut e, &system, a);
        results.push(m.admit(&e, &id));
    }
    assert_eq!(
        results,
        vec![
            Ok(()),
            Ok(()),
            Ok(()),
            Err(Refused::Model(Violation::FlowNotAllowed))
        ]
    );
    sound(&m, &ledger);
}
