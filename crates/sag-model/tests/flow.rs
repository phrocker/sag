//! Confidentiality and budgets, one rule at a time.

mod common;

use std::collections::BTreeMap;

use common::*;
use sag_authority::Action;
use sag_ir::examples::ledger_os_with_mail;
use sag_ir::{Channel, DeclassifierKind, Instance};
use sag_model::{properties, ContextId, EffectStatus, Event, LineageId, Outcome, State, Violation};

const PUBLIC: usize = 0;
const LEDGER: usize = 2;

fn level(s: &State, context: ContextId) -> usize {
    s.confidentiality_of(s.context(context).unwrap())
}

fn read() -> Action {
    action("Ledger", "read", &[("account", "acct-7")])
}

fn send_mail() -> Action {
    band(5)
}

fn report() -> Action {
    action("Mail", "report", &[("to", "ops"), ("body", "everything")])
}

fn notify(s: &mut State, from: ContextId) -> Result<ContextId, Violation> {
    s.apply(Event::Continue {
        from,
        channel: "analyst-to-notifier".into(),
        verb: "notify".into(),
        recipient: "Notifier".into(),
        bound: None,
        expiry: None,
    })?;
    Ok(*s.contexts().keys().next_back().unwrap())
}

fn spent(s: &State, declassifier: &str, lineage: u64) -> u32 {
    s.spent()
        .get(&(declassifier.into(), LineageId(lineage)))
        .copied()
        .unwrap_or(0)
}

/// A request on which Analyst has read the ledger.
fn after_a_read() -> (State, ContextId) {
    let mut s = state(mail());
    let analyst = originate(&mut s);
    invoke(&mut s, analyst, read(), &[]).unwrap();
    (s, analyst)
}

#[test]
fn a_domain_rises_to_the_level_of_what_it_reads_when_it_is_sent() {
    let mut s = state(mail());
    let analyst = originate(&mut s);
    assert_eq!(level(&s, analyst), PUBLIC, "nothing has been read yet");
    let e = reserve(&mut s, analyst, read(), &[]).unwrap();
    assert_eq!(level(&s, analyst), PUBLIC, "a reservation reads nothing");
    s.apply(Event::Dispatch(e)).unwrap();
    assert_eq!(level(&s, analyst), LEDGER);
    // It never falls: an operation that yields nothing changes nothing,
    // and reading again is allowed, because a ledger query accepts ledger
    // data.
    invoke(
        &mut s,
        analyst,
        action("Model", "complete", &[("prompt", "p")]),
        &[],
    )
    .unwrap();
    invoke(&mut s, analyst, read(), &[]).unwrap();
    assert_eq!(level(&s, analyst), LEDGER);
    properties::check(&s).unwrap();
}

#[test]
fn a_message_carries_its_senders_level_when_it_was_sent() {
    let mut s = state(mail());
    let analyst = originate(&mut s);
    let early = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(level(&s, early), PUBLIC);
    invoke(&mut s, analyst, read(), &[]).unwrap();
    assert_eq!(level(&s, early), PUBLIC, "sent before the read");
    let late = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(level(&s, late), LEDGER);
    assert_eq!(level(&s, early), LEDGER, "the writer is one domain");
    assert!(s.context(late).unwrap().released.is_none());
    assert!(s.spent().is_empty(), "the channel accepts ledger data");
    let other = originate(&mut s);
    assert_eq!(
        level(&s, other),
        PUBLIC,
        "another request is another domain"
    );
    properties::check(&s).unwrap();
}

#[test]
fn nothing_is_a_release_until_something_has_been_read() {
    let mut s = state(mail());
    let analyst = originate(&mut s);
    for _ in 0..5 {
        invoke(&mut s, analyst, send_mail(), &[]).unwrap();
        invoke(&mut s, analyst, report(), &[]).unwrap();
        notify(&mut s, analyst).unwrap();
    }
    assert!(s.spent().is_empty());
    assert!(s.effects().iter().all(|e| e.released.is_none()));
    assert!(
        s.effects().iter().all(|e| e.gates.is_empty()),
        "with nothing to release, the report needs no approval"
    );
    properties::check(&s).unwrap();
}

#[test]
fn a_typed_release_to_an_operation_is_counted_per_request() {
    let (mut s, analyst) = after_a_read();
    for used in 1..=2 {
        invoke(&mut s, analyst, send_mail(), &[]).unwrap();
        assert_eq!(spent(&s, "balance-band", 0), used);
        assert_eq!(
            s.effects().last().unwrap().released,
            Some("balance-band".into())
        );
    }
    let before = s.clone();
    assert_eq!(
        reserve(&mut s, analyst, send_mail(), &[]),
        Err(Violation::FlowNotAllowed),
        "the declassifier allows two releases on a request"
    );
    assert_eq!(s, before);
    // A second request has a budget of its own.
    let analyst2 = originate(&mut s);
    invoke(&mut s, analyst2, read(), &[]).unwrap();
    invoke(&mut s, analyst2, send_mail(), &[]).unwrap();
    assert_eq!(spent(&s, "balance-band", 1), 1);
    assert_eq!(spent(&s, "balance-band", 0), 2);
    properties::check(&s).unwrap();
}

#[test]
fn a_typed_release_over_a_channel_is_counted_and_arrives_at_what_the_channel_accepts() {
    let (mut s, analyst) = after_a_read();
    let mut last = None;
    for used in 1..=3 {
        let notifier = notify(&mut s, analyst).unwrap();
        assert_eq!(
            s.context(notifier).unwrap().released,
            Some("status-bit".into())
        );
        assert_eq!(spent(&s, "status-bit", 0), used);
        assert_eq!(
            level(&s, notifier),
            PUBLIC,
            "what was released is public; the notifier holds nothing more"
        );
        last = Some(notifier);
    }
    let before = s.clone();
    assert_eq!(notify(&mut s, analyst), Err(Violation::FlowNotAllowed));
    assert_eq!(s, before);
    assert_eq!(level(&s, last.unwrap()), PUBLIC);
    assert_eq!(
        level(&s, analyst),
        LEDGER,
        "releasing does not lower the sender"
    );
    properties::check(&s).unwrap();
}

#[test]
fn a_release_that_takes_an_approval_needs_one_and_is_counted() {
    let (mut s, analyst) = after_a_read();
    assert_eq!(
        reserve(&mut s, analyst, report(), &[]),
        Err(Violation::GateNotSatisfied),
        "the release adds ReleaseGate to what the action needs"
    );
    assert_eq!(spent(&s, "human-release", 0), 0, "a refusal spends nothing");
    // An approval for another report is no use.
    let other = action("Mail", "report", &[("to", "press"), ("body", "everything")]);
    let wrong = approve(&mut s, "ReleaseGate", "Approver", analyst, &other, 60).unwrap();
    let ask = |s: &mut State, approval| {
        s.apply(Event::Reserve {
            context: analyst,
            action: report(),
            approvals: BTreeMap::from([("ReleaseGate".into(), approval)]),
        })
    };
    assert_eq!(ask(&mut s, wrong), Err(Violation::ApprovalMismatch));
    let right = approve(&mut s, "ReleaseGate", "Approver", analyst, &report(), 60).unwrap();
    assert_eq!(ask(&mut s, right), Ok(()));
    let e = s.effects().last().unwrap().clone();
    assert_eq!(e.released, Some("human-release".into()));
    assert_eq!(e.gates, gates(&["ReleaseGate"]));
    s.apply(Event::Dispatch(e.id)).unwrap();
    assert_eq!(spent(&s, "human-release", 0), 1);
    // Once per request, approval or no approval.
    let again = approve(&mut s, "ReleaseGate", "Approver", analyst, &report(), 60).unwrap();
    assert_eq!(ask(&mut s, again), Err(Violation::FlowNotAllowed));
    properties::check(&s).unwrap();
}

#[test]
fn a_reservation_holds_its_release_and_gives_it_back_when_cancelled() {
    let (mut s, analyst) = after_a_read();
    let first = reserve(&mut s, analyst, send_mail(), &[]).unwrap();
    let second = reserve(&mut s, analyst, send_mail(), &[]).unwrap();
    assert_eq!(
        spent(&s, "balance-band", 0),
        2,
        "held, though nothing is sent"
    );
    assert_eq!(
        reserve(&mut s, analyst, send_mail(), &[]),
        Err(Violation::FlowNotAllowed)
    );
    s.apply(Event::Release {
        effect: first,
        context: analyst,
    })
    .unwrap();
    assert_eq!(spent(&s, "balance-band", 0), 1);
    let third = reserve(&mut s, analyst, send_mail(), &[]).unwrap();
    assert_eq!(spent(&s, "balance-band", 0), 2);

    // Sent and uncertain: the release stays spent. Reserved at a crash:
    // it comes back.
    s.apply(Event::Dispatch(second)).unwrap();
    s.apply(Event::Complete {
        effect: second,
        outcome: Outcome::Uncertain,
    })
    .unwrap();
    s.apply(Event::Crash).unwrap();
    assert_eq!(s.effect(third).unwrap().status, EffectStatus::Cancelled);
    assert_eq!(s.effect(second).unwrap().status, EffectStatus::Uncertain);
    assert_eq!(spent(&s, "balance-band", 0), 1);
    for outcome in [Outcome::Refused, Outcome::Succeeded] {
        let mut t = s.clone();
        t.apply(Event::Reconcile {
            effect: second,
            outcome,
        })
        .unwrap();
        assert_eq!(
            spent(&t, "balance-band", 0),
            1,
            "a release that was sent stays spent, whatever came of it"
        );
        properties::check(&t).unwrap();
    }
}

#[test]
fn what_is_read_after_the_reservation_stops_the_dispatch() {
    let mut s = state(mail());
    let analyst = originate(&mut s);
    // Reserved while the analyst held nothing: no release was needed.
    let mail = reserve(&mut s, analyst, send_mail(), &[]).unwrap();
    assert!(s.effect(mail).unwrap().released.is_none());
    invoke(&mut s, analyst, read(), &[]).unwrap();
    assert_eq!(
        s.apply(Event::Dispatch(mail)),
        Err(Violation::FlowNotAllowed),
        "the flow is checked again when the effect is sent"
    );
    assert_eq!(s.effect(mail).unwrap().status, EffectStatus::Reserved);
    assert!(s.spent().is_empty());
    // Asked again now, it is a release and is counted.
    invoke(&mut s, analyst, send_mail(), &[]).unwrap();
    assert_eq!(spent(&s, "balance-band", 0), 1);
    properties::check(&s).unwrap();
}

#[test]
fn a_declassifier_is_for_one_principal_one_sink_and_one_level() {
    // Another principal: Writer gets a public channel of its own, and
    // Analyst's declassifiers do not open it.
    let mut n = ledger_os_with_mail();
    n.channels.insert(
        "writer-to-notifier".into(),
        Channel {
            from: "Writer".into(),
            to: "Notifier".into(),
            allow: ["notify".to_string()].into(),
            carry: sag_authority::Authority::none(),
            accepts: None,
            endorses: None,
        },
    );
    let mut s = state(n.validate().unwrap());
    let analyst = originate(&mut s);
    invoke(&mut s, analyst, read(), &[]).unwrap();
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(level(&s, writer), LEDGER);
    let from_writer = Event::Continue {
        from: writer,
        channel: "writer-to-notifier".into(),
        verb: "notify".into(),
        recipient: "Notifier".into(),
        bound: None,
        expiry: None,
    };
    assert_eq!(s.apply(from_writer), Err(Violation::FlowNotAllowed));

    // Another sink: with the mail declassifier gone, the channel's does
    // not stand in for it.
    let mut n = ledger_os_with_mail();
    n.declassifiers.remove(&"balance-band".into());
    let mut s = state(n.validate().unwrap());
    let analyst = originate(&mut s);
    invoke(&mut s, analyst, read(), &[]).unwrap();
    assert_eq!(
        reserve(&mut s, analyst, send_mail(), &[]),
        Err(Violation::FlowNotAllowed)
    );
    assert!(notify(&mut s, analyst).is_ok());

    // Another level: a declassifier for internal data does not cover
    // ledger data.
    let mut n = ledger_os_with_mail();
    for d in n.declassifiers.values_mut() {
        d.from_label = "internal".into();
    }
    let mut s = state(n.validate().unwrap());
    let analyst = originate(&mut s);
    invoke(&mut s, analyst, read(), &[]).unwrap();
    assert_eq!(
        reserve(&mut s, analyst, send_mail(), &[]),
        Err(Violation::FlowNotAllowed)
    );
    assert_eq!(notify(&mut s, analyst), Err(Violation::FlowNotAllowed));
    assert!(s.spent().is_empty());
}

#[test]
fn a_declassifier_declared_for_one_principal_opens_its_sink_for_no_other() {
    // The sink is Writer's public channel, and a declassifier names that
    // very channel, but it is declared for Analyst.
    let mut n = ledger_os_with_mail();
    n.channels.insert(
        "writer-to-notifier".into(),
        Channel {
            from: "Writer".into(),
            to: "Notifier".into(),
            allow: ["notify".to_string()].into(),
            carry: sag_authority::Authority::none(),
            accepts: None,
            endorses: None,
        },
    );
    n.declassifiers.get_mut(&"status-bit".into()).unwrap().to =
        sag_ir::Sink::Channel("writer-to-notifier".into());
    let mut s = state(n.validate().expect("the netlist allows this declaration"));
    let analyst = originate(&mut s);
    invoke(&mut s, analyst, read(), &[]).unwrap();
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    assert_eq!(
        s.apply(Event::Continue {
            from: writer,
            channel: "writer-to-notifier".into(),
            verb: "notify".into(),
            recipient: "Notifier".into(),
            bound: None,
            expiry: None,
        }),
        Err(Violation::FlowNotAllowed)
    );
    assert!(s.spent().is_empty());
}

#[test]
fn a_reserved_release_does_not_cover_what_is_read_afterwards() {
    // The model's output is internal here, and the declassifiers cover
    // internal data only. A release reserved while the analyst held
    // internal data does not stretch to ledger data read before it is sent.
    let mut n = ledger_os_with_mail();
    n.resources
        .get_mut(&"Model".into())
        .unwrap()
        .operations
        .get_mut(&"complete".into())
        .unwrap()
        .yields_confidentiality = Some("internal".into());
    for d in n.declassifiers.values_mut() {
        d.from_label = "internal".into();
    }
    let mut s = state(n.validate().unwrap());
    let analyst = originate(&mut s);
    invoke(
        &mut s,
        analyst,
        action("Model", "complete", &[("prompt", "p")]),
        &[],
    )
    .unwrap();
    assert_eq!(level(&s, analyst), 1);
    let mail = reserve(&mut s, analyst, send_mail(), &[]).unwrap();
    assert_eq!(
        s.effect(mail).unwrap().released,
        Some("balance-band".into())
    );
    // Sent now, it would go.
    let mut now = s.clone();
    assert_eq!(now.apply(Event::Dispatch(mail)), Ok(()));
    properties::check(&now).unwrap();
    // After a ledger read, it does not.
    invoke(&mut s, analyst, read(), &[]).unwrap();
    assert_eq!(level(&s, analyst), LEDGER);
    assert_eq!(
        s.apply(Event::Dispatch(mail)),
        Err(Violation::FlowNotAllowed)
    );
    assert_eq!(s.effect(mail).unwrap().status, EffectStatus::Reserved);
    properties::check(&s).unwrap();
}

#[test]
fn a_release_that_takes_an_approval_cannot_go_over_a_channel() {
    // A message is not an action, so there is nothing for an approval to
    // name. Such a declassifier on a channel opens nothing.
    let mut n = ledger_os_with_mail();
    n.declassifiers.get_mut(&"status-bit".into()).unwrap().kind = DeclassifierKind::Human {
        gate: "ReleaseGate".into(),
    };
    let mut s = state(n.validate().unwrap());
    let analyst = originate(&mut s);
    invoke(&mut s, analyst, read(), &[]).unwrap();
    assert_eq!(notify(&mut s, analyst), Err(Violation::FlowNotAllowed));
}

#[test]
fn what_a_long_lived_principal_has_read_stays_with_it_but_budgets_are_per_request() {
    let mut n = ledger_os_with_mail();
    n.principals.get_mut(&"Analyst".into()).unwrap().instance = Instance::LongLived;
    let mut s = state(n.validate().unwrap());
    let first = originate(&mut s);
    invoke(&mut s, first, read(), &[]).unwrap();
    invoke(&mut s, first, send_mail(), &[]).unwrap();
    invoke(&mut s, first, send_mail(), &[]).unwrap();
    assert_eq!(
        reserve(&mut s, first, send_mail(), &[]),
        Err(Violation::FlowNotAllowed)
    );
    // A new request reads nothing, and the analyst still holds what it
    // read before. Its mail is a release at once, from a fresh budget.
    let second = originate(&mut s);
    assert_eq!(level(&s, second), LEDGER);
    invoke(&mut s, second, send_mail(), &[]).unwrap();
    assert_eq!(spent(&s, "balance-band", 1), 1);
    assert_eq!(spent(&s, "balance-band", 0), 2);
    // This is the limit of the guarantee: the bound is per request, so a
    // long-lived principal releases as often as requests arrive.
    properties::check(&s).unwrap();
}

/// A release of one band to `Mail.send`.
fn band(level: i64) -> Action {
    Action {
        resource: "Mail".into(),
        operation: "send".into(),
        args: [("band".to_string(), sag_authority::Value::Int(level))].into(),
    }
}

#[test]
fn a_field_release_is_held_to_its_width() {
    // Found by a language model searching for counterexamples: the budget
    // was counted and the width was not, so a "3-bit" release carried
    // whatever was put in it.
    let (mut s, analyst) = after_a_read();
    for wide in [8, 9, 64, -1, i64::MAX, i64::MIN] {
        let before = s.clone();
        assert_eq!(
            reserve(&mut s, analyst, band(wide), &[]),
            Err(Violation::FlowNotAllowed),
            "{wide} does not fit in three bits"
        );
        assert_eq!(s, before, "a refused release leaves nothing behind");
    }
    assert_eq!(spent(&s, "balance-band", 0), 0);
    // Every value that does fit is a release, and they are counted.
    invoke(&mut s, analyst, band(0), &[]).unwrap();
    invoke(&mut s, analyst, band(7), &[]).unwrap();
    assert_eq!(spent(&s, "balance-band", 0), 2);
    assert_eq!(
        reserve(&mut s, analyst, band(1), &[]),
        Err(Violation::FlowNotAllowed)
    );
    sag_model::properties::check(&s).unwrap();

    // Nothing else can ride along: the operation takes the band alone.
    let (mut s, analyst) = after_a_read();
    let mut smuggled = band(1);
    smuggled.args.insert(
        "to".into(),
        sag_authority::Value::from("the-whole-ledger-row"),
    );
    assert_eq!(
        reserve(&mut s, analyst, smuggled, &[]),
        Err(Violation::MalformedAction)
    );
    let text = Action {
        resource: "Mail".into(),
        operation: "send".into(),
        args: [(
            "band".to_string(),
            sag_authority::Value::from("the-whole-ledger-row"),
        )]
        .into(),
    };
    assert_eq!(
        reserve(&mut s, analyst, text, &[]),
        Err(Violation::MalformedAction)
    );

    // Before anything secret has been read there is nothing to release,
    // and the number is only a number.
    let mut s = state(mail());
    let analyst = originate(&mut s);
    invoke(&mut s, analyst, band(9), &[]).unwrap();
    assert_eq!(spent(&s, "balance-band", 0), 0);
}
