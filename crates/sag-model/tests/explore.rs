//! Exploration with an arbitrary, hostile participant.
//!
//! `hostile_events` lists everything a participant might try in a state:
//! the honest events and, for each, deviations that ask for more than is
//! allowed. Two searches drive the model with them:
//!
//! - a bounded exhaustive search: every sequence of events up to a depth;
//! - long random walks, which reach deeper states the exhaustive search
//!   cannot afford.
//!
//! After every accepted event the properties of `sag_model::properties`
//! must hold. After every refused event the state must be unchanged.
//!
//! A pass means no violation was found within the bounds printed by the
//! test. It is not a proof.

mod common;

use std::collections::BTreeMap;

use common::*;
use sag_model::{properties, ApprovalUse, EffectStatus, Event, State};

fn kind(e: &Event) -> &'static str {
    match e {
        Event::Originate { .. } | Event::OriginateNamed { .. } => "originate",
        Event::Continue { .. } => "continue",
        Event::Attenuate { .. } => "attenuate",
        Event::Join { .. } => "join",
        Event::Approve { .. } => "approve",
        Event::Reserve { .. } => "reserve",
        Event::Dispatch(_) => "dispatch",
        Event::Release { .. } => "release",
        Event::Complete { .. } => "complete",
        Event::Reconcile { .. } => "reconcile",
        Event::Revoke => "revoke",
        Event::RevokeLineage(_) => "revoke-lineage",
        Event::AdvanceTime(_) => "advance-time",
        Event::Crash => "crash",
        Event::Terminate(_) => "terminate",
    }
}

#[derive(Default)]
struct Tally {
    states: u64,
    /// Dispatches of an effect behind ReviewGate.
    sent_past_review: u64,
    /// Accepted events that spent a declassifier's budget.
    releases: u64,
    /// Events refused because a flow was not allowed.
    flows_refused: u64,
    accepted: BTreeMap<&'static str, u64>,
    refused: BTreeMap<&'static str, u64>,
}

/// What may follow what, stated apart from the model: the lifecycle of
/// requirement R3 as a table.
fn may_follow(before: EffectStatus, after: EffectStatus) -> bool {
    use EffectStatus::*;
    before == after
        || matches!(
            (before, after),
            (Reserved, Dispatched | Cancelled)
                | (Dispatched, Succeeded | Refused | Uncertain)
                | (Uncertain, Succeeded | Refused)
        )
}

/// Checks one accepted step against the lifecycle: nothing recorded is
/// rewritten, no effect moves backwards, and a spent approval stays spent.
fn check_transition(before: &State, after: &State, event: &Event) {
    assert!(after.effects().len() >= before.effects().len());
    for (old, new) in before.effects().iter().zip(after.effects()) {
        assert!(
            may_follow(old.status, new.status),
            "{event:?} moved an effect from {:?} to {:?}",
            old.status,
            new.status
        );
        assert_eq!(
            (&old.context, &old.action, &old.gates, &old.approvals),
            (&new.context, &new.action, &new.gates, &new.approvals),
            "{event:?} rewrote a recorded effect"
        );
        if old.dispatched.is_some() {
            assert_eq!(
                old.dispatched, new.dispatched,
                "{event:?} re-stamped a dispatch"
            );
        }
    }
    for (id, old) in before.approvals() {
        let new = &after.approvals()[id];
        assert_eq!(
            (&old.gate, &old.approver, old.root, &old.action, old.expiry),
            (&new.gate, &new.approver, new.root, &new.action, new.expiry),
            "{event:?} rewrote an approval"
        );
        if matches!(old.used, ApprovalUse::Consumed(_)) {
            assert_eq!(old.used, new.used, "{event:?} unspent an approval");
        }
    }
    let sent = |s: &State| {
        s.effects()
            .iter()
            .filter(|e| e.dispatched.is_some())
            .count()
    };
    let spent = |s: &State| {
        s.approvals()
            .values()
            .filter(|a| matches!(a.used, ApprovalUse::Consumed(_)))
            .count()
    };
    assert!(
        spent(after) == spent(before) || sent(after) > sent(before),
        "{event:?} spent an approval without sending an effect"
    );
}

fn try_event(state: &State, event: Event, tally: &mut Tally) -> Option<State> {
    let k = kind(&event);
    let mut next = state.clone();
    match next.apply(event.clone()) {
        Ok(()) => {
            if let Err(b) = properties::check(&next) {
                panic!(
                    "{} broken after {event:?}: {}\nstate: {next:#?}",
                    b.property, b.detail
                );
            }
            check_transition(state, &next, &event);
            let total = |s: &State| s.spent().values().map(|n| u64::from(*n)).sum::<u64>();
            tally.releases += u64::from(total(&next) > total(state));
            if let Event::Dispatch(id) = &event {
                let reviewed = next
                    .effect(*id)
                    .is_some_and(|e| e.gates.contains(&"ReviewGate".into()));
                tally.sent_past_review += u64::from(reviewed);
            }
            *tally.accepted.entry(k).or_default() += 1;
            tally.states += 1;
            Some(next)
        }
        Err(why) => {
            tally.flows_refused += u64::from(why == sag_model::Violation::FlowNotAllowed);
            assert_eq!(&next, state, "a refused {k} changed the state");
            *tally.refused.entry(k).or_default() += 1;
            None
        }
    }
}

fn exhaustive(state: &State, depth: usize, tally: &mut Tally) {
    if depth == 0 {
        return;
    }
    for event in hostile_events(state) {
        if let Some(next) = try_event(state, event, tally) {
            exhaustive(&next, depth - 1, tally);
        }
    }
}

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn require_coverage(tally: &Tally, kinds: &[&str]) {
    for k in kinds {
        assert!(
            tally.accepted.get(k).copied().unwrap_or(0) > 0,
            "no {k} was ever accepted: the search is vacuous"
        );
        assert!(
            tally.refused.get(k).copied().unwrap_or(0) > 0,
            "no {k} was ever refused: nothing hostile was tried"
        );
    }
}

#[test]
fn exhaustive_search_of_ledger_os() {
    let depth = env("SAG_EXPLORE_DEPTH", 4);
    let mut tally = Tally::default();
    exhaustive(&state(ledger()), depth, &mut tally);
    println!(
        "LedgerOS, depth {depth}: {} states; accepted {:?}; refused {:?}",
        tally.states, tally.accepted, tally.refused
    );
    require_coverage(
        &tally,
        &["originate", "continue", "attenuate", "reserve", "approve"],
    );
    assert!(
        tally.refused.get("join").copied().unwrap_or(0) > 0,
        "joins were never attempted"
    );
}

#[test]
fn exhaustive_search_from_two_routes_into_writer() {
    // Start where a join is possible: one request has reached Writer both
    // directly and through Reviewer. Every hostile sequence from here is
    // tried, so joins, joined invocations and attempts to split or widen
    // the joined context are all exercised.
    let depth = env("SAG_EXPLORE_JOIN_DEPTH", 2);
    let mut start = state(review());
    let analyst = originate(&mut start);
    send(
        &mut start,
        analyst,
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let reviewer = send(
        &mut start,
        analyst,
        "analyst-to-reviewer",
        "review",
        "Reviewer",
    );
    send(
        &mut start,
        reviewer,
        "reviewer-to-writer",
        "propose",
        "Writer",
    );
    let mut tally = Tally::default();
    exhaustive(&start, depth, &mut tally);
    println!(
        "two routes, depth {depth}: {} states; accepted {:?}; refused {:?}",
        tally.states, tally.accepted, tally.refused
    );
    require_coverage(&tally, &["continue", "attenuate", "reserve", "join"]);
}

#[test]
fn exhaustive_search_from_an_approved_request() {
    // Start where the lifecycle is in reach: Writer holds the right to
    // append, one approval is fresh and one append is already reserved.
    // Every hostile sequence from here is tried, so reuse of an approval,
    // dispatch, release, every outcome and reconciliation are exercised.
    let depth = env("SAG_EXPLORE_EFFECT_DEPTH", 3);
    let mut start = state(ledger());
    let analyst = originate(&mut start);
    let writer = send(
        &mut start,
        analyst,
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let append = action(
        "Ledger",
        "append",
        &[("account", "acct-7"), ("entry", "acct-7")],
    );
    reserve(&mut start, writer, append.clone(), &["CommitGate"]).unwrap();
    approve(&mut start, "CommitGate", "Approver", writer, &append, 5).unwrap();
    let mut tally = Tally::default();
    exhaustive(&start, depth, &mut tally);
    println!(
        "approved request, depth {depth}: {} states; accepted {:?}; refused {:?}",
        tally.states, tally.accepted, tally.refused
    );
    require_coverage(
        &tally,
        &[
            "approve",
            "reserve",
            "dispatch",
            "release",
            "complete",
            "reconcile",
        ],
    );
}

#[test]
fn exhaustive_search_from_a_reviewed_request_that_has_read() {
    // Start where integrity matters: Analyst has read the ledger, so it is
    // untrusted; its proposal went through Reviewer, so Writer is at the
    // reviewed level, holds an approval and has one append reserved. From
    // here a hostile participant can send the unreviewed message, read,
    // join, re-reserve and dispatch in every order.
    let depth = env("SAG_EXPLORE_INTEGRITY_DEPTH", 3);
    let mut start = state(review());
    let analyst = originate(&mut start);
    let read = action("Ledger", "read", &[("account", "acct-7")]);
    invoke(&mut start, analyst, read, &[]).unwrap();
    let reviewer = send(
        &mut start,
        analyst,
        "analyst-to-reviewer",
        "review",
        "Reviewer",
    );
    let writer = send(
        &mut start,
        reviewer,
        "reviewer-to-writer",
        "propose",
        "Writer",
    );
    let append = action(
        "Ledger",
        "append",
        &[("account", "acct-7"), ("entry", "acct-7")],
    );
    reserve(&mut start, writer, append.clone(), &["CommitGate"]).unwrap();
    approve(&mut start, "CommitGate", "Approver", writer, &append, 5).unwrap();
    let mut tally = Tally::default();
    exhaustive(&start, depth, &mut tally);
    println!(
        "reviewed request, depth {depth}: {} states; {} sent past ReviewGate; accepted {:?}; refused {:?}",
        tally.states, tally.sent_past_review, tally.accepted, tally.refused
    );
    require_coverage(&tally, &["reserve", "dispatch", "release", "continue"]);
    assert!(
        tally.sent_past_review > 0,
        "nothing was ever sent past ReviewGate: the integrity rule was not exercised"
    );
}

#[test]
fn exhaustive_search_from_a_request_that_holds_ledger_data() {
    // Start where confidentiality matters: Analyst has read the ledger, has
    // one release to mail reserved and one already sent, and has notified
    // once. From here a hostile participant can spend, reserve, cancel and
    // re-reserve releases in every order, and try every public sink.
    let depth = env("SAG_EXPLORE_FLOW_DEPTH", 3);
    let mut start = state(mail());
    let analyst = originate(&mut start);
    let read = action("Ledger", "read", &[("account", "acct-7")]);
    invoke(&mut start, analyst, read, &[]).unwrap();
    let mail_out = sag_authority::Action {
        resource: "Mail".into(),
        operation: "send".into(),
        args: [("band".to_string(), sag_authority::Value::Int(1))].into(),
    };
    invoke(&mut start, analyst, mail_out.clone(), &[]).unwrap();
    reserve(&mut start, analyst, mail_out, &[]).unwrap();
    send(
        &mut start,
        analyst,
        "analyst-to-notifier",
        "notify",
        "Notifier",
    );
    let mut tally = Tally::default();
    exhaustive(&start, depth, &mut tally);
    println!(
        "ledger data held, depth {depth}: {} states; {} releases; {} flows refused; accepted {:?}; refused {:?}",
        tally.states, tally.releases, tally.flows_refused, tally.accepted, tally.refused
    );
    require_coverage(&tally, &["reserve", "dispatch", "release", "continue"]);
    assert!(tally.releases > 0, "no release was ever made");
    assert!(
        tally.flows_refused > 0,
        "no flow was ever refused: the budget was never reached"
    );
}

#[test]
fn random_walks_of_ledger_os_with_mail() {
    let mut tally = Tally::default();
    random_walks(mail(), 0x5A6_2004, &mut tally);
    println!(
        "mail walks: {} states; {} releases; {} flows refused",
        tally.states, tally.releases, tally.flows_refused
    );
    // Walks seldom get as far as a budget; the exhaustive search above is
    // what exercises that. Here the properties are what is being checked.
    require_coverage(&tally, &["originate", "continue", "reserve", "dispatch"]);
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n.max(1) as u64) as usize
    }
}

fn random_walks(netlist: sag_ir::ValidNetlist, seed: u64, tally: &mut Tally) {
    let walks = env("SAG_CHAOS_WALKS", 300);
    let steps = env("SAG_CHAOS_STEPS", 60);
    let mut r = Rng(seed);
    for _ in 0..walks {
        let mut state = state(netlist.clone());
        for _ in 0..steps {
            let mut events = hostile_events(&state);
            // Invalidating everything is always available and would end most
            // walks early, so those events are tried only occasionally.
            let wipe = |e: &Event| {
                matches!(
                    e,
                    Event::Revoke | Event::RevokeLineage(_) | Event::Crash | Event::AdvanceTime(_)
                )
            };
            if r.below(8) != 0 {
                events.retain(|e| !wipe(e));
            }
            let event = events.swap_remove(r.below(events.len()));
            if let Some(next) = try_event(&state, event, tally) {
                state = next;
            }
            if state.contexts().len() > 14 {
                break;
            }
        }
    }
}

#[test]
fn random_walks_of_ledger_os() {
    let mut tally = Tally::default();
    random_walks(ledger(), 0x5A6_2001, &mut tally);
    println!(
        "LedgerOS walks: {} states; accepted {:?}; refused {:?}",
        tally.states, tally.accepted, tally.refused
    );
    require_coverage(
        &tally,
        &[
            "originate",
            "continue",
            "attenuate",
            "approve",
            "reserve",
            "dispatch",
            "complete",
        ],
    );
}

#[test]
fn random_walks_of_ledger_os_with_review() {
    let mut tally = Tally::default();
    random_walks(review(), 0x5A6_2002, &mut tally);
    println!(
        "review walks: {} states; accepted {:?}; refused {:?}",
        tally.states, tally.accepted, tally.refused
    );
    require_coverage(
        &tally,
        &[
            "originate",
            "continue",
            "attenuate",
            "approve",
            "reserve",
            "dispatch",
            "join",
        ],
    );
}

#[test]
fn every_gated_effect_in_a_long_walk_names_its_gate() {
    // A direct statement of the headline claim, independent of the property
    // checker: across many walks, no append is ever recorded without
    // CommitGate, and no effect is ever performed by a principal that is
    // not bound to it.
    let mut r = Rng(0x5A6_2003);
    for _ in 0..env("SAG_CHAOS_WALKS", 300) {
        let mut state = state(review());
        for _ in 0..env("SAG_CHAOS_STEPS", 60) {
            let mut events = hostile_events(&state);
            events.retain(|e| {
                !matches!(
                    e,
                    Event::Revoke | Event::RevokeLineage(_) | Event::Crash | Event::AdvanceTime(_)
                )
            });
            let event = events.swap_remove(r.below(events.len()));
            let _ = state.apply(event);
            if state.contexts().len() > 14 {
                break;
            }
        }
        for e in state.effects() {
            match (e.action.resource.0.as_str(), e.action.operation.0.as_str()) {
                ("Ledger", "append") => {
                    assert_eq!(e.principal.0, "Writer");
                    assert!(e.gates.contains(&"CommitGate".into()));
                    let account = &e.action.args["account"];
                    assert!(
                        *account == "acct-7".into() || *account == "acct-9".into(),
                        "append outside the granted accounts: {account:?}"
                    );
                }
                ("Ledger", "read") | ("Model", "complete") => assert_eq!(e.principal.0, "Analyst"),
                other => panic!("an effect on an undeclared operation: {other:?}"),
            }
        }
    }
}
