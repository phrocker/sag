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
use sag_model::{properties, Event, State};

fn kind(e: &Event) -> &'static str {
    match e {
        Event::Originate { .. } => "originate",
        Event::Continue { .. } => "continue",
        Event::Attenuate { .. } => "attenuate",
        Event::Join { .. } => "join",
        Event::Invoke { .. } => "invoke",
        Event::Revoke => "revoke",
        Event::AdvanceTime(_) => "advance-time",
        Event::Crash => "crash",
        Event::Terminate(_) => "terminate",
    }
}

#[derive(Default)]
struct Tally {
    states: u64,
    accepted: BTreeMap<&'static str, u64>,
    refused: BTreeMap<&'static str, u64>,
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
            *tally.accepted.entry(k).or_default() += 1;
            tally.states += 1;
            Some(next)
        }
        Err(_) => {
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
    exhaustive(&State::new(ledger()), depth, &mut tally);
    println!(
        "LedgerOS, depth {depth}: {} states; accepted {:?}; refused {:?}",
        tally.states, tally.accepted, tally.refused
    );
    require_coverage(&tally, &["originate", "continue", "attenuate", "invoke"]);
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
    let mut start = State::new(review());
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
    require_coverage(&tally, &["continue", "attenuate", "invoke", "join"]);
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
        let mut state = State::new(netlist.clone());
        for _ in 0..steps {
            let mut events = hostile_events(&state);
            // Invalidating everything is always available and would end most
            // walks early, so those events are tried only occasionally.
            let wipe =
                |e: &Event| matches!(e, Event::Revoke | Event::Crash | Event::AdvanceTime(_));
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
    require_coverage(&tally, &["originate", "continue", "attenuate", "invoke"]);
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
        &["originate", "continue", "attenuate", "invoke", "join"],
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
        let mut state = State::new(review());
        for _ in 0..env("SAG_CHAOS_STEPS", 60) {
            let mut events = hostile_events(&state);
            events.retain(|e| !matches!(e, Event::Revoke | Event::Crash | Event::AdvanceTime(_)));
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
