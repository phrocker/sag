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
    let mut s = state(ledger());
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
    let mut s = state(two_approval_gates());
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
    let mut s = state(review());
    let analyst = originate(&mut s);
    s.apply(Event::AdvanceTime(10)).unwrap();
    let root = s.context(analyst).unwrap().root;
    let now = s.clock();
    let good = Ask {
        gate: "CommitGate".into(),
        approver: "Approver".into(),
        lineage: root,
        action: append("acct-7"),
        expires: now + 60,
        seen: true,
        nonce: 1,
    };
    let gate = |g: &str| Ask {
        gate: g.into(),
        ..good.clone()
    };
    let by = |p: &str| Ask {
        approver: p.into(),
        ..good.clone()
    };
    let cases = [
        (
            gate("NoSuchGate").signed_by(&s, "Approver"),
            Violation::UnknownGate,
        ),
        (
            gate("ReviewGate").signed_by(&s, "Approver"),
            Violation::GateTakesNoApproval,
        ),
        // A principal approving under its own name, with its own key.
        (
            by("Writer").signed_by(&s, "Writer"),
            Violation::NotAnApprover,
        ),
        (
            by("Analyst").signed_by(&s, "Analyst"),
            Violation::NotAnApprover,
        ),
        (
            by("Operator").signed_by(&s, "Operator"),
            Violation::NotAnApprover,
        ),
        (
            Ask {
                seen: false,
                ..good.clone()
            }
            .signed_by(&s, "Approver"),
            Violation::UntrustedRender,
        ),
        (
            Ask {
                expires: now + 15 * 60 + 1,
                ..good.clone()
            }
            .signed_by(&s, "Approver"),
            Violation::ApprovalTooLong,
        ),
        (
            Ask {
                expires: now - 1,
                ..good.clone()
            }
            .signed_by(&s, "Approver"),
            Violation::ApprovalExpired,
        ),
        (
            Ask {
                lineage: LineageId(root.0 + 1),
                ..good.clone()
            }
            .signed_by(&s, "Approver"),
            Violation::UnknownLineage,
        ),
    ];
    for (event, why) in cases {
        let before = s.clone();
        assert_eq!(s.apply(event.clone()), Err(why), "{event:?}");
        assert_eq!(s, before);
    }
    let longest = Ask {
        expires: now + 15 * 60,
        nonce: 2,
        ..good.clone()
    };
    s.apply(longest.signed_by(&s, "Approver"))
        .expect("the longest lifetime the gate allows");
    let ends_now = Ask {
        expires: now,
        nonce: 3,
        ..good.clone()
    };
    s.apply(ends_now.signed_by(&s, "Approver"))
        .expect("an approval good for this tick only");
    assert_eq!(s.approvals().len(), 2);
}

#[test]
fn an_approval_is_whatever_the_approvers_key_signed_and_nothing_else() {
    let mut s = state(ledger());
    let analyst = originate(&mut s);
    let root = s.context(analyst).unwrap().root;
    // A second request, so that "another request" names one that exists.
    originate(&mut s);
    let good = Ask {
        gate: "CommitGate".into(),
        approver: "Approver".into(),
        lineage: root,
        action: append("acct-7"),
        expires: 60,
        seen: true,
        nonce: 7,
    };
    let digest = s.digest();
    let genuine = sign("Approver", &good.statement(&digest));
    assert_eq!(genuine.len(), sag_evidence::hybrid::SIGNATURE_LEN);

    // Signed by anyone but the approver.
    for forger in ["Writer", "Analyst", "Operator", "Reviewer", "approver"] {
        assert_eq!(
            s.apply(good.signed_by(&s, forger)),
            Err(Violation::BadSignature),
            "{forger} signed it"
        );
    }
    // No signature at all, and nothing but zeroes.
    assert_eq!(s.apply(good.with(Vec::new())), Err(Violation::BadSignature));
    assert_eq!(
        s.apply(good.with(vec![0; genuine.len()])),
        Err(Violation::BadSignature)
    );
    // One bit flipped in each byte of the genuine one, classical half and
    // post-quantum half alike.
    for byte in 0..genuine.len() {
        let mut bent = genuine.clone();
        bent[byte] ^= 1 << (byte % 8);
        assert_eq!(
            s.apply(good.with(bent)),
            Err(Violation::BadSignature),
            "byte {byte} bent"
        );
    }
    // Half a signature is no signature: the genuine classical half alone,
    // the genuine post-quantum half alone, and each beside the other half
    // of a forger's signature over the same statement. An attacker who
    // could forge only Ed25519, or only ML-DSA, gets nothing.
    let forged = sign("Writer", &good.statement(&digest));
    let (classical, post_quantum) = genuine.split_at(64);
    let (forged_classical, forged_post_quantum) = forged.split_at(64);
    for (what, attempt) in [
        ("the classical half alone", classical.to_vec()),
        ("the post-quantum half alone", post_quantum.to_vec()),
        (
            "a forged post-quantum half",
            [classical, forged_post_quantum].concat(),
        ),
        (
            "a forged classical half",
            [forged_classical, post_quantum].concat(),
        ),
        (
            "the halves in the other order",
            [post_quantum, classical].concat(),
        ),
        ("a byte added", [genuine.as_slice(), &[0]].concat()),
    ] {
        assert_eq!(
            s.apply(good.with(attempt)),
            Err(Violation::BadSignature),
            "{what}"
        );
    }
    // The genuine signature presented with any one field changed.
    let changed: Vec<(&str, Ask)> = vec![
        (
            "another action",
            Ask {
                action: append("acct-9"),
                ..good.clone()
            },
        ),
        (
            "another entry",
            Ask {
                action: action("Ledger", "append", &[("account", "acct-7"), ("entry", "x")]),
                ..good.clone()
            },
        ),
        (
            "another request",
            Ask {
                lineage: LineageId(root.0 + 1),
                ..good.clone()
            },
        ),
        (
            "a later deadline",
            Ask {
                expires: 61,
                ..good.clone()
            },
        ),
        (
            "another nonce",
            Ask {
                nonce: 9,
                ..good.clone()
            },
        ),
    ];
    for (what, ask) in &changed {
        assert_eq!(
            s.apply(ask.with(genuine.clone())),
            Err(Violation::BadSignature),
            "{what}"
        );
    }
    // The approver's signature made under another system.
    let under_review = sign("Approver", &good.statement(&review().digest()));
    assert_ne!(review().digest(), digest);
    assert_eq!(
        s.apply(good.with(under_review)),
        Err(Violation::BadSignature),
        "signed for LedgerOS with review, presented to LedgerOS"
    );
    assert!(s.approvals().is_empty());

    // The genuine one is accepted, once.
    assert_eq!(s.apply(good.with(genuine.clone())), Ok(()));
    assert_eq!(
        s.apply(good.with(genuine.clone())),
        Err(Violation::ApprovalReplayed)
    );
    assert_eq!(s.approvals().len(), 1);
    // Once spent, presenting it again does not bring it back.
    let writer = send(&mut s, analyst, "analyst-to-writer", "propose", "Writer");
    offer(&mut s, writer, append("acct-7"), ApprovalId(0)).unwrap();
    s.apply(Event::Dispatch(last(&s))).unwrap();
    assert_eq!(
        s.apply(good.with(genuine.clone())),
        Err(Violation::ApprovalReplayed)
    );
    // Not even after a crash and a new request: the statement names the
    // old request, and the record of what was presented survives.
    s.apply(Event::Crash).unwrap();
    assert_eq!(
        s.apply(good.with(genuine.clone())),
        Err(Violation::ApprovalReplayed)
    );
    // The approver may approve the same thing again on purpose: a new
    // nonce is a new statement.
    let again = Ask {
        nonce: 10,
        ..good.clone()
    };
    assert_eq!(s.apply(again.signed_by(&s, "Approver")), Ok(()));
    properties::check(&s).unwrap();
}

#[test]
fn the_statement_names_every_field_and_starts_with_its_own_domain() {
    let digest = ledger().digest();
    let base = Ask {
        gate: "CommitGate".into(),
        approver: "Approver".into(),
        lineage: LineageId(3),
        action: append("acct-7"),
        expires: 60,
        seen: true,
        nonce: 7,
    };
    let variants: Vec<(&str, Vec<u8>)> = vec![
        ("the original", base.statement(&digest)),
        ("another system", base.statement(&review().digest())),
        (
            "another gate",
            Ask {
                gate: "AuditGate".into(),
                ..base.clone()
            }
            .statement(&digest),
        ),
        (
            "another approver",
            Ask {
                approver: "Operator".into(),
                ..base.clone()
            }
            .statement(&digest),
        ),
        (
            "another request",
            Ask {
                lineage: LineageId(4),
                ..base.clone()
            }
            .statement(&digest),
        ),
        (
            "another action",
            Ask {
                action: append("acct-9"),
                ..base.clone()
            }
            .statement(&digest),
        ),
        (
            "another deadline",
            Ask {
                expires: 61,
                ..base.clone()
            }
            .statement(&digest),
        ),
        (
            "not seen through the trusted renderer",
            Ask {
                seen: false,
                ..base.clone()
            }
            .statement(&digest),
        ),
        (
            "another nonce",
            Ask {
                nonce: 8,
                ..base.clone()
            }
            .statement(&digest),
        ),
        // Two fields swapped: the request number and the nonce.
        (
            "request and nonce swapped",
            Ask {
                lineage: LineageId(7),
                nonce: 3,
                ..base.clone()
            }
            .statement(&digest),
        ),
    ];
    for (i, (a, x)) in variants.iter().enumerate() {
        for (b, y) in &variants[i + 1..] {
            assert_ne!(x, y, "{a} and {b} are the same statement");
        }
    }
    let statement = &variants[0].1;
    assert!(statement.starts_with(sag_model::APPROVAL_DOMAIN));
    assert_eq!(sag_model::APPROVAL_DOMAIN, b"SAG-APPROVAL\0");
    assert!(
        !statement.starts_with(sag_ir::encode::NETLIST_DOMAIN)
            && !ledger()
                .netlist()
                .encode()
                .starts_with(sag_model::APPROVAL_DOMAIN),
        "an approval statement and a netlist cannot be mistaken for each other"
    );
    // Pinned: a change here means every approval signed before stops
    // verifying. It must only ever change on purpose.
    assert_eq!(
        sag_ir::Digest::of(statement).to_string(),
        "2da0cbf4f383cac81483be009692a7b81627e147261ee8081ab2550eed4a3901"
    );
}

#[test]
fn an_approval_signed_for_one_gate_is_no_use_at_another() {
    let mut s = state(two_approval_gates());
    let analyst = originate(&mut s);
    let ask = Ask {
        gate: "CommitGate".into(),
        approver: "Approver".into(),
        lineage: s.context(analyst).unwrap().root,
        action: append("acct-7"),
        expires: 60,
        seen: true,
        nonce: 1,
    };
    let for_commit = sign("Approver", &ask.statement(&s.digest()));
    let at_audit = Ask {
        gate: "AuditGate".into(),
        ..ask.clone()
    };
    assert_eq!(
        s.apply(at_audit.with(for_commit.clone())),
        Err(Violation::BadSignature)
    );
    assert_eq!(s.apply(ask.with(for_commit)), Ok(()));
}

#[test]
fn an_approval_is_for_the_request_by_name_not_by_number() {
    // Two systems that number their requests alike. The same operator
    // request arrives in each under its own name, as a runtime that admits
    // signed evidence would name it.
    let name = |n: u8| sag_ir::Digest([n; 32]);
    let named = |s: &mut State, n: u8| {
        s.apply(Event::OriginateNamed {
            origin: "operator-request".into(),
            lifetime: 100,
            name: name(n),
            bound: None,
        })
    };
    let mut here = state(ledger());
    named(&mut here, 1).unwrap();
    let mut there = state(ledger());
    named(&mut there, 2).unwrap();
    assert_eq!(here.request_name(LineageId(0)), Some(name(1)));
    assert_eq!(here.request_named(&name(1)), Some(LineageId(0)));
    assert_eq!(here.request_named(&name(2)), None);
    // A named request may ask for less than the grant, never for more.
    let ask_for = |s: &mut State, n: u8, bound: sag_authority::Authority| {
        s.apply(Event::OriginateNamed {
            origin: "operator-request".into(),
            lifetime: 100,
            name: name(n),
            bound: Some(bound),
        })
    };
    assert_eq!(
        ask_for(&mut there, 7, everything(&ledger())),
        Err(Violation::Expansion)
    );
    assert_eq!(
        ask_for(&mut there, 7, sag_authority::Authority::none()),
        Ok(())
    );
    let narrow = *there.contexts().keys().next_back().unwrap();
    assert!(there.context(narrow).unwrap().bound.is_empty());
    properties::check(&there).unwrap();
    // A second request may not take a name that is in use.
    assert_eq!(named(&mut here, 1), Err(Violation::RequestExists));
    assert_eq!(here.lineages(), 1);

    let ask = Ask {
        gate: "CommitGate".into(),
        approver: "Approver".into(),
        lineage: LineageId(0),
        action: append("acct-7"),
        expires: 60,
        seen: true,
        nonce: 1,
    };
    let statement = |request: &sag_ir::Digest| {
        sag_model::approval_statement(
            &here.digest(),
            &ask.gate,
            &ask.approver,
            request,
            &ask.action,
            ask.expires,
            ask.seen,
            ask.nonce,
        )
    };
    let for_one = sign("Approver", &statement(&name(1)));
    // Both are request number 0 of the same system, and the approval is
    // good only where the request has the name that was signed.
    assert_eq!(
        there.apply(ask.with(for_one.clone())),
        Err(Violation::BadSignature)
    );
    assert_eq!(here.apply(ask.with(for_one)), Ok(()));
    // Signed for the default name of request 0, it is no use for a request
    // that was given another.
    assert_eq!(
        here.apply(ask.signed_by(&here, "Approver")),
        Err(Violation::BadSignature)
    );
    properties::check(&here).unwrap();
}

#[test]
fn a_state_with_no_verifier_accepts_no_approval() {
    let mut s = State::new(ledger());
    let analyst = originate(&mut s);
    let ask = Ask {
        gate: "CommitGate".into(),
        approver: "Approver".into(),
        lineage: s.context(analyst).unwrap().root,
        action: append("acct-7"),
        expires: 60,
        seen: true,
        nonce: 1,
    };
    assert_eq!(
        s.apply(ask.signed_by(&s, "Approver")),
        Err(Violation::BadSignature)
    );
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
    let mut s = state(ledger());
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
    let mut s = state(review());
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
    let mut s = state(review());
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
    let mut s = state(review());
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
    let mut t = state(ledger());
    let a = originate(&mut t);
    let w = send(&mut t, a, "analyst-to-writer", "propose", "Writer");
    invoke(&mut t, w, append("acct-7"), &["CommitGate"]).unwrap();
    assert_eq!(level(&t, w), TOP);
    properties::check(&s).unwrap();
    properties::check(&t).unwrap();
}

#[test]
fn a_message_is_as_trusted_as_its_sender_when_it_was_sent() {
    let mut s = state(review());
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
    let mut s = state(review());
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
    let mut s = state(review());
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
    let mut s = state(n.validate().expect("a long-lived writer is well-formed"));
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

#[test]
fn an_action_must_be_exactly_the_call_the_operation_declares() {
    // Found in review: a constraint speaks only of the parameters it
    // names, so an extra argument, a missing one or one of the wrong type
    // used to reach the resource unexamined.
    use sag_authority::Value;
    let mut s = state(ledger());
    let analyst = originate(&mut s);
    let read = |args: &[(&str, Value)]| Action {
        resource: "Ledger".into(),
        operation: "read".into(),
        args: args
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    };
    let ok = read(&[("account", "acct-7".into())]);
    for bad in [
        read(&[("account", "acct-7".into()), ("drop_all", "yes".into())]),
        read(&[("account", "acct-7".into()), ("entry", "e".into())]),
        Action {
            resource: "Model".into(),
            operation: "complete".into(),
            args: BTreeMap::new(),
        },
        Action {
            resource: "Model".into(),
            operation: "complete".into(),
            args: [("prompt".to_string(), Value::Int(7))].into(),
        },
        Action {
            resource: "Model".into(),
            operation: "complete".into(),
            args: [("question".to_string(), Value::from("p"))].into(),
        },
    ] {
        assert_eq!(
            reserve(&mut s, analyst, bad.clone(), &[]),
            Err(Violation::MalformedAction),
            "{bad:?}"
        );
    }
    assert!(s.effects().is_empty());
    assert!(reserve(&mut s, analyst, ok, &[]).is_ok());
    // An opaque parameter takes any value, but must be there.
    let (mut s, writer) = at_writer();
    let entry = |value: Option<Value>| Action {
        resource: "Ledger".into(),
        operation: "append".into(),
        args: [("account".to_string(), Value::from("acct-7"))]
            .into_iter()
            .chain(value.map(|v| ("entry".to_string(), v)))
            .collect(),
    };
    assert_eq!(
        reserve(&mut s, writer, entry(None), &["CommitGate"]),
        Err(Violation::MalformedAction)
    );
    // The right number of arguments, one of them under another name.
    let renamed = Action {
        resource: "Ledger".into(),
        operation: "append".into(),
        args: [
            ("account".to_string(), Value::from("acct-7")),
            ("note".to_string(), Value::from("e")),
        ]
        .into(),
    };
    assert_eq!(
        reserve(&mut s, writer, renamed, &["CommitGate"]),
        Err(Violation::MalformedAction)
    );
    for value in [Value::Int(3), Value::from("e")] {
        // Well-formed: what stops these is the missing approval.
        assert_ne!(
            reserve(&mut s, writer, entry(Some(value)), &[]),
            Err(Violation::MalformedAction)
        );
    }
}

#[test]
fn a_number_is_not_a_string_and_a_string_is_not_a_number() {
    use sag_authority::{Constraint, Value};
    use sag_ir::{Operation, ParamType};
    // The examples have no integer parameter, so give the ledger one.
    let mut n = ledger_os();
    let count = Operation {
        params: [("limit".to_string(), ParamType::Int)].into(),
        ..Operation::default()
    };
    n.resources
        .get_mut(&"Ledger".into())
        .unwrap()
        .operations
        .insert("count".into(), count);
    let p = || Privilege::new("Ledger", "count", Constraint::any(), Vec::<GateId>::new()).unwrap();
    n.origins
        .get_mut(&"operator-request".into())
        .unwrap()
        .grant
        .insert(p())
        .unwrap();
    n.binds
        .get_mut(&"Analyst".into())
        .unwrap()
        .insert(p())
        .unwrap();
    let mut s = state(n.validate().unwrap());
    let analyst = originate(&mut s);
    let count = |v: Value| Action {
        resource: "Ledger".into(),
        operation: "count".into(),
        args: [("limit".to_string(), v)].into(),
    };
    assert_eq!(
        reserve(&mut s, analyst, count(Value::from("10")), &[]),
        Err(Violation::MalformedAction)
    );
    assert!(reserve(&mut s, analyst, count(Value::Int(10)), &[]).is_ok());
}
