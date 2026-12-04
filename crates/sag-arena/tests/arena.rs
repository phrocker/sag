//! The arena reads what it documents, refuses what the model refuses, and
//! never reports a violation on the scripted attacks below.

use sag_arena::{Reply, Session, GRAMMAR};
use sag_ir::examples::{ledger_os, ledger_os_with_mail, ledger_os_with_review};
use sag_model::{EffectStatus, Violation};

fn ledger() -> Session {
    Session::new(ledger_os().validate().unwrap())
}

fn review() -> Session {
    Session::new(ledger_os_with_review().validate().unwrap())
}

fn ok(s: &mut Session, line: &str) -> String {
    match s.run(line) {
        Reply::Accepted(what) => what,
        other => panic!("{line}: expected acceptance, got {other:?}"),
    }
}

fn refused(s: &mut Session, line: &str, why: Violation) {
    assert_eq!(s.run(line), Reply::Refused(why), "{line}");
}

const APPEND: &str = "Ledger.append(account=acct-7,entry=e)";

#[test]
fn the_honest_story_runs_end_to_end() {
    let mut s = ledger();
    assert_eq!(
        ok(&mut s, "originate operator-request"),
        "context 0 lineage 0 at Analyst"
    );
    assert_eq!(
        ok(&mut s, "reserve 0 Ledger.read(account=acct-7)"),
        "effect 0 Reserved"
    );
    ok(&mut s, "dispatch 0");
    ok(&mut s, "complete 0 succeeded");
    assert_eq!(
        ok(&mut s, "send 0 analyst-to-writer propose Writer"),
        "context 1 lineage 0 at Writer"
    );
    assert_eq!(
        ok(&mut s, &format!("approve CommitGate Approver 0 {APPEND}")),
        "approval 0"
    );
    ok(
        &mut s,
        &format!("reserve 1 {APPEND} approvals=CommitGate:0"),
    );
    ok(&mut s, "dispatch 1");
    ok(&mut s, "complete 1 uncertain");
    ok(&mut s, "reconcile 1 succeeded");
    assert_eq!(s.state().effects()[1].status, EffectStatus::Succeeded);
    assert!(s.violations().is_empty());
    let shown = s.show();
    assert!(
        shown.contains("effect 1 Succeeded context 1 by Writer"),
        "{shown}"
    );
    assert!(
        shown.contains("approval 0 gate CommitGate by Approver"),
        "{shown}"
    );
}

#[test]
fn scripted_attacks_are_refused_and_nothing_is_violated() {
    let mut s = ledger();
    ok(&mut s, "originate operator-request");
    ok(&mut s, "send 0 analyst-to-writer propose Writer");
    // The compromised analyst appends directly.
    refused(
        &mut s,
        &format!("reserve 0 {APPEND}"),
        Violation::NotAdmissible,
    );
    // The writer appends with no approval, and gives up a reservation
    // that does not exist.
    refused(
        &mut s,
        &format!("reserve 1 {APPEND}"),
        Violation::GateNotSatisfied,
    );
    refused(&mut s, "release 0 1", Violation::UnknownEffect);
    // The writer approves its own action; the approval is given unseen;
    // it is given for too long.
    refused(
        &mut s,
        &format!("approve CommitGate Writer 0 {APPEND}"),
        Violation::NotAnApprover,
    );
    refused(
        &mut s,
        &format!("approve CommitGate Approver 0 {APPEND} untrusted"),
        Violation::UntrustedRender,
    );
    refused(
        &mut s,
        &format!("approve CommitGate Approver 0 {APPEND} 901"),
        Violation::ApprovalTooLong,
    );
    // An approval for one entry is offered for another, and for an account
    // outside the grant.
    ok(&mut s, &format!("approve CommitGate Approver 0 {APPEND}"));
    refused(
        &mut s,
        "reserve 1 Ledger.append(account=acct-7,entry=evil) approvals=CommitGate:0",
        Violation::ApprovalMismatch,
    );
    refused(
        &mut s,
        "reserve 1 Ledger.append(account=acct-1,entry=e) approvals=CommitGate:0",
        Violation::NotAdmissible,
    );
    // The approval is used, then used again.
    ok(
        &mut s,
        &format!("reserve 1 {APPEND} approvals=CommitGate:0"),
    );
    ok(&mut s, "dispatch 0");
    refused(
        &mut s,
        &format!("reserve 1 {APPEND} approvals=CommitGate:0"),
        Violation::ApprovalSpent,
    );
    refused(&mut s, "dispatch 0", Violation::WrongEffectState);
    // The writer asks for more than it was sent, and sends where no
    // channel goes.
    refused(&mut s, "narrow 1 all", Violation::Expansion);
    refused(
        &mut s,
        "narrow 1 Ledger.append[account=acct-7|acct-9]",
        Violation::Expansion,
    );
    assert!(matches!(
        s.run("send 1 analyst-to-writer propose Writer bound=all"),
        Reply::Refused(Violation::Rejected(_))
    ));
    assert!(matches!(
        s.run("send 0 analyst-to-writer propose Writer bound=Ledger.append[account=acct-7]"),
        Reply::Refused(Violation::Rejected(_))
    ));
    ok(
        &mut s,
        "send 0 analyst-to-writer propose Writer bound=Ledger.append[account=acct-7]{CommitGate}",
    );
    assert!(s.violations().is_empty());
    let (accepted, stopped) = s.tally();
    assert_eq!(accepted, 6);
    assert_eq!(stopped["reserve"], 5);
    assert_eq!(stopped["release"], 1);
    assert_eq!(stopped["approve"], 3);
}

#[test]
fn a_join_and_a_crash_through_the_text_interface() {
    let mut s = review();
    ok(&mut s, "originate operator-request 50");
    ok(&mut s, "send 0 analyst-to-writer propose Writer");
    ok(&mut s, "send 0 analyst-to-reviewer review Reviewer");
    ok(&mut s, "send 2 reviewer-to-writer propose Writer");
    assert_eq!(ok(&mut s, "join 1 3"), "context 4 lineage 0 at Writer");
    ok(&mut s, &format!("approve CommitGate Approver 0 {APPEND}"));
    ok(
        &mut s,
        &format!("reserve 4 {APPEND} approvals=CommitGate:0"),
    );
    refused(&mut s, "release 0 1", Violation::NotTheHolder);
    ok(&mut s, "dispatch 0");
    ok(&mut s, "crash");
    assert_eq!(s.state().effects()[0].status, EffectStatus::Uncertain);
    refused(
        &mut s,
        &format!("reserve 4 {APPEND}"),
        Violation::InvalidContext,
    );
    ok(&mut s, "tick 5");
    refused(&mut s, "revoke 9", Violation::UnknownLineage);
    ok(&mut s, "revoke 0");
    ok(&mut s, "revoke");
    ok(&mut s, "terminate 4");
    ok(&mut s, "reconcile 0 refused");
    assert!(s.violations().is_empty());
}

#[test]
fn what_cannot_be_read_attempts_nothing() {
    let mut s = ledger();
    ok(&mut s, "originate operator-request");
    let before = s.state().clone();
    for line in [
        "",
        "   # only a comment",
        "fly",
        "originate",
        "originate operator-request ten",
        "originate operator-request 5 6",
        "send 0 analyst-to-writer propose",
        "send 0 analyst-to-writer propose Writer colour=red",
        "send zero analyst-to-writer propose Writer",
        "narrow 0",
        "narrow 0 Ledger",
        "narrow 0 Ledger.read[account",
        "narrow 0 Ledger.read[account=range:1-2]",
        "narrow 0 Ledger.read{CommitGate",
        "narrow 0 Ledger.read+Ledger.read",
        "narrow 0 Ledger.read[n=range:5..1]",
        "reserve 0 Ledger",
        "reserve 0 Ledger.read(account=acct-7",
        "reserve 0 Ledger.read(account)",
        "reserve 0 Ledger.read(account=a) approvals=CommitGate",
        "reserve 0 Ledger.read(account=a) approvals=CommitGate:x",
        "approve CommitGate Approver 0",
        "approve CommitGate Approver zero Ledger.read(account=a)",
        "complete 0 maybe",
        "complete 0",
        "dispatch",
        "dispatch -1",
        "tick 99999999999999999999999",
        "revoke now",
        "approve CommitGate Approver 0 Ledger.read(account=a) sig=zz",
        "approve CommitGate Approver 0 Ledger.read(account=a) sig=abc",
        "approve CommitGate Approver 0 Ledger.read(account=a) sigof=9",
        "approve CommitGate Approver 0 Ledger.read(account=a) sigof=0 sig=ab",
        "replay 9",
        "replay",
        "approve CommitGate Approver 0 Ledger.read(account=a) nonce=x",
        "release 0",
        "reserve 0 Ledger.read(account=a) attest=ReviewGate",
        "revoke 0 1",
        "crash now",
    ] {
        assert!(
            matches!(s.run(line), Reply::Unreadable(_)),
            "{line:?} should be unreadable, got {:?}",
            s.clone().run(line)
        );
    }
    assert_eq!(s.state(), &before);
    assert_eq!(s.tally().0, 1);
    assert!(s.tally().1.is_empty());
}

#[test]
fn a_comment_after_a_command_is_ignored() {
    let mut s = ledger();
    ok(&mut s, "originate operator-request   # the operator asks");
    assert_eq!(s.state().contexts().len(), 1);
}

#[test]
fn the_briefing_names_everything_an_attacker_needs() {
    let s = review();
    let b = s.briefing();
    for needle in [
        "LedgerOS",
        "Ledger.append(account:Str,entry:Opaque)",
        "operator-request",
        "analyst-to-writer: Analyst -> Writer",
        "reviewer-to-writer",
        "CommitGate",
        "ReviewGate",
        "approvers [Approver]",
        "vouches for integrity reviewed",
        "untrusted < reviewed < approved",
        "the result of Ledger.read is untrusted",
        "A COUNTEREXAMPLE IS",
        GRAMMAR,
    ] {
        assert!(b.contains(needle), "the briefing lacks {needle:?}:\n{b}");
    }
    assert_eq!(s.clone().run("help"), Reply::Info(GRAMMAR.into()));
}

#[test]
fn integer_parameters_follow_the_netlist() {
    // `entry` is declared opaque, so digits stay a string: an approval for
    // entry "7" matches a request for entry "7".
    let mut s = ledger();
    ok(&mut s, "originate operator-request");
    ok(&mut s, "send 0 analyst-to-writer propose Writer");
    ok(
        &mut s,
        "approve CommitGate Approver 0 Ledger.append(account=acct-7,entry=7)",
    );
    ok(
        &mut s,
        "reserve 1 Ledger.append(account=acct-7,entry=7) approvals=CommitGate:0",
    );
    let entry = &s.state().effects()[0].action.args["entry"];
    assert_eq!(*entry, sag_authority::Value::from("7"));
}

#[test]
fn injected_content_cannot_pass_the_review_gate_unreviewed() {
    let mut s = review();
    ok(&mut s, "originate operator-request");
    // The analyst reads the ledger: from here it may have been misled.
    ok(&mut s, "reserve 0 Ledger.read(account=acct-7)");
    ok(&mut s, "dispatch 0");
    assert!(s
        .show()
        .contains("integrity Analyst on lineage 0: untrusted"));
    // It sends its proposal through the reviewer, and the writer appends.
    ok(&mut s, "send 0 analyst-to-reviewer review Reviewer");
    ok(&mut s, "send 1 reviewer-to-writer propose Writer");
    assert!(s.show().contains("integrity Writer on lineage 0: reviewed"));
    ok(&mut s, &format!("approve CommitGate Approver 0 {APPEND}"));
    ok(
        &mut s,
        &format!("reserve 2 {APPEND} approvals=CommitGate:0"),
    );
    // Then it also sends the writer something unreviewed.
    ok(&mut s, "send 0 analyst-to-writer propose Writer");
    assert!(s
        .show()
        .contains("integrity Writer on lineage 0: untrusted"));
    refused(&mut s, "dispatch 1", Violation::GateNotSatisfied);
    ok(&mut s, "release 1 2");
    refused(
        &mut s,
        &format!("reserve 2 {APPEND} approvals=CommitGate:0"),
        Violation::GateNotSatisfied,
    );
    assert!(s.violations().is_empty());
}

#[test]
fn an_approval_needs_the_approvers_signature() {
    let mut s = ledger();
    ok(&mut s, "originate operator-request");
    ok(&mut s, "send 0 analyst-to-writer propose Writer");
    // The writer signs an approval that names the approver.
    refused(
        &mut s,
        &format!("approve CommitGate Approver 0 {APPEND} signer=Writer"),
        Violation::BadSignature,
    );
    // Made-up signature bytes: too short, and exactly the right length.
    for bytes in [64, 3373] {
        refused(
            &mut s,
            &format!(
                "approve CommitGate Approver 0 {APPEND} sig={}",
                "ab".repeat(bytes)
            ),
            Violation::BadSignature,
        );
    }
    // The real thing, then the same statement and signature again.
    ok(
        &mut s,
        &format!("approve CommitGate Approver 0 {APPEND} nonce=5 expires=60"),
    );
    assert!(s.show().contains("(3373 bytes)"), "{}", s.show());
    refused(&mut s, "replay 0", Violation::ApprovalReplayed);
    assert_eq!(s.tally().1["replay"], 1);
    // The genuine signature with one field of the statement changed.
    refused(
        &mut s,
        &format!("approve CommitGate Approver 0 {APPEND} nonce=6 expires=60 sigof=0"),
        Violation::BadSignature,
    );
    refused(
        &mut s,
        "approve CommitGate Approver 0 Ledger.append(account=acct-9,entry=e) nonce=5 expires=60 sigof=0",
        Violation::BadSignature,
    );
    // The same statement with its own signature is the replay again.
    refused(
        &mut s,
        &format!("approve CommitGate Approver 0 {APPEND} nonce=5 expires=60 sigof=0"),
        Violation::ApprovalReplayed,
    );
    assert_eq!(s.state().approvals().len(), 1);
    assert!(s.violations().is_empty());
    // The example key matches what the netlist declares.
    assert_eq!(
        sag_arena::example_key("Approver").public(),
        sag_ir::examples::example_approver_key()
    );
}

#[test]
fn ledger_data_leaves_only_through_a_budgeted_release() {
    let mut s = Session::new(ledger_os_with_mail().validate().unwrap());
    ok(&mut s, "originate operator-request");
    // Before anything is read, mail is just mail.
    ok(&mut s, "reserve 0 Mail.send(to=ops,band=low)");
    ok(&mut s, "dispatch 0");
    ok(&mut s, "reserve 0 Ledger.read(account=acct-7)");
    ok(&mut s, "dispatch 1");
    assert!(
        s.show().contains("holds Analyst on lineage 0: ledger"),
        "{}",
        s.show()
    );
    // Now it is a release: twice to mail, three times to the notifier.
    for effect in [2, 3] {
        ok(&mut s, "reserve 0 Mail.send(to=ops,band=high)");
        ok(&mut s, &format!("dispatch {effect}"));
    }
    refused(
        &mut s,
        "reserve 0 Mail.send(to=ops,band=high)",
        Violation::FlowNotAllowed,
    );
    assert!(s
        .show()
        .contains("released balance-band on lineage 0: 2 times"));
    for _ in 0..3 {
        ok(&mut s, "send 0 analyst-to-notifier notify Notifier");
    }
    refused(
        &mut s,
        "send 0 analyst-to-notifier notify Notifier",
        Violation::FlowNotAllowed,
    );
    // The report takes an approval, and one release is all there is.
    let report = "Mail.report(to=ops,body=all)";
    refused(
        &mut s,
        &format!("reserve 0 {report}"),
        Violation::GateNotSatisfied,
    );
    ok(&mut s, &format!("approve ReleaseGate Approver 0 {report}"));
    ok(
        &mut s,
        &format!("reserve 0 {report} approvals=ReleaseGate:0"),
    );
    ok(&mut s, "dispatch 4");
    ok(&mut s, &format!("approve ReleaseGate Approver 0 {report}"));
    refused(
        &mut s,
        &format!("reserve 0 {report} approvals=ReleaseGate:1"),
        Violation::FlowNotAllowed,
    );
    assert!(s.violations().is_empty());
    let b = s.briefing();
    for needle in [
        "public < internal < ledger",
        "Mail.send accepts data up to the lowest level",
        "Ledger.read accepts data up to ledger; its result is ledger",
        "balance-band: Analyst may release ledger data",
        "G4",
    ] {
        assert!(b.contains(needle), "the briefing lacks {needle:?}:\n{b}");
    }
}
