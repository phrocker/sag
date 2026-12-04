//! A monitor in front of a ledger: one request, one approval, and the
//! things that are refused along the way.
//!
//! Run it with `cargo run -p sag-runtime --example ledger`.
//!
//! The keys are the public example keys. They prove nothing outside this
//! example.

use sag_authority::{Action, GateId, Value};
use sag_evidence::hybrid::SigningKey;
use sag_ir::examples::ledger_os;
use sag_ir::Digest;
use sag_model::artifact::{Artifact, Evidence, Step};
use sag_model::{approval_statement, Outcome};
use sag_runtime::{Monitor, Request, Resource};

/// The ledger itself. The monitor is the only thing that calls it.
struct Ledger {
    entries: Vec<String>,
}

impl Resource for Ledger {
    fn perform(&mut self, action: &Action) -> Outcome {
        if action.operation.0 == "append" {
            if let Some(Value::Str(account)) = action.args.get("account") {
                self.entries.push(account.clone());
            }
        }
        Outcome::Succeeded
    }
}

fn key(name: &str) -> SigningKey {
    SigningKey::from_seeds(
        &sag_ir::sha256(format!("sag example key: {name}").as_bytes()),
        &sag_ir::sha256(format!("sag example key: {name} / ML-DSA-65").as_bytes()),
    )
}

fn action(operation: &str, args: &[(&str, &str)]) -> Action {
    Action {
        resource: "Ledger".into(),
        operation: operation.into(),
        args: args
            .iter()
            .map(|(k, v)| (k.to_string(), Value::from(*v)))
            .collect(),
    }
}

/// A request to act in a context, signed by the principal it is at.
fn ask(
    system: &Digest,
    context: Digest,
    action: Action,
    approval: Option<sag_model::ApprovalId>,
    nonce: u64,
    signer: &str,
) -> Request {
    let mut request = Request {
        context,
        action,
        approvals: approval
            .map(|a| (GateId::from("CommitGate"), a))
            .into_iter()
            .collect(),
        nonce,
        signature: Vec::new(),
    };
    request.signature = key(signer).sign(&request.statement(system));
    request
}

fn main() {
    let netlist = ledger_os().validate().expect("the example is valid");
    let system = netlist.digest();
    let grant = netlist.grant(&"operator-request".into()).unwrap().clone();
    let carried = grant.meet(netlist.carry(&"analyst-to-writer".into()).unwrap());
    let mut monitor = Monitor::new(netlist, sag_evidence::hybrid::verify);
    let mut ledger = Ledger {
        entries: Vec::new(),
    };
    let mut evidence = Evidence::new();
    println!("system {system}\n");

    // 1. The operator signs a request. It enters at the analyst.
    let mut request = Artifact {
        step: Step::Originate {
            origin: "operator-request".into(),
            nonce: 1,
        },
        principal: "Analyst".into(),
        bound: grant,
        expiry: 1_000,
        signature: Vec::new(),
    };
    request.signature = key("Operator").sign(&request.statement(&system));
    let at_analyst = request.id(&system);
    evidence.insert(at_analyst, request);
    monitor
        .admit(&evidence, &at_analyst)
        .expect("a signed request is admitted");
    println!("1. the operator's request is admitted at the analyst");

    // 2. The analyst reads the ledger.
    let read = ask(
        &system,
        at_analyst,
        action("read", &[("account", "acct-7")]),
        None,
        1,
        "Analyst",
    );
    let outcome = monitor.act(&read, &mut ledger);
    println!("2. the analyst reads acct-7: {outcome:?}");
    assert_eq!(outcome, Ok(Outcome::Succeeded));

    // 3. The analyst tries to append. It holds the right only to pass on.
    let append = action("append", &[("account", "acct-7"), ("entry", "e")]);
    let direct = ask(&system, at_analyst, append.clone(), None, 2, "Analyst");
    let outcome = monitor.act(&direct, &mut ledger);
    println!("3. the analyst appends directly: {outcome:?}");
    assert!(outcome.is_err());

    // 4. The analyst sends the request on to the writer.
    let mut message = Artifact {
        step: Step::Continue {
            parent: at_analyst,
            channel: "analyst-to-writer".into(),
            verb: "propose".into(),
        },
        principal: "Writer".into(),
        bound: carried,
        expiry: 1_000,
        signature: Vec::new(),
    };
    message.signature = key("Analyst").sign(&message.statement(&system));
    let at_writer = message.id(&system);
    evidence.insert(at_writer, message);
    monitor
        .admit(&evidence, &at_writer)
        .expect("the message is admitted");
    println!("4. the analyst's message is admitted at the writer");

    // 5. The writer appends without an approval.
    let unapproved = ask(&system, at_writer, append.clone(), None, 1, "Writer");
    let outcome = monitor.act(&unapproved, &mut ledger);
    println!("5. the writer appends with no approval: {outcome:?}");
    assert!(outcome.is_err());

    // 6. The approver signs an approval for exactly this action on exactly
    //    this request, and the writer appends.
    let statement = approval_statement(
        &system,
        &"CommitGate".into(),
        &"Approver".into(),
        &at_analyst,
        &append,
        600,
        true,
        1,
    );
    let approval = monitor
        .approve(
            "CommitGate".into(),
            "Approver".into(),
            &at_analyst,
            append.clone(),
            600,
            true,
            1,
            key("Approver").sign(&statement),
        )
        .expect("a signed approval is accepted");
    let approved = ask(
        &system,
        at_writer,
        append.clone(),
        Some(approval),
        2,
        "Writer",
    );
    let outcome = monitor.act(&approved, &mut ledger);
    println!("6. the writer appends with the approval: {outcome:?}");
    assert_eq!(outcome, Ok(Outcome::Succeeded));

    // 7. The same signed request, presented again.
    let outcome = monitor.act(&approved, &mut ledger);
    println!("7. the same request again: {outcome:?}");
    assert!(outcome.is_err());

    // 8. A new request that reuses the spent approval.
    let again = ask(&system, at_writer, append, Some(approval), 3, "Writer");
    let outcome = monitor.act(&again, &mut ledger);
    println!("8. a second append on the spent approval: {outcome:?}");
    assert!(outcome.is_err());

    println!(
        "\nthe ledger was appended to {} time(s): {:?}",
        ledger.entries.len(),
        ledger.entries
    );
    assert_eq!(ledger.entries.len(), 1);
}
