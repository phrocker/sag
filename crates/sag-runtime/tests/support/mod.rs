//! Shared helpers for the monitor tests: example keys, evidence builders
//! and a resource that records what it was asked to do.
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::HashMap;

use sag_authority::{Action, Authority, GateId, Value};
use sag_evidence::hybrid::SigningKey;
use sag_ir::{Digest, ValidNetlist, VerifyingKey};
use sag_model::artifact::{Artifact, Evidence, Step};
use sag_model::{approval_statement, properties, ApprovalId, Outcome};
use sag_runtime::{Monitor, Refused, Request, Resource};

// ---- keys and signatures ----

pub fn key_of(name: &str) -> SigningKey {
    SigningKey::from_seeds(
        &sag_ir::sha256(format!("sag example key: {name}").as_bytes()),
        &sag_ir::sha256(format!("sag example key: {name} / ML-DSA-65").as_bytes()),
    )
}

type Verified = RefCell<HashMap<(Vec<u8>, Vec<u8>, Vec<u8>), bool>>;
type Signed = RefCell<HashMap<(String, Vec<u8>), Vec<u8>>>;

thread_local! {
    // Signing and verifying are pure. Remembering the answers changes how
    // long the tests take and nothing else.
    static VERIFIED: Verified = RefCell::new(HashMap::new());
    static SIGNED: Signed = RefCell::new(HashMap::new());
}

pub fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
    let question = (
        sag_ir::encode::to_bytes(key),
        message.to_vec(),
        signature.to_vec(),
    );
    VERIFIED.with(|seen| {
        *seen
            .borrow_mut()
            .entry(question)
            .or_insert_with(|| sag_evidence::hybrid::verify(key, message, signature))
    })
}

pub fn sign(signer: &str, message: &[u8]) -> Vec<u8> {
    SIGNED.with(|seen| {
        seen.borrow_mut()
            .entry((signer.to_string(), message.to_vec()))
            .or_insert_with(|| key_of(signer).sign(message))
            .clone()
    })
}

// ---- building evidence, approvals and requests ----

pub fn sealed(
    system: &Digest,
    step: Step,
    principal: &str,
    bound: Authority,
    expiry: u64,
    signer: &str,
) -> Artifact {
    let mut a = Artifact {
        step,
        principal: principal.into(),
        bound,
        expiry,
        signature: Vec::new(),
    };
    a.signature = sign(signer, &a.statement(system));
    a
}

pub fn file(evidence: &mut Evidence, system: &Digest, a: Artifact) -> Digest {
    let id = a.id(system);
    evidence.insert(id, a);
    id
}

pub fn grant(n: &ValidNetlist) -> Authority {
    n.grant(&"operator-request".into()).unwrap().clone()
}

/// The operator starts a request at the full grant, good until `expiry`.
pub fn origin(n: &ValidNetlist, evidence: &mut Evidence, nonce: u64, expiry: u64) -> Digest {
    let step = Step::Originate {
        origin: "operator-request".into(),
        nonce,
    };
    let a = sealed(&n.digest(), step, "Analyst", grant(n), expiry, "Operator");
    file(evidence, &n.digest(), a)
}

/// `from` sends the context `parent` on, with everything the channel may
/// carry of `held`.
#[allow(clippy::too_many_arguments)]
pub fn sent(
    n: &ValidNetlist,
    evidence: &mut Evidence,
    parent: Digest,
    from: &str,
    held: &Authority,
    channel: &str,
    verb: &str,
    to: &str,
) -> Digest {
    let step = Step::Continue {
        parent,
        channel: channel.into(),
        verb: verb.into(),
    };
    let bound = held.meet(n.carry(&channel.into()).unwrap());
    let expiry = evidence[&parent].expiry;
    let a = sealed(&n.digest(), step, to, bound, expiry, from);
    file(evidence, &n.digest(), a)
}

pub fn action(resource: &str, operation: &str, args: &[(&str, &str)]) -> Action {
    Action {
        resource: resource.into(),
        operation: operation.into(),
        args: args
            .iter()
            .map(|(k, v)| (k.to_string(), Value::from(*v)))
            .collect(),
    }
}

pub fn read() -> Action {
    action("Ledger", "read", &[("account", "acct-7")])
}

pub fn append(account: &str) -> Action {
    action("Ledger", "append", &[("account", account), ("entry", "e")])
}

/// A request to act, signed by `signer`.
pub fn ask(
    m: &Monitor,
    context: Digest,
    action: Action,
    approvals: &[(&str, ApprovalId)],
    nonce: u64,
    signer: &str,
) -> Request {
    let mut r = Request {
        context,
        action,
        approvals: approvals
            .iter()
            .map(|(g, a)| (GateId::from(*g), *a))
            .collect(),
        nonce,
        signature: Vec::new(),
    };
    r.signature = sign(signer, &r.statement(&m.system()));
    r
}

/// `signer` signs an approval naming `approver`, and presents it.
#[allow(clippy::too_many_arguments)]
pub fn approve(
    m: &mut Monitor,
    gate: &str,
    approver: &str,
    request: &Digest,
    a: &Action,
    expires: u64,
    nonce: u64,
    signer: &str,
) -> Result<ApprovalId, Refused> {
    let statement = approval_statement(
        &m.system(),
        &gate.into(),
        &approver.into(),
        request,
        a,
        expires,
        true,
        nonce,
    );
    m.approve(
        gate.into(),
        approver.into(),
        request,
        a.clone(),
        expires,
        true,
        nonce,
        sign(signer, &statement),
    )
}

/// A resource that does what it is told and remembers it.
pub struct Recorder {
    pub performed: Vec<Action>,
    pub answer: Outcome,
}

impl Recorder {
    pub fn new() -> Self {
        Recorder {
            performed: Vec::new(),
            answer: Outcome::Succeeded,
        }
    }
}

impl Resource for Recorder {
    fn perform(&mut self, action: &Action) -> Outcome {
        self.performed.push(action.clone());
        self.answer
    }
}

pub fn monitor(n: &ValidNetlist) -> Monitor {
    Monitor::new(n.clone(), verify)
}

/// Checks everything that should always hold of a monitor and the
/// resource behind it.
pub fn sound(m: &Monitor, r: &Recorder) {
    properties::check(m.state()).unwrap();
    // The resource was asked for exactly the effects the model sent, in
    // order, and for nothing else.
    let mut sent: Vec<_> = m
        .state()
        .effects()
        .iter()
        .filter_map(|e| e.dispatched.map(|stamp| (stamp.sequence, e.action.clone())))
        .collect();
    sent.sort_by_key(|(sequence, _)| *sequence);
    let sent: Vec<Action> = sent.into_iter().map(|(_, a)| a).collect();
    assert_eq!(r.performed, sent, "the resource and the record disagree");
}

/// A request that has reached the writer, with the evidence for it.
pub fn at_writer(n: &ValidNetlist) -> (Monitor, Evidence, Digest, Digest) {
    let mut e = Evidence::new();
    let analyst = origin(n, &mut e, 1, 100);
    let writer = sent(
        n,
        &mut e,
        analyst,
        "Analyst",
        &grant(n),
        "analyst-to-writer",
        "propose",
        "Writer",
    );
    let mut m = monitor(n);
    m.admit(&e, &writer).unwrap();
    (m, e, analyst, writer)
}
