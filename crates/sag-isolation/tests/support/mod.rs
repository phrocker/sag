//! A system, keys and a fake cloud for the runner's tests.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sag_evidence::hybrid::SigningKey;
use sag_ir::{Digest, ValidNetlist};
use sag_isolation::fake::FakeCloud;
use sag_isolation::host::{self, LOCK_VERIFIED};
pub use sag_isolation::system::{runner_system, Keys, Roles};
use sag_isolation::{
    Approve, Ask, Cidr, Config, EgressPolicy, Output, Placement, Proxy, RunSpec, Runner, Sign,
};
use sag_model::artifact::Evidence;

pub fn key(name: &str) -> SigningKey {
    SigningKey::from_seeds(
        &sag_ir::sha256(format!("sag-isolation test key: {name}").as_bytes()),
        &sag_ir::sha256(format!("sag-isolation test key: {name} / ML-DSA-65").as_bytes()),
    )
}

pub struct Signer(pub SigningKey);

impl Sign for Signer {
    fn sign(&self, statement: &[u8]) -> Vec<u8> {
        self.0.sign(statement)
    }
}

/// An approver that signs with a key, counts what it was asked, and can
/// be told to say no.
pub struct Approver {
    pub key: SigningKey,
    pub asked: Arc<Mutex<Vec<Ask>>>,
    pub refuse: Arc<Mutex<Option<String>>>,
}

impl Approve for Approver {
    fn approve(&self, ask: &Ask) -> Result<Vec<u8>, String> {
        self.asked.lock().unwrap().push(ask.clone());
        match self.refuse.lock().unwrap().clone() {
            Some(why) => Err(why),
            None => Ok(self.key.sign(&ask.statement)),
        }
    }
}

pub fn system(engagement: &str) -> ValidNetlist {
    runner_system(
        engagement,
        1,
        &Roles::default(),
        Keys {
            operator: key("Operator").public(),
            controller: key("Controller").public(),
            approver: key("Approver").public(),
        },
        900,
        false,
    )
    .validate()
    .expect("the runner system is valid")
}

/// The engagement's request, signed by the operator.
pub fn request(netlist: &ValidNetlist, nonce: u64, expiry: u64) -> (Evidence, Digest) {
    let operator = key("Operator");
    sag_isolation::system::originate(netlist, &Roles::default(), nonce, expiry, &|m| {
        operator.sign(m)
    })
    .expect("the system has the origin")
}

pub fn config() -> Config {
    Config {
        poll: Duration::ZERO,
        poll_attempts: 3,
        ..Config::gcp()
    }
}

/// What the fake machine prints for the scripts the runner sends.
pub fn cloud() -> FakeCloud {
    let mut cloud = FakeCloud::new();
    cloud.replies = vec![
        (
            "getent ahostsv4".into(),
            Output {
                exit_code: Some(0),
                stdout: "PIN proxy.golang.org 142.250.1.1\nPIN sum.golang.org 142.250.1.2\nPIN github.com 140.82.112.3\nPIN us-central1.gce.archive.ubuntu.com 34.1.2.3\nPIN evil.example 6.6.6.6\nPIN github.com 169.254.169.254\nPIN github.com 10.0.0.5\n".into(),
                stderr: String::new(),
            },
        ),
        (
            LOCK_VERIFIED.into(),
            Output {
                exit_code: Some(0),
                stdout: format!("{LOCK_VERIFIED}\n"),
                stderr: String::new(),
            },
        ),
    ];
    cloud
}

pub struct Rig {
    pub runner: Runner<FakeCloud>,
    pub netlist: ValidNetlist,
    pub request: Digest,
    pub asked: Arc<Mutex<Vec<Ask>>>,
    pub refuse: Arc<Mutex<Option<String>>>,
    pub clock: Arc<AtomicU64>,
}

pub fn rig_with(engagement: &str, controller: &str, approver: &str) -> Rig {
    let netlist = system(engagement);
    let (evidence, request) = request(&netlist, 1, 100_000);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let refuse = Arc::new(Mutex::new(None));
    let clock = Arc::new(AtomicU64::new(1_000));
    let tick = clock.clone();
    let runner = Runner::new(
        cloud(),
        netlist.clone(),
        sag_evidence::hybrid::verify,
        &evidence,
        request,
        Box::new(Signer(key(controller))),
        Box::new(Approver {
            key: key(approver),
            asked: asked.clone(),
            refuse: refuse.clone(),
        }),
        Box::new(move || tick.load(Ordering::SeqCst)),
        config(),
    )
    .expect("the runner is set up");
    Rig {
        runner,
        netlist,
        request,
        asked,
        refuse,
        clock,
    }
}

pub fn rig() -> Rig {
    rig_with("engagement-one", "Controller", "Approver")
}

pub fn spec() -> RunSpec {
    RunSpec {
        tools: vec!["nuclei".into()],
        placement: Placement {
            region: "us-central1".into(),
            zone: "us-central1-a".into(),
        },
        max_lifetime: Duration::from_secs(3600),
    }
}

pub fn cidr(text: &str) -> Cidr {
    Cidr::parse(text).unwrap()
}

/// A policy like the one an engagement produces: its targets allowed, the
/// special ranges denied.
pub fn policy() -> EgressPolicy {
    EgressPolicy::new(
        [cidr("93.184.216.34/32"), cidr("198.51.100.0/24")],
        [
            "169.254.0.0/16",
            "127.0.0.0/8",
            "100.64.0.0/10",
            "224.0.0.0/4",
            "0.0.0.0/8",
            "::1/128",
            "fe80::/10",
            "fc00::/7",
            "ff00::/8",
        ]
        .map(cidr),
    )
}

pub fn proxy() -> Proxy {
    Proxy {
        binary: b"\x7fELF-not-really".to_vec(),
        scope: b"engagement = \"engagement-one\"\n".to_vec(),
        args: vec![
            "proxy".into(),
            "--scope".into(),
            "{scope}".into(),
            "--port".into(),
            "{port}".into(),
        ],
    }
}

/// The beginning of every name of the run `id` under the test system.
pub fn prefix_of(id: &str) -> String {
    let digest = system("engagement-one").digest().to_string();
    format!("sagrun-{}-{id}", &digest[..8])
}

pub fn network_of(id: &str) -> String {
    format!("{}-net", prefix_of(id))
}

pub fn machine_of(id: &str) -> String {
    format!("{}-vm", prefix_of(id))
}

pub fn host_home() -> &'static str {
    host::HOME
}
