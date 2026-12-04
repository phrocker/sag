//! The canonical encoding and the netlist digest, under stress.
//!
//! The property that matters is injectivity: two different values must
//! never encode to the same bytes, or a signature over one would cover the
//! other. Nothing here proves that. These tests attack it from four sides:
//!
//! * exact bytes for the primitives, so the format cannot drift unnoticed;
//! * pairs that an encoder which merely concatenates would confuse;
//! * well over a hundred single-point variations of the example netlists,
//!   each of which must change the digest, and all of which must differ
//!   from one another. This is the test that catches a forgotten field;
//! * a few thousand random actions, atoms, constraints and authorities
//!   drawn from a small alphabet, where every pair must encode equally
//!   exactly when the two values are equal.
//!
//! Runs are deterministic: the generator is seeded.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use sag_authority::{
    Action, Atom, Authority, Constraint, GateId, OperationId, Privilege, ResourceId, Value,
};
use sag_ir::encode::{to_bytes, Encode, Encoder, NETLIST_DOMAIN};
use sag_ir::examples::{ledger_os, ledger_os_with_review};
use sag_ir::{
    sha256, Channel, ChannelId, Declassifier, DeclassifierKind, Digest, FlowTarget, Gate,
    GatePredicate, Identity, Instance, Invariant, Join, Netlist, Operation, Origin, ParamType,
    Principal, PrincipalId, Resource, Sink, VerifyingKey,
};

// ---- exact bytes ----

fn written(f: impl FnOnce(&mut Encoder)) -> Vec<u8> {
    let mut e = Encoder::new();
    f(&mut e);
    e.finish()
}

#[test]
fn primitives_have_fixed_bytes() {
    assert_eq!(written(|_| {}), Vec::<u8>::new());
    assert_eq!(written(|e| e.u8(7)), [7]);
    assert_eq!(written(|e| e.u32(0x0102_0304)), [1, 2, 3, 4]);
    assert_eq!(
        written(|e| e.u64(0x0102_0304_0506_0708)),
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(written(|e| e.i64(1)), [0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        written(|e| e.i64(-2)),
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]
    );
    assert_eq!(written(|e| e.bool(false)), [0]);
    assert_eq!(written(|e| e.bool(true)), [1]);
    assert_eq!(written(|e| e.bytes(b"")), [0; 8]);
    assert_eq!(
        written(|e| e.bytes(&[9, 8])),
        [0, 0, 0, 0, 0, 0, 0, 2, 9, 8]
    );
    assert_eq!(
        written(|e| e.str("ab")),
        [0, 0, 0, 0, 0, 0, 0, 2, b'a', b'b']
    );
    // Strings are counted in bytes, not characters.
    assert_eq!(
        written(|e| e.str("é")),
        [0, 0, 0, 0, 0, 0, 0, 2, 0xc3, 0xa9]
    );
    assert_eq!(written(|e| e.domain(b"AB\0")), [b'A', b'B', 0]);
}

#[test]
fn options_and_sequences_have_fixed_bytes() {
    assert_eq!(written(|e| e.option(None::<u8>, |e, v| e.u8(v))), [0]);
    assert_eq!(written(|e| e.option(Some(5u8), |e, v| e.u8(v))), [1, 5]);

    assert_eq!(written(|e| e.seq([0u8; 0], |e, v| e.u8(v))), [0; 8]);
    assert_eq!(
        written(|e| e.seq([4u8, 5, 6], |e, v| e.u8(v))),
        [0, 0, 0, 0, 0, 0, 0, 3, 4, 5, 6]
    );
    assert_eq!(
        written(|e| e.map([(1u8, 2u8), (3, 4)], |e, k, v| {
            e.u8(k);
            e.u8(v);
        })),
        [0, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4]
    );

    // A sequence inside a sequence, after other data: each count lands in
    // front of its own items.
    let nested = written(|e| {
        e.u8(0xaa);
        e.seq([vec![1u8], vec![], vec![2, 3]], |e, inner| {
            e.seq(inner, |e, v| e.u8(v));
        });
        e.u8(0xbb);
    });
    let mut expected = vec![0xaa];
    expected.extend([0, 0, 0, 0, 0, 0, 0, 3]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 1, 1]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 0]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 2, 2, 3]);
    expected.push(0xbb);
    assert_eq!(nested, expected);

    // The count is what was written, even when the iterator cannot say in
    // advance how many items it has.
    assert_eq!(
        written(|e| e.seq((0u8..10).filter(|v| v % 4 == 0), |e, v| e.u8(v))),
        [0, 0, 0, 0, 0, 0, 0, 3, 0, 4, 8]
    );
}

#[test]
fn encoder_reports_its_bytes() {
    let mut e = Encoder::new();
    e.u8(1);
    e.value("x");
    e.value(&7u32);
    e.value(&8u64);
    e.value(&-1i64);
    e.value(&true);
    let expected = [
        vec![1],
        vec![0, 0, 0, 0, 0, 0, 0, 1, b'x'],
        vec![0, 0, 0, 7],
        vec![0, 0, 0, 0, 0, 0, 0, 8],
        vec![0xff; 8],
        vec![1],
    ]
    .concat();
    assert_eq!(e.as_bytes(), expected);
    assert_eq!(e.finish(), expected);
}

#[test]
fn authority_values_have_fixed_bytes() {
    assert_eq!(to_bytes(&Value::Int(1)), [0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        to_bytes(&Value::from("a")),
        [1, 0, 0, 0, 0, 0, 0, 0, 1, b'a']
    );
    assert_eq!(
        to_bytes(&ResourceId::from("r")),
        [0, 0, 0, 0, 0, 0, 0, 1, b'r']
    );
    assert_eq!(to_bytes(&Atom::empty()), [0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        to_bytes(&Atom::range(1, 2)),
        [1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]
    );
    assert_eq!(
        to_bytes(&Atom::prefix("p")),
        [2, 0, 0, 0, 0, 0, 0, 0, 1, b'p']
    );
    assert_eq!(to_bytes(&Constraint::empty()), [0]);
    assert_eq!(to_bytes(&Constraint::any()), [1, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(to_bytes(&Authority::none()), [0; 8]);

    let p = Privilege::new("r", "o", Constraint::any(), [GateId::from("g")]).unwrap();
    let expected = [
        vec![0, 0, 0, 0, 0, 0, 0, 1, b'r'],
        vec![0, 0, 0, 0, 0, 0, 0, 1, b'o'],
        vec![1, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0, 0, 0, 0, 0, 0, 0, 1],
        vec![0, 0, 0, 0, 0, 0, 0, 1, b'g'],
    ]
    .concat();
    assert_eq!(to_bytes(&p), expected);
    let a = Authority::from_privileges([p]).unwrap();
    assert_eq!(
        to_bytes(&a),
        [vec![0, 0, 0, 0, 0, 0, 0, 1], expected].concat()
    );
}

// ---- the netlist: determinism, prefix, golden digest ----

#[test]
fn encoding_is_deterministic() {
    assert_eq!(ledger_os().encode(), ledger_os().encode());
    assert_eq!(ledger_os().digest(), ledger_os().digest());
    let n = ledger_os_with_review();
    assert_eq!(n.encode(), n.clone().encode());
    assert_ne!(ledger_os().encode(), ledger_os_with_review().encode());
    assert_ne!(ledger_os().digest(), ledger_os_with_review().digest());
}

#[test]
fn encoding_starts_with_the_domain_and_the_schema() {
    assert_eq!(NETLIST_DOMAIN, b"SAG-NETLIST\0");
    let mut n = ledger_os();
    n.schema = 0x0a0b_0c0d;
    let bytes = n.encode();
    let mut expected = b"SAG-NETLIST\0".to_vec();
    expected.extend([0x0a, 0x0b, 0x0c, 0x0d]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 8]);
    expected.extend(b"LedgerOS");
    expected.extend([0, 0, 0, 1]);
    assert_eq!(&bytes[..expected.len()], expected);
    assert_eq!(bytes, to_bytes(&n));
}

#[test]
fn digest_is_sha256_of_the_whole_encoding() {
    for n in [ledger_os(), ledger_os_with_review(), with_declassifiers()] {
        let bytes = n.encode();
        assert_eq!(n.digest(), Digest(sha256(&bytes)));
        assert_eq!(n.digest(), Digest::of(&bytes));
        let valid = n.clone().validate().expect("the examples are valid");
        assert_eq!(valid.digest(), n.digest());
    }
}

/// The digest of `ledger_os()`, pinned.
///
/// This value must change only when the example netlist or the encoding
/// changes on purpose. If it changes for any other reason, every digest
/// and signature made before the change stops verifying.
///
/// The value pinned before approver keys and channel endorsements were
/// added to the netlist was reproduced once by a separate Python script
/// that writes the bytes from the format description in `encode.rs` and
/// hashes them with `hashlib`. This value has not been re-derived that
/// way. The encoding is 9473 bytes.
#[test]
fn golden_digest_of_ledger_os() {
    assert_eq!(ledger_os().encode().len(), 9473);
    assert_eq!(
        ledger_os().digest().to_string(),
        "e934de84b189c3a76b870c6a4aae778589af948b59b2077a5575175b5dcfa34f"
    );
}

// ---- sensitivity: single-point variations ----

fn privilege(resource: &str, operation: &str, c: Constraint, gates: &[&str]) -> Privilege {
    Privilege::new(
        resource,
        operation,
        c,
        gates.iter().map(|g| GateId::from(*g)),
    )
    .expect("test constraints are not empty")
}

fn authority<const N: usize>(privileges: [Privilege; N]) -> Authority {
    Authority::from_privileges(privileges).expect("test authorities name each operation once")
}

fn two_accounts() -> Constraint {
    Constraint::any().with("account", Atom::one_of(["acct-7", "acct-9"]))
}

fn rename<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, from: K, to: K) {
    let v = map.remove(&from).expect("the entry to rename exists");
    assert!(map.insert(to, v).is_none());
}

fn operation<'a>(n: &'a mut Netlist, resource: &str, operation: &str) -> &'a mut Operation {
    n.resources
        .get_mut(&ResourceId::from(resource))
        .expect("resource exists")
        .operations
        .get_mut(&OperationId::from(operation))
        .expect("operation exists")
}

fn gate<'a>(n: &'a mut Netlist, name: &str) -> &'a mut Gate {
    n.gates.get_mut(&GateId::from(name)).expect("gate exists")
}

fn origin(n: &mut Netlist) -> &mut Origin {
    n.origins
        .get_mut(&"operator-request".into())
        .expect("origin exists")
}

fn channel<'a>(n: &'a mut Netlist, name: &str) -> &'a mut Channel {
    n.channels
        .get_mut(&ChannelId::from(name))
        .expect("channel exists")
}

fn replace_invariant(n: &mut Netlist, old: Invariant, new: Invariant) {
    assert!(n.invariants.remove(&old), "the invariant to replace exists");
    assert!(n.invariants.insert(new));
}

fn never_direct() -> Invariant {
    Invariant::NeverDirect {
        principal: "Analyst".into(),
        resource: "Ledger".into(),
        operation: "append".into(),
    }
}

fn never_causes(principal: &str, resource: &str, operation: &str, gate: &str) -> Invariant {
    Invariant::NeverCausesWithout {
        principal: principal.into(),
        resource: resource.into(),
        operation: operation.into(),
        gate: gate.into(),
    }
}

fn never_flows() -> Invariant {
    Invariant::NeverFlowsTo {
        label: "ledger".into(),
        to: FlowTarget::AcceptingAtMost("public".into()),
    }
}

fn typed_declassifier() -> Declassifier {
    Declassifier {
        principal: "Analyst".into(),
        from_label: "ledger".into(),
        to: Sink::Operation("Model".into(), "band".into()),
        kind: DeclassifierKind::TypedField {
            bits_per_release: 8,
        },
        releases_per_lineage: 4,
    }
}

fn human_declassifier() -> Declassifier {
    Declassifier {
        principal: "Writer".into(),
        from_label: "internal".into(),
        to: Sink::Channel("analyst-to-writer".into()),
        kind: DeclassifierKind::Human {
            gate: "CommitGate".into(),
        },
        releases_per_lineage: 1,
    }
}

/// `ledger_os_with_review()` plus one declassifier of each kind, so that
/// every field of a declassifier can be varied.
fn with_declassifiers() -> Netlist {
    let mut n = ledger_os_with_review();
    // Where a field release goes: one number and nothing else.
    n.resources
        .entry("Model".into())
        .or_default()
        .operations
        .insert(
            "band".into(),
            Operation {
                params: BTreeMap::from([("level".to_string(), ParamType::Int)]),
                ..Operation::default()
            },
        );
    n.declassifiers
        .insert("summary".into(), typed_declassifier());
    n.declassifiers
        .insert("release".into(), human_declassifier());
    n
}

struct Variant {
    name: String,
    base: usize,
    netlist: Netlist,
}

struct Variants {
    bases: Vec<Netlist>,
    out: Vec<Variant>,
}

impl Variants {
    /// Records `bases[base]` with `change` applied.
    fn add(&mut self, base: usize, name: &str, change: impl FnOnce(&mut Netlist)) {
        let mut netlist = self.bases[base].clone();
        change(&mut netlist);
        self.out.push(Variant {
            name: format!("{base}: {name}"),
            base,
            netlist,
        });
    }
}

const PLAIN: usize = 0;
const REVIEW: usize = 1;
const DECLASS: usize = 2;

/// Many netlists, each one small change away from an example.
fn variants() -> Variants {
    let mut v = Variants {
        bases: vec![ledger_os(), ledger_os_with_review(), with_declassifiers()],
        out: Vec::new(),
    };

    // -- top level --
    v.add(REVIEW, "system name", |n| n.system = "LedgerOS2".into());
    v.add(REVIEW, "system name empty", |n| n.system = String::new());
    v.add(REVIEW, "version", |n| n.version = 2);
    v.add(REVIEW, "schema", |n| n.schema = 2);
    v.add(REVIEW, "schema and version swapped", |n| {
        n.schema = 7;
        n.version = 1;
    });
    v.add(REVIEW, "version and schema swapped", |n| {
        n.schema = 1;
        n.version = 7;
    });

    // -- labels --
    for i in 0..3 {
        v.add(REVIEW, &format!("confidentiality label {i}"), |n| {
            n.labels.confidentiality[i].push('x');
        });
        v.add(REVIEW, &format!("integrity label {i}"), |n| {
            n.labels.integrity[i].push('x');
        });
    }
    v.add(REVIEW, "confidentiality order", |n| {
        n.labels.confidentiality.swap(0, 1);
    });
    v.add(REVIEW, "confidentiality order, other pair", |n| {
        n.labels.confidentiality.swap(1, 2);
    });
    v.add(REVIEW, "integrity order", |n| n.labels.integrity.swap(0, 2));
    v.add(REVIEW, "confidentiality label added", |n| {
        n.labels.confidentiality.push("secret".into());
    });
    v.add(REVIEW, "confidentiality label removed", |n| {
        n.labels.confidentiality.remove(1);
    });
    v.add(REVIEW, "integrity label added", |n| {
        n.labels.integrity.push("secret".into());
    });
    v.add(REVIEW, "integrity label removed", |n| {
        n.labels.integrity.pop();
    });
    v.add(REVIEW, "label moved between the two orders", |n| {
        let moved = n.labels.confidentiality.pop().unwrap();
        n.labels.integrity.insert(0, moved);
    });
    v.add(REVIEW, "label moved the other way", |n| {
        let moved = n.labels.integrity.remove(0);
        n.labels.confidentiality.push(moved);
    });
    v.add(REVIEW, "two labels merged", |n| {
        let last = n.labels.confidentiality.pop().unwrap();
        n.labels.confidentiality.last_mut().unwrap().push_str(&last);
    });

    // -- principals --
    v.add(REVIEW, "principal added", |n| {
        n.principals.insert(
            "Auditor".into(),
            Principal {
                identity: Identity::Measured,
                instance: Instance::PerRequest,
                key: None,
            },
        );
    });
    v.add(REVIEW, "key added", |n| {
        n.principals.get_mut(&"Writer".into()).unwrap().key = Some(key_filled(7, 1952));
    });
    v.add(REVIEW, "all-zero key added", |n| {
        n.principals.get_mut(&"Writer".into()).unwrap().key = Some(key_filled(0, 1952));
    });
    v.add(REVIEW, "key removed", |n| {
        n.principals.get_mut(&"Approver".into()).unwrap().key = None;
    });
    v.add(REVIEW, "classical half changed in its last bit", |n| {
        let VerifyingKey::Ed25519MlDsa65 { ed25519, .. } = approver_key(n);
        ed25519[31] ^= 1;
    });
    v.add(REVIEW, "post-quantum half changed in its last bit", |n| {
        let VerifyingKey::Ed25519MlDsa65 { ml_dsa_65, .. } = approver_key(n);
        *ml_dsa_65.last_mut().unwrap() ^= 1;
    });
    v.add(REVIEW, "post-quantum half changed in its first bit", |n| {
        let VerifyingKey::Ed25519MlDsa65 { ml_dsa_65, .. } = approver_key(n);
        ml_dsa_65[0] ^= 0x80;
    });
    v.add(REVIEW, "post-quantum half shortened by a byte", |n| {
        let VerifyingKey::Ed25519MlDsa65 { ml_dsa_65, .. } = approver_key(n);
        ml_dsa_65.pop();
    });
    v.add(REVIEW, "post-quantum half emptied", |n| {
        let VerifyingKey::Ed25519MlDsa65 { ml_dsa_65, .. } = approver_key(n);
        ml_dsa_65.clear();
    });
    v.add(
        REVIEW,
        "a byte moved from one half's end to nowhere and a zero added",
        |n| {
            let VerifyingKey::Ed25519MlDsa65 { ml_dsa_65, .. } = approver_key(n);
            ml_dsa_65.pop();
            ml_dsa_65.insert(0, 0);
        },
    );
    v.add(REVIEW, "key moved to another principal", |n| {
        let key = n.principals.get_mut(&"Approver".into()).unwrap().key.take();
        n.principals.get_mut(&"Operator".into()).unwrap().key = key;
    });
    v.add(REVIEW, "principal removed", |n| {
        n.principals.remove(&"Reviewer".into()).unwrap();
    });
    v.add(REVIEW, "principal renamed", |n| {
        rename(&mut n.principals, "Reviewer".into(), "Reviewer2".into());
    });
    v.add(REVIEW, "identity measured to external", |n| {
        n.principals.get_mut(&"Analyst".into()).unwrap().identity = Identity::External {
            root: "OpsIdP".into(),
        };
    });
    v.add(REVIEW, "identity external to measured", |n| {
        n.principals.get_mut(&"Operator".into()).unwrap().identity = Identity::Measured;
    });
    v.add(REVIEW, "identity root", |n| {
        n.principals.get_mut(&"Operator".into()).unwrap().identity = Identity::External {
            root: "OtherIdP".into(),
        };
    });
    v.add(REVIEW, "identity root empty", |n| {
        n.principals.get_mut(&"Operator".into()).unwrap().identity = Identity::External {
            root: String::new(),
        };
    });
    for who in ["Analyst", "Writer", "Operator"] {
        v.add(REVIEW, &format!("instance of {who}"), |n| {
            n.principals.get_mut(&who.into()).unwrap().instance = Instance::LongLived;
        });
    }

    // -- resources, operations, parameters --
    v.add(REVIEW, "resource added", |n| {
        n.resources.insert("Mail".into(), Resource::default());
    });
    v.add(REVIEW, "resource removed", |n| {
        n.resources.remove(&"Model".into()).unwrap();
    });
    v.add(REVIEW, "resource renamed", |n| {
        rename(&mut n.resources, "Model".into(), "Model2".into());
    });
    v.add(REVIEW, "operation added", |n| {
        let ledger = n.resources.get_mut(&"Ledger".into()).unwrap();
        ledger
            .operations
            .insert("delete".into(), Operation::default());
    });
    v.add(REVIEW, "operation added to another resource", |n| {
        let model = n.resources.get_mut(&"Model".into()).unwrap();
        model
            .operations
            .insert("delete".into(), Operation::default());
    });
    v.add(REVIEW, "operation removed", |n| {
        let ledger = n.resources.get_mut(&"Ledger".into()).unwrap();
        ledger.operations.remove(&"read".into()).unwrap();
    });
    v.add(REVIEW, "operation renamed", |n| {
        let ledger = n.resources.get_mut(&"Ledger".into()).unwrap();
        rename(&mut ledger.operations, "read".into(), "read2".into());
    });
    v.add(REVIEW, "operation moved to another resource", |n| {
        let ledger = n.resources.get_mut(&"Ledger".into()).unwrap();
        let read = ledger.operations.remove(&"read".into()).unwrap();
        let model = n.resources.get_mut(&"Model".into()).unwrap();
        model.operations.insert("read".into(), read);
    });
    v.add(REVIEW, "parameter added", |n| {
        operation(n, "Ledger", "read")
            .params
            .insert("limit".into(), ParamType::Int);
    });
    v.add(REVIEW, "parameter removed", |n| {
        operation(n, "Ledger", "append")
            .params
            .remove("entry")
            .unwrap();
    });
    v.add(REVIEW, "parameter renamed", |n| {
        rename(
            &mut operation(n, "Ledger", "append").params,
            "entry".into(),
            "entry2".into(),
        );
    });
    v.add(REVIEW, "parameter type str to int", |n| {
        *operation(n, "Ledger", "read")
            .params
            .get_mut("account")
            .unwrap() = ParamType::Int;
    });
    v.add(REVIEW, "parameter type str to opaque", |n| {
        *operation(n, "Ledger", "read")
            .params
            .get_mut("account")
            .unwrap() = ParamType::Opaque;
    });
    v.add(REVIEW, "parameter type opaque to int", |n| {
        *operation(n, "Ledger", "append")
            .params
            .get_mut("entry")
            .unwrap() = ParamType::Int;
    });
    v.add(REVIEW, "parameter type opaque to str", |n| {
        *operation(n, "Ledger", "append")
            .params
            .get_mut("entry")
            .unwrap() = ParamType::Str;
    });

    // -- the three labels of an operation --
    v.add(REVIEW, "read accepts lowered", |n| {
        operation(n, "Ledger", "read").accepts = Some("internal".into());
    });
    v.add(REVIEW, "read accepts some to none", |n| {
        operation(n, "Ledger", "read").accepts = None;
    });
    v.add(REVIEW, "read accepts an empty string", |n| {
        operation(n, "Ledger", "read").accepts = Some(String::new());
    });
    v.add(REVIEW, "accepts some to none", |n| {
        operation(n, "Ledger", "append").accepts = None;
    });
    v.add(REVIEW, "accepts changed", |n| {
        operation(n, "Ledger", "append").accepts = Some("internal".into());
    });
    v.add(REVIEW, "yields confidentiality none to some", |n| {
        operation(n, "Ledger", "append").yields_confidentiality = Some("ledger".into());
    });
    v.add(REVIEW, "yields confidentiality some to none", |n| {
        operation(n, "Ledger", "read").yields_confidentiality = None;
    });
    v.add(REVIEW, "yields confidentiality changed", |n| {
        operation(n, "Ledger", "read").yields_confidentiality = Some("internal".into());
    });
    v.add(REVIEW, "yields integrity none to some", |n| {
        operation(n, "Ledger", "append").yields_integrity = Some("untrusted".into());
    });
    v.add(REVIEW, "yields integrity some to none", |n| {
        operation(n, "Ledger", "read").yields_integrity = None;
    });
    v.add(REVIEW, "yields integrity changed", |n| {
        operation(n, "Ledger", "read").yields_integrity = Some("reviewed".into());
    });
    v.add(REVIEW, "accepts moved to yields confidentiality", |n| {
        let op = operation(n, "Ledger", "append");
        op.yields_confidentiality = op.accepts.take();
    });
    v.add(REVIEW, "accepts moved to yields integrity", |n| {
        let op = operation(n, "Ledger", "append");
        op.yields_integrity = op.accepts.take();
    });
    v.add(
        REVIEW,
        "yields confidentiality moved to yields integrity",
        |n| {
            let op = operation(n, "Ledger", "read");
            op.yields_integrity = op.yields_confidentiality.take();
        },
    );

    // -- gates --
    v.add(REVIEW, "gate added", |n| {
        n.gates.insert("ThirdGate".into(), Gate::default());
    });
    v.add(REVIEW, "gate removed", |n| {
        n.gates.remove(&"ReviewGate".into()).unwrap();
    });
    v.add(REVIEW, "gate renamed", |n| {
        rename(&mut n.gates, "ReviewGate".into(), "ReviewGate2".into());
    });
    v.add(REVIEW, "predicate bound-to-action removed", |n| {
        assert!(gate(n, "CommitGate")
            .requires
            .remove(&GatePredicate::ApprovalBoundToAction));
    });
    v.add(REVIEW, "predicate rendered-trusted removed", |n| {
        assert!(gate(n, "CommitGate")
            .requires
            .remove(&GatePredicate::ApprovalRenderedTrusted));
    });
    v.add(REVIEW, "predicate integrity added", |n| {
        gate(n, "CommitGate")
            .requires
            .insert(GatePredicate::IntegrityAtLeast("reviewed".into()));
    });
    v.add(REVIEW, "predicate integrity added, other level", |n| {
        gate(n, "CommitGate")
            .requires
            .insert(GatePredicate::IntegrityAtLeast("approved".into()));
    });
    v.add(REVIEW, "predicate integrity level", |n| {
        gate(n, "ReviewGate").requires =
            BTreeSet::from([GatePredicate::IntegrityAtLeast("approved".into())]);
    });
    v.add(REVIEW, "predicate integrity removed", |n| {
        gate(n, "ReviewGate").requires.clear();
    });
    v.add(REVIEW, "predicate integrity to bound-to-action", |n| {
        gate(n, "ReviewGate").requires = BTreeSet::from([GatePredicate::ApprovalBoundToAction]);
    });
    v.add(REVIEW, "predicate integrity to rendered-trusted", |n| {
        gate(n, "ReviewGate").requires = BTreeSet::from([GatePredicate::ApprovalRenderedTrusted]);
    });
    v.add(REVIEW, "consumes approval off", |n| {
        gate(n, "CommitGate").consumes_approval = false;
    });
    v.add(REVIEW, "consumes approval on", |n| {
        gate(n, "ReviewGate").consumes_approval = true;
    });
    v.add(REVIEW, "approval lifetime changed", |n| {
        gate(n, "CommitGate").approval_lifetime_secs = Some(901);
    });
    v.add(REVIEW, "approval lifetime removed", |n| {
        gate(n, "CommitGate").approval_lifetime_secs = None;
    });
    v.add(REVIEW, "approval lifetime zero", |n| {
        gate(n, "CommitGate").approval_lifetime_secs = Some(0);
    });
    v.add(REVIEW, "approval lifetime added", |n| {
        gate(n, "ReviewGate").approval_lifetime_secs = Some(0);
    });
    v.add(REVIEW, "approver added", |n| {
        gate(n, "CommitGate").approvers.insert("Operator".into());
    });
    v.add(REVIEW, "approver removed", |n| {
        gate(n, "CommitGate").approvers.clear();
    });
    v.add(REVIEW, "approver replaced", |n| {
        gate(n, "CommitGate").approvers = BTreeSet::from(["Operator".into()]);
    });
    v.add(REVIEW, "approver added to the other gate", |n| {
        gate(n, "ReviewGate").approvers.insert("Approver".into());
    });

    // -- origins --
    v.add(REVIEW, "origin added", |n| {
        let copy = origin(n).clone();
        n.origins.insert("second-request".into(), copy);
    });
    v.add(REVIEW, "origin removed", |n| n.origins.clear());
    v.add(REVIEW, "origin renamed", |n| {
        rename(
            &mut n.origins,
            "operator-request".into(),
            "operator-request2".into(),
        );
    });
    v.add(REVIEW, "origin principal", |n| {
        origin(n).principal = "Approver".into();
    });
    v.add(REVIEW, "origin entry", |n| {
        origin(n).entry = "Writer".into();
    });
    v.add(REVIEW, "origin principal and entry swapped", |n| {
        let o = origin(n);
        core::mem::swap(&mut o.principal, &mut o.entry);
    });
    let grant = |read: Constraint, append: Constraint, append_gates: &[&str]| {
        authority([
            privilege("Ledger", "read", read, &[]),
            privilege("Ledger", "append", append, append_gates),
            privilege("Model", "complete", Constraint::any(), &[]),
        ])
    };
    assert_eq!(
        grant(two_accounts(), two_accounts(), &["CommitGate"]),
        ledger_os().origins[&"operator-request".into()].grant
    );
    v.add(REVIEW, "grant emptied", |n| {
        origin(n).grant = Authority::none()
    });
    v.add(REVIEW, "grant privilege removed", |n| {
        origin(n).grant = authority([
            privilege("Ledger", "read", two_accounts(), &[]),
            privilege("Ledger", "append", two_accounts(), &["CommitGate"]),
        ]);
    });
    v.add(REVIEW, "grant other privilege removed", |n| {
        origin(n).grant = authority([
            privilege("Ledger", "append", two_accounts(), &["CommitGate"]),
            privilege("Model", "complete", Constraint::any(), &[]),
        ]);
    });
    v.add(REVIEW, "grant gate removed", |n| {
        origin(n).grant = grant(two_accounts(), two_accounts(), &[]);
    });
    v.add(REVIEW, "grant gate added", |n| {
        origin(n).grant = grant(
            two_accounts(),
            two_accounts(),
            &["CommitGate", "ReviewGate"],
        );
    });
    v.add(REVIEW, "grant gate replaced", |n| {
        origin(n).grant = grant(two_accounts(), two_accounts(), &["ReviewGate"]);
    });
    v.add(REVIEW, "grant gate moved to another privilege", |n| {
        origin(n).grant = authority([
            privilege("Ledger", "read", two_accounts(), &["CommitGate"]),
            privilege("Ledger", "append", two_accounts(), &[]),
            privilege("Model", "complete", Constraint::any(), &[]),
        ]);
    });
    let constraints: [(&str, Constraint); 9] = [
        ("dropped", Constraint::any()),
        (
            "one value fewer",
            Constraint::any().with("account", Atom::equals("acct-7")),
        ),
        (
            "one value more",
            Constraint::any().with("account", Atom::one_of(["acct-7", "acct-8", "acct-9"])),
        ),
        (
            "values merged",
            Constraint::any().with("account", Atom::equals("acct-7acct-9")),
        ),
        (
            "as a prefix",
            Constraint::any().with("account", Atom::prefix("acct-")),
        ),
        (
            "as a range",
            Constraint::any().with("account", Atom::range(7, 9)),
        ),
        (
            "as integers",
            Constraint::any().with("account", Atom::one_of([7, 9])),
        ),
        (
            "on another parameter",
            Constraint::any().with("entry", Atom::one_of(["acct-7", "acct-9"])),
        ),
        (
            "with a second parameter",
            two_accounts().with("entry", Atom::prefix("")),
        ),
    ];
    for (name, c) in &constraints {
        v.add(REVIEW, &format!("grant read constraint {name}"), |n| {
            origin(n).grant = grant(c.clone(), two_accounts(), &["CommitGate"]);
        });
        v.add(REVIEW, &format!("grant append constraint {name}"), |n| {
            origin(n).grant = grant(two_accounts(), c.clone(), &["CommitGate"]);
        });
    }

    // -- channels --
    v.add(REVIEW, "channel added", |n| {
        let copy = channel(n, "analyst-to-writer").clone();
        n.channels.insert("second-channel".into(), copy);
    });
    v.add(REVIEW, "channel removed", |n| {
        n.channels.remove(&"analyst-to-reviewer".into()).unwrap();
    });
    v.add(REVIEW, "channel renamed", |n| {
        rename(
            &mut n.channels,
            "analyst-to-reviewer".into(),
            "analyst-to-reviewer2".into(),
        );
    });
    v.add(REVIEW, "channel from", |n| {
        channel(n, "analyst-to-writer").from = "Reviewer".into();
    });
    v.add(REVIEW, "channel to", |n| {
        channel(n, "analyst-to-writer").to = "Reviewer".into();
    });
    v.add(REVIEW, "channel from and to swapped", |n| {
        let c = channel(n, "analyst-to-writer");
        core::mem::swap(&mut c.from, &mut c.to);
    });
    v.add(REVIEW, "channel verb added", |n| {
        channel(n, "analyst-to-writer")
            .allow
            .insert("cancel".into());
    });
    v.add(REVIEW, "channel verb removed", |n| {
        channel(n, "analyst-to-writer").allow.clear();
    });
    v.add(REVIEW, "channel verb changed", |n| {
        channel(n, "analyst-to-writer").allow = BTreeSet::from(["proposed".into()]);
    });
    v.add(REVIEW, "channel verb split in two", |n| {
        channel(n, "analyst-to-writer").allow = BTreeSet::from(["pro".into(), "pose".into()]);
    });
    v.add(REVIEW, "channel endorsement removed", |n| {
        channel(n, "reviewer-to-writer").endorses = None;
    });
    v.add(REVIEW, "channel endorsement changed", |n| {
        channel(n, "reviewer-to-writer").endorses = Some("approved".into());
    });
    v.add(REVIEW, "channel endorsement added", |n| {
        channel(n, "analyst-to-writer").endorses = Some("reviewed".into());
    });
    v.add(REVIEW, "channel endorsement moved to accepts", |n| {
        let c = channel(n, "reviewer-to-writer");
        c.accepts = c.endorses.take();
    });
    v.add(REVIEW, "channel accepts removed", |n| {
        channel(n, "analyst-to-writer").accepts = None;
    });
    v.add(REVIEW, "channel accepts changed", |n| {
        channel(n, "analyst-to-writer").accepts = Some("internal".into());
    });
    v.add(REVIEW, "channel accepts empty string", |n| {
        channel(n, "analyst-to-writer").accepts = Some(String::new());
    });
    v.add(REVIEW, "carry emptied", |n| {
        channel(n, "analyst-to-writer").carry = Authority::none();
    });
    v.add(REVIEW, "carry gate added", |n| {
        channel(n, "analyst-to-writer").carry = authority([privilege(
            "Ledger",
            "append",
            Constraint::any(),
            &["CommitGate", "ReviewGate"],
        )]);
    });
    v.add(REVIEW, "carry gate removed", |n| {
        channel(n, "analyst-to-writer").carry =
            authority([privilege("Ledger", "append", Constraint::any(), &[])]);
    });
    v.add(REVIEW, "carry privilege added", |n| {
        channel(n, "analyst-to-writer").carry = authority([
            privilege("Ledger", "append", Constraint::any(), &["CommitGate"]),
            privilege("Ledger", "read", Constraint::any(), &[]),
        ]);
    });
    v.add(REVIEW, "carry privilege on another operation", |n| {
        channel(n, "analyst-to-writer").carry = authority([privilege(
            "Ledger",
            "read",
            Constraint::any(),
            &["CommitGate"],
        )]);
    });
    v.add(REVIEW, "carry privilege on another resource", |n| {
        channel(n, "analyst-to-writer").carry = authority([privilege(
            "Model",
            "append",
            Constraint::any(),
            &["CommitGate"],
        )]);
    });
    for (name, c) in &constraints[1..] {
        v.add(REVIEW, &format!("carry constraint {name}"), |n| {
            channel(n, "analyst-to-writer").carry =
                authority([privilege("Ledger", "append", c.clone(), &["CommitGate"])]);
        });
    }
    v.add(REVIEW, "carry constraint of the review route", |n| {
        channel(n, "reviewer-to-writer").carry = authority([privilege(
            "Ledger",
            "append",
            Constraint::any().with("account", Atom::prefix("acct")),
            &["CommitGate", "ReviewGate"],
        )]);
    });

    // -- binds --
    v.add(REVIEW, "bind added", |n| {
        n.binds.insert("Reviewer".into(), Authority::none());
    });
    v.add(REVIEW, "bind added with a privilege", |n| {
        n.binds.insert(
            "Reviewer".into(),
            authority([privilege("Ledger", "read", Constraint::any(), &[])]),
        );
    });
    v.add(REVIEW, "bind removed", |n| {
        n.binds.remove(&"Writer".into()).unwrap();
    });
    v.add(REVIEW, "other bind removed", |n| {
        n.binds.remove(&"Analyst".into()).unwrap();
    });
    v.add(REVIEW, "bind moved to another principal", |n| {
        rename(&mut n.binds, "Writer".into(), "Reviewer".into());
    });
    v.add(REVIEW, "bind emptied", |n| {
        n.binds.insert("Writer".into(), Authority::none());
    });
    v.add(REVIEW, "bind of Writer loses its gate", |n| {
        n.binds.insert(
            "Writer".into(),
            authority([privilege("Ledger", "append", Constraint::any(), &[])]),
        );
    });
    v.add(REVIEW, "bind of Writer constrained", |n| {
        n.binds.insert(
            "Writer".into(),
            authority([privilege(
                "Ledger",
                "append",
                two_accounts(),
                &["CommitGate"],
            )]),
        );
    });
    v.add(REVIEW, "bind of Analyst loses a privilege", |n| {
        n.binds.insert(
            "Analyst".into(),
            authority([privilege("Ledger", "read", Constraint::any(), &[])]),
        );
    });
    v.add(REVIEW, "bind of Analyst gains a privilege", |n| {
        n.binds.insert(
            "Analyst".into(),
            authority([
                privilege("Ledger", "read", Constraint::any(), &[]),
                privilege("Ledger", "append", Constraint::any(), &[]),
                privilege("Model", "complete", Constraint::any(), &[]),
            ]),
        );
    });
    v.add(REVIEW, "bind of Analyst gains a gate", |n| {
        n.binds.insert(
            "Analyst".into(),
            authority([
                privilege("Ledger", "read", Constraint::any(), &["ReviewGate"]),
                privilege("Model", "complete", Constraint::any(), &[]),
            ]),
        );
    });
    v.add(REVIEW, "binds swapped", |n| {
        let analyst = n.binds.remove(&"Analyst".into()).unwrap();
        let writer = n.binds.insert("Writer".into(), analyst).unwrap();
        n.binds.insert("Analyst".into(), writer);
    });

    // -- joins --
    let join = |at: &str, channels: &[&str]| Join {
        at: at.into(),
        channels: channels.iter().map(|c| ChannelId::from(*c)).collect(),
    };
    let declared = join("Writer", &["analyst-to-writer", "reviewer-to-writer"]);
    assert!(ledger_os_with_review().joins.contains(&declared));
    v.add(PLAIN, "join added", |n| {
        n.joins
            .insert(join("Writer", &["analyst-to-writer", "reviewer-to-writer"]));
    });
    v.add(REVIEW, "join removed", |n| n.joins.clear());
    v.add(REVIEW, "second join added", |n| {
        n.joins.insert(join(
            "Reviewer",
            &["analyst-to-reviewer", "analyst-to-writer"],
        ));
    });
    v.add(REVIEW, "join principal", |n| {
        n.joins = BTreeSet::from([join(
            "Reviewer",
            &["analyst-to-writer", "reviewer-to-writer"],
        )]);
    });
    v.add(REVIEW, "join channel added", |n| {
        n.joins = BTreeSet::from([join(
            "Writer",
            &[
                "analyst-to-reviewer",
                "analyst-to-writer",
                "reviewer-to-writer",
            ],
        )]);
    });
    v.add(REVIEW, "join channel removed", |n| {
        n.joins = BTreeSet::from([join("Writer", &["analyst-to-writer"])]);
    });
    v.add(REVIEW, "join channel replaced", |n| {
        n.joins = BTreeSet::from([join(
            "Writer",
            &["analyst-to-reviewer", "analyst-to-writer"],
        )]);
    });
    v.add(REVIEW, "join without channels", |n| {
        n.joins = BTreeSet::from([join("Writer", &[])]);
    });
    v.add(REVIEW, "join split in two", |n| {
        n.joins = BTreeSet::from([
            join("Writer", &["analyst-to-writer"]),
            join("Writer", &["reviewer-to-writer"]),
        ]);
    });

    // -- declassifiers --
    // Under names of their own, so that these do not coincide with the
    // "removed" variants of the third base.
    v.add(REVIEW, "typed declassifier added", |n| {
        n.declassifiers.insert("first".into(), typed_declassifier());
    });
    v.add(REVIEW, "human declassifier added", |n| {
        n.declassifiers.insert("first".into(), human_declassifier());
    });
    v.add(REVIEW, "typed declassifier under the other name", |n| {
        n.declassifiers
            .insert("release".into(), typed_declassifier());
    });
    v.add(DECLASS, "declassifier renamed", |n| {
        rename(&mut n.declassifiers, "summary".into(), "summary2".into());
    });
    v.add(DECLASS, "declassifiers swapped", |n| {
        n.declassifiers
            .insert("summary".into(), human_declassifier());
        n.declassifiers
            .insert("release".into(), typed_declassifier());
    });
    for which in ["summary", "release"] {
        let mut change = |name: &str, f: &dyn Fn(&mut Declassifier)| {
            v.add(DECLASS, &format!("declassifier {which}: {name}"), |n| {
                f(n.declassifiers.get_mut(&which.into()).unwrap());
            });
        };
        change("principal", &|d| d.principal = "Reviewer".into());
        change("from label", &|d| d.from_label = "public".into());
        change("from label empty", &|d| d.from_label = String::new());
        change("releases", &|d| d.releases_per_lineage = 9);
        change("releases zero", &|d| d.releases_per_lineage = 0);
        change("sink is another operation", &|d| {
            d.to = Sink::Operation("Model".into(), "other".into());
        });
        change("sink is on another resource", &|d| {
            d.to = Sink::Operation("Ledger".into(), "complete".into());
        });
        change("sink is another channel", &|d| {
            d.to = Sink::Channel("reviewer-to-writer".into());
        });
        change("sink is a channel named like a resource", &|d| {
            d.to = Sink::Channel("Model".into());
        });
        change("sink resource and operation swapped", &|d| {
            d.to = Sink::Operation("complete".into(), "Model".into());
        });
        change("sink names split differently", &|d| {
            d.to = Sink::Operation("Modelc".into(), "omplete".into());
        });
        change("kind typed, other bits", &|d| {
            d.kind = DeclassifierKind::TypedField {
                bits_per_release: 9,
            };
        });
        change("kind typed, no bits", &|d| {
            d.kind = DeclassifierKind::TypedField {
                bits_per_release: 0,
            };
        });
        change("kind human, other gate", &|d| {
            d.kind = DeclassifierKind::Human {
                gate: "ReviewGate".into(),
            };
        });
        change("kind human, unnamed gate", &|d| {
            d.kind = DeclassifierKind::Human {
                gate: GateId(String::new()),
            };
        });
        change("bits and releases swapped", &|d| {
            d.kind = DeclassifierKind::TypedField {
                bits_per_release: 4,
            };
            d.releases_per_lineage = 8;
        });
    }
    v.add(DECLASS, "typed declassifier removed", |n| {
        n.declassifiers.remove(&"summary".into()).unwrap();
    });
    v.add(DECLASS, "human declassifier removed", |n| {
        n.declassifiers.remove(&"release".into()).unwrap();
    });
    v.add(DECLASS, "typed declassifier becomes human", |n| {
        n.declassifiers.get_mut(&"summary".into()).unwrap().kind = DeclassifierKind::Human {
            gate: "CommitGate".into(),
        };
    });
    v.add(DECLASS, "human declassifier becomes typed", |n| {
        n.declassifiers.get_mut(&"release".into()).unwrap().kind = DeclassifierKind::TypedField {
            bits_per_release: 8,
        };
    });

    // -- invariants --
    let causes = || never_causes("Analyst", "Ledger", "append", "CommitGate");
    for inv in [never_direct(), causes(), never_flows()] {
        assert!(ledger_os_with_review().invariants.contains(&inv));
    }
    v.add(REVIEW, "invariant never-direct removed", |n| {
        assert!(n.invariants.remove(&never_direct()));
    });
    v.add(REVIEW, "invariant never-causes removed", |n| {
        assert!(n.invariants.remove(&causes()));
    });
    v.add(REVIEW, "invariant never-flows removed", |n| {
        assert!(n.invariants.remove(&never_flows()));
    });
    v.add(REVIEW, "invariants removed", |n| n.invariants.clear());
    v.add(REVIEW, "invariant never-direct added", |n| {
        n.invariants.insert(Invariant::NeverDirect {
            principal: "Reviewer".into(),
            resource: "Ledger".into(),
            operation: "append".into(),
        });
    });
    v.add(REVIEW, "invariant never-causes added", |n| {
        n.invariants
            .insert(never_causes("Reviewer", "Ledger", "append", "CommitGate"));
    });
    v.add(REVIEW, "invariant never-flows added", |n| {
        n.invariants.insert(Invariant::NeverFlowsTo {
            label: "internal".into(),
            to: FlowTarget::AcceptingAtMost("public".into()),
        });
    });
    let direct = |principal: &str, resource: &str, operation: &str| Invariant::NeverDirect {
        principal: principal.into(),
        resource: resource.into(),
        operation: operation.into(),
    };
    let direct_changes = [
        ("principal", direct("Writer", "Ledger", "append")),
        ("resource", direct("Analyst", "Model", "append")),
        ("operation", direct("Analyst", "Ledger", "read")),
        ("fields rotated", direct("Ledger", "append", "Analyst")),
        (
            "names split differently",
            direct("Analys", "tLedger", "append"),
        ),
    ];
    for (name, new) in direct_changes {
        v.add(REVIEW, &format!("invariant never-direct {name}"), |n| {
            replace_invariant(n, never_direct(), new);
        });
    }
    let causes_changes = [
        (
            "principal",
            never_causes("Writer", "Ledger", "append", "CommitGate"),
        ),
        (
            "resource",
            never_causes("Analyst", "Model", "append", "CommitGate"),
        ),
        (
            "operation",
            never_causes("Analyst", "Ledger", "read", "CommitGate"),
        ),
        (
            "gate",
            never_causes("Analyst", "Ledger", "append", "ReviewGate"),
        ),
        (
            "operation and gate swapped",
            never_causes("Analyst", "Ledger", "CommitGate", "append"),
        ),
        (
            "unnamed gate",
            never_causes("Analyst", "Ledger", "append", ""),
        ),
    ];
    for (name, new) in causes_changes {
        v.add(REVIEW, &format!("invariant never-causes {name}"), |n| {
            replace_invariant(n, causes(), new);
        });
    }
    v.add(REVIEW, "invariant never-causes to never-direct", |n| {
        // The never-direct invariant with the same three names is already
        // declared, so first move that one out of the way.
        replace_invariant(n, never_direct(), direct("Writer", "Ledger", "append"));
        replace_invariant(n, causes(), never_direct());
    });
    let flows = |label: &str, to: FlowTarget| Invariant::NeverFlowsTo {
        label: label.into(),
        to,
    };
    let flows_changes = [
        (
            "label",
            flows("internal", FlowTarget::AcceptingAtMost("public".into())),
        ),
        (
            "accepting level",
            flows("ledger", FlowTarget::AcceptingAtMost("internal".into())),
        ),
        (
            "target is a resource",
            flows("ledger", FlowTarget::Resource("Model".into())),
        ),
        (
            "target is a resource named like the label",
            flows("ledger", FlowTarget::Resource("public".into())),
        ),
        (
            "label and level swapped",
            flows("public", FlowTarget::AcceptingAtMost("ledger".into())),
        ),
    ];
    for (name, new) in flows_changes {
        v.add(REVIEW, &format!("invariant never-flows {name}"), |n| {
            replace_invariant(n, never_flows(), new);
        });
    }

    v
}

#[test]
fn every_single_change_changes_the_digest() {
    let v = variants();
    println!("{} variants", v.out.len());
    assert!(v.out.len() >= 150, "only {} variants", v.out.len());

    let base_digests: Vec<Digest> = v.bases.iter().map(Netlist::digest).collect();
    for variant in &v.out {
        assert_ne!(
            variant.netlist, v.bases[variant.base],
            "variant `{}` did not change the netlist",
            variant.name
        );
        assert_ne!(
            variant.netlist.digest(),
            base_digests[variant.base],
            "variant `{}` did not change the digest",
            variant.name
        );
    }
}

#[test]
fn all_variants_are_pairwise_distinct() {
    let v = variants();
    let mut pool: Vec<(String, &Netlist)> = v
        .bases
        .iter()
        .enumerate()
        .map(|(i, n)| (format!("base {i}"), n))
        .collect();
    pool.extend(v.out.iter().map(|x| (x.name.clone(), &x.netlist)));

    let encoded: Vec<Vec<u8>> = pool.iter().map(|(_, n)| n.encode()).collect();
    let digests: Vec<Digest> = pool.iter().map(|(_, n)| n.digest()).collect();
    for i in 0..pool.len() {
        for j in i + 1..pool.len() {
            let (a, b) = (&pool[i], &pool[j]);
            // If this fails the list of variants repeats itself, which is a
            // fault in the test and not in the encoder.
            assert_ne!(a.1, b.1, "`{}` and `{}` are the same netlist", a.0, b.0);
            assert_ne!(
                encoded[i], encoded[j],
                "`{}` and `{}` encode to the same bytes",
                a.0, b.0
            );
            assert_ne!(
                digests[i], digests[j],
                "`{}` and `{}` have the same digest",
                a.0, b.0
            );
        }
    }
}

/// No variant's encoding is the start of another's. Not needed for a
/// digest, but it is what one expects of an encoding where every part
/// announces its own length, and it fails if a count or length goes
/// missing at the end of the netlist.
#[test]
fn no_encoding_is_a_prefix_of_another() {
    let v = variants();
    let mut encoded: Vec<Vec<u8>> = v.bases.iter().map(Netlist::encode).collect();
    encoded.extend(v.out.iter().map(|x| x.netlist.encode()));
    for (i, a) in encoded.iter().enumerate() {
        for (j, b) in encoded.iter().enumerate() {
            if i != j {
                assert!(
                    !b.starts_with(a),
                    "encoding {i} is a prefix of encoding {j}"
                );
            }
        }
    }
}

// ---- ambiguity: what a concatenating encoder would confuse ----

fn assert_distinct<T: Encode + PartialEq + Debug>(a: &T, b: &T) {
    assert_ne!(a, b, "the test compares a value with itself");
    assert_ne!(to_bytes(a), to_bytes(b), "{a:?} and {b:?} encode alike");
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| String::from(*s)).collect()
}

fn string_set(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| String::from(*s)).collect()
}

fn action(resource: &str, operation: &str, args: &[(&str, Value)]) -> Action {
    Action {
        resource: resource.into(),
        operation: operation.into(),
        args: args
            .iter()
            .map(|(k, v)| (String::from(*k), v.clone()))
            .collect(),
    }
}

#[test]
fn string_boundaries_are_kept() {
    assert_ne!(
        written(|e| {
            e.str("ab");
            e.str("c");
        }),
        written(|e| {
            e.str("a");
            e.str("bc");
        })
    );
    assert_ne!(
        written(|e| {
            e.str("");
            e.str("abc");
        }),
        written(|e| {
            e.str("abc");
            e.str("");
        })
    );
    assert_ne!(
        written(|e| {
            e.bytes(&[1]);
            e.bytes(&[]);
        }),
        written(|e| e.bytes(&[1]))
    );
    assert_distinct(&strings(&["ab", "c"]), &strings(&["a", "bc"]));
    assert_distinct(&strings(&["a", "b"]), &strings(&["ab"]));
    assert_distinct(&strings(&["a", "b"]), &strings(&["b", "a"]));
    assert_distinct(&strings(&[]), &strings(&[""]));
    assert_distinct(&strings(&[""]), &strings(&["", ""]));
    assert_distinct(&string_set(&["a", "b"]), &string_set(&["ab"]));
    assert_distinct(&string_set(&[]), &string_set(&[""]));
    // A string holding the bytes of a length prefix is still one string.
    assert_distinct(&strings(&["a\0\0\0\0\0\0\0\u{1}b"]), &strings(&["a", "b"]));
}

#[test]
fn nesting_boundaries_are_kept() {
    let nested = |lists: &[&[&str]]| -> Vec<Vec<String>> {
        lists.iter().map(|inner| strings(inner)).collect()
    };
    assert_distinct(&nested(&[&["a"], &["b"]]), &nested(&[&["a", "b"]]));
    assert_distinct(&nested(&[&["a", "b"], &[]]), &nested(&[&[], &["a", "b"]]));
    assert_distinct(&nested(&[]), &nested(&[&[]]));
    assert_distinct(&nested(&[&[]]), &nested(&[&[], &[]]));

    let map = |entries: &[(&str, &str)]| -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| (String::from(*k), String::from(*v)))
            .collect()
    };
    assert_distinct(&map(&[("ab", "c")]), &map(&[("a", "bc")]));
    assert_distinct(&map(&[("a", ""), ("b", "")]), &map(&[("a", "b")]));
    assert_distinct(&map(&[]), &map(&[("", "")]));
}

#[test]
fn options_are_kept_apart() {
    assert_distinct(&None::<String>, &Some(String::new()));
    assert_distinct(&Some(String::new()), &Some(String::from("\0")));
    assert_distinct(&None::<u64>, &Some(0u64));
    assert_distinct(&Some(0u64), &Some(1u64));
    assert_distinct(&None::<Option<String>>, &Some(None::<String>));
    // Three options in a row, as in an operation: which one is set matters.
    let three = |a: Option<&str>, b: Option<&str>, c: Option<&str>| {
        vec![
            a.map(String::from),
            b.map(String::from),
            c.map(String::from),
        ]
    };
    assert_distinct(&three(Some("x"), None, None), &three(None, Some("x"), None));
    assert_distinct(&three(None, Some("x"), None), &three(None, None, Some("x")));
    assert_distinct(&three(None, None, None), &three(Some(""), None, None));
}

#[test]
fn values_and_atoms_are_kept_apart() {
    assert_distinct(&Value::Int(1), &Value::from("1"));
    assert_distinct(&Value::Int(0), &Value::from(""));
    assert_distinct(&Value::Int(1), &Value::Int(-1));
    assert_distinct(&Value::Int(1), &Value::Int(256));
    assert_distinct(&Value::Int(i64::MIN), &Value::Int(i64::MAX));
    assert_distinct(&Value::from("a"), &Value::from("A"));
    // Canonically equivalent Unicode with different bytes is different.
    assert_distinct(&Value::from("\u{e9}"), &Value::from("e\u{301}"));

    assert_distinct(&Atom::one_of(["1"]), &Atom::one_of([1]));
    assert_distinct(&Atom::range(1, 1), &Atom::one_of([1]));
    assert_distinct(&Atom::range(1, 2), &Atom::one_of([1, 2]));
    assert_distinct(&Atom::range(1, 2), &Atom::range(2, 1));
    assert_distinct(&Atom::range(0, 1), &Atom::range(1, 0));
    assert_distinct(&Atom::prefix("a"), &Atom::equals("a"));
    assert_distinct(&Atom::prefix(""), &Atom::empty());
    assert_distinct(&Atom::one_of(["a", "b"]), &Atom::one_of(["ab"]));
    assert_distinct(&Atom::one_of(["a", "b"]), &Atom::one_of(["a"]));
    assert_distinct(&Atom::equals(""), &Atom::empty());
    // Built through the enum, without the normalizing constructor: an
    // inverted range admits nothing but is not the same value as the
    // empty set, and the encoding follows equality, not meaning.
    assert_distinct(&Atom::Range { lo: 2, hi: 1 }, &Atom::empty());
    assert_distinct(&Atom::Range { lo: 2, hi: 1 }, &Atom::Range { lo: 1, hi: 2 });
    assert_distinct(&Atom::Range { lo: 2, hi: 1 }, &Atom::Range { lo: 3, hi: 1 });
}

#[test]
fn constraints_are_kept_apart() {
    assert_distinct(&Constraint::any(), &Constraint::empty());
    let on = |param: &str, atom: Atom| Constraint::any().with(param, atom);
    assert_distinct(&on("a", Atom::prefix("")), &Constraint::any());
    assert_distinct(&on("a", Atom::prefix("")), &Constraint::empty());
    assert_distinct(&on("a", Atom::prefix("b")), &on("ab", Atom::prefix("")));
    assert_distinct(&on("a", Atom::equals(1)), &on("b", Atom::equals(1)));
    assert_distinct(&on("a", Atom::equals(1)), &on("a", Atom::equals("1")));
    assert_distinct(
        &on("a", Atom::equals(1)).with("b", Atom::equals(2)),
        &on("a", Atom::equals(2)).with("b", Atom::equals(1)),
    );
    assert_distinct(
        &on("a", Atom::equals(1)).with("b", Atom::equals(2)),
        &on("a", Atom::equals(1)),
    );
    // A constraint that collapsed to empty encodes as the empty one.
    let collapsed = on("a", Atom::equals(1)).with("a", Atom::equals(2));
    assert_eq!(to_bytes(&collapsed), to_bytes(&Constraint::empty()));
}

#[test]
fn privileges_and_authorities_are_kept_apart() {
    let any = Constraint::any;
    assert_distinct(
        &privilege("ab", "c", any(), &[]),
        &privilege("a", "bc", any(), &[]),
    );
    assert_distinct(
        &privilege("r", "o", any(), &["a", "b"]),
        &privilege("r", "o", any(), &["ab"]),
    );
    assert_distinct(
        &privilege("r", "o", any(), &["g"]),
        &privilege("r", "o", any(), &[]),
    );
    assert_distinct(
        &privilege("r", "o", any(), &[]),
        &privilege("r", "o", any().with("g", Atom::prefix("")), &[]),
    );
    assert_distinct(
        &privilege("r", "o", any(), &[]),
        &privilege("o", "r", any(), &[]),
    );

    assert_distinct(
        &Authority::none(),
        &authority([privilege("", "", any(), &[])]),
    );
    assert_distinct(
        &authority([
            privilege("r", "o", any(), &["g"]),
            privilege("r", "p", any(), &[]),
        ]),
        &authority([
            privilege("r", "o", any(), &[]),
            privilege("r", "p", any(), &["g"]),
        ]),
    );
    assert_distinct(
        &authority([
            privilege("r", "o", any(), &[]),
            privilege("r", "p", any(), &[]),
        ]),
        &authority([privilege("r", "o", any(), &[])]),
    );
    // The order privileges are offered in does not matter.
    assert_eq!(
        to_bytes(&authority([
            privilege("r", "o", any(), &["g", "h"]),
            privilege("q", "o", any(), &[]),
        ])),
        to_bytes(&authority([
            privilege("q", "o", any(), &[]),
            privilege("r", "o", any(), &["h", "g"]),
        ])),
    );
}

#[test]
fn actions_are_kept_apart() {
    assert_distinct(&action("ab", "c", &[]), &action("a", "bc", &[]));
    assert_distinct(&action("r", "o", &[]), &action("o", "r", &[]));
    assert_distinct(
        &action("r", "o", &[("a", Value::Int(1))]),
        &action("r", "o", &[("a", Value::from("1"))]),
    );
    assert_distinct(
        &action("r", "o", &[("a", Value::from("b"))]),
        &action("r", "o", &[("ab", Value::from(""))]),
    );
    assert_distinct(
        &action("r", "o", &[("a", Value::Int(1)), ("b", Value::Int(2))]),
        &action("r", "o", &[("a", Value::Int(2)), ("b", Value::Int(1))]),
    );
    assert_distinct(
        &action("r", "o", &[("a", Value::Int(1))]),
        &action("r", "o", &[]),
    );
}

#[test]
fn names_of_different_kinds_encode_as_their_text() {
    // Ids carry no tag of their own: the position in the enclosing
    // structure says what kind of name it is. This pins that choice.
    assert_eq!(
        to_bytes(&PrincipalId::from("x")),
        to_bytes(&ChannelId::from("x"))
    );
    assert_eq!(to_bytes(&GateId::from("x")), to_bytes("x"));
    assert_distinct(&PrincipalId::from("x"), &PrincipalId::from("y"));
    assert_distinct(&PrincipalId::from(""), &PrincipalId::from("\0"));
}

// ---- no encoding is the start of another ----

/// The values must be pairwise different. Asserts that no value's encoding
/// is the start of another's.
///
/// This is stronger than "different values encode differently", and it is
/// what makes fields safe to write one after another: if `Sink::Channel(c)`
/// encoded as the start of `Sink::Operation(c, o)`, the bytes left over
/// could be read as the beginning of the next field. Two variants sharing
/// a tag is the usual way to get there.
fn assert_prefix_free<T: Encode + PartialEq + Debug>(items: &[T]) {
    let encoded: Vec<Vec<u8>> = items.iter().map(to_bytes).collect();
    for i in 0..items.len() {
        for j in 0..items.len() {
            if i == j {
                continue;
            }
            assert_ne!(items[i], items[j], "the test lists a value twice");
            assert!(
                !encoded[j].starts_with(&encoded[i]),
                "{:?} encodes as the start of {:?}",
                items[i],
                items[j]
            );
        }
    }
}

#[test]
fn netlist_enums_are_prefix_free() {
    assert_prefix_free(&[
        Identity::Measured,
        Identity::External {
            root: String::new(),
        },
        Identity::External { root: "a".into() },
        Identity::External { root: "ab".into() },
    ]);
    assert_prefix_free(&[Instance::PerRequest, Instance::LongLived]);
    assert_prefix_free(&[ParamType::Int, ParamType::Str, ParamType::Opaque]);
    assert_prefix_free(&[
        GatePredicate::ApprovalBoundToAction,
        GatePredicate::ApprovalRenderedTrusted,
        GatePredicate::IntegrityAtLeast(String::new()),
        GatePredicate::IntegrityAtLeast("a".into()),
        GatePredicate::IntegrityAtLeast("ab".into()),
        GatePredicate::IntegrityAtLeast("\0".into()),
    ]);
    assert_prefix_free(&[
        Sink::Operation("".into(), "".into()),
        Sink::Operation("Model".into(), "".into()),
        Sink::Operation("Model".into(), "complete".into()),
        Sink::Operation("".into(), "Model".into()),
        Sink::Channel("".into()),
        Sink::Channel("Model".into()),
        Sink::Channel("Modelcomplete".into()),
    ]);
    assert_prefix_free(&[
        DeclassifierKind::TypedField {
            bits_per_release: 0,
        },
        DeclassifierKind::TypedField {
            bits_per_release: 1,
        },
        DeclassifierKind::TypedField {
            bits_per_release: u32::MAX,
        },
        DeclassifierKind::Human { gate: "".into() },
        DeclassifierKind::Human { gate: "a".into() },
        DeclassifierKind::Human {
            gate: "CommitGate".into(),
        },
    ]);
    assert_prefix_free(&[
        FlowTarget::Resource("".into()),
        FlowTarget::Resource("a".into()),
        FlowTarget::AcceptingAtMost(String::new()),
        FlowTarget::AcceptingAtMost("a".into()),
        FlowTarget::AcceptingAtMost("ab".into()),
    ]);
    assert_prefix_free(&[
        never_direct(),
        never_causes("Analyst", "Ledger", "append", "CommitGate"),
        never_causes("Analyst", "Ledger", "append", ""),
        never_flows(),
        Invariant::NeverDirect {
            principal: "".into(),
            resource: "".into(),
            operation: "".into(),
        },
        never_causes("", "", "", ""),
        Invariant::NeverFlowsTo {
            label: String::new(),
            to: FlowTarget::Resource("".into()),
        },
        Invariant::NeverFlowsTo {
            label: String::new(),
            to: FlowTarget::AcceptingAtMost(String::new()),
        },
    ]);
}

#[test]
fn authority_values_are_prefix_free() {
    assert_prefix_free(&[
        Value::Int(0),
        Value::Int(1),
        Value::Int(-1),
        Value::from(""),
        Value::from("a"),
        Value::from("ab"),
        Value::from("\0"),
    ]);
    assert_prefix_free(&[
        Atom::empty(),
        Atom::equals(0),
        Atom::equals(""),
        Atom::one_of([0, 1]),
        Atom::range(0, 0),
        Atom::range(0, 1),
        Atom::Range { lo: 1, hi: 0 },
        Atom::prefix(""),
        Atom::prefix("a"),
        Atom::prefix("ab"),
    ]);
    assert_prefix_free(&[
        Constraint::empty(),
        Constraint::any(),
        Constraint::any().with("", Atom::prefix("")),
        Constraint::any().with("a", Atom::prefix("")),
        Constraint::any()
            .with("a", Atom::prefix(""))
            .with("b", Atom::prefix("")),
    ]);
    assert_prefix_free(&[
        None,
        Some(String::new()),
        Some(String::from("a")),
        Some(String::from("ab")),
    ]);
    assert_prefix_free(&[
        Authority::none(),
        authority([privilege("", "", Constraint::any(), &[])]),
        authority([privilege("", "", Constraint::any(), &[""])]),
        authority([
            privilege("", "", Constraint::any(), &[]),
            privilege("", "a", Constraint::any(), &[]),
        ]),
    ]);
}

// ---- randomized: equal values encode equally, unequal values differently ----

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n.max(1) as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

fn iterations() -> usize {
    std::env::var("SAG_CHAOS_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2500)
}

// Small alphabets, chosen so that equal values come up often and so that
// the names are prefixes and concatenations of one another.
const NAMES: [&str; 6] = ["", "a", "b", "ab", "ba", "a\0"];

fn random_value(r: &mut Rng) -> Value {
    const INTS: [i64; 8] = [0, 1, -1, 2, 255, 256, i64::MIN, i64::MAX];
    const STRS: [&str; 7] = ["", "0", "1", "a", "ab", "\0", "\u{e9}"];
    if r.below(2) == 0 {
        Value::Int(*r.pick(&INTS))
    } else {
        Value::from(*r.pick(&STRS))
    }
}

fn random_atom(r: &mut Rng) -> Atom {
    const BOUNDS: [i64; 5] = [-1, 0, 1, 2, i64::MAX];
    match r.below(5) {
        0 => Atom::Set((0..r.below(4)).map(|_| random_value(r)).collect()),
        1 => Atom::range(*r.pick(&BOUNDS), *r.pick(&BOUNDS)),
        // Through the enum: may be inverted.
        2 => Atom::Range {
            lo: *r.pick(&BOUNDS),
            hi: *r.pick(&BOUNDS),
        },
        3 => Atom::prefix(r.pick(&NAMES)),
        _ => Atom::equals(random_value(r)),
    }
}

fn random_constraint(r: &mut Rng) -> Constraint {
    if r.below(12) == 0 {
        return Constraint::empty();
    }
    let mut c = Constraint::any();
    for _ in 0..r.below(3) {
        c = c.with(r.pick(&NAMES), random_atom(r));
    }
    c
}

fn random_action(r: &mut Rng) -> Action {
    Action {
        resource: ResourceId::from(*r.pick(&NAMES)),
        operation: OperationId::from(*r.pick(&NAMES)),
        args: (0..r.below(3))
            .map(|_| (String::from(*r.pick(&NAMES)), random_value(r)))
            .collect(),
    }
}

fn random_privilege(r: &mut Rng) -> Option<Privilege> {
    const TARGETS: [&str; 3] = ["a", "b", "ab"];
    let gates: Vec<GateId> = (0..r.below(3))
        .map(|_| GateId::from(*r.pick(&NAMES)))
        .collect();
    // Mostly unconstrained, so that equal authorities are common.
    let constraint = if r.below(3) == 0 {
        random_constraint(r)
    } else {
        Constraint::any()
    };
    Privilege::new(*r.pick(&TARGETS), *r.pick(&TARGETS), constraint, gates)
}

fn random_authority(r: &mut Rng) -> Authority {
    let mut a = Authority::none();
    for _ in 0..r.below(3) {
        if let Some(p) = random_privilege(r) {
            // A second privilege for the same target is refused; skip it.
            let _ = a.insert(p);
        }
    }
    a
}

/// Checks every pair: equal values encode equally, and of two different
/// values neither encodes as the start of the other. Returns how many pairs
/// were equal and how many were not, so the caller can check that both
/// cases really occurred.
fn check_pairs<T: Encode + PartialEq + Debug>(items: &[T]) -> (usize, usize) {
    let encoded: Vec<Vec<u8>> = items.iter().map(to_bytes).collect();
    let (mut equal, mut unequal) = (0, 0);
    for i in 0..items.len() {
        assert_eq!(encoded[i], to_bytes(&items[i]), "encoding is not stable");
        for j in i + 1..items.len() {
            if items[i] == items[j] {
                equal += 1;
                assert_eq!(
                    encoded[i], encoded[j],
                    "equal values encode differently: {:?}",
                    items[i]
                );
            } else {
                unequal += 1;
                // Not merely different: neither is the start of the other.
                assert!(
                    !encoded[i].starts_with(&encoded[j]) && !encoded[j].starts_with(&encoded[i]),
                    "one of these encodes as the start of the other: {:?} and {:?}",
                    items[i],
                    items[j]
                );
            }
        }
    }
    (equal, unequal)
}

fn random_pairs<T: Encode + PartialEq + Debug>(seed: u64, make: impl Fn(&mut Rng) -> T) {
    let mut r = Rng(seed);
    let items: Vec<T> = (0..iterations()).map(|_| make(&mut r)).collect();
    let (equal, unequal) = check_pairs(&items);
    assert!(
        equal > 100,
        "only {equal} equal pairs: the test is too weak"
    );
    assert!(
        unequal > 100_000,
        "only {unequal} unequal pairs: the test is too weak"
    );
}

#[test]
fn random_values_encode_injectively() {
    random_pairs(0x5a17_0001, random_value);
}

#[test]
fn random_atoms_encode_injectively() {
    random_pairs(0x5a17_0002, random_atom);
}

#[test]
fn random_constraints_encode_injectively() {
    random_pairs(0x5a17_0003, random_constraint);
}

#[test]
fn random_actions_encode_injectively() {
    random_pairs(0x5a17_0004, random_action);
}

#[test]
fn random_privileges_encode_injectively() {
    random_pairs(0x5a17_0005, |r| loop {
        if let Some(p) = random_privilege(r) {
            return p;
        }
    });
}

#[test]
fn random_authorities_encode_injectively() {
    random_pairs(0x5a17_0006, random_authority);
}

/// Random netlists: the example with a random handful of the single-point
/// changes applied on top of one another.
#[test]
fn random_netlists_encode_injectively() {
    let mut r = Rng(0x5a17_0007);
    let mut items = Vec::new();
    for _ in 0..iterations() / 5 {
        let mut n = ledger_os_with_review();
        for _ in 0..r.below(4) {
            match r.below(10) {
                0 => n.version = r.below(3) as u32,
                1 => n.system = String::from(*r.pick(&NAMES)),
                2 => n.labels.confidentiality.push((*r.pick(&NAMES)).into()),
                3 => n.labels.integrity.push((*r.pick(&NAMES)).into()),
                4 => origin(&mut n).grant = random_authority(&mut r),
                5 => channel(&mut n, "analyst-to-writer").carry = random_authority(&mut r),
                6 => {
                    n.binds
                        .insert(PrincipalId::from(*r.pick(&NAMES)), random_authority(&mut r));
                }
                7 => {
                    channel(&mut n, "analyst-to-writer")
                        .allow
                        .insert((*r.pick(&NAMES)).into());
                }
                8 => gate(&mut n, "CommitGate").approval_lifetime_secs = Some(r.below(3) as u64),
                _ => {
                    n.joins.insert(Join {
                        at: PrincipalId::from(*r.pick(&NAMES)),
                        channels: (0..r.below(3))
                            .map(|_| ChannelId::from(*r.pick(&NAMES)))
                            .collect(),
                    });
                }
            }
        }
        items.push(n);
    }
    let (equal, unequal) = check_pairs(&items);
    assert!(
        equal > 100,
        "only {equal} equal pairs: the test is too weak"
    );
    assert!(
        unequal > 10_000,
        "only {unequal} unequal pairs: the test is too weak"
    );
}

fn key_filled(fill: u8, len: usize) -> VerifyingKey {
    VerifyingKey::Ed25519MlDsa65 {
        ed25519: [fill; 32],
        ml_dsa_65: vec![fill; len],
    }
}

fn approver_key(n: &mut Netlist) -> &mut VerifyingKey {
    n.principals
        .get_mut(&"Approver".into())
        .unwrap()
        .key
        .as_mut()
        .unwrap()
}
