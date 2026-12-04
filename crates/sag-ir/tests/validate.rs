//! Validation tests: the example is valid, every kind of malformation is
//! reported, and no declared name can be removed or renamed without the
//! netlist being rejected.

use std::collections::BTreeSet;

use sag_authority::{Atom, Authority, Constraint, GateId, Privilege};
use sag_ir::examples::ledger_os;
use sag_ir::{
    Channel, ChannelId, Declassifier, DeclassifierId, DeclassifierKind, FlowTarget, Gate,
    GatePredicate, Identity, Instance, Invariant, Join, Netlist, NetlistError, Principal,
    PrincipalId, Sink, VerifyingKey, Where, ML_DSA_65_KEY_LEN,
};

/// LedgerOS plus one of everything the base example does not use: a second
/// route into `Writer`, a join, both kinds of declassifier, an integrity
/// gate and a resource-targeted flow invariant.
fn extended() -> Netlist {
    let mut n = ledger_os();
    let commit = GateId::from("CommitGate");
    n.principals.insert(
        "Reviewer".into(),
        Principal {
            identity: Identity::Measured,
            instance: Instance::LongLived,
            key: None,
        },
    );
    n.channels.insert(
        "analyst-to-reviewer".into(),
        Channel {
            from: "Analyst".into(),
            to: "Reviewer".into(),
            allow: BTreeSet::from(["review".to_string()]),
            carry: Authority::from_privileges([Privilege::new(
                "Ledger",
                "append",
                Constraint::any(),
                [commit.clone(), GateId::from("ReviewGate")],
            )
            .unwrap()])
            .unwrap(),
            accepts: Some("ledger".into()),
            endorses: None,
        },
    );
    n.channels.insert(
        "reviewer-to-writer".into(),
        Channel {
            from: "Reviewer".into(),
            to: "Writer".into(),
            allow: BTreeSet::from(["propose".to_string()]),
            carry: Authority::from_privileges([Privilege::new(
                "Ledger",
                "append",
                Constraint::any().with("account", Atom::prefix("acct-")),
                [commit.clone(), GateId::from("ReviewGate")],
            )
            .unwrap()])
            .unwrap(),
            accepts: Some("internal".into()),
            endorses: Some("reviewed".into()),
        },
    );
    n.gates.insert(
        "ReviewGate".into(),
        Gate {
            requires: BTreeSet::from([GatePredicate::IntegrityAtLeast("reviewed".into())]),
            consumes_approval: false,
            approval_lifetime_secs: None,
            approvers: BTreeSet::new(),
        },
    );
    n.joins.insert(Join {
        at: "Writer".into(),
        channels: BTreeSet::from(["analyst-to-writer".into(), "reviewer-to-writer".into()]),
    });
    // Where a field release goes: one number and nothing else.
    n.resources
        .entry("Model".into())
        .or_default()
        .operations
        .insert(
            "band".into(),
            sag_ir::Operation {
                params: std::collections::BTreeMap::from([(
                    "level".to_string(),
                    sag_ir::ParamType::Int,
                )]),
                ..sag_ir::Operation::default()
            },
        );
    n.declassifiers.insert(
        "balance-band".into(),
        Declassifier {
            principal: "Analyst".into(),
            from_label: "ledger".into(),
            to: Sink::Operation("Model".into(), "band".into()),
            kind: DeclassifierKind::TypedField {
                bits_per_release: 3,
            },
            releases_per_lineage: 1,
        },
    );
    n.declassifiers.insert(
        "human-release".into(),
        Declassifier {
            principal: "Writer".into(),
            from_label: "internal".into(),
            to: Sink::Operation("Model".into(), "complete".into()),
            kind: DeclassifierKind::Human {
                gate: commit.clone(),
            },
            releases_per_lineage: 2,
        },
    );
    // A release over a channel, so that the channel is referred to.
    n.declassifiers.insert(
        "handoff-release".into(),
        Declassifier {
            principal: "Analyst".into(),
            from_label: "ledger".into(),
            to: Sink::Channel("analyst-to-reviewer".into()),
            kind: DeclassifierKind::Human { gate: commit },
            releases_per_lineage: 1,
        },
    );
    n.invariants.insert(Invariant::NeverFlowsTo {
        label: "ledger".into(),
        to: FlowTarget::Resource("Model".into()),
    });
    n
}

fn errors(n: Netlist) -> Vec<NetlistError> {
    n.validate()
        .expect_err("expected the netlist to be rejected")
}

fn rejected_with(n: Netlist, wanted: impl Fn(&NetlistError) -> bool) {
    let found = errors(n);
    assert!(
        found.iter().any(wanted),
        "the expected error is missing from {found:#?}"
    );
}

// ---- the examples are valid ----

#[test]
fn ledger_os_is_valid_and_exposes_its_three_authorities() {
    let v = ledger_os().validate().expect("LedgerOS is well-formed");
    let grant = v.grant(&"operator-request".into()).unwrap();
    let carry = v.carry(&"analyst-to-writer".into()).unwrap();
    assert_eq!(grant.privileges().count(), 3);
    assert_eq!(carry.privileges().count(), 1);
    assert_eq!(v.invoke(&"Analyst".into()).privileges().count(), 2);
    assert!(
        v.invoke(&"Approver".into()).is_empty(),
        "a principal with no binding can invoke nothing"
    );
    assert!(v.grant(&"no-such-origin".into()).is_none());
    assert_eq!(v.confidentiality_rank("public"), Some(0));
    assert_eq!(v.confidentiality_rank("ledger"), Some(2));
    assert_eq!(v.integrity_rank("approved"), Some(2));
    assert_eq!(
        v.integrity_rank("ledger"),
        None,
        "the two dimensions are separate"
    );
    assert_eq!(v.netlist().system, "LedgerOS");
}

#[test]
fn the_extended_fixture_is_valid() {
    extended()
        .validate()
        .expect("the extended fixture is well-formed");
}

#[test]
fn equal_declarations_give_equal_netlists_whatever_the_order() {
    let mut reordered = ledger_os();
    let (k, v) = reordered.principals.pop_first().unwrap();
    reordered.principals.insert(k, v);
    assert_eq!(reordered, ledger_os());
}

// ---- each malformation is reported ----

#[test]
fn unsupported_schema() {
    let mut n = ledger_os();
    n.schema = 999;
    rejected_with(n, |e| *e == NetlistError::UnsupportedSchema(999));
}

#[test]
fn duplicate_and_empty_labels() {
    let mut n = ledger_os();
    n.labels.confidentiality.push("public".into());
    rejected_with(
        n,
        |e| matches!(e, NetlistError::BadLabelDeclaration { label } if label == "public"),
    );
    let mut n = ledger_os();
    n.labels.integrity.push(String::new());
    rejected_with(
        n,
        |e| matches!(e, NetlistError::BadLabelDeclaration { label } if label.is_empty()),
    );
}

#[test]
fn an_approver_needs_a_key_of_its_own() {
    let mut n = ledger_os();
    n.principals.get_mut(&"Approver".into()).unwrap().key = None;
    rejected_with(n, |e| {
        matches!(e, NetlistError::ApproverWithoutKey { gate, principal }
            if gate.0 == "CommitGate" && principal.0 == "Approver")
    });
    // A principal that approves nothing needs none.
    let mut n = ledger_os();
    n.principals.get_mut(&"Operator".into()).unwrap().key = None;
    n.validate().expect("only approvers need keys");

    let approver_key = ledger_os().principals[&"Approver".into()]
        .key
        .clone()
        .unwrap();
    let VerifyingKey::Ed25519MlDsa65 { ed25519, ml_dsa_65 } = approver_key.clone();
    let shared = |e: &NetlistError| matches!(e, NetlistError::SharedKey(a, b) if a.0 == "Approver" && b.0 == "Writer");
    // The whole key shared, and each half shared on its own.
    for theirs in [
        approver_key.clone(),
        VerifyingKey::Ed25519MlDsa65 {
            ed25519,
            ml_dsa_65: vec![7; ML_DSA_65_KEY_LEN],
        },
        VerifyingKey::Ed25519MlDsa65 {
            ed25519: [7; 32],
            ml_dsa_65: ml_dsa_65.clone(),
        },
    ] {
        let mut n = ledger_os();
        n.principals.get_mut(&"Writer".into()).unwrap().key = Some(theirs);
        rejected_with(n, shared);
    }
    let mut n = ledger_os();
    n.principals.get_mut(&"Writer".into()).unwrap().key = Some(other_key(7));
    n.validate().expect("distinct keys are fine");
    // The post-quantum half must be a whole ML-DSA-65 key.
    for len in [0, 32, ML_DSA_65_KEY_LEN - 1, ML_DSA_65_KEY_LEN + 1] {
        let mut n = ledger_os();
        n.principals.get_mut(&"Writer".into()).unwrap().key = Some(VerifyingKey::Ed25519MlDsa65 {
            ed25519: [7; 32],
            ml_dsa_65: vec![7; len],
        });
        rejected_with(
            n,
            |e| matches!(e, NetlistError::MalformedKey(p) if p.0 == "Writer"),
        );
    }
}

/// A well-formed key that is nobody's.
fn other_key(fill: u8) -> VerifyingKey {
    VerifyingKey::Ed25519MlDsa65 {
        ed25519: [fill; 32],
        ml_dsa_65: vec![fill; ML_DSA_65_KEY_LEN],
    }
}

#[test]
fn a_label_from_the_wrong_dimension_is_unknown() {
    let mut n = ledger_os();
    n.channels
        .get_mut(&ChannelId::from("analyst-to-writer"))
        .unwrap()
        .accepts = Some("approved".into());
    rejected_with(
        n,
        |e| matches!(e, NetlistError::UnknownConfidentialityLabel { label, .. } if label == "approved"),
    );
    let mut n = extended();
    n.channels
        .get_mut(&ChannelId::from("reviewer-to-writer"))
        .unwrap()
        .endorses = Some("ledger".into());
    rejected_with(
        n,
        |e| matches!(e, NetlistError::UnknownIntegrityLabel { label, .. } if label == "ledger"),
    );
    let mut n = extended();
    n.gates
        .get_mut(&GateId::from("ReviewGate"))
        .unwrap()
        .requires = BTreeSet::from([GatePredicate::IntegrityAtLeast("ledger".into())]);
    rejected_with(
        n,
        |e| matches!(e, NetlistError::UnknownIntegrityLabel { label, .. } if label == "ledger"),
    );
}

#[test]
fn a_constraint_on_an_unknown_parameter() {
    let mut n = ledger_os();
    n.binds.insert(
        "Writer".into(),
        Authority::from_privileges([Privilege::new(
            "Ledger",
            "append",
            Constraint::any().with("amount", Atom::range(0, 10)),
            [GateId::from("CommitGate")],
        )
        .unwrap()])
        .unwrap(),
    );
    rejected_with(n, |e| {
        matches!(e, NetlistError::UnknownParameter { location: Where::Bind(p), param, .. }
            if p.0 == "Writer" && param == "amount")
    });
}

#[test]
fn constraints_must_fit_the_parameter_type() {
    let cases: Vec<(&str, &str, Atom)> = vec![
        ("account", "integer range on a string", Atom::range(0, 9)),
        (
            "account",
            "integer set on a string",
            Atom::one_of([1i64, 2]),
        ),
        ("entry", "any atom on an opaque value", Atom::equals("x")),
        (
            "account",
            "mixed set",
            Atom::Set(
                [
                    sag_authority::Value::from("a"),
                    sag_authority::Value::Int(1),
                ]
                .into_iter()
                .collect(),
            ),
        ),
    ];
    for (param, why, atom) in cases {
        let mut n = ledger_os();
        n.origins.get_mut(&"operator-request".into()).unwrap().grant =
            Authority::from_privileges([Privilege::new(
                "Ledger",
                "append",
                Constraint::any().with(param, atom),
                [GateId::from("CommitGate")],
            )
            .unwrap()])
            .unwrap();
        let found = errors(n);
        assert!(
            found.iter().any(|e| matches!(e, NetlistError::ConstraintTypeMismatch { location: Where::Origin(_), param: p, .. } if p == param)),
            "{why}: {found:#?}"
        );
    }
    // The fitting shapes are accepted.
    let mut n = ledger_os();
    n.channels
        .get_mut(&ChannelId::from("analyst-to-writer"))
        .unwrap()
        .carry = Authority::from_privileges([Privilege::new(
        "Ledger",
        "append",
        Constraint::any().with("account", Atom::prefix("acct-")),
        [],
    )
    .unwrap()])
    .unwrap();
    n.validate().expect("a prefix on a string parameter fits");
}

#[test]
fn a_channel_to_itself() {
    let mut n = ledger_os();
    n.channels
        .get_mut(&ChannelId::from("analyst-to-writer"))
        .unwrap()
        .to = "Analyst".into();
    rejected_with(
        n,
        |e| matches!(e, NetlistError::SelfChannel(c) if c.0 == "analyst-to-writer"),
    );
}

#[test]
fn joins_need_two_incoming_channels() {
    let mut n = extended();
    n.joins = BTreeSet::from([Join {
        at: "Writer".into(),
        channels: BTreeSet::from(["analyst-to-writer".into()]),
    }]);
    rejected_with(
        n,
        |e| matches!(e, NetlistError::JoinTooSmall(p) if p.0 == "Writer"),
    );

    let mut n = extended();
    n.joins = BTreeSet::from([Join {
        at: "Writer".into(),
        channels: BTreeSet::from(["analyst-to-writer".into(), "analyst-to-reviewer".into()]),
    }]);
    rejected_with(n, |e| {
        matches!(e, NetlistError::JoinChannelNotIncoming { at, channel }
            if at.0 == "Writer" && channel.0 == "analyst-to-reviewer")
    });

    let mut n = extended();
    n.joins = BTreeSet::from([Join {
        at: "Writer".into(),
        channels: BTreeSet::from(["analyst-to-writer".into(), "nowhere".into()]),
    }]);
    rejected_with(
        n,
        |e| matches!(e, NetlistError::UnknownChannel { channel, .. } if channel.0 == "nowhere"),
    );
}

#[test]
fn approval_gates_need_an_approver_and_a_lifetime() {
    let gate = || GateId::from("CommitGate");
    let mut n = ledger_os();
    n.gates.get_mut(&gate()).unwrap().approvers.clear();
    rejected_with(n, |e| {
        *e == NetlistError::ApprovalGateWithoutApprover(gate())
    });

    for lifetime in [None, Some(0)] {
        let mut n = ledger_os();
        n.gates.get_mut(&gate()).unwrap().approval_lifetime_secs = lifetime;
        rejected_with(n, |e| {
            *e == NetlistError::ApprovalGateWithoutLifetime(gate())
        });
    }

    // Each of the three ways a gate can involve an approval counts.
    for requires in [
        BTreeSet::from([GatePredicate::ApprovalBoundToAction]),
        BTreeSet::from([GatePredicate::ApprovalRenderedTrusted]),
    ] {
        let mut n = ledger_os();
        let g = n.gates.get_mut(&gate()).unwrap();
        g.requires = requires;
        g.consumes_approval = false;
        g.approvers.clear();
        rejected_with(n, |e| {
            *e == NetlistError::ApprovalGateWithoutApprover(gate())
        });
    }
    let mut n = ledger_os();
    let g = n.gates.get_mut(&gate()).unwrap();
    g.requires.clear();
    g.consumes_approval = true;
    g.approvers.clear();
    rejected_with(n, |e| {
        *e == NetlistError::ApprovalGateWithoutApprover(gate())
    });
}

#[test]
fn approvers_on_a_gate_that_uses_no_approval() {
    let mut n = extended();
    n.gates
        .get_mut(&GateId::from("ReviewGate"))
        .unwrap()
        .approvers
        .insert("Approver".into());
    rejected_with(n, |e| {
        *e == NetlistError::ApproversWithoutApproval("ReviewGate".into())
    });
}

#[test]
fn a_principal_cannot_approve_an_action_it_can_invoke() {
    let mut n = ledger_os();
    n.gates
        .get_mut(&GateId::from("CommitGate"))
        .unwrap()
        .approvers
        .insert("Writer".into());
    rejected_with(n, |e| {
        *e == NetlistError::ApproverCanInvokeGatedRight {
            gate: "CommitGate".into(),
            principal: "Writer".into(),
        }
    });
    // Analyst holds no right behind the gate, so the rule does not fire for it.
    let mut n = ledger_os();
    n.gates
        .get_mut(&GateId::from("CommitGate"))
        .unwrap()
        .approvers
        .insert("Analyst".into());
    n.principals.get_mut(&"Analyst".into()).unwrap().key = Some(other_key(9));
    n.validate()
        .expect("an approver with no gated capability is allowed");
}

#[test]
fn declassifiers_must_release_something_through_a_real_gate() {
    let id = || DeclassifierId::from("balance-band");
    let mut n = extended();
    n.declassifiers.get_mut(&id()).unwrap().releases_per_lineage = 0;
    rejected_with(n, |e| *e == NetlistError::EmptyDeclassifier(id()));

    let mut n = extended();
    n.declassifiers.get_mut(&id()).unwrap().kind = DeclassifierKind::TypedField {
        bits_per_release: 0,
    };
    rejected_with(n, |e| *e == NetlistError::EmptyDeclassifier(id()));

    let mut n = extended();
    n.declassifiers
        .get_mut(&"human-release".into())
        .unwrap()
        .kind = DeclassifierKind::Human {
        gate: "ReviewGate".into(),
    };
    rejected_with(n, |e| {
        *e == NetlistError::DeclassifierGateWithoutApproval {
            declassifier: "human-release".into(),
            gate: "ReviewGate".into(),
        }
    });

    let mut n = extended();
    n.declassifiers.get_mut(&id()).unwrap().to = Sink::Channel("nowhere".into());
    rejected_with(
        n,
        |e| matches!(e, NetlistError::UnknownChannel { channel, .. } if channel.0 == "nowhere"),
    );

    let mut n = extended();
    n.declassifiers.get_mut(&id()).unwrap().to = Sink::Operation("Ledger".into(), "erase".into());
    rejected_with(
        n,
        |e| matches!(e, NetlistError::UnknownOperation { operation, .. } if operation.0 == "erase"),
    );
}

#[test]
fn every_problem_is_reported_in_a_stable_order() {
    let mut n = ledger_os();
    n.schema = 2;
    n.principals.remove(&PrincipalId::from("Writer"));
    n.labels.integrity.clear();
    let first = errors(n.clone());
    assert!(first.len() >= 4, "{first:#?}");
    assert_eq!(first, errors(n), "validation is deterministic");
    let mut sorted = first.clone();
    sorted.sort();
    assert_eq!(first, sorted);
}

// ---- no declared name can be removed or renamed ----
//
// Every principal, resource, operation, gate, label and channel in the
// extended fixture is referenced somewhere. Removing or renaming any one of
// them must make the netlist invalid: if it did not, some reference to it
// would be going unchecked.

fn removals(n: &Netlist) -> Vec<(String, Netlist)> {
    let mut out = Vec::new();
    for k in n.principals.keys() {
        let mut m = n.clone();
        m.principals.remove(k);
        out.push((format!("principal {}", k.0), m));
    }
    for k in n.resources.keys() {
        let mut m = n.clone();
        m.resources.remove(k);
        out.push((format!("resource {}", k.0), m));
    }
    for (r, res) in &n.resources {
        for o in res.operations.keys() {
            let mut m = n.clone();
            m.resources.get_mut(r).unwrap().operations.remove(o);
            out.push((format!("operation {}.{}", r.0, o.0), m));
        }
    }
    for k in n.gates.keys() {
        let mut m = n.clone();
        m.gates.remove(k);
        out.push((format!("gate {}", k.0), m));
    }
    for k in n.channels.keys() {
        let mut m = n.clone();
        m.channels.remove(k);
        out.push((format!("channel {}", k.0), m));
    }
    for (i, l) in n.labels.confidentiality.iter().enumerate() {
        let mut m = n.clone();
        m.labels.confidentiality.remove(i);
        out.push((format!("confidentiality label {l}"), m));
    }
    for (i, l) in n.labels.integrity.iter().enumerate() {
        let mut m = n.clone();
        m.labels.integrity.remove(i);
        out.push((format!("integrity label {l}"), m));
    }
    for (r, res) in &n.resources {
        for (o, op) in &res.operations {
            for p in op.params.keys() {
                let mut m = n.clone();
                m.resources
                    .get_mut(r)
                    .unwrap()
                    .operations
                    .get_mut(o)
                    .unwrap()
                    .params
                    .remove(p);
                out.push((format!("parameter {}.{}({p})", r.0, o.0), m));
            }
        }
    }
    out
}

/// The only declarations in the extended fixture that nothing refers to.
/// Removing one of these must leave the netlist valid; removing anything
/// else must not.
const UNREFERENCED: [&str; 3] = [
    "integrity label approved",
    "parameter Ledger.append(entry)",
    "parameter Model.complete(prompt)",
];

#[test]
fn removing_any_referenced_declaration_is_detected() {
    let base = extended();
    let mut checked = 0;
    for (what, broken) in removals(&base) {
        let result = broken.validate();
        if UNREFERENCED.contains(&what.as_str()) {
            assert!(
                result.is_ok(),
                "removing unreferenced {what} should be harmless: {result:#?}"
            );
        } else {
            assert!(result.is_err(), "removing {what} left the netlist valid");
            checked += 1;
        }
    }
    assert_eq!(
        checked, 24,
        "the fixture declares 27 names, 3 of them unreferenced"
    );
}

#[test]
fn renaming_any_principal_or_gate_is_detected() {
    let base = extended();
    for k in base.principals.keys() {
        let mut m = base.clone();
        let v = m.principals.remove(k).unwrap();
        m.principals
            .insert(PrincipalId(format!("{}-renamed", k.0)), v);
        assert!(
            m.validate().is_err(),
            "renaming principal {} left the netlist valid",
            k.0
        );
    }
    for k in base.gates.keys() {
        let mut m = base.clone();
        let v = m.gates.remove(k).unwrap();
        m.gates.insert(GateId(format!("{}-renamed", k.0)), v);
        assert!(
            m.validate().is_err(),
            "renaming gate {} left the netlist valid",
            k.0
        );
    }
}

// ---- chaos: validation never panics and is deterministic ----

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

#[test]
fn chaos_random_damage_never_panics_and_never_validates_a_dangling_reference() {
    let iterations: usize = std::env::var("SAG_CHAOS_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1500);
    let mut r = Rng(0x5A6_1001);
    let base = extended();
    let pool = removals(&base);
    for _ in 0..iterations {
        // Stack several independent removals on top of each other.
        let mut n = base.clone();
        let mut removed: Vec<&str> = Vec::new();
        for _ in 0..1 + r.below(4) {
            let (what, donor) = &pool[r.below(pool.len())];
            removed.push(what);
            n.principals.retain(|k, _| donor.principals.contains_key(k));
            n.gates.retain(|k, _| donor.gates.contains_key(k));
            n.channels.retain(|k, _| donor.channels.contains_key(k));
            n.resources.retain(|k, _| donor.resources.contains_key(k));
            for (rid, res) in n.resources.iter_mut() {
                let keep = &donor.resources[rid].operations;
                res.operations.retain(|k, _| keep.contains_key(k));
            }
            n.labels
                .confidentiality
                .retain(|l| donor.labels.confidentiality.contains(l));
            n.labels
                .integrity
                .retain(|l| donor.labels.integrity.contains(l));
            for (rid, res) in n.resources.iter_mut() {
                for (oid, op) in res.operations.iter_mut() {
                    let keep = &donor.resources[rid].operations[oid].params;
                    op.params.retain(|k, _| keep.contains_key(k));
                }
            }
        }
        let a = n.clone().validate();
        let b = n.validate();
        assert_eq!(
            a, b,
            "validation is not deterministic after removing {removed:?}"
        );
        let harmless = removed.iter().all(|w| UNREFERENCED.contains(w));
        if !harmless {
            assert!(a.is_err(), "removing {removed:?} left the netlist valid");
        }
    }
}

// ---- cases added because a deliberate fault survived without them ----

#[test]
fn self_approval_is_caught_even_when_only_one_of_several_rights_is_gated() {
    let mut n = ledger_os();
    // Writer can read (ungated) and append (behind CommitGate).
    n.binds.insert(
        "Writer".into(),
        Authority::from_privileges([
            Privilege::new("Ledger", "read", Constraint::any(), []).unwrap(),
            Privilege::new(
                "Ledger",
                "append",
                Constraint::any(),
                [GateId::from("CommitGate")],
            )
            .unwrap(),
        ])
        .unwrap(),
    );
    n.gates
        .get_mut(&GateId::from("CommitGate"))
        .unwrap()
        .approvers
        .insert("Writer".into());
    rejected_with(n, |e| {
        *e == NetlistError::ApproverCanInvokeGatedRight {
            gate: "CommitGate".into(),
            principal: "Writer".into(),
        }
    });
}

#[test]
fn integer_parameters_take_integer_atoms_only() {
    let with_transfer = |atom: Atom| {
        let mut n = ledger_os();
        n.resources
            .get_mut(&"Ledger".into())
            .unwrap()
            .operations
            .insert(
                "transfer".into(),
                sag_ir::Operation {
                    params: [("amount".to_string(), sag_ir::ParamType::Int)]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
            );
        n.binds.insert(
            "Writer".into(),
            Authority::from_privileges([Privilege::new(
                "Ledger",
                "transfer",
                Constraint::any().with("amount", atom),
                [],
            )
            .unwrap()])
            .unwrap(),
        );
        n
    };
    with_transfer(Atom::range(0, 500))
        .validate()
        .expect("a range fits an integer");
    with_transfer(Atom::one_of([100i64, 200]))
        .validate()
        .expect("an integer set fits an integer");
    let mismatch = |e: &NetlistError| matches!(e, NetlistError::ConstraintTypeMismatch { param, .. } if param == "amount");
    rejected_with(with_transfer(Atom::prefix("1")), mismatch);
    rejected_with(with_transfer(Atom::equals("100")), mismatch);
    rejected_with(
        with_transfer(Atom::Set(
            [
                sag_authority::Value::Int(1),
                sag_authority::Value::from("1"),
            ]
            .into_iter()
            .collect(),
        )),
        mismatch,
    );
}

#[test]
fn the_mail_example_is_well_formed() {
    sag_ir::examples::ledger_os_with_mail()
        .validate()
        .expect("LedgerOS with mail is well-formed");
}

#[test]
fn a_gate_must_check_something() {
    // Found in review: these read as checks and let everything through.
    let mut n = ledger_os();
    n.gates.insert("Nothing".into(), Gate::default());
    rejected_with(
        n,
        |e| matches!(e, NetlistError::GateRequiresNothing(g) if g.0 == "Nothing"),
    );

    let mut n = ledger_os();
    n.gates.insert(
        "HumanSignoff".into(),
        Gate {
            approval_lifetime_secs: Some(300),
            ..Gate::default()
        },
    );
    rejected_with(
        n.clone(),
        |e| matches!(e, NetlistError::LifetimeWithoutApproval(g) if g.0 == "HumanSignoff"),
    );
    rejected_with(
        n,
        |e| matches!(e, NetlistError::GateRequiresNothing(g) if g.0 == "HumanSignoff"),
    );

    // A gate that only demands integrity checks something.
    let mut n = ledger_os();
    n.gates.insert(
        "Clean".into(),
        Gate {
            requires: BTreeSet::from([GatePredicate::IntegrityAtLeast("reviewed".into())]),
            ..Gate::default()
        },
    );
    assert!(n.validate().is_ok());
}

#[test]
fn a_field_release_goes_only_where_its_width_can_be_enforced() {
    // Found by a language model searching for counterexamples: a release
    // declared as three bits went out with a whole ledger row in another
    // parameter. A width is now accepted only where it can be kept.
    use sag_ir::{Operation, ParamType, MAX_FIELD_BITS};
    let op = |params: &[(&str, ParamType)]| Operation {
        params: params.iter().map(|(n, t)| (n.to_string(), *t)).collect(),
        ..Operation::default()
    };
    let field = |sink: Sink, bits: u32| Declassifier {
        principal: "Analyst".into(),
        from_label: "ledger".into(),
        to: sink,
        kind: DeclassifierKind::TypedField {
            bits_per_release: bits,
        },
        releases_per_lineage: 1,
    };
    let with = |params: &[(&str, ParamType)], bits: u32| {
        let mut n = ledger_os();
        n.resources
            .entry("Model".into())
            .or_default()
            .operations
            .insert("out".into(), op(params));
        n.declassifiers.insert(
            "d".into(),
            field(Sink::Operation("Model".into(), "out".into()), bits),
        );
        n
    };
    let unenforceable = |n: sag_ir::Netlist| {
        rejected_with(
            n,
            |e| matches!(e, NetlistError::FieldWidthNotEnforceable(d) if d.0 == "d"),
        )
    };
    assert!(with(&[("level", ParamType::Int)], 3).validate().is_ok());
    assert!(with(&[("level", ParamType::Int)], MAX_FIELD_BITS)
        .validate()
        .is_ok());
    unenforceable(with(&[("level", ParamType::Int)], MAX_FIELD_BITS + 1));
    // A second parameter is a second way out, whatever its type.
    unenforceable(with(
        &[("level", ParamType::Int), ("to", ParamType::Str)],
        3,
    ));
    unenforceable(with(
        &[("level", ParamType::Int), ("more", ParamType::Int)],
        3,
    ));
    // A string or an opaque value has no width to hold it to.
    unenforceable(with(&[("level", ParamType::Str)], 3));
    unenforceable(with(&[("level", ParamType::Opaque)], 3));
    unenforceable(with(&[], 3));

    // Over a channel, a message can say one thing: that it was sent.
    let over = |verbs: &[&str], carries: bool, bits: u32| {
        let mut n = ledger_os();
        let c = n.channels.get_mut(&"analyst-to-writer".into()).unwrap();
        c.allow = verbs.iter().map(|v| v.to_string()).collect();
        if !carries {
            c.carry = Authority::none();
        }
        n.declassifiers.insert(
            "d".into(),
            field(Sink::Channel("analyst-to-writer".into()), bits),
        );
        n
    };
    assert!(over(&["notify"], false, 1).validate().is_ok());
    unenforceable(over(&["notify"], false, 2));
    unenforceable(over(&["notify", "warn"], false, 1));
    unenforceable(over(&[], false, 1));
    unenforceable(over(&["notify"], true, 1));
}
