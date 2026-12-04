//! Example netlists, built programmatically. They are the fixtures the
//! model, the explorer and the tests share.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;

use sag_authority::{Atom, Authority, Constraint, GateId, Privilege};

use crate::netlist::{
    Channel, Declassifier, DeclassifierKind, FlowTarget, Gate, GatePredicate, Identity, Instance,
    Invariant, Join, Labels, Netlist, Operation, Origin, ParamType, Principal, Resource, Sink,
    VerifyingKey, SCHEMA_VERSION,
};

fn principal(identity: Identity) -> Principal {
    Principal {
        identity,
        instance: Instance::PerRequest,
        key: None,
    }
}

/// The principals the examples give keys to.
pub const EXAMPLE_PRINCIPALS: [&str; 6] = [
    "Operator", "Analyst", "Writer", "Approver", "Reviewer", "Notifier",
];

/// The example verifying key of a principal, or `None` for a name that is
/// not in [`EXAMPLE_PRINCIPALS`].
///
/// Each is the hybrid key whose two 32-byte seeds are the SHA-256 of the
/// texts `sag example key: <name>` and `sag example key: <name> /
/// ML-DSA-65`. The seeds are public, so these keys protect nothing: they
/// exist so that examples and tests can sign.
pub fn example_key(name: &str) -> Option<VerifyingKey> {
    crate::example_key::KEYS
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, ed25519, ml_dsa_65)| VerifyingKey::Ed25519MlDsa65 {
            ed25519: *ed25519,
            ml_dsa_65: ml_dsa_65.to_vec(),
        })
}

/// The example approver's hybrid verifying key.
pub fn example_approver_key() -> VerifyingKey {
    example_key("Approver").expect("the approver is an example principal")
}

/// Gives every example principal in a netlist its example key.
fn with_keys(mut n: Netlist) -> Netlist {
    for (id, p) in &mut n.principals {
        p.key = example_key(&id.0);
    }
    n
}

fn external() -> Identity {
    Identity::External {
        root: String::from("OpsIdP"),
    }
}

fn params<const N: usize>(list: [(&str, ParamType); N]) -> BTreeMap<String, ParamType> {
    list.into_iter()
        .map(|(name, ty)| (String::from(name), ty))
        .collect()
}

fn authority<const N: usize>(privileges: [Option<Privilege>; N]) -> Authority {
    Authority::from_privileges(
        privileges
            .into_iter()
            .map(|p| p.expect("example constraints are not empty")),
    )
    .expect("example authorities name each operation once")
}

/// LedgerOS, the running example of RFC-0001 section 7.
///
/// An operator's request enters at `Analyst` with read, model and
/// conditional append authority over two accounts. `Analyst` can read the
/// ledger and call the model. It carries the conditional right to append to
/// `Writer` and cannot invoke it. `Writer` can append only with that
/// carried right and an approval at `CommitGate` from `Approver`.
pub fn ledger_os() -> Netlist {
    let commit_gate = GateId::from("CommitGate");
    let two_accounts = || Constraint::any().with("account", Atom::one_of(["acct-7", "acct-9"]));

    let ledger = Resource {
        operations: BTreeMap::from([
            (
                "read".into(),
                Operation {
                    params: params([("account", ParamType::Str)]),
                    // A query may itself be built from ledger data.
                    accepts: Some("ledger".into()),
                    yields_confidentiality: Some("ledger".into()),
                    yields_integrity: Some("untrusted".into()),
                },
            ),
            (
                "append".into(),
                Operation {
                    params: params([("account", ParamType::Str), ("entry", ParamType::Opaque)]),
                    accepts: Some("ledger".into()),
                    yields_confidentiality: None,
                    yields_integrity: None,
                },
            ),
        ]),
    };
    let model = Resource {
        operations: BTreeMap::from([(
            "complete".into(),
            Operation {
                params: params([("prompt", ParamType::Str)]),
                accepts: Some("ledger".into()),
                yields_confidentiality: None,
                yields_integrity: Some("untrusted".into()),
            },
        )]),
    };

    with_keys(Netlist {
        schema: SCHEMA_VERSION,
        system: "LedgerOS".into(),
        version: 1,
        labels: Labels {
            confidentiality: ["public", "internal", "ledger"].map(String::from).into(),
            integrity: ["untrusted", "reviewed", "approved"]
                .map(String::from)
                .into(),
        },
        principals: BTreeMap::from([
            ("Operator".into(), principal(external())),
            ("Analyst".into(), principal(Identity::Measured)),
            ("Writer".into(), principal(Identity::Measured)),
            ("Approver".into(), principal(external())),
        ]),
        resources: BTreeMap::from([("Ledger".into(), ledger), ("Model".into(), model)]),
        gates: BTreeMap::from([(
            commit_gate.clone(),
            Gate {
                requires: BTreeSet::from([
                    GatePredicate::ApprovalBoundToAction,
                    GatePredicate::ApprovalRenderedTrusted,
                ]),
                consumes_approval: true,
                approval_lifetime_secs: Some(15 * 60),
                approvers: BTreeSet::from(["Approver".into()]),
            },
        )]),
        origins: BTreeMap::from([(
            "operator-request".into(),
            Origin {
                principal: "Operator".into(),
                entry: "Analyst".into(),
                grant: authority([
                    Privilege::new("Ledger", "read", two_accounts(), []),
                    Privilege::new("Ledger", "append", two_accounts(), [commit_gate.clone()]),
                    Privilege::new("Model", "complete", Constraint::any(), []),
                ]),
            },
        )]),
        channels: BTreeMap::from([(
            "analyst-to-writer".into(),
            Channel {
                from: "Analyst".into(),
                to: "Writer".into(),
                allow: BTreeSet::from([String::from("propose")]),
                carry: authority([Privilege::new(
                    "Ledger",
                    "append",
                    Constraint::any(),
                    [commit_gate.clone()],
                )]),
                accepts: Some("ledger".into()),
                endorses: None,
            },
        )]),
        binds: BTreeMap::from([
            (
                "Analyst".into(),
                authority([
                    Privilege::new("Ledger", "read", Constraint::any(), []),
                    Privilege::new("Model", "complete", Constraint::any(), []),
                ]),
            ),
            (
                "Writer".into(),
                authority([Privilege::new(
                    "Ledger",
                    "append",
                    Constraint::any(),
                    [commit_gate.clone()],
                )]),
            ),
        ]),
        joins: BTreeSet::new(),
        declassifiers: BTreeMap::new(),
        invariants: BTreeSet::from([
            Invariant::NeverDirect {
                principal: "Analyst".into(),
                resource: "Ledger".into(),
                operation: "append".into(),
            },
            Invariant::NeverCausesWithout {
                principal: "Analyst".into(),
                resource: "Ledger".into(),
                operation: "append".into(),
                gate: commit_gate,
            },
            Invariant::NeverFlowsTo {
                label: "ledger".into(),
                to: FlowTarget::AcceptingAtMost("public".into()),
            },
        ]),
    })
}

/// LedgerOS with a second route into `Writer` and a declared join.
///
/// `Analyst` may also send a proposal to `Reviewer`, who forwards it to
/// `Writer`. That route adds `ReviewGate` and narrows the account to those
/// starting with `acct-`. `Reviewer` vouches for what it forwards: the
/// channel from it endorses the integrity level `reviewed`, which is what
/// `ReviewGate` demands. `Writer` may join a proposal that arrived directly
/// with one that arrived through `Reviewer`; the joined context needs both
/// gates.
pub fn ledger_os_with_review() -> Netlist {
    let mut n = ledger_os();
    let both_gates = || [GateId::from("CommitGate"), GateId::from("ReviewGate")];
    n.principals
        .insert("Reviewer".into(), principal(Identity::Measured));
    n.gates.insert(
        "ReviewGate".into(),
        Gate {
            requires: BTreeSet::from([GatePredicate::IntegrityAtLeast("reviewed".into())]),
            consumes_approval: false,
            approval_lifetime_secs: None,
            approvers: BTreeSet::new(),
        },
    );
    n.channels.insert(
        "analyst-to-reviewer".into(),
        Channel {
            from: "Analyst".into(),
            to: "Reviewer".into(),
            allow: BTreeSet::from([String::from("review")]),
            carry: authority([Privilege::new(
                "Ledger",
                "append",
                Constraint::any(),
                both_gates(),
            )]),
            accepts: Some("ledger".into()),
            endorses: None,
        },
    );
    n.channels.insert(
        "reviewer-to-writer".into(),
        Channel {
            from: "Reviewer".into(),
            to: "Writer".into(),
            allow: BTreeSet::from([String::from("propose")]),
            carry: authority([Privilege::new(
                "Ledger",
                "append",
                Constraint::any().with("account", Atom::prefix("acct-")),
                both_gates(),
            )]),
            accepts: Some("ledger".into()),
            endorses: Some("reviewed".into()),
        },
    );
    n.joins.insert(Join {
        at: "Writer".into(),
        channels: BTreeSet::from(["analyst-to-writer".into(), "reviewer-to-writer".into()]),
    });
    with_keys(n)
}

/// LedgerOS with review, plus ways for ledger data to leave: a public mail
/// resource and a public channel, each reachable from `Analyst` only
/// through a declared, budgeted release.
///
/// - `Mail.send` and `Mail.report` accept only public data.
/// - `balance-band` lets `Analyst` release a 3-bit band of a balance to
///   `Mail.send`, twice per request. `Mail.send` takes that band, a
///   number from 0 to 7, and nothing else: any other parameter would be
///   a second way out.
/// - `human-release` lets `Analyst` release anything to `Mail.report`,
///   once per request, with an approval at `ReleaseGate`.
/// - `status-bit` lets `Analyst` release one bit over the public channel
///   to `Notifier`, three times per request.
pub fn ledger_os_with_mail() -> Netlist {
    let mut n = ledger_os_with_review();
    let release_gate = GateId::from("ReleaseGate");
    let public_op = |names: &[(&str, ParamType)]| Operation {
        params: names
            .iter()
            .map(|(name, ty)| (String::from(*name), *ty))
            .collect(),
        accepts: None,
        yields_confidentiality: None,
        yields_integrity: None,
    };
    n.resources.insert(
        "Mail".into(),
        Resource {
            operations: BTreeMap::from([
                (
                    "send".into(),
                    // The one thing a `balance-band` release may carry.
                    public_op(&[("band", ParamType::Int)]),
                ),
                (
                    "report".into(),
                    public_op(&[("to", ParamType::Str), ("body", ParamType::Opaque)]),
                ),
            ]),
        },
    );
    n.principals
        .insert("Notifier".into(), principal(Identity::Measured));
    let commit = n.gates[&GateId::from("CommitGate")].clone();
    n.gates.insert(release_gate.clone(), commit);
    let with_mail = |held: &Authority| {
        let mut out = held.clone();
        for operation in ["send", "report"] {
            if let Some(p) = Privilege::new("Mail", operation, Constraint::any(), []) {
                let _ = out.insert(p);
            }
        }
        out
    };
    for origin in n.origins.values_mut() {
        origin.grant = with_mail(&origin.grant);
    }
    if let Some(bind) = n.binds.get_mut(&"Analyst".into()) {
        *bind = with_mail(bind);
    }
    n.channels.insert(
        "analyst-to-notifier".into(),
        Channel {
            from: "Analyst".into(),
            to: "Notifier".into(),
            allow: BTreeSet::from([String::from("notify")]),
            carry: Authority::none(),
            accepts: None,
            endorses: None,
        },
    );
    n.declassifiers.insert(
        "balance-band".into(),
        Declassifier {
            principal: "Analyst".into(),
            from_label: "ledger".into(),
            to: Sink::Operation("Mail".into(), "send".into()),
            kind: DeclassifierKind::TypedField {
                bits_per_release: 3,
            },
            releases_per_lineage: 2,
        },
    );
    n.declassifiers.insert(
        "human-release".into(),
        Declassifier {
            principal: "Analyst".into(),
            from_label: "ledger".into(),
            to: Sink::Operation("Mail".into(), "report".into()),
            kind: DeclassifierKind::Human { gate: release_gate },
            releases_per_lineage: 1,
        },
    );
    n.declassifiers.insert(
        "status-bit".into(),
        Declassifier {
            principal: "Analyst".into(),
            from_label: "ledger".into(),
            to: Sink::Channel("analyst-to-notifier".into()),
            kind: DeclassifierKind::TypedField {
                bits_per_release: 1,
            },
            releases_per_lineage: 3,
        },
    );
    with_keys(n)
}
