//! Example netlists, built programmatically. They are the fixtures the
//! model, the explorer and the tests share.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;

use sag_authority::{Atom, Authority, Constraint, GateId, Privilege};

use crate::netlist::{
    Channel, FlowTarget, Gate, GatePredicate, Identity, Instance, Invariant, Labels, Netlist,
    Operation, Origin, ParamType, Principal, Resource, SCHEMA_VERSION,
};

fn principal(identity: Identity) -> Principal {
    Principal {
        identity,
        instance: Instance::PerRequest,
    }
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
                    accepts: None,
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

    Netlist {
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
    }
}
