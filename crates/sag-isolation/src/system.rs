//! The SAG system a runner is controlled under.
//!
//! Standing a machine up in a cloud, opening its network to targets and
//! tearing it down are actions with consequences. They are declared as
//! operations of a `Runner` resource, each behind a gate that takes a
//! signed approval, so that each one happens only as an approved,
//! attributed action of one request.

use std::collections::{BTreeMap, BTreeSet};

use sag_authority::{Action, Authority, Constraint, GateId, Privilege, Value};
use sag_ir::{
    Digest, Gate, GatePredicate, Identity, Instance, Labels, Netlist, Operation, Origin, OriginId,
    ParamType, Principal, PrincipalId, Resource, ValidNetlist, VerifyingKey, SCHEMA_VERSION,
};
use sag_model::artifact::{Artifact, Evidence, Step};

/// The resource whose operations are the runner's steps.
pub const RESOURCE: &str = "Runner";
/// Create the runner: `provision(run, spec)`.
pub const PROVISION: &str = "provision";
/// Lock its egress to a policy: `lock_egress(run, policy)`.
pub const LOCK_EGRESS: &str = "lock_egress";
/// Remove it: `destroy(run)`.
pub const DESTROY: &str = "destroy";

/// The parameters of each operation. `spec` and `policy` are digests, in
/// hex, of exactly what is to be created and enforced: the approval names
/// the action, so it names them.
pub fn operations() -> [(&'static str, &'static [&'static str]); 3] {
    [
        (PROVISION, &["run", "spec"]),
        (LOCK_EGRESS, &["policy", "proxy", "run"]),
        (DESTROY, &["run"]),
    ]
}

/// Who plays which part in a runner's system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roles {
    /// Starts the engagement's request.
    pub operator: PrincipalId,
    /// The orchestrator: asks for each step.
    pub controller: PrincipalId,
    /// Approves each step.
    pub approver: PrincipalId,
    /// The gate the approvals are given at.
    pub gate: GateId,
    /// The origin the engagement's request enters at.
    pub origin: OriginId,
}

impl Default for Roles {
    fn default() -> Self {
        Roles {
            operator: "Operator".into(),
            controller: "Controller".into(),
            approver: "Approver".into(),
            gate: "RunnerGate".into(),
            origin: "engagement".into(),
        }
    }
}

/// The keys of the three parties.
pub struct Keys {
    /// The operator's.
    pub operator: VerifyingKey,
    /// The controller's.
    pub controller: VerifyingKey,
    /// The approver's.
    pub approver: VerifyingKey,
}

/// The system for one engagement: an operator's request enters at the
/// controller, which may provision, lock and destroy a runner, each only
/// with the approver's signed approval for that exact step.
///
/// The system's digest covers its name, version and keys, so every
/// engagement that is named differently is a different system, and nothing
/// signed for one counts in another.
pub fn runner_system(
    engagement: &str,
    version: u32,
    roles: &Roles,
    keys: Keys,
    approval_lifetime_secs: u64,
    require_trusted_render: bool,
) -> Netlist {
    let principal = |identity: Identity, key: VerifyingKey| Principal {
        identity,
        instance: Instance::PerRequest,
        key: Some(key),
    };
    let human = || Identity::External {
        root: "engagement".into(),
    };
    let mut held = Authority::none();
    for (operation, _) in operations() {
        let p = Privilege::new(RESOURCE, operation, Constraint::any(), [roles.gate.clone()])
            .expect("an unconstrained privilege allows something");
        held.insert(p).expect("each operation is listed once");
    }
    let mut requires = BTreeSet::from([GatePredicate::ApprovalBoundToAction]);
    if require_trusted_render {
        requires.insert(GatePredicate::ApprovalRenderedTrusted);
    }
    Netlist {
        schema: SCHEMA_VERSION,
        system: engagement.to_string(),
        version,
        labels: Labels::default(),
        principals: BTreeMap::from([
            (roles.operator.clone(), principal(human(), keys.operator)),
            (
                roles.controller.clone(),
                principal(Identity::Measured, keys.controller),
            ),
            (roles.approver.clone(), principal(human(), keys.approver)),
        ]),
        resources: BTreeMap::from([(
            RESOURCE.into(),
            Resource {
                operations: operations()
                    .into_iter()
                    .map(|(name, params)| {
                        (
                            name.into(),
                            Operation {
                                params: params
                                    .iter()
                                    .map(|p| (p.to_string(), ParamType::Str))
                                    .collect(),
                                ..Operation::default()
                            },
                        )
                    })
                    .collect(),
            },
        )]),
        gates: BTreeMap::from([(
            roles.gate.clone(),
            Gate {
                requires,
                consumes_approval: true,
                approval_lifetime_secs: Some(approval_lifetime_secs),
                approvers: BTreeSet::from([roles.approver.clone()]),
            },
        )]),
        origins: BTreeMap::from([(
            roles.origin.clone(),
            Origin {
                principal: roles.operator.clone(),
                entry: roles.controller.clone(),
                grant: held.clone(),
            },
        )]),
        channels: BTreeMap::new(),
        binds: BTreeMap::from([(roles.controller.clone(), held)]),
        joins: BTreeSet::new(),
        declassifiers: BTreeMap::new(),
        invariants: BTreeSet::new(),
    }
}

/// The action for a step, with its arguments.
pub fn action(operation: &str, args: &[(&str, &str)]) -> Action {
    Action {
        resource: RESOURCE.into(),
        operation: operation.into(),
        args: args
            .iter()
            .map(|(k, v)| (k.to_string(), Value::from(*v)))
            .collect(),
    }
}

/// Checks that `netlist` is a system a runner can be controlled under,
/// with these roles: the three operations exist with the parameters this
/// crate uses, the origin enters at the controller, and there is no way to
/// any of the three that does not pass a gate taking the approver's
/// approval. Says what is wrong in words.
pub fn check(netlist: &ValidNetlist, roles: &Roles) -> Result<(), String> {
    let n = netlist.netlist();
    let resource = n
        .resources
        .get(&RESOURCE.into())
        .ok_or_else(|| format!("the system declares no resource called {RESOURCE}"))?;
    let gate = n
        .gates
        .get(&roles.gate)
        .ok_or_else(|| format!("the system declares no gate called {}", roles.gate.0))?;
    if !gate.uses_approval() {
        return Err(format!("the gate {} takes no approval", roles.gate.0));
    }
    if !gate.consumes_approval {
        return Err(format!(
            "the gate {} lets one approval be used more than once",
            roles.gate.0
        ));
    }
    if !gate
        .requires
        .contains(&GatePredicate::ApprovalBoundToAction)
    {
        return Err(format!(
            "the gate {} does not require an approval to be for the exact action",
            roles.gate.0
        ));
    }
    if !gate.approvers.contains(&roles.approver) {
        return Err(format!(
            "{} may not approve at {}",
            roles.approver.0, roles.gate.0
        ));
    }
    let origin = n
        .origins
        .get(&roles.origin)
        .ok_or_else(|| format!("the system declares no origin called {}", roles.origin.0))?;
    if origin.entry != roles.controller {
        return Err(format!(
            "the origin {} enters at {}, not at {}",
            roles.origin.0, origin.entry.0, roles.controller.0
        ));
    }
    let bound = n
        .binds
        .get(&roles.controller)
        .ok_or_else(|| format!("{} is bound to nothing", roles.controller.0))?;
    for (operation, params) in operations() {
        let declared = resource
            .operations
            .get(&operation.into())
            .ok_or_else(|| format!("{RESOURCE} has no operation called {operation}"))?;
        let shape: Vec<(&str, ParamType)> = declared
            .params
            .iter()
            .map(|(k, v)| (k.as_str(), *v))
            .collect();
        let wanted: Vec<(&str, ParamType)> = params.iter().map(|p| (*p, ParamType::Str)).collect();
        if shape != wanted {
            return Err(format!(
                "{RESOURCE}.{operation} must take exactly the Str parameters {}",
                params.join(", ")
            ));
        }
        let probe = action(
            operation,
            &params.iter().map(|p| (*p, "x")).collect::<Vec<_>>(),
        );
        for (who, held) in [
            ("the origin's grant", &origin.grant),
            ("the controller's binding", bound),
        ] {
            let gates = held
                .gates_for(&probe)
                .ok_or_else(|| format!("{who} does not cover {RESOURCE}.{operation}"))?;
            if !gates.contains(&roles.gate) {
                return Err(format!(
                    "{who} lets {RESOURCE}.{operation} happen without passing {}",
                    roles.gate.0
                ));
            }
        }
        // No other principal may be able to do it at all.
        for (principal, held) in &n.binds {
            if *principal != roles.controller && held.gates_for(&probe).is_some() {
                return Err(format!(
                    "{} can also invoke {RESOURCE}.{operation}; only {} may",
                    principal.0, roles.controller.0
                ));
            }
        }
    }
    Ok(())
}

/// The engagement's request, signed by the operator: the evidence a
/// [`Runner`](crate::Runner) is started with, and its digest.
///
/// `sign` is the operator's key. `nonce` must be new for every request,
/// and the request is dead after `expiry` (seconds, on the runner's
/// clock). `None` if the system has no such origin.
pub fn originate(
    netlist: &ValidNetlist,
    roles: &Roles,
    nonce: u64,
    expiry: u64,
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Option<(Evidence, Digest)> {
    let system = netlist.digest();
    let mut artifact = Artifact {
        step: Step::Originate {
            origin: roles.origin.clone(),
            nonce,
        },
        principal: roles.controller.clone(),
        bound: netlist.grant(&roles.origin)?.clone(),
        expiry,
        signature: Vec::new(),
    };
    artifact.signature = sign(&artifact.statement(&system));
    let id = artifact.id(&system);
    Some((Evidence::from([(id, artifact)]), id))
}
