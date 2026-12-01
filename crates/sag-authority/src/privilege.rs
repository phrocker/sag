//! Privileges and concrete actions.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;

use crate::constraint::Constraint;
use crate::value::Value;

/// Names a declared resource instance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceId(pub String);

/// Names an operation on a resource.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(pub String);

/// Names a gate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GateId(pub String);

impl From<&str> for ResourceId {
    fn from(s: &str) -> Self {
        ResourceId(String::from(s))
    }
}

impl From<&str> for OperationId {
    fn from(s: &str) -> Self {
        OperationId(String::from(s))
    }
}

impl From<&str> for GateId {
    fn from(s: &str) -> Self {
        GateId(String::from(s))
    }
}

/// A concrete action: one operation on one resource with concrete arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// The resource acted on.
    pub resource: ResourceId,
    /// The operation performed.
    pub operation: OperationId,
    /// The concrete arguments.
    pub args: BTreeMap<String, Value>,
}

/// The right to perform an operation on a resource, within a constraint,
/// once every gate is satisfied.
///
/// A privilege never has an empty constraint: [`Privilege::new`] and [`meet`]
/// return `None` instead, and [`Constraint`] cannot hold an empty atom.
///
/// [`meet`]: Privilege::meet
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Privilege {
    resource: ResourceId,
    operation: OperationId,
    constraint: Constraint,
    gates: BTreeSet<GateId>,
}

impl Privilege {
    /// Builds a privilege. Returns `None` if the constraint admits nothing.
    pub fn new(
        resource: impl Into<ResourceId>,
        operation: impl Into<OperationId>,
        constraint: Constraint,
        gates: impl IntoIterator<Item = GateId>,
    ) -> Option<Self> {
        if constraint.is_empty() {
            return None;
        }
        Some(Privilege {
            resource: resource.into(),
            operation: operation.into(),
            constraint,
            gates: gates.into_iter().collect(),
        })
    }

    /// The resource.
    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }

    /// The operation.
    pub fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// The parameter constraint. Never empty.
    pub fn constraint(&self) -> &Constraint {
        &self.constraint
    }

    /// The gates that must all be satisfied.
    pub fn gates(&self) -> &BTreeSet<GateId> {
        &self.gates
    }

    /// Whether both privileges name the same resource and operation.
    pub fn same_target(&self, other: &Privilege) -> bool {
        self.resource == other.resource && self.operation == other.operation
    }

    /// Whether this privilege covers `action`, ignoring gates.
    pub fn covers(&self, action: &Action) -> bool {
        self.resource == action.resource
            && self.operation == action.operation
            && self.constraint.contains(&action.args)
    }

    /// Sound order: `true` only if this privilege permits no more than
    /// `other`. Same target, narrower or equal constraint, and at least
    /// `other`'s gates.
    pub fn le(&self, other: &Privilege) -> bool {
        self.same_target(other)
            && self.constraint.le(&other.constraint)
            && self.gates.is_superset(&other.gates)
    }

    /// The meet: constraints intersect, gates union. `None` if the targets
    /// differ or the constraints share no action.
    pub fn meet(&self, other: &Privilege) -> Option<Privilege> {
        if !self.same_target(other) {
            return None;
        }
        let constraint = self.constraint.meet(&other.constraint);
        if constraint.is_empty() {
            return None;
        }
        Some(Privilege {
            resource: self.resource.clone(),
            operation: self.operation.clone(),
            constraint,
            gates: self.gates.union(&other.gates).cloned().collect(),
        })
    }
}
