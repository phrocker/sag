//! Authority sets in normal form.

use alloc::collections::{BTreeMap, BTreeSet};

use crate::privilege::{Action, GateId, OperationId, Privilege, ResourceId};

/// A second privilege was offered for a resource and operation that already
/// has one. The normal form allows one privilege per target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicatePrivilege {
    /// The resource that already has a privilege for the operation.
    pub resource: ResourceId,
    /// The operation.
    pub operation: OperationId,
}

/// A set of privileges with at most one per resource and operation.
///
/// Because of the normal form, [`meet`](Authority::meet) and
/// [`le`](Authority::le) are pointwise and need no reasoning about one
/// privilege being covered by several others.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authority {
    privileges: BTreeMap<(ResourceId, OperationId), Privilege>,
}

impl Authority {
    /// The authority that permits nothing.
    pub fn none() -> Self {
        Authority::default()
    }

    /// Builds an authority, rejecting a second privilege for the same target.
    pub fn from_privileges(
        privileges: impl IntoIterator<Item = Privilege>,
    ) -> Result<Self, DuplicatePrivilege> {
        let mut out = Authority::none();
        for p in privileges {
            out.insert(p)?;
        }
        Ok(out)
    }

    /// Adds a privilege. Fails if its target already has one.
    pub fn insert(&mut self, p: Privilege) -> Result<(), DuplicatePrivilege> {
        let key = (p.resource().clone(), p.operation().clone());
        if self.privileges.contains_key(&key) {
            return Err(DuplicatePrivilege {
                resource: key.0,
                operation: key.1,
            });
        }
        self.privileges.insert(key, p);
        Ok(())
    }

    /// Whether this authority permits nothing.
    pub fn is_empty(&self) -> bool {
        self.privileges.is_empty()
    }

    /// The privileges, ordered by resource and operation.
    pub fn privileges(&self) -> impl Iterator<Item = &Privilege> {
        self.privileges.values()
    }

    /// The privilege for a target, if any.
    pub fn get(&self, resource: &ResourceId, operation: &OperationId) -> Option<&Privilege> {
        self.privileges.get(&(resource.clone(), operation.clone()))
    }

    /// Pointwise meet. A target survives only if both sides hold it and
    /// their constraints share an action; its gates are the union.
    ///
    /// This is the continuation rule (`A(x) meet K(c)`) and the join rule.
    #[must_use]
    pub fn meet(&self, other: &Authority) -> Authority {
        let mut out = Authority::none();
        for (key, ours) in &self.privileges {
            if let Some(met) = other
                .privileges
                .get(key)
                .and_then(|theirs| ours.meet(theirs))
            {
                out.privileges.insert(key.clone(), met);
            }
        }
        out
    }

    /// Sound order: `true` only if every privilege here is below the
    /// privilege `other` holds for the same target.
    pub fn le(&self, other: &Authority) -> bool {
        self.privileges.iter().all(|(key, ours)| {
            other
                .privileges
                .get(key)
                .is_some_and(|theirs| ours.le(theirs))
        })
    }

    /// The gates that must be satisfied for `action`, or `None` if this
    /// authority does not cover it.
    pub fn gates_for(&self, action: &Action) -> Option<&BTreeSet<GateId>> {
        self.privileges
            .get(&(action.resource.clone(), action.operation.clone()))
            .filter(|p| p.covers(action))
            .map(Privilege::gates)
    }

    /// Admissibility, gates aside: whether `action` lies in both the
    /// lineage's bound and the invoking principal's capabilities.
    ///
    /// Returns the gates that must all be satisfied: the union of the gates
    /// on the lineage's privilege and on the principal's. Returns `None` if
    /// either side does not cover the action. Context validity and gate
    /// satisfaction are checked elsewhere.
    pub fn admissible(
        lineage: &Authority,
        invoke: &Authority,
        action: &Action,
    ) -> Option<BTreeSet<GateId>> {
        let from_lineage = lineage.gates_for(action)?;
        let from_invoke = invoke.gates_for(action)?;
        Some(from_lineage.union(from_invoke).cloned().collect())
    }
}
