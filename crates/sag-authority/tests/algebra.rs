//! Exhaustive checks of the authority algebra over a small finite universe.
//!
//! These are not sampled property tests: every combination in the universe
//! is checked. The universe is small (two parameters, eight values, twelve
//! atom shapes), so a pass means "no counterexample exists in this
//! universe", not "proved for all inputs".

use std::collections::{BTreeMap, BTreeSet};

use sag_authority::{Action, Atom, Authority, Constraint, GateId, Privilege, Value};

fn values() -> Vec<Value> {
    let mut out: Vec<Value> = (0..=3).map(Value::Int).collect();
    out.extend(["", "a", "ab", "b"].into_iter().map(Value::from));
    out
}

fn atoms() -> Vec<Atom> {
    vec![
        Atom::empty(),
        Atom::equals(0),
        Atom::one_of([1i64, 2]),
        Atom::equals("a"),
        Atom::Set(
            [Value::from("a"), Value::from("b"), Value::Int(1)]
                .into_iter()
                .collect(),
        ),
        Atom::range(0, 1),
        Atom::range(1, 3),
        Atom::range(0, 3),
        Atom::prefix(""),
        Atom::prefix("a"),
        Atom::prefix("ab"),
        Atom::prefix("b"),
        // Built directly, bypassing Atom::range: must behave as empty.
        Atom::Range { lo: 3, hi: 1 },
    ]
}

fn denote_atom(a: &Atom) -> BTreeSet<Value> {
    values().into_iter().filter(|v| a.contains(v)).collect()
}

/// Constraints over parameters `p` and `q`. `per_param` chooses how many atom
/// shapes each parameter ranges over, plus "unconstrained".
fn constraints(per_param: usize) -> Vec<Constraint> {
    let pool: Vec<Option<Atom>> = std::iter::once(None)
        .chain(atoms().into_iter().take(per_param).map(Some))
        .collect();
    let mut out = Vec::new();
    for p in &pool {
        for q in &pool {
            let mut c = Constraint::any();
            if let Some(a) = p {
                c = c.with("p", a.clone());
            }
            if let Some(a) = q {
                c = c.with("q", a.clone());
            }
            out.push(c);
        }
    }
    out
}

/// Every assignment of `p` and `q`, each either absent or one value.
fn assignments() -> Vec<BTreeMap<String, Value>> {
    let slots: Vec<Option<Value>> = std::iter::once(None)
        .chain(values().into_iter().map(Some))
        .collect();
    let mut out = Vec::new();
    for p in &slots {
        for q in &slots {
            let mut m = BTreeMap::new();
            if let Some(v) = p {
                m.insert("p".to_string(), v.clone());
            }
            if let Some(v) = q {
                m.insert("q".to_string(), v.clone());
            }
            out.push(m);
        }
    }
    out
}

fn denote(c: &Constraint) -> BTreeSet<usize> {
    assignments()
        .iter()
        .enumerate()
        .filter(|(_, a)| c.contains(a))
        .map(|(i, _)| i)
        .collect()
}

// ---- atoms ----

#[test]
fn atom_meet_is_exact_intersection() {
    for a in atoms() {
        for b in atoms() {
            let met = denote_atom(&a.meet(&b));
            let expected: BTreeSet<Value> = denote_atom(&a)
                .intersection(&denote_atom(&b))
                .cloned()
                .collect();
            assert_eq!(met, expected, "meet({a:?}, {b:?})");
        }
    }
}

#[test]
fn atom_le_is_sound() {
    for a in atoms() {
        for b in atoms() {
            if a.le(&b) {
                assert!(
                    denote_atom(&a).is_subset(&denote_atom(&b)),
                    "{a:?} <= {b:?} is unsound"
                );
            }
        }
    }
}

#[test]
fn atom_meet_laws() {
    let all = atoms();
    for a in &all {
        assert_eq!(denote_atom(&a.meet(a)), denote_atom(a), "idempotent {a:?}");
        for b in &all {
            assert_eq!(a.meet(b), b.meet(a), "commutative {a:?} {b:?}");
            for c in &all {
                assert_eq!(
                    a.meet(b).meet(c),
                    a.meet(&b.meet(c)),
                    "associative {a:?} {b:?} {c:?}"
                );
            }
        }
    }
}

#[test]
fn atom_meet_is_greatest_lower_bound() {
    let all = atoms();
    for a in &all {
        for b in &all {
            let m = a.meet(b);
            assert!(
                m.le(a) && m.le(b),
                "meet({a:?}, {b:?}) is not a lower bound"
            );
            for c in &all {
                if c.le(a) && c.le(b) {
                    assert!(
                        c.le(&m),
                        "{c:?} is below {a:?} and {b:?} but not below their meet"
                    );
                }
            }
        }
    }
}

#[test]
fn atom_order_laws() {
    let all = atoms();
    for a in &all {
        assert!(a.le(a), "reflexive {a:?}");
        for b in &all {
            if a.le(b) && b.le(a) {
                assert_eq!(denote_atom(a), denote_atom(b), "antisymmetric {a:?} {b:?}");
            }
            for c in &all {
                if a.le(b) && b.le(c) {
                    assert!(a.le(c), "transitive {a:?} {b:?} {c:?}");
                }
            }
        }
    }
}

#[test]
fn empty_atoms_are_recognized() {
    assert!(Atom::empty().is_empty());
    assert!(Atom::range(3, 1).is_empty());
    assert!(Atom::Range { lo: 3, hi: 1 }.is_empty());
    assert!(!Atom::range(1, 1).is_empty());
    assert!(!Atom::prefix("").is_empty());
}

// ---- constraints ----

#[test]
fn constraint_meet_is_exact_intersection_and_le_is_sound() {
    let all = constraints(13);
    let denoted: Vec<BTreeSet<usize>> = all.iter().map(denote).collect();
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            let expected: BTreeSet<usize> = denoted[i].intersection(&denoted[j]).cloned().collect();
            assert_eq!(denote(&a.meet(b)), expected, "meet({a:?}, {b:?})");
            assert_eq!(a.meet(b), b.meet(a), "commutative {a:?} {b:?}");
            if a.le(b) {
                assert!(
                    denoted[i].is_subset(&denoted[j]),
                    "{a:?} <= {b:?} is unsound"
                );
            }
            let m = a.meet(b);
            assert!(
                m.le(a) && m.le(b),
                "meet({a:?}, {b:?}) is not a lower bound"
            );
        }
    }
}

#[test]
fn constraint_laws_over_triples() {
    let all = constraints(7);
    for a in &all {
        assert!(a.le(a), "reflexive {a:?}");
        assert_eq!(a.meet(a), *a, "idempotent {a:?}");
        for b in &all {
            for c in &all {
                assert_eq!(a.meet(b).meet(c), a.meet(&b.meet(c)), "associative");
                if a.le(b) && b.le(c) {
                    assert!(a.le(c), "transitive {a:?} {b:?} {c:?}");
                }
                if a.le(b) {
                    assert!(a.meet(c).le(&b.meet(c)), "monotone {a:?} {b:?} {c:?}");
                }
                if c.le(a) && c.le(b) {
                    assert!(c.le(&a.meet(b)), "greatest lower bound {a:?} {b:?} {c:?}");
                }
            }
        }
    }
}

#[test]
fn empty_constraints_are_normalized() {
    let a = Constraint::any()
        .with("p", Atom::range(0, 1))
        .with("p", Atom::range(2, 3));
    let b = Constraint::any()
        .with("q", Atom::empty())
        .with("p", Atom::equals(1));
    assert_eq!(a, Constraint::empty());
    assert_eq!(b, Constraint::empty());
    assert!(a.le(&Constraint::any()));
    assert!(!Constraint::any().le(&a));
}

#[test]
fn every_way_of_building_an_empty_constraint_gives_the_same_value() {
    // Found by the chaos tests: a constraint holding an inverted range used
    // to admit nothing without being equal to, or below, the empty
    // constraint. The representation is now private and normalized.
    let inverted = Constraint::any().with("p", Atom::Range { lo: 5, hi: -5 });
    let empty_set = Constraint::any().with("p", Atom::empty());
    let disjoint = Constraint::any()
        .with("p", Atom::prefix("a"))
        .with("p", Atom::prefix("b"));
    for c in [&inverted, &empty_set, &disjoint] {
        assert_eq!(*c, Constraint::empty());
        assert!(c.is_empty());
        assert!(c.atoms().is_none());
        assert!(c.le(&Constraint::empty()));
    }
    assert!(
        Constraint::empty().with("p", Atom::range(0, 1)).is_empty(),
        "empty stays empty"
    );
}

#[test]
fn range_bounds_are_inclusive() {
    let r = Atom::range(2, 5);
    assert!(r.contains(&Value::Int(2)) && r.contains(&Value::Int(5)));
    assert!(!r.contains(&Value::Int(1)) && !r.contains(&Value::Int(6)));
    assert!(
        !r.contains(&Value::from("3")),
        "a string is not in an integer range"
    );
    let edge = Atom::range(i64::MIN, i64::MAX);
    assert!(edge.contains(&Value::Int(i64::MIN)) && edge.contains(&Value::Int(i64::MAX)));
}

#[test]
fn a_constrained_parameter_must_be_present() {
    let c = Constraint::any().with("p", Atom::range(0, 3));
    assert!(!c.contains(&BTreeMap::new()));
    assert!(Constraint::any().contains(&BTreeMap::new()));
}

// ---- privileges ----

fn gate_sets() -> Vec<Vec<GateId>> {
    vec![
        vec![],
        vec![GateId::from("HumanApproval")],
        vec![GateId::from("SecurityReview")],
        vec![
            GateId::from("HumanApproval"),
            GateId::from("SecurityReview"),
        ],
    ]
}

fn privileges() -> Vec<Privilege> {
    let mut out = Vec::new();
    for c in constraints(5) {
        for g in gate_sets() {
            if let Some(p) = Privilege::new("Ledger", "append", c.clone(), g) {
                out.push(p);
            }
        }
    }
    out
}

#[test]
fn join_of_two_gated_branches_requires_both_gates() {
    let a = Privilege::new(
        "Ledger",
        "append",
        Constraint::any(),
        [GateId::from("HumanApproval")],
    )
    .unwrap();
    let b = Privilege::new(
        "Ledger",
        "append",
        Constraint::any(),
        [GateId::from("SecurityReview")],
    )
    .unwrap();
    let joined = a.meet(&b).unwrap();
    let expected: BTreeSet<GateId> = [
        GateId::from("HumanApproval"),
        GateId::from("SecurityReview"),
    ]
    .into_iter()
    .collect();
    assert_eq!(joined.gates(), &expected);
    assert!(joined.le(&a) && joined.le(&b));
    assert!(
        !a.le(&joined),
        "a branch with one gate is not below the two-gate join"
    );
}

#[test]
fn adding_a_gate_attenuates_and_removing_one_does_not() {
    let open = Privilege::new("Ledger", "append", Constraint::any(), []).unwrap();
    let gated = Privilege::new(
        "Ledger",
        "append",
        Constraint::any(),
        [GateId::from("HumanApproval")],
    )
    .unwrap();
    assert!(gated.le(&open));
    assert!(!open.le(&gated));
}

#[test]
fn privilege_meet_never_loses_a_gate_or_widens_a_constraint() {
    let all = privileges();
    for a in &all {
        for b in &all {
            match a.meet(b) {
                None => assert!(a.constraint().meet(b.constraint()).is_empty()),
                Some(m) => {
                    assert!(m.gates().is_superset(a.gates()) && m.gates().is_superset(b.gates()));
                    assert!(m.constraint().le(a.constraint()) && m.constraint().le(b.constraint()));
                    assert!(m.le(a) && m.le(b));
                    assert_eq!(Some(m), b.meet(a), "commutative");
                }
            }
        }
    }
}

#[test]
fn no_chain_of_meets_exceeds_any_ancestor() {
    // Every third privilege keeps the triple loop small while still mixing
    // constraint shapes and gate sets.
    let pool: Vec<Privilege> = privileges().into_iter().step_by(3).collect();
    for a in &pool {
        for b in &pool {
            for c in &pool {
                let left = a.meet(b).and_then(|m| m.meet(c));
                let right = b.meet(c).and_then(|m| a.meet(&m));
                assert_eq!(left, right, "associative");
                if let Some(end) = left {
                    for ancestor in [a, b, c] {
                        assert!(end.le(ancestor), "{end:?} exceeds ancestor {ancestor:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_wider_constraint_is_not_below_a_narrower_one() {
    let wide = Privilege::new("Ledger", "append", Constraint::any(), []).unwrap();
    let narrow = Privilege::new(
        "Ledger",
        "append",
        Constraint::any().with("account", Atom::equals("acct-7")),
        [],
    )
    .unwrap();
    assert!(narrow.le(&wide));
    assert!(
        !wide.le(&narrow),
        "same gates and target, wider constraint: must not be below"
    );
}

#[test]
fn privileges_meet_exactly_when_their_constraints_overlap() {
    for a in &privileges() {
        for b in &privileges() {
            let overlap = !a.constraint().meet(b.constraint()).is_empty();
            match a.meet(b) {
                Some(m) => {
                    assert!(
                        overlap,
                        "meet produced a privilege from disjoint constraints"
                    );
                    assert!(
                        !m.constraint().is_empty(),
                        "a privilege must never hold an empty constraint"
                    );
                }
                None => assert!(
                    !overlap,
                    "meet dropped a privilege whose constraints overlap"
                ),
            }
        }
    }
}

#[test]
fn covers_checks_resource_operation_and_constraint() {
    let p = Privilege::new("Ledger", "append", accounts(), []).unwrap();
    assert!(p.covers(&append("acct-7")));
    assert!(!p.covers(&append("acct-1")), "outside the constraint");
    let mut other_op = append("acct-7");
    other_op.operation = "read".into();
    assert!(!p.covers(&other_op), "different operation");
    let mut other_resource = append("acct-7");
    other_resource.resource = "Model".into();
    assert!(!p.covers(&other_resource), "different resource");
}

#[test]
fn privileges_for_different_targets_do_not_meet() {
    let read = Privilege::new("Ledger", "read", Constraint::any(), []).unwrap();
    let append = Privilege::new("Ledger", "append", Constraint::any(), []).unwrap();
    assert_eq!(read.meet(&append), None);
    assert!(!read.le(&append));
}

#[test]
fn a_privilege_cannot_be_built_with_an_empty_constraint() {
    assert!(Privilege::new("Ledger", "read", Constraint::empty(), []).is_none());
}

// ---- authority sets: the RFC-0001 ledger example ----

fn accounts() -> Constraint {
    Constraint::any().with("account", Atom::one_of(["acct-7", "acct-9"]))
}

fn commit_gate() -> GateId {
    GateId::from("CommitGate")
}

fn origin_grant() -> Authority {
    Authority::from_privileges([
        Privilege::new("Ledger", "read", accounts(), []).unwrap(),
        Privilege::new("Ledger", "append", accounts(), [commit_gate()]).unwrap(),
        Privilege::new("Model", "complete", Constraint::any(), []).unwrap(),
    ])
    .unwrap()
}

fn analyst_to_writer_carry() -> Authority {
    Authority::from_privileges([Privilege::new(
        "Ledger",
        "append",
        Constraint::any(),
        [commit_gate()],
    )
    .unwrap()])
    .unwrap()
}

fn analyst_invoke() -> Authority {
    Authority::from_privileges([
        Privilege::new("Ledger", "read", Constraint::any(), []).unwrap(),
        Privilege::new("Model", "complete", Constraint::any(), []).unwrap(),
    ])
    .unwrap()
}

fn writer_invoke() -> Authority {
    Authority::from_privileges([Privilege::new(
        "Ledger",
        "append",
        Constraint::any(),
        [commit_gate()],
    )
    .unwrap()])
    .unwrap()
}

fn append(account: &str) -> Action {
    Action {
        resource: "Ledger".into(),
        operation: "append".into(),
        args: [("account".to_string(), Value::from(account))]
            .into_iter()
            .collect(),
    }
}

#[test]
fn normal_form_rejects_a_second_privilege_for_one_target() {
    let err = Authority::from_privileges([
        Privilege::new("Ledger", "read", Constraint::any(), []).unwrap(),
        Privilege::new("Ledger", "read", accounts(), []).unwrap(),
    ])
    .unwrap_err();
    assert_eq!(err.resource, "Ledger".into());
    assert_eq!(err.operation, "read".into());
}

#[test]
fn analyst_carries_append_but_cannot_invoke_it() {
    let at_analyst = origin_grant();
    assert_eq!(
        Authority::admissible(&at_analyst, &analyst_invoke(), &append("acct-7")),
        None
    );
}

#[test]
fn writer_can_append_only_through_the_gate_and_within_the_constraint() {
    let at_writer = origin_grant().meet(&analyst_to_writer_carry());
    assert!(at_writer.le(&origin_grant()));

    let gates = Authority::admissible(&at_writer, &writer_invoke(), &append("acct-7")).unwrap();
    assert_eq!(gates, [commit_gate()].into_iter().collect());

    // The deputy property: Writer's own capability is unconstrained, but the
    // lineage is limited to two accounts.
    assert_eq!(
        Authority::admissible(&at_writer, &writer_invoke(), &append("acct-1")),
        None
    );
}

#[test]
fn without_the_forward_the_right_is_dropped_and_stays_dropped() {
    let at_writer = origin_grant().meet(&Authority::none());
    assert!(at_writer.is_empty());
    assert_eq!(
        Authority::admissible(&at_writer, &writer_invoke(), &append("acct-7")),
        None
    );
    // Meeting again with the original grant cannot bring it back.
    assert!(at_writer.meet(&origin_grant()).is_empty());
}

#[test]
fn without_the_grant_no_lineage_from_this_origin_can_append() {
    let origin =
        Authority::from_privileges([Privilege::new("Ledger", "read", accounts(), []).unwrap()])
            .unwrap();
    let at_writer = origin.meet(&analyst_to_writer_carry());
    assert_eq!(
        Authority::admissible(&at_writer, &writer_invoke(), &append("acct-7")),
        None
    );
}

#[test]
fn a_forward_may_add_a_gate() {
    let carry = Authority::from_privileges([Privilege::new(
        "Ledger",
        "append",
        Constraint::any(),
        [commit_gate(), GateId::from("SecurityReview")],
    )
    .unwrap()])
    .unwrap();
    let at_writer = origin_grant().meet(&carry);
    let gates = Authority::admissible(&at_writer, &writer_invoke(), &append("acct-9")).unwrap();
    assert_eq!(gates.len(), 2);
}

#[test]
fn an_authority_with_an_extra_target_is_not_below_one_without_it() {
    let read_only =
        Authority::from_privileges([Privilege::new("Ledger", "read", accounts(), []).unwrap()])
            .unwrap();
    assert!(read_only.le(&origin_grant()));
    assert!(
        !origin_grant().le(&read_only),
        "append and model access are not below read-only"
    );
    assert!(Authority::none().le(&read_only));
    assert!(!read_only.le(&Authority::none()));
}

#[test]
fn authority_meet_is_pointwise_and_below_both() {
    let a = origin_grant();
    let b = analyst_to_writer_carry();
    let m = a.meet(&b);
    assert_eq!(m.privileges().count(), 1);
    assert!(m.le(&a) && m.le(&b));
    assert_eq!(m, b.meet(&a));
    assert_eq!(m.meet(&m), m);
}

// ---- the authority order has exactly one spelling ----

/// Compile-time check that a type has no `PartialOrd`, so `a <= b` cannot be
/// written by mistake for `a.le(&b)`. If someone adds the derive, the two
/// blanket impls below overlap for that type and this file stops compiling.
trait NoComparisonOperators<Marker> {
    fn check() {}
}
impl<T: ?Sized> NoComparisonOperators<()> for T {}
impl<T: ?Sized + PartialOrd> NoComparisonOperators<u8> for T {}

#[test]
fn authority_types_have_no_comparison_operators() {
    <Atom as NoComparisonOperators<_>>::check();
    <Constraint as NoComparisonOperators<_>>::check();
    <Privilege as NoComparisonOperators<_>>::check();
    <Authority as NoComparisonOperators<_>>::check();
}
