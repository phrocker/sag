//! Chaos tests: hostile, randomized inputs checked against an independent
//! oracle.
//!
//! `algebra.rs` is exhaustive over a small, well-formed universe. This file
//! goes the other way: extreme integers, inverted ranges, empty sets,
//! Unicode, path-like strings, atoms assembled through the public enum
//! without the normalizing constructors, and long random chains of meets.
//!
//! The oracle below re-implements "does this value satisfy this atom" on its
//! own, without calling the crate, so a fault in `contains` cannot hide
//! itself.
//!
//! Runs are deterministic: the generator is seeded. Set `SAG_CHAOS_ITERS` to
//! raise the iteration count.

use std::collections::{BTreeMap, BTreeSet};

use sag_authority::{Action, Atom, Authority, Constraint, GateId, Privilege, Value};

// ---- deterministic generator (xorshift64*) ----

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

fn iters() -> usize {
    std::env::var("SAG_CHAOS_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4000)
}

const INTS: &[i64] = &[
    i64::MIN,
    i64::MIN + 1,
    -2,
    -1,
    0,
    1,
    2,
    3,
    7,
    i64::MAX - 1,
    i64::MAX,
];

const STRS: &[&str] = &[
    "",
    "a",
    "ab",
    "abc",
    "b",
    "A",
    "é",        // precomposed
    "e\u{301}", // decomposed: looks the same, different bytes
    "team/x/",
    "team/x/../y",
    "team/x",
    "\u{10000}", // outside the Basic Multilingual Plane
    "\0",
    " ",
];

fn gen_int(r: &mut Rng) -> i64 {
    if r.chance(3) {
        r.next() as i64
    } else {
        *r.pick(INTS)
    }
}

fn gen_str(r: &mut Rng) -> String {
    let mut s = String::new();
    for _ in 0..r.below(3) {
        s.push_str(r.pick(STRS));
    }
    s
}

fn gen_value(r: &mut Rng) -> Value {
    if r.chance(2) {
        Value::Int(gen_int(r))
    } else {
        Value::Str(gen_str(r))
    }
}

/// Atoms built straight from the public enum: ranges may be inverted and
/// sets may be empty or mix integers and strings.
fn gen_atom(r: &mut Rng) -> Atom {
    match r.below(4) {
        0 => Atom::Set((0..r.below(5)).map(|_| gen_value(r)).collect()),
        1 => Atom::Range {
            lo: gen_int(r),
            hi: gen_int(r),
        },
        2 => {
            // A narrow range near a boundary, so `Range <= Set` is exercised.
            let lo = *r.pick(INTS);
            Atom::Range {
                lo,
                hi: lo.saturating_add(r.below(4) as i64),
            }
        }
        _ => Atom::Prefix(gen_str(r)),
    }
}

const PARAMS: &[&str] = &["p", "q", "r"];

/// Constraints can only be built through `with`, which normalizes. The
/// atoms fed to it are still raw: inverted ranges and empty sets included.
fn gen_constraint(r: &mut Rng) -> Constraint {
    if r.chance(12) {
        return Constraint::empty();
    }
    let mut c = Constraint::any();
    for _ in 0..r.below(4) {
        c = c.with(r.pick(PARAMS), gen_atom(r));
    }
    c
}

// ---- independent oracle ----

fn oracle_atom(a: &Atom, v: &Value) -> bool {
    match a {
        Atom::Set(s) => s.iter().any(|m| m == v),
        Atom::Range { lo, hi } => match v {
            Value::Int(i) => !(i < lo) && !(i > hi),
            Value::Str(_) => false,
        },
        Atom::Prefix(p) => match v {
            Value::Str(s) => {
                let (s, p) = (s.as_bytes(), p.as_bytes());
                s.len() >= p.len() && &s[..p.len()] == p
            }
            Value::Int(_) => false,
        },
    }
}

fn oracle_constraint(c: &Constraint, args: &BTreeMap<String, Value>) -> bool {
    match c.atoms() {
        None => false,
        Some(mut atoms) => atoms.all(|(param, atom)| match args.get(param) {
            Some(v) => oracle_atom(atom, v),
            None => false,
        }),
    }
}

/// Values chosen to sit on and around every boundary the atoms mention.
fn probes_for(atoms: &[&Atom], r: &mut Rng) -> Vec<Value> {
    let mut out: Vec<Value> = INTS.iter().map(|i| Value::Int(*i)).collect();
    out.extend(STRS.iter().map(|s| Value::from(*s)));
    for a in atoms {
        match a {
            Atom::Set(s) => out.extend(s.iter().cloned()),
            Atom::Range { lo, hi } => {
                for edge in [*lo, *hi] {
                    out.push(Value::Int(edge));
                    out.push(Value::Int(edge.saturating_add(1)));
                    out.push(Value::Int(edge.saturating_sub(1)));
                }
            }
            Atom::Prefix(p) => {
                out.push(Value::Str(p.clone()));
                out.push(Value::Str(format!("{p}x")));
                if let Some((cut, _)) = p.char_indices().last() {
                    out.push(Value::Str(p[..cut].to_string()));
                }
            }
        }
    }
    for _ in 0..8 {
        out.push(gen_value(r));
    }
    out
}

fn atoms_of(c: &Constraint) -> Vec<&Atom> {
    c.atoms()
        .map(|it| it.map(|(_, a)| a).collect())
        .unwrap_or_default()
}

fn gen_args(r: &mut Rng, probes: &[Value]) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    for p in PARAMS {
        if !r.chance(4) {
            m.insert((*p).to_string(), r.pick(probes).clone());
        }
    }
    m
}

// ---- atoms ----

#[test]
fn chaos_atoms() {
    let mut r = Rng(0x5A6_0001);
    for _ in 0..iters() {
        let (a, b, c) = (gen_atom(&mut r), gen_atom(&mut r), gen_atom(&mut r));
        let m = a.meet(&b);
        let probes = probes_for(&[&a, &b, &c, &m], &mut r);

        for v in &probes {
            assert_eq!(a.contains(v), oracle_atom(&a, v), "contains({a:?}, {v:?})");
            assert_eq!(
                oracle_atom(&m, v),
                oracle_atom(&a, v) && oracle_atom(&b, v),
                "meet({a:?}, {b:?}) = {m:?} is wrong at {v:?}"
            );
            if a.le(&b) {
                assert!(
                    !oracle_atom(&a, v) || oracle_atom(&b, v),
                    "{a:?} <= {b:?} is unsound at {v:?}"
                );
            }
            if a.is_empty() {
                assert!(
                    !oracle_atom(&a, v),
                    "{a:?} claims to be empty but admits {v:?}"
                );
            }
        }

        assert!(a.le(&a), "reflexive {a:?}");
        assert!(
            m.le(&a) && m.le(&b),
            "meet({a:?}, {b:?}) = {m:?} is not a lower bound"
        );
        if a.le(&b) && b.le(&c) {
            assert!(a.le(&c), "transitive {a:?} {b:?} {c:?}");
        }
        if c.le(&a) && c.le(&b) {
            assert!(
                c.le(&m),
                "{c:?} is below {a:?} and {b:?} but not below {m:?}"
            );
        }
        // The meet never produces an inverted range, whatever it was given.
        if let Atom::Range { lo, hi } = &m {
            assert!(lo <= hi, "meet({a:?}, {b:?}) produced an inverted range");
        }
    }
}

// ---- constraints ----

#[test]
fn chaos_constraints() {
    let mut r = Rng(0x5A6_0002);
    for _ in 0..iters() {
        let (x, y, z) = (
            gen_constraint(&mut r),
            gen_constraint(&mut r),
            gen_constraint(&mut r),
        );
        let m = x.meet(&y);

        let mut atoms = atoms_of(&x);
        atoms.extend(atoms_of(&y));
        atoms.extend(atoms_of(&z));
        let probes = probes_for(&atoms, &mut r);

        for _ in 0..24 {
            let args = gen_args(&mut r, &probes);
            assert_eq!(
                x.contains(&args),
                oracle_constraint(&x, &args),
                "contains({x:?}, {args:?})"
            );
            assert_eq!(
                oracle_constraint(&m, &args),
                oracle_constraint(&x, &args) && oracle_constraint(&y, &args),
                "meet({x:?}, {y:?}) = {m:?} is wrong at {args:?}"
            );
            if x.le(&y) {
                assert!(
                    !oracle_constraint(&x, &args) || oracle_constraint(&y, &args),
                    "{x:?} <= {y:?} is unsound at {args:?}"
                );
            }
            if x.is_empty() {
                assert!(
                    !oracle_constraint(&x, &args),
                    "{x:?} claims to be empty but admits {args:?}"
                );
            }
        }

        // Normalization: a constraint that stores atoms stores no empty one.
        for atom in atoms_of(&x) {
            assert!(!atom.is_empty(), "{x:?} holds an empty atom");
        }

        assert!(x.le(&x), "reflexive {x:?}");
        assert!(
            m.le(&x) && m.le(&y),
            "meet({x:?}, {y:?}) = {m:?} is not a lower bound"
        );
        if x.le(&y) && y.le(&z) {
            assert!(x.le(&z), "transitive {x:?} {y:?} {z:?}");
        }
        if z.le(&x) && z.le(&y) {
            assert!(
                z.le(&m),
                "{z:?} is below {x:?} and {y:?} but not below {m:?}"
            );
        }
    }
}

// ---- authority chains ----

const TARGETS: &[(&str, &str)] = &[
    ("Ledger", "read"),
    ("Ledger", "append"),
    ("Model", "complete"),
];
const GATES: &[&str] = &["HumanApproval", "SecurityReview", "CommitGate"];

fn gen_authority(r: &mut Rng) -> Authority {
    let mut out = Authority::none();
    for (res, op) in TARGETS {
        if r.chance(4) {
            continue;
        }
        let gates: Vec<GateId> = GATES
            .iter()
            .filter(|_| r.chance(3))
            .map(|g| GateId::from(*g))
            .collect();
        if let Some(p) = Privilege::new(*res, *op, gen_constraint(r), gates) {
            out.insert(p).expect("one privilege per target");
        }
    }
    out
}

fn oracle_gates(a: &Authority, action: &Action) -> Option<BTreeSet<GateId>> {
    a.privileges()
        .find(|p| p.resource() == &action.resource && p.operation() == &action.operation)
        .filter(|p| oracle_constraint(p.constraint(), &action.args))
        .map(|p| p.gates().clone())
}

#[test]
fn chaos_authority_chains_never_exceed_an_ancestor() {
    let mut r = Rng(0x5A6_0003);
    for _ in 0..iters() / 2 {
        let chain: Vec<Authority> = (0..2 + r.below(5)).map(|_| gen_authority(&mut r)).collect();
        let invoke = gen_authority(&mut r);
        let end = chain
            .iter()
            .skip(1)
            .fold(chain[0].clone(), |acc, next| acc.meet(next));

        for ancestor in &chain {
            assert!(end.le(ancestor), "{end:?} exceeds ancestor {ancestor:?}");
        }
        // Meeting again with any ancestor changes nothing: a dropped right
        // does not come back.
        for ancestor in &chain {
            assert!(end.meet(ancestor).le(&end));
        }

        let mut atoms: Vec<&Atom> = Vec::new();
        for a in chain.iter().chain(std::iter::once(&invoke)) {
            for p in a.privileges() {
                atoms.extend(atoms_of(p.constraint()));
            }
        }
        let probes = probes_for(&atoms, &mut r);

        for _ in 0..24 {
            let (res, op) = *r.pick(TARGETS);
            let action = Action {
                resource: res.into(),
                operation: op.into(),
                args: gen_args(&mut r, &probes),
            };
            let granted = Authority::admissible(&end, &invoke, &action);

            // Independent verdict: every ancestor and the invoker must cover
            // the action, and the gates are the union of all of theirs.
            let mut expected: Option<BTreeSet<GateId>> = oracle_gates(&invoke, &action);
            for ancestor in &chain {
                expected = match (expected, oracle_gates(ancestor, &action)) {
                    (Some(mut acc), Some(g)) => {
                        acc.extend(g);
                        Some(acc)
                    }
                    _ => None,
                };
            }
            assert_eq!(
                granted, expected,
                "admissibility of {action:?} through {chain:?} with {invoke:?}"
            );
        }
    }
}

#[test]
fn chaos_authority_order_is_sound() {
    let mut r = Rng(0x5A6_0004);
    for _ in 0..iters() {
        let (a, b) = (gen_authority(&mut r), gen_authority(&mut r));
        // Also test pairs that are related by construction, so the order
        // holds often enough to be exercised.
        let pairs = [
            (a.clone(), b.clone()),
            (a.meet(&b), a.clone()),
            (a.meet(&b), b.clone()),
        ];

        let mut atoms: Vec<&Atom> = Vec::new();
        for x in [&a, &b] {
            for p in x.privileges() {
                atoms.extend(atoms_of(p.constraint()));
            }
        }
        let probes = probes_for(&atoms, &mut r);

        for (lower, upper) in &pairs {
            if !lower.le(upper) {
                continue;
            }
            for _ in 0..24 {
                let (res, op) = *r.pick(TARGETS);
                let action = Action {
                    resource: res.into(),
                    operation: op.into(),
                    args: gen_args(&mut r, &probes),
                };
                if let Some(needed_below) = oracle_gates(lower, &action) {
                    let needed_above = oracle_gates(upper, &action).unwrap_or_else(|| {
                        panic!("{lower:?} <= {upper:?} but only the lower covers {action:?}")
                    });
                    assert!(
                        needed_below.is_superset(&needed_above),
                        "{lower:?} <= {upper:?} but the lower needs fewer gates for {action:?}"
                    );
                }
            }
        }
    }
}

// ---- literal string semantics ----

#[test]
fn a_prefix_is_a_byte_prefix_and_nothing_more() {
    let under_team = Atom::prefix("team/x/");
    // The algebra does not interpret paths. A resource that does must reject
    // or canonicalize such values before it asks for authorization.
    assert!(under_team.contains(&Value::from("team/x/../../secret")));
    // Canonically equivalent Unicode strings are different values here.
    assert!(!Atom::equals("é").contains(&Value::from("e\u{301}")));
    assert!(!Atom::prefix("é").contains(&Value::from("e\u{301}x")));
}
