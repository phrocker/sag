//! Parameter constraints: the v0 constraint language.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;

use crate::value::Value;

/// A constraint on one parameter.
///
/// These are the only atom kinds accepted in v0 (RFC-0001 section 5).
/// Equality is a one-element [`Atom::Set`]. The empty set is the canonical
/// form of "no value satisfies this".
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Atom {
    /// The value is one of a finite set.
    Set(BTreeSet<Value>),
    /// The value is an integer in `lo..=hi`.
    Range {
        /// Inclusive lower bound.
        lo: i64,
        /// Inclusive upper bound.
        hi: i64,
    },
    /// The value is a string that starts with this prefix.
    ///
    /// This is a byte prefix and nothing more. It does not understand paths:
    /// `team/x/` admits `team/x/../../secret`. It does not normalize Unicode:
    /// canonically equivalent strings with different bytes are different
    /// values. A resource that interprets a constrained value (as a path, a
    /// URL, a case-insensitive name) must reject or canonicalize it before
    /// authorization, and must act on exactly the bytes that were authorized.
    Prefix(String),
}

impl Atom {
    /// The atom satisfied by exactly one value.
    pub fn equals(v: impl Into<Value>) -> Self {
        let mut s = BTreeSet::new();
        s.insert(v.into());
        Atom::Set(s)
    }

    /// The atom satisfied by any of the given values.
    pub fn one_of<V: Into<Value>>(values: impl IntoIterator<Item = V>) -> Self {
        Atom::Set(values.into_iter().map(Into::into).collect())
    }

    /// The atom satisfied by integers in `lo..=hi`. An inverted range is the
    /// empty atom.
    pub fn range(lo: i64, hi: i64) -> Self {
        if lo > hi {
            Atom::empty()
        } else {
            Atom::Range { lo, hi }
        }
    }

    /// The atom satisfied by strings starting with `prefix`.
    pub fn prefix(prefix: &str) -> Self {
        Atom::Prefix(String::from(prefix))
    }

    /// The atom no value satisfies.
    pub fn empty() -> Self {
        Atom::Set(BTreeSet::new())
    }

    /// Whether no value satisfies this atom.
    pub fn is_empty(&self) -> bool {
        match self {
            Atom::Set(s) => s.is_empty(),
            // The enum is public, so an inverted range can be built without
            // going through `Atom::range`. It admits nothing.
            Atom::Range { lo, hi } => lo > hi,
            Atom::Prefix(_) => false,
        }
    }

    /// Whether `v` satisfies this atom.
    pub fn contains(&self, v: &Value) -> bool {
        match (self, v) {
            (Atom::Set(s), _) => s.contains(v),
            (Atom::Range { lo, hi }, Value::Int(i)) => lo <= i && i <= hi,
            (Atom::Prefix(p), Value::Str(s)) => s.starts_with(p.as_str()),
            _ => false,
        }
    }

    /// The atom satisfied by exactly the values that satisfy both.
    pub fn meet(&self, other: &Atom) -> Atom {
        match (self, other) {
            (Atom::Set(a), b) => Atom::Set(a.iter().filter(|v| b.contains(v)).cloned().collect()),
            (a, Atom::Set(b)) => Atom::Set(b.iter().filter(|v| a.contains(v)).cloned().collect()),
            (Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => {
                Atom::range(*a.max(c), *b.min(d))
            }
            (Atom::Prefix(a), Atom::Prefix(b)) => {
                if a.starts_with(b.as_str()) {
                    Atom::Prefix(a.clone())
                } else if b.starts_with(a.as_str()) {
                    Atom::Prefix(b.clone())
                } else {
                    Atom::empty()
                }
            }
            // An integer range and a string prefix share no value.
            (Atom::Range { .. }, Atom::Prefix(_)) | (Atom::Prefix(_), Atom::Range { .. }) => {
                Atom::empty()
            }
        }
    }

    /// Sound subset test: `true` only if every value satisfying `self`
    /// satisfies `other`.
    pub fn le(&self, other: &Atom) -> bool {
        // An atom that admits nothing is below everything, whatever its
        // shape. Without this an inverted range would be below the empty set
        // but not below a prefix, and the order would not be transitive.
        if self.is_empty() {
            return true;
        }
        match (self, other) {
            (Atom::Set(a), b) => a.iter().all(|v| b.contains(v)),
            (Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => c <= a && b <= d,
            (Atom::Range { lo, hi }, Atom::Set(s)) => {
                // Every integer in the range must be a member, so the range
                // can be no larger than the set. That bounds the loop.
                let width = (*hi as i128) - (*lo as i128) + 1;
                width <= s.len() as i128 && (*lo..=*hi).all(|i| s.contains(&Value::Int(i)))
            }
            (Atom::Prefix(a), Atom::Prefix(b)) => a.starts_with(b.as_str()),
            // A prefix admits infinitely many strings; a finite set or an
            // integer range cannot contain them all. A range admits no string.
            (Atom::Prefix(_), Atom::Set(_) | Atom::Range { .. })
            | (Atom::Range { .. }, Atom::Prefix(_)) => false,
        }
    }
}

/// A conjunction of atoms, at most one per parameter.
///
/// A parameter with no atom is unconstrained. The representation is private
/// so that every value is normalized: no stored atom is empty, and all
/// constraints that admit nothing are the one value [`Constraint::empty`].
/// The order and the meet rely on that, so it is enforced by construction
/// and not left to callers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Constraint(Repr);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Repr {
    /// No action satisfies this constraint.
    Empty,
    /// Every listed parameter must satisfy its atom. No atom is empty.
    All(BTreeMap<String, Atom>),
}

impl Constraint {
    /// The constraint every action satisfies.
    pub fn any() -> Self {
        Constraint(Repr::All(BTreeMap::new()))
    }

    /// The constraint no action satisfies.
    pub fn empty() -> Self {
        Constraint(Repr::Empty)
    }

    /// Adds an atom for `param`, meeting it with any atom already present.
    /// If the result admits nothing, the whole constraint becomes empty.
    #[must_use]
    pub fn with(self, param: &str, atom: Atom) -> Self {
        match self.0 {
            Repr::Empty => Constraint::empty(),
            Repr::All(mut atoms) => {
                let merged = match atoms.get(param) {
                    Some(existing) => existing.meet(&atom),
                    None => atom,
                };
                if merged.is_empty() {
                    return Constraint::empty();
                }
                atoms.insert(String::from(param), merged);
                Constraint(Repr::All(atoms))
            }
        }
    }

    /// Whether no action satisfies this constraint.
    pub fn is_empty(&self) -> bool {
        matches!(self.0, Repr::Empty)
    }

    /// The constrained parameters and their atoms, ordered by parameter
    /// name, or `None` if the constraint is empty. No yielded atom is empty.
    pub fn atoms(&self) -> Option<impl Iterator<Item = (&str, &Atom)>> {
        match &self.0 {
            Repr::Empty => None,
            Repr::All(atoms) => Some(atoms.iter().map(|(k, v)| (k.as_str(), v))),
        }
    }

    /// Whether the given arguments satisfy this constraint. A constrained
    /// parameter that is absent from `args` does not satisfy it.
    pub fn contains(&self, args: &BTreeMap<String, Value>) -> bool {
        match &self.0 {
            Repr::Empty => false,
            Repr::All(atoms) => atoms
                .iter()
                .all(|(param, atom)| args.get(param).is_some_and(|v| atom.contains(v))),
        }
    }

    /// The constraint satisfied by exactly the actions that satisfy both.
    pub fn meet(&self, other: &Constraint) -> Constraint {
        match (&self.0, &other.0) {
            (Repr::Empty, _) | (_, Repr::Empty) => Constraint::empty(),
            (Repr::All(a), Repr::All(b)) => {
                let mut out = Constraint(Repr::All(a.clone()));
                for (param, atom) in b {
                    out = out.with(param, atom.clone());
                }
                out
            }
        }
    }

    /// Sound subset test: `true` only if every action satisfying `self`
    /// satisfies `other`.
    pub fn le(&self, other: &Constraint) -> bool {
        match (&self.0, &other.0) {
            (Repr::Empty, _) => true,
            (_, Repr::Empty) => false,
            (Repr::All(a), Repr::All(b)) => b
                .iter()
                .all(|(param, theirs)| a.get(param).is_some_and(|ours| ours.le(theirs))),
        }
    }
}
