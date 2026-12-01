#!/usr/bin/env python3
"""Mutation testing for the authority algebra.

Each entry below is one deliberate fault in `crates/sag-authority/src`:
a flipped comparison, a dropped check, a union turned into an
intersection. The script applies one fault at a time, runs the crate's
tests, and restores the file. A fault the tests do not notice is a hole in
the tests, and the script fails.

It also fails if a fault no longer applies because the code it targets has
changed. Update the entry in the same change that edits the code, so the
list cannot quietly stop testing anything.

Run from the repository root:  python3 scripts/mutation_test_authority.py
"""

from __future__ import annotations

import pathlib
import subprocess

SRC = pathlib.Path("crates/sag-authority/src")

# (file, original text, mutated text, description)
MUTANTS = [
 ("privilege.rs", "&& self.gates.is_superset(&other.gates)", "&& self.gates.is_subset(&other.gates)", "le: gates superset -> subset"),
 ("privilege.rs", "&& self.gates.is_superset(&other.gates)", "", "le: drop gate check"),
 ("privilege.rs", "&& self.constraint.le(&other.constraint)", "", "le: drop constraint check"),
 ("privilege.rs", "self.same_target(other)\n            && self.constraint", "true\n            && self.constraint", "le: drop target check"),
 ("privilege.rs", "gates: self.gates.union(&other.gates).cloned().collect(),", "gates: self.gates.intersection(&other.gates).cloned().collect(),", "meet: gates union -> intersection"),
 ("privilege.rs", "gates: self.gates.union(&other.gates).cloned().collect(),", "gates: self.gates.clone(),", "meet: keep only left gates"),
 ("privilege.rs", "        if !self.same_target(other) {\n            return None;\n        }\n", "", "meet: drop target check"),
 ("privilege.rs", "        if constraint.is_empty() {\n            return None;\n        }\n        Some(Privilege {\n            resource: self.resource.clone(),", "        Some(Privilege {\n            resource: self.resource.clone(),", "meet: keep empty constraint"),
 ("privilege.rs", "            && self.constraint.contains(&action.args)", "", "covers: ignore constraint"),
 ("privilege.rs", "            && self.operation == action.operation\n", "", "covers: ignore operation"),
 ("privilege.rs", "self.resource == action.resource\n            && self.operation", "true\n            && self.operation", "covers: ignore resource"),
 ("privilege.rs", "        if constraint.is_empty() {\n            return None;\n        }\n        Some(Privilege {\n            resource: resource.into(),", "        Some(Privilege {\n            resource: resource.into(),", "new: accept empty constraint"),
 ("constraint.rs", "(Atom::Range { lo, hi }, Value::Int(i)) => lo <= i && i <= hi,", "(Atom::Range { lo, hi }, Value::Int(i)) => lo < i && i <= hi,", "contains: range lo exclusive"),
 ("constraint.rs", "(Atom::Range { lo, hi }, Value::Int(i)) => lo <= i && i <= hi,", "(Atom::Range { lo, hi }, Value::Int(i)) => lo <= i && i < hi,", "contains: range hi exclusive"),
 ("constraint.rs", "Atom::range(*a.max(c), *b.min(d))", "Atom::range(*a.min(c), *b.max(d))", "meet: range hull instead of overlap"),
 ("constraint.rs", "Atom::range(*a.max(c), *b.min(d))", "Atom::range(*a.max(c), *b.max(d))", "meet: range wrong upper"),
 ("constraint.rs", "(Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => c <= a && b <= d,", "(Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => c <= a,", "le: range ignores upper"),
 ("constraint.rs", "(Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => c <= a && b <= d,", "(Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => a <= c && d <= b,", "le: range reversed"),
 ("constraint.rs", "width <= s.len() as i128 && (*lo..=*hi).all(|i| s.contains(&Value::Int(i)))", "width <= s.len() as i128", "le: range in set skips membership"),
 ("constraint.rs", "(Atom::Prefix(a), Atom::Prefix(b)) => a.starts_with(b.as_str()),", "(Atom::Prefix(a), Atom::Prefix(b)) => b.starts_with(a.as_str()),", "le: prefix reversed"),
 ("constraint.rs", "                if a.starts_with(b.as_str()) {\n                    Atom::Prefix(a.clone())", "                if a.starts_with(b.as_str()) {\n                    Atom::Prefix(b.clone())", "meet: prefix keeps shorter"),
 ("constraint.rs", "                } else {\n                    Atom::empty()\n                }\n            }\n            // An integer", "                } else {\n                    Atom::Prefix(a.clone())\n                }\n            }\n            // An integer", "meet: disjoint prefixes not empty"),
 ("constraint.rs", "            (Atom::Range { .. }, Atom::Prefix(_)) | (Atom::Prefix(_), Atom::Range { .. }) => {\n                Atom::empty()", "            (Atom::Range { .. }, Atom::Prefix(_)) | (Atom::Prefix(_), Atom::Range { .. }) => {\n                self.clone()", "meet: range/prefix not empty"),
 ("constraint.rs", "            (Atom::Set(a), b) => a.iter().all(|v| b.contains(v)),", "            (Atom::Set(a), b) => a.iter().any(|v| b.contains(v)),", "le: set all -> any"),
 ("constraint.rs", "            | (Atom::Range { .. }, Atom::Prefix(_)) => false,", "            | (Atom::Range { .. }, Atom::Prefix(_)) => true,", "le: mixed kinds true"),
 ("constraint.rs", "        if self.is_empty() {\n            return true;\n        }\n        match (self, other) {\n            (Atom::Set(a), b) => a.iter().all", "        match (self, other) {\n            (Atom::Set(a), b) => a.iter().all", "le: drop empty shortcut"),
 ("constraint.rs", "            Atom::Range { lo, hi } => lo > hi,", "            Atom::Range { .. } => false,", "is_empty: ignore inverted range"),
 ("constraint.rs", "                if merged.is_empty() {\n                    return Constraint::empty();\n                }\n", "", "with: skip empty normalization"),
 ("constraint.rs", "                    Some(existing) => existing.meet(&atom),", "                    Some(_) => atom,", "with: overwrite instead of meet"),
 ("constraint.rs", ".all(|(param, atom)| args.get(param).is_some_and(|v| atom.contains(v))),", ".all(|(param, atom)| args.get(param).is_none_or(|v| atom.contains(v))),", "contains: absent param satisfies"),
 ("constraint.rs", "            (Repr::Empty, _) => true,\n            (_, Repr::Empty) => false,", "            (Repr::Empty, _) => true,\n            (_, Repr::Empty) => true,", "le: anything below empty"),
 ("constraint.rs", ".all(|(param, theirs)| a.get(param).is_some_and(|ours| ours.le(theirs))),", ".all(|(param, theirs)| a.get(param).is_none_or(|ours| ours.le(theirs))),", "le: unconstrained below constrained"),
 ("authority.rs", "            .filter(|p| p.covers(action))\n", "", "gates_for: skip covers"),
 ("authority.rs", "        let from_invoke = invoke.gates_for(action)?;\n        Some(from_lineage.union(from_invoke).cloned().collect())", "        let from_invoke = invoke.gates_for(action)?;\n        Some(from_lineage.intersection(from_invoke).cloned().collect())", "admissible: gates intersection"),
 ("authority.rs", "        let from_invoke = invoke.gates_for(action)?;\n        Some(from_lineage.union(from_invoke).cloned().collect())", "        Some(from_lineage.clone())", "admissible: ignore invoke side"),
 ("authority.rs", "        let from_lineage = lineage.gates_for(action)?;\n        let from_invoke = invoke.gates_for(action)?;\n        Some(from_lineage.union(from_invoke).cloned().collect())", "        let from_invoke = invoke.gates_for(action)?;\n        let _ = lineage;\n        Some(from_invoke.clone())", "admissible: ignore lineage side"),
 ("authority.rs", "        if self.privileges.contains_key(&key) {", "        if false && self.privileges.contains_key(&key) {", "insert: allow duplicates"),
 ("authority.rs", "                .is_some_and(|theirs| ours.le(theirs))", "                .is_none_or(|theirs| ours.le(theirs))", "authority le: missing target counts as below"),
 ("authority.rs", "            {\n                out.privileges.insert(key.clone(), met);\n            }", "            {\n                out.privileges.insert(key.clone(), met);\n            } else {\n                out.privileges.insert(key.clone(), ours.clone());\n            }", "authority meet: keep left-only targets"),
 ("authority.rs", "                .and_then(|theirs| ours.meet(theirs))", "                .map(|theirs| theirs.clone())", "authority meet: take right side unmet"),
 ("constraint.rs", "            (Repr::Empty, _) | (_, Repr::Empty) => Constraint::empty(),", "            (Repr::Empty, _) => Constraint::empty(),\n            (_, Repr::Empty) => self.clone(),", "constraint meet: empty right ignored"),
 ("constraint.rs", "            Repr::Empty => Constraint::empty(),\n            Repr::All(mut atoms) => {", "            Repr::Empty => Constraint::any().with(param, atom),\n            Repr::All(mut atoms) => {", "with: empty revives"),
 ("constraint.rs", "            Atom::Set(s) => s.is_empty(),", "            Atom::Set(_) => false,", "is_empty: ignore empty set"),
 ("constraint.rs", "(Atom::Prefix(p), Value::Str(s)) => s.starts_with(p.as_str()),", "(Atom::Prefix(p), Value::Str(s)) => p.starts_with(s.as_str()),", "contains: prefix reversed"),
 ("constraint.rs", "(Atom::Prefix(p), Value::Str(s)) => s.starts_with(p.as_str()),", "(Atom::Prefix(p), Value::Str(s)) => s.contains(p.as_str()),", "contains: prefix anywhere"),
]


def main() -> int:
    survivors: list[str] = []
    stale: list[str] = []
    for fname, old, new, name in MUTANTS:
        path = SRC / fname
        original = path.read_text()
        if old not in original:
            stale.append(name)
            print(f"{'STALE':10} {name}", flush=True)
            continue
        path.write_text(original.replace(old, new, 1))
        try:
            result = subprocess.run(
                ["cargo", "test", "-q", "-p", "sag-authority"],
                capture_output=True,
                text=True,
                timeout=900,
                check=False,
            )
            killed = result.returncode != 0
        except subprocess.TimeoutExpired:
            killed = True
        finally:
            path.write_text(original)
        if not killed:
            survivors.append(name)
        print(f"{'killed' if killed else 'SURVIVED':10} {name}", flush=True)

    print(f"\n{len(MUTANTS)} mutants: {len(survivors)} survived, {len(stale)} stale")
    return 1 if survivors or stale else 0


if __name__ == "__main__":
    raise SystemExit(main())
