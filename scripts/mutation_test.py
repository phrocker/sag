#!/usr/bin/env python3
"""Mutation testing for the security-critical crates.

Each entry below is one deliberate fault: a flipped comparison, a dropped
check, a union turned into an intersection. The script applies one fault at
a time, runs the tests of the crate it belongs to, and restores the file.
A fault the tests do not notice is a hole in the tests, and the script
fails.

It also fails if a fault no longer applies because the code it targets has
changed. Update the entry in the same change that edits the code, so the
list cannot quietly stop testing anything.

Run from the repository root:
    python3 scripts/mutation_test.py            # every crate
    python3 scripts/mutation_test.py sag-ir     # one crate
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

CRATES = pathlib.Path("crates")

# (file under crates/, original text, mutated text, description)
MUTANTS = [
 ("sag-authority/src/privilege.rs", "&& self.gates.is_superset(&other.gates)", "&& self.gates.is_subset(&other.gates)", "le: gates superset -> subset"),
 ("sag-authority/src/privilege.rs", "&& self.gates.is_superset(&other.gates)", "", "le: drop gate check"),
 ("sag-authority/src/privilege.rs", "&& self.constraint.le(&other.constraint)", "", "le: drop constraint check"),
 ("sag-authority/src/privilege.rs", "self.same_target(other)\n            && self.constraint", "true\n            && self.constraint", "le: drop target check"),
 ("sag-authority/src/privilege.rs", "gates: self.gates.union(&other.gates).cloned().collect(),", "gates: self.gates.intersection(&other.gates).cloned().collect(),", "meet: gates union -> intersection"),
 ("sag-authority/src/privilege.rs", "gates: self.gates.union(&other.gates).cloned().collect(),", "gates: self.gates.clone(),", "meet: keep only left gates"),
 ("sag-authority/src/privilege.rs", "        if !self.same_target(other) {\n            return None;\n        }\n", "", "meet: drop target check"),
 ("sag-authority/src/privilege.rs", "        if constraint.is_empty() {\n            return None;\n        }\n        Some(Privilege {\n            resource: self.resource.clone(),", "        Some(Privilege {\n            resource: self.resource.clone(),", "meet: keep empty constraint"),
 ("sag-authority/src/privilege.rs", "            && self.constraint.contains(&action.args)", "", "covers: ignore constraint"),
 ("sag-authority/src/privilege.rs", "            && self.operation == action.operation\n", "", "covers: ignore operation"),
 ("sag-authority/src/privilege.rs", "self.resource == action.resource\n            && self.operation", "true\n            && self.operation", "covers: ignore resource"),
 ("sag-authority/src/privilege.rs", "        if constraint.is_empty() {\n            return None;\n        }\n        Some(Privilege {\n            resource: resource.into(),", "        Some(Privilege {\n            resource: resource.into(),", "new: accept empty constraint"),
 ("sag-authority/src/constraint.rs", "(Atom::Range { lo, hi }, Value::Int(i)) => lo <= i && i <= hi,", "(Atom::Range { lo, hi }, Value::Int(i)) => lo < i && i <= hi,", "contains: range lo exclusive"),
 ("sag-authority/src/constraint.rs", "(Atom::Range { lo, hi }, Value::Int(i)) => lo <= i && i <= hi,", "(Atom::Range { lo, hi }, Value::Int(i)) => lo <= i && i < hi,", "contains: range hi exclusive"),
 ("sag-authority/src/constraint.rs", "Atom::range(*a.max(c), *b.min(d))", "Atom::range(*a.min(c), *b.max(d))", "meet: range hull instead of overlap"),
 ("sag-authority/src/constraint.rs", "Atom::range(*a.max(c), *b.min(d))", "Atom::range(*a.max(c), *b.max(d))", "meet: range wrong upper"),
 ("sag-authority/src/constraint.rs", "(Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => c <= a && b <= d,", "(Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => c <= a,", "le: range ignores upper"),
 ("sag-authority/src/constraint.rs", "(Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => c <= a && b <= d,", "(Atom::Range { lo: a, hi: b }, Atom::Range { lo: c, hi: d }) => a <= c && d <= b,", "le: range reversed"),
 ("sag-authority/src/constraint.rs", "width <= s.len() as i128 && (*lo..=*hi).all(|i| s.contains(&Value::Int(i)))", "width <= s.len() as i128", "le: range in set skips membership"),
 ("sag-authority/src/constraint.rs", "(Atom::Prefix(a), Atom::Prefix(b)) => a.starts_with(b.as_str()),", "(Atom::Prefix(a), Atom::Prefix(b)) => b.starts_with(a.as_str()),", "le: prefix reversed"),
 ("sag-authority/src/constraint.rs", "                if a.starts_with(b.as_str()) {\n                    Atom::Prefix(a.clone())", "                if a.starts_with(b.as_str()) {\n                    Atom::Prefix(b.clone())", "meet: prefix keeps shorter"),
 ("sag-authority/src/constraint.rs", "                } else {\n                    Atom::empty()\n                }\n            }\n            // An integer", "                } else {\n                    Atom::Prefix(a.clone())\n                }\n            }\n            // An integer", "meet: disjoint prefixes not empty"),
 ("sag-authority/src/constraint.rs", "            (Atom::Range { .. }, Atom::Prefix(_)) | (Atom::Prefix(_), Atom::Range { .. }) => {\n                Atom::empty()", "            (Atom::Range { .. }, Atom::Prefix(_)) | (Atom::Prefix(_), Atom::Range { .. }) => {\n                self.clone()", "meet: range/prefix not empty"),
 ("sag-authority/src/constraint.rs", "            (Atom::Set(a), b) => a.iter().all(|v| b.contains(v)),", "            (Atom::Set(a), b) => a.iter().any(|v| b.contains(v)),", "le: set all -> any"),
 ("sag-authority/src/constraint.rs", "            | (Atom::Range { .. }, Atom::Prefix(_)) => false,", "            | (Atom::Range { .. }, Atom::Prefix(_)) => true,", "le: mixed kinds true"),
 ("sag-authority/src/constraint.rs", "        if self.is_empty() {\n            return true;\n        }\n        match (self, other) {\n            (Atom::Set(a), b) => a.iter().all", "        match (self, other) {\n            (Atom::Set(a), b) => a.iter().all", "le: drop empty shortcut"),
 ("sag-authority/src/constraint.rs", "            Atom::Range { lo, hi } => lo > hi,", "            Atom::Range { .. } => false,", "is_empty: ignore inverted range"),
 ("sag-authority/src/constraint.rs", "                if merged.is_empty() {\n                    return Constraint::empty();\n                }\n", "", "with: skip empty normalization"),
 ("sag-authority/src/constraint.rs", "                    Some(existing) => existing.meet(&atom),", "                    Some(_) => atom,", "with: overwrite instead of meet"),
 ("sag-authority/src/constraint.rs", ".all(|(param, atom)| args.get(param).is_some_and(|v| atom.contains(v))),", ".all(|(param, atom)| args.get(param).is_none_or(|v| atom.contains(v))),", "contains: absent param satisfies"),
 ("sag-authority/src/constraint.rs", "            (Repr::Empty, _) => true,\n            (_, Repr::Empty) => false,", "            (Repr::Empty, _) => true,\n            (_, Repr::Empty) => true,", "le: anything below empty"),
 ("sag-authority/src/constraint.rs", ".all(|(param, theirs)| a.get(param).is_some_and(|ours| ours.le(theirs))),", ".all(|(param, theirs)| a.get(param).is_none_or(|ours| ours.le(theirs))),", "le: unconstrained below constrained"),
 ("sag-authority/src/authority.rs", "            .filter(|p| p.covers(action))\n", "", "gates_for: skip covers"),
 ("sag-authority/src/authority.rs", "        let from_invoke = invoke.gates_for(action)?;\n        Some(from_lineage.union(from_invoke).cloned().collect())", "        let from_invoke = invoke.gates_for(action)?;\n        Some(from_lineage.intersection(from_invoke).cloned().collect())", "admissible: gates intersection"),
 ("sag-authority/src/authority.rs", "        let from_invoke = invoke.gates_for(action)?;\n        Some(from_lineage.union(from_invoke).cloned().collect())", "        Some(from_lineage.clone())", "admissible: ignore invoke side"),
 ("sag-authority/src/authority.rs", "        let from_lineage = lineage.gates_for(action)?;\n        let from_invoke = invoke.gates_for(action)?;\n        Some(from_lineage.union(from_invoke).cloned().collect())", "        let from_invoke = invoke.gates_for(action)?;\n        let _ = lineage;\n        Some(from_invoke.clone())", "admissible: ignore lineage side"),
 ("sag-authority/src/authority.rs", "        if self.privileges.contains_key(&key) {", "        if false && self.privileges.contains_key(&key) {", "insert: allow duplicates"),
 ("sag-authority/src/authority.rs", "                .is_some_and(|theirs| ours.le(theirs))", "                .is_none_or(|theirs| ours.le(theirs))", "authority le: missing target counts as below"),
 ("sag-authority/src/authority.rs", "            {\n                out.privileges.insert(key.clone(), met);\n            }", "            {\n                out.privileges.insert(key.clone(), met);\n            } else {\n                out.privileges.insert(key.clone(), ours.clone());\n            }", "authority meet: keep left-only targets"),
 ("sag-authority/src/authority.rs", "                .and_then(|theirs| ours.meet(theirs))", "                .map(|theirs| theirs.clone())", "authority meet: take right side unmet"),
 ("sag-authority/src/constraint.rs", "            (Repr::Empty, _) | (_, Repr::Empty) => Constraint::empty(),", "            (Repr::Empty, _) => Constraint::empty(),\n            (_, Repr::Empty) => self.clone(),", "constraint meet: empty right ignored"),
 ("sag-authority/src/constraint.rs", "            Repr::Empty => Constraint::empty(),\n            Repr::All(mut atoms) => {", "            Repr::Empty => Constraint::any().with(param, atom),\n            Repr::All(mut atoms) => {", "with: empty revives"),
 ("sag-authority/src/constraint.rs", "            Atom::Set(s) => s.is_empty(),", "            Atom::Set(_) => false,", "is_empty: ignore empty set"),
 ("sag-authority/src/constraint.rs", "(Atom::Prefix(p), Value::Str(s)) => s.starts_with(p.as_str()),", "(Atom::Prefix(p), Value::Str(s)) => p.starts_with(s.as_str()),", "contains: prefix reversed"),
 ("sag-authority/src/constraint.rs", "(Atom::Prefix(p), Value::Str(s)) => s.starts_with(p.as_str()),", "(Atom::Prefix(p), Value::Str(s)) => s.contains(p.as_str()),", "contains: prefix anywhere"),
 # ---- sag-ir: every validation check must be load-bearing ----
 ("sag-ir/src/validate.rs", "if self.n.schema != SCHEMA_VERSION {", "if false {", "validate: skip schema check"),
 ("sag-ir/src/validate.rs", "if !self.n.principals.contains_key(p) {", "if false {", "validate: unknown principal accepted"),
 ("sag-ir/src/validate.rs", "if !self.n.labels.confidentiality.iter().any(|l| l == label) {", "if false {", "validate: unknown confidentiality label accepted"),
 ("sag-ir/src/validate.rs", "if !self.n.labels.integrity.iter().any(|l| l == label) {", "if false {", "validate: unknown integrity label accepted"),
 ("sag-ir/src/validate.rs", "if !self.n.gates.contains_key(g) {", "if false {", "validate: unknown gate accepted"),
 ("sag-ir/src/validate.rs", "Some(res) if !res.operations.contains_key(o) => {", "Some(res) if false && !res.operations.contains_key(o) => {", "validate: unknown operation accepted"),
 ("sag-ir/src/validate.rs", "Some(ty) if !atom_fits(atom, *ty) => {", "Some(ty) if false && !atom_fits(atom, *ty) => {", "validate: type mismatch accepted"),
 ("sag-ir/src/validate.rs", "if label.is_empty() || !seen.insert(label) {", "if label.is_empty() {", "validate: duplicate label accepted"),
 ("sag-ir/src/validate.rs", "if label.is_empty() || !seen.insert(label) {", "if !seen.insert(label) {", "validate: empty label accepted"),
 ("sag-ir/src/validate.rs", "if can_invoke_gated {", "if false {", "validate: self-approval accepted"),
 ("sag-ir/src/validate.rs", ".is_some_and(|bound| bound.privileges().any(|p| p.gates().contains(gid)));", ".is_some_and(|bound| bound.privileges().all(|p| p.gates().contains(gid)));", "validate: self-approval any -> all"),
 ("sag-ir/src/validate.rs", "if gate.approvers.is_empty() {", "if false {", "validate: approval gate without approver accepted"),
 ("sag-ir/src/validate.rs", "if !gate.approval_lifetime_secs.is_some_and(|secs| secs > 0) {", "if gate.approval_lifetime_secs.is_none() {", "validate: zero approval lifetime accepted"),
 ("sag-ir/src/validate.rs", "if !gate.approval_lifetime_secs.is_some_and(|secs| secs > 0) {", "if false {", "validate: missing approval lifetime accepted"),
 ("sag-ir/src/validate.rs", "} else if !gate.approvers.is_empty() {", "} else if false {", "validate: approvers without approval accepted"),
 ("sag-ir/src/validate.rs", "if channel.from == channel.to {", "if false {", "validate: self channel accepted"),
 ("sag-ir/src/validate.rs", "if join.channels.len() < 2 {", "if join.channels.len() < 1 {", "validate: one-channel join accepted"),
 ("sag-ir/src/validate.rs", "Some(channel) if channel.to != join.at => {", "Some(channel) if false && channel.to != join.at => {", "validate: join over a non-incoming channel accepted"),
 ("sag-ir/src/validate.rs", "DeclassifierKind::TypedField { bits_per_release } => *bits_per_release == 0,", "DeclassifierKind::TypedField { .. } => false,", "validate: zero-bit declassifier accepted"),
 ("sag-ir/src/validate.rs", "if self.n.gates.get(gate).is_some_and(|g| !g.uses_approval()) {", "if false {", "validate: human declassifier behind a non-approval gate accepted"),
 ("sag-ir/src/validate.rs", "if d.releases_per_lineage == 0 || discloses_nothing {", "if discloses_nothing {", "validate: zero-release declassifier accepted"),
 ("sag-ir/src/validate.rs", "(ParamType::Opaque, _) => false,", "(ParamType::Opaque, _) => true,", "atom_fits: opaque constrained"),
 ("sag-ir/src/validate.rs", "(ParamType::Int, Atom::Set(values)) => values.iter().all(|v| matches!(v, Value::Int(_))),", "(ParamType::Int, Atom::Set(values)) => values.iter().any(|v| matches!(v, Value::Int(_))),", "atom_fits: int set all -> any"),
 ("sag-ir/src/validate.rs", "(ParamType::Str, Atom::Set(values)) => values.iter().all(|v| matches!(v, Value::Str(_))),", "(ParamType::Str, Atom::Set(values)) => values.iter().any(|v| matches!(v, Value::Str(_))),", "atom_fits: str set all -> any"),
 ("sag-ir/src/validate.rs", "(ParamType::Int, Atom::Prefix(_)) | (ParamType::Str, Atom::Range { .. }) => false,", "(ParamType::Int, Atom::Prefix(_)) | (ParamType::Str, Atom::Range { .. }) => true,", "atom_fits: wrong kind accepted"),
 ("sag-ir/src/validate.rs", "(ParamType::Int, Atom::Range { .. }) | (ParamType::Str, Atom::Prefix(_)) => true,", "(ParamType::Int, Atom::Range { .. }) | (ParamType::Str, Atom::Prefix(_)) => false,", "atom_fits: right kind rejected"),
 ("sag-ir/src/validate.rs", "        self.labels();\n", "", "validate: skip labels section"),
 ("sag-ir/src/validate.rs", "        self.resources();\n", "", "validate: skip resources section"),
 ("sag-ir/src/validate.rs", "        self.gates();\n", "", "validate: skip gates section"),
 ("sag-ir/src/validate.rs", "        self.origins();\n", "", "validate: skip origins section"),
 ("sag-ir/src/validate.rs", "        self.channels();\n", "", "validate: skip channels section"),
 ("sag-ir/src/validate.rs", "        self.binds();\n", "", "validate: skip binds section"),
 ("sag-ir/src/validate.rs", "        self.joins();\n", "", "validate: skip joins section"),
 ("sag-ir/src/validate.rs", "        self.declassifiers();\n", "", "validate: skip declassifiers section"),
 ("sag-ir/src/validate.rs", "        self.invariants();\n", "", "validate: skip invariants section"),
 ("sag-ir/src/validate.rs", "            for g in p.gates() {\n                self.gate(g, site);\n            }\n", "", "validate: gates inside authorities unchecked"),
 ("sag-ir/src/validate.rs", "            .labels\n            .confidentiality\n            .iter()\n            .position(|l| l == label)", "            .labels\n            .integrity\n            .iter()\n            .position(|l| l == label)", "rank: confidentiality reads integrity"),
 ("sag-ir/src/validate.rs", "        if errors.is_empty() {\n            Ok(ValidNetlist(self))", "        if true {\n            Ok(ValidNetlist(self))", "validate: always Ok"),
 ("sag-ir/src/netlist.rs", "        self.consumes_approval\n            || ", "        ", "uses_approval: ignore consumes_approval"),
 ("sag-ir/src/netlist.rs", "            || self\n                .requires\n                .contains(&GatePredicate::ApprovalBoundToAction)\n", "", "uses_approval: ignore bound-to-action"),
 ("sag-ir/src/netlist.rs", "            || self\n                .requires\n                .contains(&GatePredicate::ApprovalRenderedTrusted)\n", "", "uses_approval: ignore rendered-trusted"),
 # ---- sag-ir: the canonical encoding must cover every field, unambiguously ----
 ('sag-ir/src/encode.rs', '        self.u64(v.len() as u64);\n        self.out.extend_from_slice(v);', '        self.out.extend_from_slice(v);', 'encode: bytes and strings lose their length'),
 ('sag-ir/src/encode.rs', '        self.u64(v.len() as u64);\n', '        self.u64(0);\n', 'encode: length is always zero'),
 ('sag-ir/src/encode.rs', '        self.out[at..at + 8].copy_from_slice(&count.to_be_bytes());\n', '', 'encode: sequence count never filled in'),
 ('sag-ir/src/encode.rs', '            count += 1;\n', '            count = 1;\n', 'encode: sequence count stops at one'),
 ('sag-ir/src/encode.rs', '        let at = self.out.len();\n        self.u64(0);\n', '        let at = 0;\n        self.u64(0);\n', 'encode: sequence count written at the start of the output'),
 ('sag-ir/src/encode.rs', '                self.u8(1);\n                some(self, inner);', '                self.u8(0);\n                some(self, inner);', 'encode: some and none share a tag'),
 ('sag-ir/src/encode.rs', '                self.u8(1);\n                some(self, inner);', '                some(self, inner);', 'encode: some has no tag'),
 ('sag-ir/src/encode.rs', '    pub fn u32(&mut self, v: u32) {\n        self.out.extend_from_slice(&v.to_be_bytes());', '    pub fn u32(&mut self, v: u32) {\n        self.out.extend_from_slice(&v.to_le_bytes());', 'encode: u32 little-endian'),
 ('sag-ir/src/encode.rs', '    pub fn u64(&mut self, v: u64) {\n        self.out.extend_from_slice(&v.to_be_bytes());', '    pub fn u64(&mut self, v: u64) {\n        self.out.extend_from_slice(&v.to_le_bytes());', 'encode: u64 little-endian'),
 ('sag-ir/src/encode.rs', '    pub fn i64(&mut self, v: i64) {\n        self.out.extend_from_slice(&v.to_be_bytes());', '    pub fn i64(&mut self, v: i64) {\n        self.out.extend_from_slice(&v.unsigned_abs().to_be_bytes());', 'encode: i64 loses its sign'),
 ('sag-ir/src/encode.rs', '        self.u8(u8::from(v));', '        self.u8(0);', 'encode: bool always false'),
 ('sag-ir/src/encode.rs', '        self.out.extend_from_slice(constant);', '        self.bytes(constant);', 'encode: domain constant gets a length'),
 ('sag-ir/src/encode.rs', '            k.encode_into(e);\n            v.encode_into(e);\n', '            v.encode_into(e);\n', 'encode: maps lose their keys'),
 ('sag-ir/src/encode.rs', '            k.encode_into(e);\n            v.encode_into(e);\n', '            k.encode_into(e);\n', 'encode: maps lose their values'),
 ('sag-ir/src/encode.rs', '                let $name(name) = self;\n                e.str(name);', '                let $name(name) = self;\n                e.domain(name.as_bytes());', 'encode: names lose their length'),
 ('sag-ir/src/encode.rs', '            Value::Str(s) => {\n                e.u8(1);', '            Value::Str(s) => {\n                e.u8(0);', 'encode: int and string values share a tag'),
 ('sag-ir/src/encode.rs', '            Atom::Range { lo, hi } => {\n                e.u8(1);', '            Atom::Range { lo, hi } => {\n                e.u8(0);', 'encode: set and range atoms share a tag'),
 ('sag-ir/src/encode.rs', '            Atom::Prefix(prefix) => {\n                e.u8(2);', '            Atom::Prefix(prefix) => {\n                e.u8(0);', 'encode: set and prefix atoms share a tag'),
 ('sag-ir/src/encode.rs', '                e.i64(*lo);\n                e.i64(*hi);\n', '                e.i64(*lo);\n', 'encode: range loses its upper bound'),
 ('sag-ir/src/encode.rs', '                e.i64(*lo);\n                e.i64(*hi);\n', '                e.i64(*hi);\n', 'encode: range loses its lower bound'),
 ('sag-ir/src/encode.rs', '                e.i64(*lo);\n                e.i64(*hi);\n', '                e.i64(*lo.min(hi));\n                e.i64(*lo.max(hi));\n', 'encode: inverted range written in order'),
 ('sag-ir/src/encode.rs', '            None => e.u8(0),\n            Some(atoms) => {\n                e.u8(1);', '            None => e.u8(0),\n            Some(atoms) => {\n                e.u8(0);', 'encode: empty constraint shares a tag with the others'),
 ('sag-ir/src/encode.rs', '            None => e.u8(0),\n            Some(atoms) => {', '            None => {\n                e.u8(1);\n                e.u64(0);\n            }\n            Some(atoms) => {', 'encode: empty constraint written as any'),
 ('sag-ir/src/encode.rs', '                    e.str(param);\n', '', 'encode: constraint loses its parameter names'),
 ('sag-ir/src/encode.rs', '                    e.str(param);\n                    atom.encode_into(e);\n', '                    e.str(param);\n', 'encode: constraint loses its atoms'),
 ('sag-ir/src/encode.rs', '        self.resource().encode_into(e);\n', '', 'encode: privilege loses its resource'),
 ('sag-ir/src/encode.rs', '        self.operation().encode_into(e);\n', '', 'encode: privilege loses its operation'),
 ('sag-ir/src/encode.rs', '        self.constraint().encode_into(e);\n', '', 'encode: privilege loses its constraint'),
 ('sag-ir/src/encode.rs', '        self.gates().encode_into(e);\n', '', 'encode: privilege loses its gates'),
 ('sag-ir/src/encode.rs', '        e.seq(self.privileges(), |e, p| p.encode_into(e));', '        e.seq(self.privileges().take(1), |e, p| p.encode_into(e));', 'encode: authority keeps only its first privilege'),
 ('sag-ir/src/encode.rs', '        resource.encode_into(e);\n        operation.encode_into(e);\n        args.encode_into(e);\n', '        operation.encode_into(e);\n        args.encode_into(e);\n', 'encode: Action loses resource'),
 ('sag-ir/src/encode.rs', '        resource.encode_into(e);\n        operation.encode_into(e);\n        args.encode_into(e);\n', '        resource.encode_into(e);\n        args.encode_into(e);\n', 'encode: Action loses operation'),
 ('sag-ir/src/encode.rs', '        resource.encode_into(e);\n        operation.encode_into(e);\n        args.encode_into(e);\n', '        resource.encode_into(e);\n        operation.encode_into(e);\n', 'encode: Action loses args'),
 ('sag-ir/src/encode.rs', '        confidentiality.encode_into(e);\n        integrity.encode_into(e);\n', '        integrity.encode_into(e);\n', 'encode: Labels loses confidentiality'),
 ('sag-ir/src/encode.rs', '        confidentiality.encode_into(e);\n        integrity.encode_into(e);\n', '        confidentiality.encode_into(e);\n', 'encode: Labels loses integrity'),
 ('sag-ir/src/encode.rs', '        identity.encode_into(e);\n        instance.encode_into(e);\n', '        instance.encode_into(e);\n', 'encode: Principal loses identity'),
 ('sag-ir/src/encode.rs', '        identity.encode_into(e);\n        instance.encode_into(e);\n', '        identity.encode_into(e);\n', 'encode: Principal loses instance'),
 ('sag-ir/src/encode.rs', '        params.encode_into(e);\n        accepts.encode_into(e);\n        yields_confidentiality.encode_into(e);\n        yields_integrity.encode_into(e);\n', '        accepts.encode_into(e);\n        yields_confidentiality.encode_into(e);\n        yields_integrity.encode_into(e);\n', 'encode: Operation loses params'),
 ('sag-ir/src/encode.rs', '        params.encode_into(e);\n        accepts.encode_into(e);\n        yields_confidentiality.encode_into(e);\n        yields_integrity.encode_into(e);\n', '        params.encode_into(e);\n        yields_confidentiality.encode_into(e);\n        yields_integrity.encode_into(e);\n', 'encode: Operation loses accepts'),
 ('sag-ir/src/encode.rs', '        params.encode_into(e);\n        accepts.encode_into(e);\n        yields_confidentiality.encode_into(e);\n        yields_integrity.encode_into(e);\n', '        params.encode_into(e);\n        accepts.encode_into(e);\n        yields_integrity.encode_into(e);\n', 'encode: Operation loses yields_confidentiality'),
 ('sag-ir/src/encode.rs', '        params.encode_into(e);\n        accepts.encode_into(e);\n        yields_confidentiality.encode_into(e);\n        yields_integrity.encode_into(e);\n', '        params.encode_into(e);\n        accepts.encode_into(e);\n        yields_confidentiality.encode_into(e);\n', 'encode: Operation loses yields_integrity'),
 ('sag-ir/src/encode.rs', 'impl Encode for Resource {\n    fn encode_into(&self, e: &mut Encoder) {\n        let Resource { operations } = self;\n        operations.encode_into(e);\n', 'impl Encode for Resource {\n    fn encode_into(&self, e: &mut Encoder) {\n        let Resource { operations } = self;\n', 'encode: Resource loses operations'),
 ('sag-ir/src/encode.rs', '        requires.encode_into(e);\n        consumes_approval.encode_into(e);\n        approval_lifetime_secs.encode_into(e);\n        approvers.encode_into(e);\n', '        consumes_approval.encode_into(e);\n        approval_lifetime_secs.encode_into(e);\n        approvers.encode_into(e);\n', 'encode: Gate loses requires'),
 ('sag-ir/src/encode.rs', '        requires.encode_into(e);\n        consumes_approval.encode_into(e);\n        approval_lifetime_secs.encode_into(e);\n        approvers.encode_into(e);\n', '        requires.encode_into(e);\n        approval_lifetime_secs.encode_into(e);\n        approvers.encode_into(e);\n', 'encode: Gate loses consumes_approval'),
 ('sag-ir/src/encode.rs', '        requires.encode_into(e);\n        consumes_approval.encode_into(e);\n        approval_lifetime_secs.encode_into(e);\n        approvers.encode_into(e);\n', '        requires.encode_into(e);\n        consumes_approval.encode_into(e);\n        approvers.encode_into(e);\n', 'encode: Gate loses approval_lifetime_secs'),
 ('sag-ir/src/encode.rs', '        requires.encode_into(e);\n        consumes_approval.encode_into(e);\n        approval_lifetime_secs.encode_into(e);\n        approvers.encode_into(e);\n', '        requires.encode_into(e);\n        consumes_approval.encode_into(e);\n        approval_lifetime_secs.encode_into(e);\n', 'encode: Gate loses approvers'),
 ('sag-ir/src/encode.rs', '        principal.encode_into(e);\n        entry.encode_into(e);\n        grant.encode_into(e);\n', '        entry.encode_into(e);\n        grant.encode_into(e);\n', 'encode: Origin loses principal'),
 ('sag-ir/src/encode.rs', '        principal.encode_into(e);\n        entry.encode_into(e);\n        grant.encode_into(e);\n', '        principal.encode_into(e);\n        grant.encode_into(e);\n', 'encode: Origin loses entry'),
 ('sag-ir/src/encode.rs', '        principal.encode_into(e);\n        entry.encode_into(e);\n        grant.encode_into(e);\n', '        principal.encode_into(e);\n        entry.encode_into(e);\n', 'encode: Origin loses grant'),
 ('sag-ir/src/encode.rs', '        from.encode_into(e);\n        to.encode_into(e);\n        allow.encode_into(e);\n        carry.encode_into(e);\n        accepts.encode_into(e);\n', '        to.encode_into(e);\n        allow.encode_into(e);\n        carry.encode_into(e);\n        accepts.encode_into(e);\n', 'encode: Channel loses from'),
 ('sag-ir/src/encode.rs', '        from.encode_into(e);\n        to.encode_into(e);\n        allow.encode_into(e);\n        carry.encode_into(e);\n        accepts.encode_into(e);\n', '        from.encode_into(e);\n        allow.encode_into(e);\n        carry.encode_into(e);\n        accepts.encode_into(e);\n', 'encode: Channel loses to'),
 ('sag-ir/src/encode.rs', '        from.encode_into(e);\n        to.encode_into(e);\n        allow.encode_into(e);\n        carry.encode_into(e);\n        accepts.encode_into(e);\n', '        from.encode_into(e);\n        to.encode_into(e);\n        carry.encode_into(e);\n        accepts.encode_into(e);\n', 'encode: Channel loses allow'),
 ('sag-ir/src/encode.rs', '        from.encode_into(e);\n        to.encode_into(e);\n        allow.encode_into(e);\n        carry.encode_into(e);\n        accepts.encode_into(e);\n', '        from.encode_into(e);\n        to.encode_into(e);\n        allow.encode_into(e);\n        accepts.encode_into(e);\n', 'encode: Channel loses carry'),
 ('sag-ir/src/encode.rs', '        from.encode_into(e);\n        to.encode_into(e);\n        allow.encode_into(e);\n        carry.encode_into(e);\n        accepts.encode_into(e);\n', '        from.encode_into(e);\n        to.encode_into(e);\n        allow.encode_into(e);\n        carry.encode_into(e);\n', 'encode: Channel loses accepts'),
 ('sag-ir/src/encode.rs', '        at.encode_into(e);\n        channels.encode_into(e);\n', '        channels.encode_into(e);\n', 'encode: Join loses at'),
 ('sag-ir/src/encode.rs', '        at.encode_into(e);\n        channels.encode_into(e);\n', '        at.encode_into(e);\n', 'encode: Join loses channels'),
 ('sag-ir/src/encode.rs', '        principal.encode_into(e);\n        from_label.encode_into(e);\n        to.encode_into(e);\n        kind.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', '        from_label.encode_into(e);\n        to.encode_into(e);\n        kind.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', 'encode: Declassifier loses principal'),
 ('sag-ir/src/encode.rs', '        principal.encode_into(e);\n        from_label.encode_into(e);\n        to.encode_into(e);\n        kind.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', '        principal.encode_into(e);\n        to.encode_into(e);\n        kind.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', 'encode: Declassifier loses from_label'),
 ('sag-ir/src/encode.rs', '        principal.encode_into(e);\n        from_label.encode_into(e);\n        to.encode_into(e);\n        kind.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', '        principal.encode_into(e);\n        from_label.encode_into(e);\n        kind.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', 'encode: Declassifier loses to'),
 ('sag-ir/src/encode.rs', '        principal.encode_into(e);\n        from_label.encode_into(e);\n        to.encode_into(e);\n        kind.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', '        principal.encode_into(e);\n        from_label.encode_into(e);\n        to.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', 'encode: Declassifier loses kind'),
 ('sag-ir/src/encode.rs', '        principal.encode_into(e);\n        from_label.encode_into(e);\n        to.encode_into(e);\n        kind.encode_into(e);\n        releases_per_lineage.encode_into(e);\n', '        principal.encode_into(e);\n        from_label.encode_into(e);\n        to.encode_into(e);\n        kind.encode_into(e);\n', 'encode: Declassifier loses releases_per_lineage'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses schema'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses system'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses version'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses labels'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses principals'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses resources'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses gates'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses origins'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses channels'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses binds'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses joins'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        invariants.encode_into(e);\n', 'encode: Netlist loses declassifiers'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n        invariants.encode_into(e);\n', '        e.domain(NETLIST_DOMAIN);\n        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n        labels.encode_into(e);\n        principals.encode_into(e);\n        resources.encode_into(e);\n        gates.encode_into(e);\n        origins.encode_into(e);\n        channels.encode_into(e);\n        binds.encode_into(e);\n        joins.encode_into(e);\n        declassifiers.encode_into(e);\n', 'encode: Netlist loses invariants'),
 ('sag-ir/src/encode.rs', '        e.domain(NETLIST_DOMAIN);\n', '', 'encode: netlist has no domain prefix'),
 ('sag-ir/src/encode.rs', '        schema.encode_into(e);\n        system.encode_into(e);\n        version.encode_into(e);\n', '        system.encode_into(e);\n        schema.encode_into(e);\n        version.encode_into(e);\n', 'encode: schema is not first'),
 ('sag-ir/src/encode.rs', '            Identity::External { root } => {\n                e.u8(1);', '            Identity::External { root } => {\n                e.u8(0);', 'encode: identities share a tag'),
 ('sag-ir/src/encode.rs', '                e.u8(1);\n                e.str(root);\n', '                e.u8(1);\n', 'encode: external identity loses its root'),
 ('sag-ir/src/encode.rs', '            Instance::LongLived => e.u8(1),', '            Instance::LongLived => e.u8(0),', 'encode: instances share a tag'),
 ('sag-ir/src/encode.rs', '            ParamType::Str => e.u8(1),', '            ParamType::Str => e.u8(0),', 'encode: int and str parameters share a tag'),
 ('sag-ir/src/encode.rs', '            ParamType::Opaque => e.u8(2),', '            ParamType::Opaque => e.u8(1),', 'encode: str and opaque parameters share a tag'),
 ('sag-ir/src/encode.rs', '            ParamType::Opaque => e.u8(2),', '            ParamType::Opaque => e.u8(0),', 'encode: int and opaque parameters share a tag'),
 ('sag-ir/src/encode.rs', '            GatePredicate::ApprovalRenderedTrusted => e.u8(1),', '            GatePredicate::ApprovalRenderedTrusted => e.u8(0),', 'encode: approval predicates share a tag'),
 ('sag-ir/src/encode.rs', '            GatePredicate::IntegrityAtLeast(level) => {\n                e.u8(2);', '            GatePredicate::IntegrityAtLeast(level) => {\n                e.u8(0);', 'encode: integrity predicate shares a tag'),
 ('sag-ir/src/encode.rs', '                e.u8(2);\n                e.str(level);\n', '                e.u8(2);\n', 'encode: integrity predicate loses its level'),
 ('sag-ir/src/encode.rs', '            Sink::Channel(channel) => {\n                e.u8(1);', '            Sink::Channel(channel) => {\n                e.u8(0);', 'encode: sinks share a tag'),
 ('sag-ir/src/encode.rs', '                e.u8(0);\n                resource.encode_into(e);\n                operation.encode_into(e);\n            }\n            Sink::Channel', '                e.u8(0);\n                resource.encode_into(e);\n            }\n            Sink::Channel', 'encode: operation sink loses its operation'),
 ('sag-ir/src/encode.rs', '                e.u8(0);\n                resource.encode_into(e);\n                operation.encode_into(e);\n            }\n            Sink::Channel', '                e.u8(0);\n                operation.encode_into(e);\n            }\n            Sink::Channel', 'encode: operation sink loses its resource'),
 ('sag-ir/src/encode.rs', '                e.u8(1);\n                channel.encode_into(e);\n', '                e.u8(1);\n', 'encode: channel sink loses its channel'),
 ('sag-ir/src/encode.rs', '            DeclassifierKind::Human { gate } => {\n                e.u8(1);', '            DeclassifierKind::Human { gate } => {\n                e.u8(0);', 'encode: declassifier kinds share a tag'),
 ('sag-ir/src/encode.rs', '                e.u32(*bits_per_release);\n', '', 'encode: typed declassifier loses its bits'),
 ('sag-ir/src/encode.rs', '            DeclassifierKind::Human { gate } => {\n                e.u8(1);\n                gate.encode_into(e);\n', '            DeclassifierKind::Human { gate } => {\n                e.u8(1);\n', 'encode: human declassifier loses its gate'),
 ('sag-ir/src/encode.rs', '            FlowTarget::AcceptingAtMost(label) => {\n                e.u8(1);', '            FlowTarget::AcceptingAtMost(label) => {\n                e.u8(0);', 'encode: flow targets share a tag'),
 ('sag-ir/src/encode.rs', '            FlowTarget::Resource(resource) => {\n                e.u8(0);\n                resource.encode_into(e);\n', '            FlowTarget::Resource(resource) => {\n                e.u8(0);\n', 'encode: flow target loses its resource'),
 ('sag-ir/src/encode.rs', '            FlowTarget::AcceptingAtMost(label) => {\n                e.u8(1);\n                e.str(label);\n', '            FlowTarget::AcceptingAtMost(label) => {\n                e.u8(1);\n', 'encode: flow target loses its label'),
 ('sag-ir/src/encode.rs', '                gate,\n            } => {\n                e.u8(1);', '                gate,\n            } => {\n                e.u8(0);', 'encode: never-direct and never-causes share a tag'),
 ('sag-ir/src/encode.rs', '            Invariant::NeverFlowsTo { label, to } => {\n                e.u8(2);', '            Invariant::NeverFlowsTo { label, to } => {\n                e.u8(0);', 'encode: never-flows shares a tag'),
 ('sag-ir/src/encode.rs', '                e.u8(0);\n                principal.encode_into(e);\n                resource.encode_into(e);\n                operation.encode_into(e);\n', '                e.u8(0);\n                resource.encode_into(e);\n                operation.encode_into(e);\n', 'encode: never-direct loses its principal'),
 ('sag-ir/src/encode.rs', '                e.u8(0);\n                principal.encode_into(e);\n                resource.encode_into(e);\n                operation.encode_into(e);\n', '                e.u8(0);\n                principal.encode_into(e);\n                operation.encode_into(e);\n', 'encode: never-direct loses its resource'),
 ('sag-ir/src/encode.rs', '                e.u8(0);\n                principal.encode_into(e);\n                resource.encode_into(e);\n                operation.encode_into(e);\n', '                e.u8(0);\n                principal.encode_into(e);\n                resource.encode_into(e);\n', 'encode: never-direct loses its operation'),
 ('sag-ir/src/encode.rs', '                e.u8(1);\n                principal.encode_into(e);\n                resource.encode_into(e);\n                operation.encode_into(e);\n                gate.encode_into(e);\n', '                e.u8(1);\n                resource.encode_into(e);\n                operation.encode_into(e);\n                gate.encode_into(e);\n', 'encode: never-causes loses its principal'),
 ('sag-ir/src/encode.rs', '                e.u8(1);\n                principal.encode_into(e);\n                resource.encode_into(e);\n                operation.encode_into(e);\n                gate.encode_into(e);\n', '                e.u8(1);\n                principal.encode_into(e);\n                operation.encode_into(e);\n                gate.encode_into(e);\n', 'encode: never-causes loses its resource'),
 ('sag-ir/src/encode.rs', '                e.u8(1);\n                principal.encode_into(e);\n                resource.encode_into(e);\n                operation.encode_into(e);\n                gate.encode_into(e);\n', '                e.u8(1);\n                principal.encode_into(e);\n                resource.encode_into(e);\n                gate.encode_into(e);\n', 'encode: never-causes loses its operation'),
 ('sag-ir/src/encode.rs', '                operation.encode_into(e);\n                gate.encode_into(e);\n', '                operation.encode_into(e);\n', 'encode: never-causes loses its gate'),
 ('sag-ir/src/encode.rs', '                e.u8(2);\n                e.str(label);\n                to.encode_into(e);\n', '                e.u8(2);\n                to.encode_into(e);\n', 'encode: never-flows loses its label'),
 ('sag-ir/src/encode.rs', '                e.u8(2);\n                e.str(label);\n                to.encode_into(e);\n', '                e.u8(2);\n                e.str(label);\n', 'encode: never-flows loses its target'),
 # ---- sag-ir: SHA-256 and the netlist digest ----
 ('sag-ir/src/digest.rs', '0x428a2f98, 0x71374491,', '0x428a2f99, 0x71374491,', 'sha256: first round constant'),
 ('sag-ir/src/digest.rs', '0xbef9a3f7, 0xc67178f2,', '0xbef9a3f7, 0xc67178f3,', 'sha256: last round constant'),
 ('sag-ir/src/digest.rs', '0x27b70a85, 0x2e1b2138,', '0x27b70a85, 0x2e1b2139,', 'sha256: a round constant in the middle'),
 ('sag-ir/src/digest.rs', '0x6a09e667, 0xbb67ae85,', '0x6a09e666, 0xbb67ae85,', 'sha256: first initial value'),
 ('sag-ir/src/digest.rs', '0x1f83d9ab, 0x5be0cd19,', '0x1f83d9ab, 0x5be0cd18,', 'sha256: last initial value'),
 ('sag-ir/src/digest.rs', 'w[t - 15].rotate_right(7)', 'w[t - 15].rotate_right(8)', 'sha256: schedule rotation by 7'),
 ('sag-ir/src/digest.rs', 'w[t - 15].rotate_right(18)', 'w[t - 15].rotate_left(18)', 'sha256: schedule rotation direction'),
 ('sag-ir/src/digest.rs', '(w[t - 15] >> 3)', 'w[t - 15].rotate_right(3)', 'sha256: schedule shift becomes a rotation'),
 ('sag-ir/src/digest.rs', '(w[t - 2] >> 10)', '(w[t - 2] >> 11)', 'sha256: schedule shift by 10'),
 ('sag-ir/src/digest.rs', 'w[t - 2].rotate_right(17)', 'w[t - 2].rotate_right(19)', 'sha256: schedule rotation by 17'),
 ('sag-ir/src/digest.rs', '            .wrapping_add(w[t - 7])\n', '', 'sha256: schedule drops a term'),
 ('sag-ir/src/digest.rs', 'e.rotate_right(6)', 'e.rotate_right(7)', 'sha256: round rotation by 6'),
 ('sag-ir/src/digest.rs', 'a.rotate_right(22)', 'a.rotate_right(23)', 'sha256: round rotation by 22'),
 ('sag-ir/src/digest.rs', '(e & f) ^ (!e & g)', '(e & f) ^ (e & g)', 'sha256: choice function'),
 ('sag-ir/src/digest.rs', '(a & b) ^ (a & c) ^ (b & c)', '(a & b) ^ (a & c)', 'sha256: majority function'),
 ('sag-ir/src/digest.rs', '            .wrapping_add(K[t])\n', '', 'sha256: round constant unused'),
 ('sag-ir/src/digest.rs', '            .wrapping_add(K[t])\n            .wrapping_add(w[t]);', '            .wrapping_add(K[t]);', 'sha256: message schedule unused'),
 ('sag-ir/src/digest.rs', '        e = d.wrapping_add(t1);', '        e = d;', 'sha256: round does not feed e'),
 ('sag-ir/src/digest.rs', '    for t in 0..64 {\n        let big_s1', '    for t in 0..63 {\n        let big_s1', 'sha256: one round short'),
 ('sag-ir/src/digest.rs', '        *s = s.wrapping_add(v);', '        *s = v;', 'sha256: block result not added to the state'),
 ('sag-ir/src/digest.rs', '    padded.push(0x80);', '    padded.push(0x00);', 'sha256: padding has no one bit'),
 ('sag-ir/src/digest.rs', '    while padded.len() % 64 != 56 {', '    while padded.len() % 64 != 55 {', 'sha256: padding one byte short'),
 ('sag-ir/src/digest.rs', '    let bits = (data.len() as u64).wrapping_mul(8);', '    let bits = data.len() as u64;', 'sha256: length in bytes, not bits'),
 ('sag-ir/src/digest.rs', '    padded.extend_from_slice(&bits.to_be_bytes());', '    padded.extend_from_slice(&bits.to_le_bytes());', 'sha256: length little-endian'),
 ('sag-ir/src/digest.rs', '    for block in padded.chunks_exact(64) {', '    for block in padded.chunks_exact(64).take(1) {', 'sha256: only the first block is hashed'),
 ('sag-ir/src/digest.rs', '    for block in padded.chunks_exact(64) {', '    for block in padded.chunks_exact(64).skip(1) {', 'sha256: the first block is skipped'),
 ('sag-ir/src/digest.rs', '        chunk.copy_from_slice(&word.to_be_bytes());', '        chunk.copy_from_slice(&word.to_le_bytes());', 'sha256: output little-endian'),
 ('sag-ir/src/digest.rs', '        Digest(sha256(&self.encode()))', '        Digest(sha256(&self.encode()[..1024]))', 'digest: covers only the start of the encoding'),
 ('sag-ir/src/digest.rs', '        Digest(sha256(&self.encode()))', '        Digest(sha256(&self.encode()[16..]))', 'digest: skips the domain and the schema'),
 ('sag-ir/src/digest.rs', '        Digest(sha256(&self.encode()))', '        Digest(sha256(self.system.as_bytes()))', 'digest: covers only the system name'),
 ('sag-ir/src/digest.rs', '        self.netlist().digest()', '        Digest([0; 32])', 'digest: valid netlist digest is constant'),
 ('sag-ir/src/digest.rs', 'write!(f, "{byte:02x}")?;', 'write!(f, "{byte:02X}")?;', 'digest: prints uppercase'),
 ('sag-ir/src/digest.rs', 'write!(f, "{byte:02x}")?;', 'write!(f, "{byte:x}")?;', 'digest: prints without leading zeros'),
 # ---- sag-model: every rule of the transition model must be load-bearing ----
 ("sag-model/src/accept.rs", "if candidate.predecessor != predecessor.id {", "if false {", "accept: any predecessor"),
 ("sag-model/src/accept.rs", "if channel.from != predecessor.principal {", "if false {", "accept: sender not checked"),
 ("sag-model/src/accept.rs", "if channel.to != candidate.recipient {", "if false {", "accept: recipient not checked"),
 ("sag-model/src/accept.rs", "if !channel.allow.contains(&candidate.verb) {", "if false {", "accept: verb not checked"),
 ("sag-model/src/accept.rs", "if !candidate.bound.le(&predecessor.bound.meet(&channel.carry)) {", "if !candidate.bound.le(&predecessor.bound) {", "accept: carry set ignored"),
 ("sag-model/src/accept.rs", "if !candidate.bound.le(&predecessor.bound.meet(&channel.carry)) {", "if !candidate.bound.le(&channel.carry) {", "accept: predecessor bound ignored"),
 ("sag-model/src/accept.rs", "if !candidate.bound.le(&predecessor.bound.meet(&channel.carry)) {", "if false {", "accept: expansion allowed"),
 ("sag-model/src/accept.rs", "if candidate.expiry > predecessor.expiry {", "if false {", "accept: expiry may be extended"),
 ("sag-model/src/state.rs", "                && self.clock <= c.expiry\n", "", "validity: expiry ignored"),
 ("sag-model/src/state.rs", "                && self.clock <= c.expiry\n", "                && self.clock < c.expiry\n", "validity: expires one tick early"),
 ("sag-model/src/state.rs", "                && c.epoch == self.epoch\n", "", "validity: revocation ignored"),
 ("sag-model/src/state.rs", "                && c.incarnation == self.incarnation\n", "", "validity: crash ignored"),
 ("sag-model/src/state.rs", "        if self.is_valid(id) {\n            Ok(context)", "        if true {\n            Ok(context)", "live: validity not required"),
 ("sag-model/src/state.rs", "                if !bound.le(&parent.bound) {", "                if false {", "attenuate: expansion allowed"),
 ("sag-model/src/state.rs", "                if distinct.len() < 2 {", "                if distinct.len() < 1 {", "join: single context allowed"),
 ("sag-model/src/state.rs", "                if joined.iter().any(|c| c.root != first.root) {", "                if false {", "join: across lineages allowed"),
 ("sag-model/src/state.rs", "                if joined.iter().any(|c| c.principal != first.principal) {", "                if false {", "join: across principals allowed"),
 ("sag-model/src/state.rs", "                        _ => return Err(Violation::JoinNotDeclared),", "                        _ => {}", "join: non-channel contexts allowed"),
 ("sag-model/src/state.rs", "                if !declared {", "                if false {", "join: undeclared join allowed"),
 ("sag-model/src/state.rs", ".any(|j| arrived.is_subset(&j.channels));", ".any(|j| j.at == first.principal);", "join: channels not checked"),
 ("sag-model/src/state.rs", ".fold(first.bound.clone(), |acc, c| acc.meet(&c.bound));", ".fold(first.bound.clone(), |acc, _| acc);", "join: bound is the first parent's only"),
 ("sag-model/src/state.rs", "                    .map(|c| c.expiry)\n                    .min()", "                    .map(|c| c.expiry)\n                    .max()", "join: latest expiry"),
 ("sag-model/src/state.rs", "Authority::admissible(&c.bound, &capabilities, &action)", "Authority::admissible(&c.bound, &c.bound, &action)", "invoke: capabilities ignored"),
 ("sag-model/src/state.rs", "Authority::admissible(&c.bound, &capabilities, &action)", "Authority::admissible(&capabilities, &capabilities, &action)", "invoke: lineage bound ignored"),
 ("sag-model/src/state.rs", ".map(|carry| predecessor.bound.meet(carry))", ".map(|carry| carry.clone())", "continue: default bound is the whole carry set"),
 ("sag-model/src/state.rs", "                let expiry = self\n                    .clock\n                    .checked_add(lifetime)\n                    .ok_or(Violation::Overflow)?;", "                let expiry = lifetime;", "originate: expiry ignores the clock"),
 ("sag-model/src/state.rs", "self.epoch = self.epoch.checked_add(1).ok_or(Violation::Overflow)?;", "self.epoch = self.epoch.checked_add(0).ok_or(Violation::Overflow)?;", "revoke: does nothing"),
 ("sag-model/src/state.rs", "self.incarnation = self.incarnation.checked_add(1).ok_or(Violation::Overflow)?;", "self.incarnation = self.incarnation.checked_add(0).ok_or(Violation::Overflow)?;", "crash: does nothing"),
 ("sag-model/src/state.rs", "self.clock = self.clock.checked_add(ticks).ok_or(Violation::Overflow)?;", "self.clock = self.clock.checked_add(0).ok_or(Violation::Overflow)?;", "advance time: does nothing"),
 # ---- sag-model: approvals and the effect lifecycle ----
 ('sag-model/src/state.rs', '                if !declared.uses_approval() {\n                    return Err(Violation::GateTakesNoApproval);', '                if false {\n                    return Err(Violation::GateTakesNoApproval);', 'approve: any gate takes approvals'),
 ('sag-model/src/state.rs', '                if !declared.approvers.contains(&approver) {', '                if false {', 'approve: anyone may approve'),
 ('sag-model/src/state.rs', '                    && !rendered_trusted\n', '                    && false\n', 'approve: untrusted render accepted'),
 ('sag-model/src/state.rs', '                if lineage.0 >= self.next_lineage {', '                if false {', 'approve: unknown lineage accepted'),
 ('sag-model/src/state.rs', '                if approvals.keys().any(|g| !gates.contains(g)) {', '                if false {', 'reserve: unneeded approvals accepted'),
 ('sag-model/src/state.rs', '                        if approvals.contains_key(g) {\n                            return Err(Violation::UnneededApproval);\n                        }\n', '', 'reserve: approval accepted at a gate that takes none'),
 ('sag-model/src/state.rs', 'let offered = approvals.get(g).ok_or(Violation::GateNotSatisfied)?;', 'let Some(offered) = approvals.get(g) else { continue };', 'reserve: approval gate passes with no approval'),
 ('sag-model/src/state.rs', '                    if a.used != ApprovalUse::Fresh {', '                    if false {', 'reserve: spent approval reusable'),
 ('sag-model/src/state.rs', '                    if a.used != ApprovalUse::Fresh {', '                    if matches!(a.used, ApprovalUse::Reserved(_)) {', 'reserve: consumed approval reusable'),
 ('sag-model/src/state.rs', '                    if a.used != ApprovalUse::Fresh {', '                    if matches!(a.used, ApprovalUse::Consumed(_)) {', 'reserve: reserved approval reusable'),
 ('sag-model/src/state.rs', '                    if a.gate != *g {', '                    if false {', 'reserve: approval for another gate'),
 ('sag-model/src/state.rs', '                    if a.root != c.root {', '                    if false {', 'reserve: approval for another request'),
 ('sag-model/src/state.rs', '                    if a.action != action {', '                    if false {', 'reserve: approval for another action'),
 ('sag-model/src/state.rs', '                    if self.clock > a.expiry {\n                        return Err(Violation::ApprovalExpired);\n                    }\n                }\n                let principal', '                    if false {\n                        return Err(Violation::ApprovalExpired);\n                    }\n                }\n                let principal', 'reserve: expired approval accepted'),
 ('sag-model/src/state.rs', '                    if self.clock > a.expiry {\n                        return Err(Violation::ApprovalExpired);\n                    }\n                }\n                let principal', '                    if self.clock >= a.expiry {\n                        return Err(Violation::ApprovalExpired);\n                    }\n                }\n                let principal', 'reserve: approval expires one tick early'),
 ('sag-model/src/state.rs', '                        a.used = ApprovalUse::Reserved(id);', '                        a.used = ApprovalUse::Fresh;', 'reserve: approval not held'),
 ('sag-model/src/state.rs', '                let index = self.effect_in(id, EffectStatus::Reserved)?;\n                let effect = &self.effects[index];', '                let index = self.effect_in(id, EffectStatus::Cancelled)?;\n                let effect = &self.effects[index];', 'dispatch: from cancelled'),
 ('sag-model/src/state.rs', '                    if self.clock > a.expiry {\n                        return Err(Violation::ApprovalExpired);\n                    }\n                }\n                let held', '                    if false {\n                        return Err(Violation::ApprovalExpired);\n                    }\n                }\n                let held', 'dispatch: expired approval accepted'),
 ('sag-model/src/state.rs', '                        a.used = ApprovalUse::Consumed(id);', '                        a.used = ApprovalUse::Fresh;', 'dispatch: approval not spent'),
 ('sag-model/src/state.rs', '                effect.dispatched = Some(stamp);\n', '', 'dispatch: not stamped'),
 ('sag-model/src/state.rs', 'let index = self.effect_in(effect, EffectStatus::Dispatched)?;', 'let index = self.effect_in(effect, EffectStatus::Reserved)?;', 'complete: before dispatch'),
 ('sag-model/src/state.rs', '                    Outcome::Uncertain => EffectStatus::Uncertain,', '                    Outcome::Uncertain => EffectStatus::Refused,', 'complete: uncertain treated as refused'),
 ('sag-model/src/state.rs', 'let index = self.effect_in(effect, EffectStatus::Uncertain)?;', 'let index = self.effect_in(effect, EffectStatus::Succeeded)?;', 'reconcile: a settled effect'),
 ('sag-model/src/state.rs', '                    Outcome::Uncertain => return Err(Violation::StillUncertain),', '                    Outcome::Uncertain => EffectStatus::Uncertain,', 'reconcile: may stay uncertain'),
 ('sag-model/src/state.rs', '                            self.effects[index].status = EffectStatus::Uncertain;', '                            self.effects[index].status = EffectStatus::Refused;', 'crash: in flight treated as refused'),
 ('sag-model/src/state.rs', '                        EffectStatus::Dispatched => {\n                            self.effects[index].status = EffectStatus::Uncertain;\n                        }\n', '', 'crash: in flight left dispatched'),
 ('sag-model/src/state.rs', '        if effect.status == status {\n            Ok(index)', '        if true {\n            Ok(index)', 'lifecycle: status not checked'),
 ('sag-model/src/state.rs', '                a.used = ApprovalUse::Fresh;\n            }\n        }\n    }', '                a.used = a.used;\n            }\n        }\n    }', 'free: approvals stay held'),
 ('sag-model/src/state.rs', '                && !self.revoked.contains_key(&c.root)\n', '', 'validity: revoked request stays valid'),
 ('sag-model/src/state.rs', '                self.revoked.entry(root).or_insert(dispatches);', '                self.revoked.insert(root, dispatches);', 'revoke lineage: a second revocation moves the mark'),
 ('sag-model/src/state.rs', '                if root.0 >= self.next_lineage {\n                    return Err(Violation::UnknownLineage);\n                }\n                // The first', '                // The first', 'revoke lineage: unknown request accepted'),
 ('sag-model/src/state.rs', '                self.dispatches = sequence.checked_add(1).ok_or(Violation::Overflow)?;', '                self.dispatches = sequence.checked_add(0).ok_or(Violation::Overflow)?;', 'dispatch: not counted'),
 ('sag-ir/src/validate.rs', '            if let Some(l) = &channel.endorses {\n                self.integrity(l, &site);\n            }\n', '', 'channel: endorsed level not checked'),
 ('sag-model/src/state.rs', '            !self.ended(id)\n                && ', '            ', 'validity: terminated contexts stay valid'),
 ('sag-model/src/state.rs', '            if self.terminated.contains_key(&next) {\n                return true;\n            }\n', '', 'validity: termination ignored'),
 ('sag-model/src/state.rs', '                todo.extend(c.parents.iter().copied());\n            }\n        }\n        false', '            }\n        }\n        false', 'validity: termination does not reach descendants'),
 ('sag-model/src/state.rs', '                self.terminated.entry(id).or_insert(dispatches);', '                self.terminated.insert(id, dispatches);', 'terminate: a second termination moves the mark'),
 ('sag-model/src/state.rs', '                let c = self.live(effect.context)?;\n                // So are', '                let c = self.contexts.get(&effect.context).ok_or(Violation::UnknownContext)?;\n                // So are', 'dispatch: context not rechecked'),
 ('sag-model/src/state.rs', '                let index = self.effect_in(effect, EffectStatus::Reserved)?;\n                let holder', '                let index = self.effect_in(effect, EffectStatus::Dispatched)?;\n                let holder', 'release: a dispatched effect'),
 ('sag-model/src/state.rs', '                if context != holder && self.is_valid(holder) {', '                if false {', 'release: anyone may release'),
 ('sag-model/src/state.rs', '                if context != holder && self.is_valid(holder) {', '                if context != holder {', 'release: nobody clears up after a dead holder'),
 ('sag-model/src/state.rs', '                if context != holder && self.is_valid(holder) {', '                if self.is_valid(holder) {', 'release: the holder cannot release'),
 ('sag-model/src/state.rs', '                .is_some_and(|needed| held >= needed),', '                .is_some_and(|_| true),', 'integrity: gate level not compared'),
 ('sag-model/src/state.rs', '                .is_some_and(|needed| held >= needed),', '                .is_some_and(|needed| held > needed),', 'integrity: gate level off by one'),
 ('sag-model/src/state.rs', '            .and_modify(|held| *held = (*held).min(level))', '            .and_modify(|held| *held = (*held).max(level))', 'integrity: a domain may rise'),
 ('sag-model/src/state.rs', '            .and_modify(|held| *held = (*held).min(level))', '            .and_modify(|held| *held = level)', 'integrity: the last thing read wins'),
 ('sag-model/src/state.rs', '        let lineage = if long_lived { None } else { Some(context.root) };', '        let lineage = if false { None } else { Some(context.root) };', 'integrity: long-lived principals forget between requests'),
 ('sag-model/src/state.rs', '                    if !self.integrity_holds(c, declared) {\n                        return Err(Violation::GateNotSatisfied);\n                    }\n', '', 'reserve: integrity not checked'),
 ('sag-model/src/state.rs', '                        .is_some_and(|declared| self.integrity_holds(c, declared));', '                        .is_some_and(|_| true);', 'dispatch: integrity not rechecked'),
 ('sag-model/src/state.rs', '                let arriving = self.integrity_of(predecessor).max(vouched);', '                let arriving = self.integrity_of(predecessor).min(vouched);', 'continue: vouching lowers'),
 ('sag-model/src/state.rs', '                let arriving = self.integrity_of(predecessor).max(vouched);', '                let arriving = self.integrity_of(predecessor);', 'continue: vouching ignored'),
 ('sag-model/src/state.rs', '                let arriving = self.integrity_of(predecessor).max(vouched);', '                let arriving = self.top();', 'continue: every message is trusted'),
 ('sag-ir/src/validate.rs', '                    .is_some_and(|p| p.key.is_none())', '                    .is_some_and(|_| false)', 'gates: an approver needs no key'),
 ('sag-ir/src/validate.rs', '        self.keys();\n', '', 'keys: shared keys allowed'),
 ('sag-ir/src/encode.rs', '        accepts.encode_into(e);\n        endorses.encode_into(e);', '        accepts.encode_into(e);', 'encode: channel endorsement left out'),
 ('sag-model/src/state.rs', '.is_some_and(|most| expires - self.clock > most)', '.is_some_and(|_| false)', 'approve: lifetime not capped'),
 ('sag-model/src/state.rs', '.is_some_and(|most| expires - self.clock > most)', '.is_some_and(|most| expires - self.clock >= most)', 'approve: lifetime cap off by one'),
 ('sag-model/src/state.rs', '                if expires < self.clock {\n                    return Err(Violation::ApprovalExpired);\n                }\n', '                let expires = expires.max(self.clock);\n', 'approve: a past deadline accepted'),
 ('sag-model/src/state.rs', '                if self.presented.contains(&fingerprint) {', '                if false {', 'approve: replay accepted'),
 ('sag-model/src/state.rs', '                self.presented.insert(fingerprint);\n', '', 'approve: presentation not recorded'),
 ('sag-model/src/state.rs', '    e.bytes(&netlist.0);\n', '', 'statement: system not named'),
 ('sag-model/src/state.rs', '    e.value(gate);\n', '', 'statement: gate not named'),
 ('sag-model/src/state.rs', '    e.value(action);\n', '', 'statement: action not named'),
 ('sag-model/src/state.rs', '    e.u64(expires);\n', '', 'statement: deadline not named'),
 ('sag-model/src/state.rs', '    e.bool(rendered_trusted);\n', '', 'statement: renderer not named'),
 ('sag-model/src/state.rs', '    e.u64(nonce);\n', '', 'statement: nonce not named'),
 ('sag-model/src/state.rs', '    e.domain(APPROVAL_DOMAIN);\n', '    e.domain(sag_ir::encode::NETLIST_DOMAIN);\n', 'statement: wrong domain'),
 ('sag-ir/src/encode.rs', '        instance.encode_into(e);\n        key.encode_into(e);', '        instance.encode_into(e);', 'encode: principal key left out'),
 ('sag-ir/src/encode.rs', '                e.u8(0);\n                e.bytes(ed25519);\n                e.bytes(ml_dsa_65);', '                e.u8(0);\n                e.bytes(ed25519);', 'encode: post-quantum half of a key left out'),
 ('sag-ir/src/encode.rs', '                e.u8(0);\n                e.bytes(ed25519);\n                e.bytes(ml_dsa_65);', '                e.u8(0);\n                e.bytes(ml_dsa_65);', 'encode: classical half of a key left out'),
 ('sag-ir/src/encode.rs', '                e.bytes(ed25519);\n                e.bytes(ml_dsa_65);', '                e.domain(ed25519);\n                e.domain(ml_dsa_65);', 'encode: key halves written without lengths'),
 ('sag-ir/src/validate.rs', '            if ml_dsa_65.len() != ML_DSA_65_KEY_LEN {', '            if false {', 'keys: any length accepted'),
 ('sag-ir/src/validate.rs', '            for half in [ed25519.as_slice(), ml_dsa_65.as_slice()] {', '            for half in [ed25519.as_slice()] {', 'keys: a shared post-quantum half allowed'),
 ('sag-ir/src/validate.rs', '            for half in [ed25519.as_slice(), ml_dsa_65.as_slice()] {', '            for half in [ml_dsa_65.as_slice()] {', 'keys: a shared classical half allowed'),
 ('sag-evidence/src/hybrid.rs', '            classical_ok & post_quantum_ok', '            classical_ok | post_quantum_ok', 'hybrid: either half is enough'),
 ('sag-evidence/src/hybrid.rs', '            classical_ok & post_quantum_ok', '            classical_ok', 'hybrid: the post-quantum half is ignored'),
 ('sag-evidence/src/hybrid.rs', '            classical_ok & post_quantum_ok', '            post_quantum_ok', 'hybrid: the classical half is ignored'),
 ('sag-evidence/src/hybrid.rs', '.verify_with_context(message, CONTEXT, &signature)', '.verify_with_context(message, b"", &signature)', 'hybrid: wrong context on verify'),
 ('sag-evidence/src/hybrid.rs', '            .sign_deterministic(message, CONTEXT)', '            .sign_deterministic(message, b"")', 'hybrid: wrong context on sign'),
 ('sag-model/src/state.rs', '                if !(self.verify.0)(key, &statement, &signature) {', '                if false {', 'approve: signature not checked'),
 ('sag-model/src/state.rs', 'fn verify_nothing(_: &VerifyingKey, _: &[u8], _: &[u8]) -> bool {\n    false', 'fn verify_nothing(_: &VerifyingKey, _: &[u8], _: &[u8]) -> bool {\n    true', 'no verifier: every signature accepted'),
 ('sag-evidence/src/hybrid.rs', '    crate::verify(\n        &crate::PublicKey(*key),\n        message,\n        &crate::Signature(*signature),\n    )', '    let _ = (key, message, signature);\n    true', 'hybrid: classical half always passes'),
 ('sag-evidence/src/hybrid.rs', '    ml_dsa::VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, CONTEXT, &signature)', '    let _ = (key, message, signature);\n    true', 'hybrid: post-quantum half always passes'),
 ('sag-model/src/state.rs', '            .and_modify(|held| *held = (*held).max(level))', '            .and_modify(|held| *held = (*held).min(level))', 'flow: a domain may forget what it read'),
 ('sag-model/src/state.rs', '            .and_modify(|held| *held = (*held).max(level))', '            .and_modify(|held| *held = level)', 'flow: the last thing read wins'),
 ('sag-model/src/state.rs', '                    .is_some_and(|from| level <= from);\n                let used', '                    .is_some_and(|_| true);\n                let used', 'release: any level covered'),
 ('sag-model/src/state.rs', '                (d.principal == context.principal\n                    && d.to == *sink', '                (true\n                    && d.to == *sink', "release: any principal's declassifier"),
 ('sag-model/src/state.rs', '                    && d.to == *sink\n', '', 'release: a declassifier for any sink'),
 ('sag-model/src/state.rs', '                    && used < d.releases_per_lineage)', '                    && used <= d.releases_per_lineage)', 'release: one more than the budget'),
 ('sag-model/src/state.rs', '                    && used < d.releases_per_lineage)', '                    && true)', 'release: no budget'),
 ('sag-model/src/state.rs', '                    DeclassifierKind::Human { gate } if human => Some(gate.clone()),', '                    DeclassifierKind::Human { gate } if human => { let _ = gate; None }', 'release: human release needs no approval'),
 ('sag-model/src/state.rs', '                    DeclassifierKind::Human { .. } => return None,', '                    DeclassifierKind::Human { .. } => None,', 'release: human release usable over a channel'),
 ('sag-model/src/state.rs', '        *self.spent.entry((declassifier.clone(), root)).or_insert(0) += 1;', '        *self.spent.entry((declassifier.clone(), root)).or_insert(0) += 0;', 'release: not counted'),
 ('sag-model/src/state.rs', '            *used = used.saturating_sub(1);', '            *used = used.saturating_sub(0);', 'refund: nothing returned'),
 ('sag-model/src/state.rs', '                let released = if held > accepted {', '                let released = if false {', 'continue: flow not checked'),
 ('sag-model/src/state.rs', '                let carried_level = held.min(accepted);', '                let carried_level = held;', "continue: a release arrives at the sender's level"),
 ('sag-model/src/state.rs', '                let carried_level = held.min(accepted);', '                let carried_level = accepted.min(0);', 'continue: a message carries nothing'),
 ('sag-model/src/state.rs', '                    self.raise(domain, carried_level);\n', '', 'continue: the receiver learns nothing'),
 ('sag-model/src/state.rs', '                let released = if held > self.operation_accepts(&action) {', '                let released = if false {', 'reserve: flow not checked'),
 ('sag-model/src/state.rs', '                    gates.extend(gate);\n', '', "reserve: the release's gate is dropped"),
 ('sag-model/src/state.rs', '                if let Some(declassifier) = &released {\n                    self.spend(declassifier, root);\n                }\n                self.effects.push', '                self.effects.push', 'reserve: release not counted'),
 ('sag-model/src/state.rs', '                if held > self.operation_accepts(&effect.action) {', '                if false {', 'dispatch: flow not rechecked'),
 ('sag-model/src/state.rs', '                        .is_some_and(|from| held <= from);\n                    if !covered {', '                        .is_some_and(|_| true);\n                    if !covered {', 'dispatch: a reserved release covers any level'),
 ('sag-model/src/state.rs', '                if let Some(level) = learns {\n                    self.raise(domain, level);\n                }\n', '', 'dispatch: reading raises nothing'),
 ('sag-model/src/state.rs', '                self.free_approvals(index);\n                self.refund(index);\n                self.effects[index].status = EffectStatus::Cancelled;\n            }\n\n            Event::Complete', '                self.free_approvals(index);\n                self.effects[index].status = EffectStatus::Cancelled;\n            }\n\n            Event::Complete', 'release event: budget not returned'),
 ('sag-model/src/state.rs', '                            self.free_approvals(index);\n                            self.refund(index);', '                            self.free_approvals(index);', 'crash: budget of a cancelled reservation not returned'),
 ('sag-model/src/state.rs', '                    self.raise(domain, 0);\n', '                    self.raise(domain, 2);\n', 'originate: a request starts holding the most confidential data'),
 ('sag-model/src/state.rs', '                self.free_approvals(index);\n                self.refund(index);\n                self.effects[index].status = EffectStatus::Cancelled;\n            }\n\n            Event::Complete', '                self.refund(index);\n                self.effects[index].status = EffectStatus::Cancelled;\n            }\n\n            Event::Complete', 'release: approval not returned'),
 ('sag-model/src/state.rs', '                        EffectStatus::Reserved => {\n                            self.free_approvals(index);\n                            self.refund(index);\n                            self.effects[index].status = EffectStatus::Cancelled;\n                        }\n', '', 'crash: reservations survive'),
 ('sag-model/src/state.rs', '                if let Some(level) = yields {\n                    self.lower(domain.clone(), level);\n                }\n', '', 'dispatch: reading lowers nothing'),
 ('sag-model/src/state.rs', '                    self.lower(domain.clone(), arriving);\n', '', 'continue: a message lowers nothing'),
 ('sag-model/src/state.rs', '                    self.lower(domain.clone(), self.top());', '                    self.lower(domain.clone(), 0);', 'originate: a request starts untrusted'),
 ('sag-model/src/artifact.rs', '        if verified.expiry < now {', '        if false {', 'artifact: expiry not checked'),
 ('sag-model/src/artifact.rs', '        if verified.expiry < now {', '        if verified.expiry <= now {', 'artifact: expires one tick early'),
 ('sag-model/src/artifact.rs', '        if depth == 0 {', '        if false {', 'artifact: no depth limit'),
 ('sag-model/src/artifact.rs', '        if artifact.id(&self.system) != *id {', '        if false {', 'artifact: names trusted'),
 ('sag-model/src/artifact.rs', '        if (self.check)(key, &artifact.statement(&self.system), &artifact.signature) {', '        if true {', 'artifact: signature not checked'),
 ('sag-model/src/artifact.rs', '                if declared.entry != artifact.principal {', '                if false {', 'originate: any entry'),
 ('sag-model/src/artifact.rs', '                if !artifact.bound.le(&declared.grant) {', '                if false {', 'originate: more than the grant'),
 ('sag-model/src/artifact.rs', '                self.signed(&declared.principal, artifact, id)?;', '                self.signed(&artifact.principal, artifact, id)?;', 'originate: signed by the entry principal'),
 ('sag-model/src/artifact.rs', '                if declared.from != from.principal {', '                if false {', 'continue: any sender'),
 ('sag-model/src/artifact.rs', '                if declared.to != artifact.principal {', '                if false {', 'continue: any recipient'),
 ('sag-model/src/artifact.rs', '                if !declared.allow.contains(verb) {', '                if false {', 'continue: any verb'),
 ('sag-model/src/artifact.rs', '                if !artifact.bound.le(&from.bound.meet(&declared.carry)) {', '                if !artifact.bound.le(&from.bound) {', 'continue: carry ignored'),
 ('sag-model/src/artifact.rs', '                if !artifact.bound.le(&from.bound.meet(&declared.carry)) {', '                if !artifact.bound.le(&declared.carry) {', "continue: sender's bound ignored"),
 ('sag-model/src/artifact.rs', '                if artifact.expiry > from.expiry {', '                if false {', 'continue: expiry may be extended'),
 ('sag-model/src/artifact.rs', '                self.signed(&from.principal, artifact, id)?;\n                Verified {\n                    id: *id,\n                    root: from.root,\n                    origin: from.origin,\n                    principal: artifact.principal.clone(),\n                    bound: artifact.bound.clone(),\n                    expiry: artifact.expiry,\n                    arrived: Some(channel.clone()),', '                self.signed(&artifact.principal, artifact, id)?;\n                Verified {\n                    id: *id,\n                    root: from.root,\n                    origin: from.origin,\n                    principal: artifact.principal.clone(),\n                    bound: artifact.bound.clone(),\n                    expiry: artifact.expiry,\n                    arrived: Some(channel.clone()),', 'continue: signed by the recipient'),
 ('sag-model/src/artifact.rs', '                if artifact.principal != from.principal {\n                    return Err(Refusal::WrongPrincipal);\n                }\n                if !artifact.bound.le(&from.bound) {', '                if !artifact.bound.le(&from.bound) {', 'attenuate: moves to another principal'),
 ('sag-model/src/artifact.rs', '                if !artifact.bound.le(&from.bound) {\n                    return Err(Refusal::Expansion);\n                }\n                if artifact.expiry != from.expiry {', '                if artifact.expiry != from.expiry {', 'attenuate: may widen'),
 ('sag-model/src/artifact.rs', '                if artifact.expiry != from.expiry {', '                if artifact.expiry > from.expiry {', 'attenuate: expiry may shorten'),
 ('sag-model/src/artifact.rs', '                if parents.len() < 2 {', '                if false {', 'join: of one'),
 ('sag-model/src/artifact.rs', '                if joined.iter().any(|c| c.root != first.root) {', '                if false {', 'join: across requests'),
 ('sag-model/src/artifact.rs', '                if joined.iter().any(|c| c.principal != first.principal) {', '                if false {', 'join: across principals'),
 ('sag-model/src/artifact.rs', '                if artifact.principal != first.principal {', '                if false {', 'join: lands at another principal'),
 ('sag-model/src/artifact.rs', '                    channels.insert(c.arrived.clone().ok_or(Refusal::JoinNotDeclared)?);', '                    channels.extend(c.arrived.clone());', 'join: narrowed branches accepted'),
 ('sag-model/src/artifact.rs', '                if !declared {', '                if false {', 'join: undeclared'),
 ('sag-model/src/artifact.rs', '                if artifact.bound != meet {', '                if !artifact.bound.le(&meet) {', 'join: less than the meet accepted'),
 ('sag-model/src/artifact.rs', '                if artifact.bound != meet {', '                if false {', 'join: any bound'),
 ('sag-model/src/artifact.rs', '                if artifact.expiry != earliest {', '                if false {', 'join: any expiry'),
 ('sag-model/src/artifact.rs', '        e.domain(CONTEXT_DOMAIN);\n', '        e.domain(crate::state::APPROVAL_DOMAIN);\n', 'statement: wrong domain'),
 ('sag-model/src/artifact.rs', '        e.bytes(&system.0);\n', '', 'statement: system not named'),
 ('sag-model/src/artifact.rs', '        e.value(&self.principal);\n', '', 'statement: principal not named'),
 ('sag-model/src/artifact.rs', '        e.value(&self.bound);\n', '', 'statement: bound not named'),
 ('sag-model/src/artifact.rs', '        e.u64(self.expiry);\n        e.finish()', '        e.finish()', 'statement: expiry not named'),
 ('sag-model/src/artifact.rs', '                e.u8(1);\n                e.bytes(&parent.0);', '                e.u8(1);', 'statement: parent of a continuation not named'),
 ('sag-model/src/artifact.rs', '                e.value(channel);\n', '', 'statement: channel not named'),
 ('sag-model/src/artifact.rs', '                e.str(verb);\n', '', 'statement: verb not named'),
 ('sag-model/src/artifact.rs', '                e.u64(*nonce);\n', '', 'statement: nonce not named'),
 ('sag-model/src/artifact.rs', '                e.u8(2);\n', '                e.u8(1);\n', 'statement: attenuate tagged as continue'),
 ('sag-model/src/state.rs', '                if self.names.values().any(|taken| *taken == name) {', '                if false {', 'originate: two requests share a name'),
 ('sag-model/src/state.rs', '    e.bytes(&request.0);\n    e.value(action);', '    e.value(action);', 'statement: request not named'),
 ('sag-model/src/state.rs', '                self.names.insert(root, name);\n', '                self.names.insert(root, default_request_name(&self.digest, root));\n', 'originate: the given name is ignored'),
 ('sag-model/src/state.rs', '                    Some(asked) if asked.le(&declared.grant) => asked,', '                    Some(asked) => asked,', 'originate: a named request may exceed the grant'),
 ('sag-runtime/src/lib.rs', '        if !signed {\n            return Err(Refused::NotTheActor);\n        }\n', '', 'monitor: anyone may act in a context'),
 ('sag-runtime/src/lib.rs', '            .and_then(|c| self.state.netlist().netlist().principals.get(&c.principal))', '            .and_then(|_| self.state.netlist().netlist().principals.values().next())', "monitor: the request is checked against another principal's key"),
 ('sag-runtime/src/lib.rs', '        if self.acted.contains(&fingerprint) {', '        if false {', 'monitor: a request to act may be replayed'),
 ('sag-runtime/src/lib.rs', '        self.acted.insert(fingerprint);\n', '', 'monitor: requests to act are not recorded'),
 ('sag-runtime/src/lib.rs', '            verifier.verify(evidence, tip, self.now())?', '            verifier.verify(evidence, tip, 0)?', 'monitor: evidence is judged against a clock at zero'),
 ('sag-runtime/src/lib.rs', '        let ticks = now.checked_sub(self.now()).ok_or(Refused::ClockWentBack)?;', '        let ticks = now.saturating_sub(self.now());', 'monitor: a clock set backwards is ignored silently'),
 ('sag-runtime/src/lib.rs', '        e.bytes(&self.context.0);\n', '', 'act statement: context not named'),
 ('sag-runtime/src/lib.rs', '        e.value(&self.action);\n', '', 'act statement: action not named'),
 ('sag-runtime/src/lib.rs', '        e.u64(self.nonce);\n', '', 'act statement: nonce not named'),
 ('sag-runtime/src/lib.rs', '        e.bytes(&system.0);\n        e.bytes(&self.context.0);', '        e.bytes(&self.context.0);', 'act statement: system not named'),
 ('sag-runtime/src/lib.rs', '        e.domain(ACT_DOMAIN);\n', '        e.domain(sag_model::APPROVAL_DOMAIN);\n', 'act statement: wrong domain'),
 ('sag-runtime/src/lib.rs', '                    bound: Some(artifact.bound.clone()),\n                })?;\n            }\n            Step::Continue', '                    bound: None,\n                })?;\n            }\n            Step::Continue', 'monitor: a request is admitted at the whole grant'),
 ('sag-runtime/src/lib.rs', '                    name: *id,', '                    name: Digest::of(&id.0),', 'monitor: a request is admitted under another name'),
 ('sag-runtime/src/lib.rs', '        let outcome = resource.perform(&action);\n        self.state.apply(Event::Complete { effect, outcome })?;', '        let outcome = resource.perform(&action);\n        self.state.apply(Event::Complete { effect, outcome: Outcome::Succeeded })?;', "monitor: the resource's report is ignored"),
]


# Test files that search large state spaces. They run last, and only for a
# fault the quicker tests did not notice.
SLOW = {"explore", "artifact_search", "monitor_attack"}


def commands(crate: str) -> list[list[str]]:
    """The test runs for a crate, quickest first. `any` stops at the first
    run that fails, so a fault the quick tests catch never reaches the slow
    ones. Together the runs are every unit and integration test of the
    crate; documentation examples are left out for a crate split this way."""
    base = ["cargo", "test", "-q", "-p", crate]
    names = sorted(f.stem for f in (CRATES / crate / "tests").glob("*.rs"))
    slow = [n for n in names if n in SLOW]
    if not slow:
        return [base]
    quick = base + ["--lib"]
    for name in names:
        if name not in SLOW:
            quick += ["--test", name]
    return [quick] + [base + ["--test", name] for name in slow]


def main() -> int:
    only = set(sys.argv[1:])
    survivors: list[str] = []
    stale: list[str] = []
    ran = 0
    # The tests must pass on the code as it is. If they do not, every fault
    # would look caught, and this run would mean nothing.
    crates = sorted({fname.split("/", 1)[0] for fname, *_ in MUTANTS})
    for crate in crates:
        if only and crate not in only:
            continue
        for command in commands(crate):
            clean = subprocess.run(command, capture_output=True, text=True, check=False)
            if clean.returncode != 0:
                print(clean.stdout[-3000:])
                print(clean.stderr[-3000:])
                print(f"the tests of {crate} fail before any fault is injected: {' '.join(command)}")
                return 1
    for fname, old, new, name in MUTANTS:
        crate = fname.split("/", 1)[0]
        if only and crate not in only:
            continue
        ran += 1
        path = CRATES / fname
        original = path.read_text()
        if old not in original:
            stale.append(name)
            print(f"{'STALE':10} {crate:14} {name}", flush=True)
            continue
        path.write_text(original.replace(old, new, 1))
        try:
            killed = any(
                subprocess.run(
                    command, capture_output=True, text=True, timeout=1800, check=False
                ).returncode
                != 0
                for command in commands(crate)
            )
        except subprocess.TimeoutExpired:
            killed = True
        finally:
            path.write_text(original)
        if not killed:
            survivors.append(name)
        print(f"{'killed' if killed else 'SURVIVED':10} {crate:14} {name}", flush=True)

    print(f"\n{ran} mutants: {len(survivors)} survived, {len(stale)} stale")
    return 1 if survivors or stale or ran == 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
