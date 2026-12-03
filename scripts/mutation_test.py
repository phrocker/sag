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
 ('sag-model/src/state.rs', '.is_some_and(|most| lifetime > most)', '.is_some_and(|_| false)', 'approve: lifetime not capped'),
 ('sag-model/src/state.rs', '.is_some_and(|most| lifetime > most)', '.is_some_and(|most| lifetime >= most)', 'approve: lifetime cap off by one'),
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
 ('sag-model/src/state.rs', '                self.free_approvals(index);\n                self.effects[index].status = EffectStatus::Cancelled;\n            }\n\n            Event::Complete', '                self.effects[index].status = EffectStatus::Cancelled;\n            }\n\n            Event::Complete', 'release: approval not returned'),
 ('sag-model/src/state.rs', 'let index = self.effect_in(effect, EffectStatus::Dispatched)?;', 'let index = self.effect_in(effect, EffectStatus::Reserved)?;', 'complete: before dispatch'),
 ('sag-model/src/state.rs', '                    Outcome::Uncertain => EffectStatus::Uncertain,', '                    Outcome::Uncertain => EffectStatus::Refused,', 'complete: uncertain treated as refused'),
 ('sag-model/src/state.rs', 'let index = self.effect_in(effect, EffectStatus::Uncertain)?;', 'let index = self.effect_in(effect, EffectStatus::Succeeded)?;', 'reconcile: a settled effect'),
 ('sag-model/src/state.rs', '                    Outcome::Uncertain => return Err(Violation::StillUncertain),', '                    Outcome::Uncertain => EffectStatus::Uncertain,', 'reconcile: may stay uncertain'),
 ('sag-model/src/state.rs', '                            self.effects[index].status = EffectStatus::Uncertain;', '                            self.effects[index].status = EffectStatus::Refused;', 'crash: in flight treated as refused'),
 ('sag-model/src/state.rs', '                        EffectStatus::Dispatched => {\n                            self.effects[index].status = EffectStatus::Uncertain;\n                        }\n', '', 'crash: in flight left dispatched'),
 ('sag-model/src/state.rs', '                        EffectStatus::Reserved => {\n                            self.free_approvals(index);\n                            self.effects[index].status = EffectStatus::Cancelled;\n                        }\n', '', 'crash: reservations survive'),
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
 ('sag-model/src/state.rs', '                if let Some(level) = yields {\n                    self.lower(domain, level);\n                }\n', '', 'dispatch: reading lowers nothing'),
 ('sag-model/src/state.rs', '                let arriving = self.integrity_of(predecessor).max(vouched);', '                let arriving = self.integrity_of(predecessor).min(vouched);', 'continue: vouching lowers'),
 ('sag-model/src/state.rs', '                let arriving = self.integrity_of(predecessor).max(vouched);', '                let arriving = self.integrity_of(predecessor);', 'continue: vouching ignored'),
 ('sag-model/src/state.rs', '                let arriving = self.integrity_of(predecessor).max(vouched);', '                let arriving = self.top();', 'continue: every message is trusted'),
 ('sag-model/src/state.rs', '                if let Some(domain) = arrived {\n                    self.lower(domain, arriving);\n                }\n', '', 'continue: a message lowers nothing'),
 ('sag-model/src/state.rs', '                    self.lower(domain, self.top());', '                    self.lower(domain, 0);', 'originate: a request starts untrusted'),
]


def main() -> int:
    only = set(sys.argv[1:])
    survivors: list[str] = []
    stale: list[str] = []
    ran = 0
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
            result = subprocess.run(
                ["cargo", "test", "-q", "-p", crate],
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
        print(f"{'killed' if killed else 'SURVIVED':10} {crate:14} {name}", flush=True)

    print(f"\n{ran} mutants: {len(survivors)} survived, {len(stale)} stale")
    return 1 if survivors or stale or ran == 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
