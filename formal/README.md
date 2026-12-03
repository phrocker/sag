# Machine-checked proofs

Lean 4 proofs of the guarantees that depend only on how authority moves:
G1 (containment), G2 (no escalation) and G6 (attribution) from RFC-0001's
M2 requirements. Lean 4.24.0, core library only, no dependencies.

```
scripts/check_proofs.sh
```

builds everything and fails on `sorry`, `admit`, a new `axiom`, or any
audited theorem that depends on an axiom. None does: not even the
classical axioms.

## What is proved

For every netlist, every set of principals, channels, origins, actions and
gates, and every sequence of steps the agents choose:

| Theorem | Statement |
| --- | --- |
| `Derives.bound_le` | No sequence of continuations, narrowings and joins widens an authority bound. |
| `attribution` (G6) | Every reachable context derives from the origination at its own origin. |
| `containment` (G1) | An admissible action lies within the authority granted to the origin of its request, and every gate that grant attaches is satisfied. |
| `no_escalation` (G2) | If a context derives from another through any principals, an action admissible at the end was covered at the start, with every gate the start attached. |
| `within_capability` (G2) | An admissible action lies within the acting principal's own capabilities. |
| `dropped_stays_dropped` | A right absent at some point is absent everywhere after it. |
| `gate_never_removed` | A gate attached at some point stays attached for as long as the action is covered. |

"For all agent behaviours" is literal. An agent's behaviour is its choice
of steps, and the theorems quantify over every choice. There is no bound on
agents, hops or joins.

## What "proved" does not cover

**These are proofs about a model, not about the Rust code.** The model is
in `Sag/Authority.lean` and `Sag/Model.lean`. Its correspondence to the
implementation is by argument and by test, not by proof:

| Lean | Rust | How they are tied |
| --- | --- | --- |
| `Auth`, `Auth.le`, `Auth.meet` | `sag_authority::Authority`, `le`, `meet` | `Auth` is the meaning of an authority: what it covers and which gates it needs. The Rust tests check, against an independently written oracle of exactly that meaning, that `meet` is exact and `le` is sound. Tested, not proved. |
| `Step`, `Derives` | `sag_model::step` on `Continue`, `Attenuate`, `Join` | The Lean rules are a superset of what Rust accepts, as explained below. By inspection. |
| `Admissible` | `Authority::admissible` and the gate check in `Invoke` | By inspection and by the model's exploration tests. |

**The Lean model permits more than the Rust model.** It omits validity
(expiry, revocation, termination), allowed verbs, the recipient check, and
the requirements that a join be declared, stay within one root request and
involve only reachable contexts. Each of those is an extra refusal in Rust.
A theorem that holds for every derivation in the more permissive model
holds for every derivation in the stricter one. In particular the join
rule here allows joining with an arbitrary, even forged, context, and the
bound still cannot grow.

**Not modeled here:** approvals and their single use, the effect
lifecycle, labels, declassification and budgets. G3, G4 and G5 are not
proved. Approvals, the lifecycle, integrity, confidentiality and release budgets
are modeled in Rust (`sag-model`), where G3, G4 and G5 are checked by
exploration and mutation testing; that is testing, not proof. Nothing here says an authorized action is a good one.

**The trusted base is assumed**, as it is for every SAG guarantee: the
compiler, the runtime, isolation, the adapters and the host.

## Guarding against empty proofs

`Sag/Sanity.lean` shows the theorems are about something:

- A concrete ledger system has a reachable context in which the gated
  action is admissible, so the hypotheses can all hold.
- In that system the analyst may not append and the writer may not append
  without the gate.
- A step relation with one deliberate fault, a continuation bounded by the
  channel but not by the sender, is proved to violate non-expansion. The
  real proof therefore depends on the rule the faulty one lacks.

## Layout

| File | Contents |
| --- | --- |
| `Sag/Authority.lean` | Authority by its meaning; the order and the meet |
| `Sag/Model.lean` | Netlist, context, step, derivation, admissibility |
| `Sag/Guarantees.lean` | The theorems |
| `Sag/Sanity.lean` | Non-vacuity and a broken model |
| `Sag/Audit.lean` | `#print axioms` for every headline theorem |
