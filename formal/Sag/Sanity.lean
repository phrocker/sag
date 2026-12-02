import Sag.Guarantees

/-!
# Sanity checks on the model itself

A theorem can be true for a bad reason: its hypotheses might never hold,
or the model might be so weak that anything is provable. This file guards
against both.

1. **The hypotheses are satisfiable.** A small concrete system, the ledger
   example, has a reachable context in which a gated action is admissible.
   So the guarantees are about something.
2. **The model distinguishes.** In that system the action the guarantees
   are meant to forbid is in fact not admissible.
3. **The theorems depend on the rules.** A deliberately broken step
   relation, one that forgets to bound a continuation by its sender, is
   shown to violate non-expansion. If the real proof went through for that
   relation too, it would be proving nothing.
-/

namespace Sag.Sanity

inductive P | analyst | writer
inductive C | toWriter
inductive O | request
inductive A | read | append
inductive G | commit

/-- Covers everything; `append` needs the commit gate. -/
def granted : Auth A G where
  covers _ := True
  gates a _ := a = A.append

/-- Covers `append` only, behind the commit gate. -/
def appendOnly : Auth A G where
  covers a := a = A.append
  gates a _ := a = A.append

/-- Covers `read` only, ungated. -/
def readOnly : Auth A G where
  covers a := a = A.read
  gates _ _ := False

/-- The ledger system: a request enters at the analyst with everything;
the analyst can read; the channel to the writer carries `append`; the
writer can append behind the gate. -/
def ledger : Netlist P C O A G where
  entry _ := P.analyst
  grant _ := granted
  sender _ := P.analyst
  receiver _ := P.writer
  carry _ := appendOnly
  invoke
    | P.analyst => readOnly
    | P.writer => appendOnly

/-- What the writer holds after the analyst continues to it. -/
def atWriter : Ctx P O A G :=
  ⟨O.request, P.writer, Auth.meet granted appendOnly⟩

/-- The writer's context is reachable. -/
theorem atWriter_reachable : Reachable ledger atWriter :=
  ⟨O.request,
    Derives.tail (Derives.refl _)
      (Step.send (ledger.root O.request) C.toWriter (Auth.meet granted appendOnly) rfl (Auth.le_refl _))⟩

/-- With the commit gate satisfied, the writer may append. The hypotheses
of the guarantees can all hold at once. -/
theorem writer_may_append_through_the_gate :
    Admissible ledger atWriter A.append (fun _ => True) where
  inBound := ⟨trivial, rfl⟩
  inCapability := rfl
  boundGates := fun _ _ => trivial
  capabilityGates := fun _ _ => trivial

/-- Without the gate, the writer may not. -/
theorem writer_may_not_append_without_the_gate :
    ¬ Admissible ledger atWriter A.append (fun _ => False) :=
  fun h => h.capabilityGates G.commit rfl

/-- The analyst carries `append` in its bound and still may not invoke it,
whatever gates are claimed. -/
theorem analyst_may_not_append (satisfied : G → Prop) :
    ¬ Admissible ledger (ledger.root O.request) A.append satisfied :=
  fun h => nomatch h.inCapability

/-- `read` was not carried to the writer. -/
theorem read_is_dropped_at_the_writer : ¬ atWriter.bound.covers A.read :=
  fun h => nomatch h.2

/-! ## A broken model is caught -/

/-- A step relation with one fault: a continuation is bounded by what the
channel may carry, and not by what the sender holds. -/
inductive BadStep (N : Netlist P C O A G) : Ctx P O A G → Ctx P O A G → Prop
  | send (x : Ctx P O A G) (c : C) (b : Auth A G) :
      N.sender c = x.principal → b ≤ N.carry c → BadStep N x ⟨x.origin, N.receiver c, b⟩

/-- An analyst context that has given up everything. -/
def emptyHanded : Ctx P O A G :=
  ⟨O.request, P.analyst, ⟨fun _ => False, fun _ _ => False⟩⟩

/-- Under the broken rule, a sender holding nothing hands over `append`.
Non-expansion fails, so the real proof is using the rule this one lacks. -/
theorem bad_step_expands :
    ∃ x y, BadStep ledger x y ∧ ¬ y.bound ≤ x.bound :=
  ⟨emptyHanded, ⟨O.request, P.writer, appendOnly⟩,
    BadStep.send emptyHanded C.toWriter appendOnly rfl (Auth.le_refl _),
    fun h => (h A.append rfl).1⟩

end Sag.Sanity
