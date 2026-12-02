/-!
# Authority, by what it means

An authority is described here by its meaning and nothing else: which
actions it covers, and which gates must be satisfied for each. This is the
denotation that the Rust crate `sag-authority` is tested against. Its
`meet` must denote exactly `Auth.meet`, and whenever its `le` answers
`true` the denotations must satisfy `Auth.le`.

Nothing here knows about constraints, atoms, sets, ranges or prefixes.
Those are one way of writing an authority down. The theorems hold for any
way of writing one down whose `meet` and `le` respect this meaning.
-/

namespace Sag

/-- An authority over actions of type `Action`, with gates of type `Gate`. -/
structure Auth (Action Gate : Type) where
  /-- The actions the authority permits, gates aside. -/
  covers : Action → Prop
  /-- `gates a g`: performing `a` under this authority requires gate `g`. -/
  gates : Action → Gate → Prop

namespace Auth

variable {Action Gate : Type}

/-- `a ≤ b`: `a` permits no more than `b`. Every action `a` covers is
covered by `b`, and `a` requires at least the gates `b` requires for it. -/
protected def le (a b : Auth Action Gate) : Prop :=
  ∀ x, a.covers x → b.covers x ∧ ∀ g, b.gates x g → a.gates x g

instance : LE (Auth Action Gate) := ⟨Auth.le⟩

/-- The meet: an action is covered when both cover it, and it requires
every gate either requires. -/
def meet (a b : Auth Action Gate) : Auth Action Gate where
  covers x := a.covers x ∧ b.covers x
  gates x g := a.gates x g ∨ b.gates x g

theorem le_refl (a : Auth Action Gate) : a ≤ a :=
  fun _ h => ⟨h, fun _ hg => hg⟩

theorem le_trans {a b c : Auth Action Gate} (hab : a ≤ b) (hbc : b ≤ c) : a ≤ c :=
  fun x hx =>
    have hb := hab x hx
    have hc := hbc x hb.1
    ⟨hc.1, fun g hg => hb.2 g (hc.2 g hg)⟩

/-- The meet is below its left operand. -/
theorem meet_le_left (a b : Auth Action Gate) : meet a b ≤ a :=
  fun _ h => ⟨h.1, fun _ hg => Or.inl hg⟩

/-- The meet is below its right operand. -/
theorem meet_le_right (a b : Auth Action Gate) : meet a b ≤ b :=
  fun _ h => ⟨h.2, fun _ hg => Or.inr hg⟩

/-- The meet is the greatest lower bound. -/
theorem le_meet {a b c : Auth Action Gate} (ha : c ≤ a) (hb : c ≤ b) : c ≤ meet a b :=
  fun x hx =>
    ⟨⟨(ha x hx).1, (hb x hx).1⟩, fun g hg => hg.elim ((ha x hx).2 g) ((hb x hx).2 g)⟩

/-- Adding a gate attenuates: an authority that requires more gates for the
same actions is below the original. -/
theorem more_gates_le (a : Auth Action Gate) (extra : Action → Gate → Prop) :
    (⟨a.covers, fun x g => a.gates x g ∨ extra x g⟩ : Auth Action Gate) ≤ a :=
  fun _ h => ⟨h, fun _ hg => Or.inl hg⟩

end Auth

end Sag
