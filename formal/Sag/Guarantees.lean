import Sag.Model

/-!
# The guarantees

Each theorem is universally quantified over the netlist, the types of
principals, channels, origins, actions and gates, and every derivation. No
bound on the number of agents, hops or joins appears anywhere.

"For all agent behaviours" is literal: an agent's behaviour is its choice
of steps, and these theorems hold for every choice.
-/

namespace Sag

variable {Principal Channel Origin Action Gate : Type}
variable {N : Netlist Principal Channel Origin Action Gate}
variable {w x y : Ctx Principal Origin Action Gate}

/-! ## Non-expansion -/

/-- One step never widens the bound. This includes a join with an
arbitrary second context. -/
theorem Step.bound_le (h : Step N x y) : y.bound ≤ x.bound := by
  cases h with
  | send _ c b _ hb => exact Auth.le_trans hb (Auth.meet_le_left _ _)
  | narrow _ b hb => exact hb
  | joinLeft _ y _ _ => exact Auth.meet_le_left _ _
  | joinRight x _ _ _ => exact Auth.meet_le_right _ _

/-- One step never changes the origin a context answers to. -/
theorem Step.origin_eq (h : Step N x y) : y.origin = x.origin := by
  cases h with
  | send _ c b _ _ => rfl
  | narrow _ b _ => rfl
  | joinLeft _ y _ _ => rfl
  | joinRight x _ ho _ => exact ho

/-- No sequence of steps widens the bound. -/
theorem Derives.bound_le (h : Derives N x y) : y.bound ≤ x.bound := by
  induction h with
  | refl => exact Auth.le_refl _
  | tail _ hs ih => exact Auth.le_trans hs.bound_le ih

/-- No sequence of steps changes the origin. -/
theorem Derives.origin_eq (h : Derives N x y) : y.origin = x.origin := by
  induction h with
  | refl => rfl
  | tail _ hs ih => exact hs.origin_eq.trans ih

/-! ## G6: attribution -/

/-- **G6.** Every reachable context derives from the origination at its
own origin. There is no reachable context without a request behind it, and
none that answers to an origin other than the one it came from. -/
theorem attribution (h : Reachable N x) : Derives N (N.root x.origin) x := by
  obtain ⟨o, ho⟩ := h
  have e : x.origin = o := ho.origin_eq
  rw [e]
  exact ho

/-- A reachable context never holds more than its origin was granted. -/
theorem Reachable.bound_le_grant (h : Reachable N x) : x.bound ≤ N.grant x.origin :=
  (attribution h).bound_le

/-! ## G1: containment -/

/-- **G1.** Whatever the agents do, an admissible action lies within the
authority granted to the origin of its request, and every gate that grant
attaches to the action is satisfied. -/
theorem containment {a : Action} {satisfied : Gate → Prop}
    (hr : Reachable N x) (ha : Admissible N x a satisfied) :
    (N.grant x.origin).covers a ∧ ∀ g, (N.grant x.origin).gates a g → satisfied g :=
  have h := hr.bound_le_grant a ha.inBound
  ⟨h.1, fun g hg => ha.boundGates g (h.2 g hg)⟩

/-! ## G2: no escalation -/

/-- **G2, along the path.** If `x` derives from `w` by any steps at all,
through any principals, an action admissible at `x` was already covered at
`w`, and every gate `w` attached to it is satisfied. No chain or coalition
of principals produces an effect that one of its links could not have
passed on, and none of them can shed a gate. -/
theorem no_escalation {a : Action} {satisfied : Gate → Prop}
    (hd : Derives N w x) (ha : Admissible N x a satisfied) :
    w.bound.covers a ∧ ∀ g, w.bound.gates a g → satisfied g :=
  have h := hd.bound_le a ha.inBound
  ⟨h.1, fun g hg => ha.boundGates g (h.2 g hg)⟩

/-- **G2, at the actor.** An admissible action lies within the acting
principal's own capabilities, with every gate those attach satisfied.
Holding a right in the lineage is not enough to exercise it. -/
theorem within_capability {a : Action} {satisfied : Gate → Prop}
    (ha : Admissible N x a satisfied) :
    (N.invoke x.principal).covers a ∧ ∀ g, (N.invoke x.principal).gates a g → satisfied g :=
  ⟨ha.inCapability, ha.capabilityGates⟩

/-! ## Consequences stated on their own -/

/-- A right that is absent at some point is absent everywhere after it. A
dropped right does not come back. -/
theorem dropped_stays_dropped {a : Action}
    (hd : Derives N w x) (hw : ¬ w.bound.covers a) : ¬ x.bound.covers a :=
  fun hx => hw (hd.bound_le a hx).1

/-- A gate attached at some point is attached everywhere after it, for as
long as the action is still covered. A gate is never removed. -/
theorem gate_never_removed {a : Action} {g : Gate}
    (hd : Derives N w x) (hx : x.bound.covers a) (hg : w.bound.gates a g) : x.bound.gates a g :=
  (hd.bound_le a hx).2 g hg

/-- A continuation carries nothing its channel may not carry. -/
theorem send_within_carry {c : Channel} {b : Auth Action Gate}
    (_hs : N.sender c = x.principal) (hb : b ≤ Auth.meet x.bound (N.carry c)) :
    b ≤ N.carry c :=
  Auth.le_trans hb (Auth.meet_le_right _ _)

/-- A join requires every gate either parent requires. -/
theorem join_keeps_both_gates {a : Action} {g : Gate}
    (h : x.bound.gates a g ∨ y.bound.gates a g) : (Auth.meet x.bound y.bound).gates a g :=
  h

end Sag
