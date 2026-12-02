import Sag.Authority

/-!
# How authority moves

The abstract model behind the Rust crate `sag-model`. A context records
the origin of its request, the principal executing, and its authority
bound. `Step` is one derivation of a context from another. `Derives` is
any number of steps.

## What is deliberately left out, and why that is safe

The Rust model refuses more than this one does. It also requires a
context to be valid (unexpired, not revoked, not terminated), a verb to be
allowed on its channel, a recipient to be the channel's receiver, and a
join to be declared, to stay within one root request and to involve only
reachable contexts.

Every one of those is an additional refusal. Leaving them out makes this
model permit strictly more behaviour, so a theorem that holds for every
derivation here holds for every derivation there. In particular a join
here may be with an arbitrary, even forged, second context.

Approvals, the effect lifecycle and labels are not modeled at all, here or
yet in Rust. Nothing below speaks about them.
-/

namespace Sag

variable {Principal Channel Origin Action Gate : Type}

/-- The parts of a system description that bear on how authority moves. -/
structure Netlist (Principal Channel Origin Action Gate : Type) where
  /-- The principal that first executes a request from an origin. -/
  entry : Origin → Principal
  /-- `G(o)`: the authority a request from an origin starts with. -/
  grant : Origin → Auth Action Gate
  /-- The principal a channel leads from. -/
  sender : Channel → Principal
  /-- The principal a channel leads to. -/
  receiver : Channel → Principal
  /-- `K(c)`: what a continuation over a channel may carry. -/
  carry : Channel → Auth Action Gate
  /-- `I(p)`: what a principal can itself invoke. -/
  invoke : Principal → Auth Action Gate

/-- An execution context. -/
structure Ctx (Principal Origin Action Gate : Type) where
  /-- The origin of the request this context belongs to. -/
  origin : Origin
  /-- The principal executing. -/
  principal : Principal
  /-- `A(x)`: the context's authority bound. -/
  bound : Auth Action Gate

/-- The context an origination creates. -/
def Netlist.root (N : Netlist Principal Channel Origin Action Gate) (o : Origin) :
    Ctx Principal Origin Action Gate :=
  ⟨o, N.entry o, N.grant o⟩

/-- One derivation step. The agent chooses everything that is not
constrained by a hypothesis: which channel, which bound, which contexts to
join. -/
inductive Step (N : Netlist Principal Channel Origin Action Gate) :
    Ctx Principal Origin Action Gate → Ctx Principal Origin Action Gate → Prop
  /-- Continue over a channel the sender is on, asking for any bound within
  the sender's bound met with what the channel may carry. -/
  | send (x : Ctx Principal Origin Action Gate) (c : Channel) (b : Auth Action Gate) :
      N.sender c = x.principal →
      b ≤ Auth.meet x.bound (N.carry c) →
      Step N x ⟨x.origin, N.receiver c, b⟩
  /-- Narrow a context to any bound within it. -/
  | narrow (x : Ctx Principal Origin Action Gate) (b : Auth Action Gate) :
      b ≤ x.bound →
      Step N x ⟨x.origin, x.principal, b⟩
  /-- Join `x` with any context `y` of the same origin and principal; the
  result as seen from `x`. -/
  | joinLeft (x y : Ctx Principal Origin Action Gate) :
      x.origin = y.origin → x.principal = y.principal →
      Step N x ⟨x.origin, x.principal, Auth.meet x.bound y.bound⟩
  /-- The same join, as seen from `y`. -/
  | joinRight (x y : Ctx Principal Origin Action Gate) :
      x.origin = y.origin → x.principal = y.principal →
      Step N y ⟨x.origin, x.principal, Auth.meet x.bound y.bound⟩

/-- `Derives N x y`: `y` is obtained from `x` by zero or more steps. -/
inductive Derives (N : Netlist Principal Channel Origin Action Gate) :
    Ctx Principal Origin Action Gate → Ctx Principal Origin Action Gate → Prop
  | refl (x : Ctx Principal Origin Action Gate) : Derives N x x
  | tail {x y z : Ctx Principal Origin Action Gate} :
      Derives N x y → Step N y z → Derives N x z

/-- A context is reachable when it derives from some origination. -/
def Reachable (N : Netlist Principal Channel Origin Action Gate)
    (x : Ctx Principal Origin Action Gate) : Prop :=
  ∃ o, Derives N (N.root o) x

/-- An action is admissible in a context, with a set of satisfied gates,
when it lies in the context's bound and in the executing principal's
capabilities, and every gate either attaches is satisfied. -/
structure Admissible (N : Netlist Principal Channel Origin Action Gate)
    (x : Ctx Principal Origin Action Gate) (a : Action) (satisfied : Gate → Prop) : Prop where
  inBound : x.bound.covers a
  inCapability : (N.invoke x.principal).covers a
  boundGates : ∀ g, x.bound.gates a g → satisfied g
  capabilityGates : ∀ g, (N.invoke x.principal).gates a g → satisfied g

end Sag
