import Sag.Guarantees
import Sag.Sanity

/-!
# Audit

Prints the axioms each headline theorem depends on. `scripts/check_proofs.sh`
requires every line below to report that the theorem depends on none, and
separately refuses any source file that leaves a proof unfinished or
introduces an assumption. (The words it searches for are not written here,
so that this comment does not trip it.)
-/

#print axioms Sag.attribution
#print axioms Sag.containment
#print axioms Sag.no_escalation
#print axioms Sag.within_capability
#print axioms Sag.dropped_stays_dropped
#print axioms Sag.gate_never_removed
#print axioms Sag.Derives.bound_le
#print axioms Sag.Auth.le_meet
#print axioms Sag.Sanity.writer_may_append_through_the_gate
#print axioms Sag.Sanity.analyst_may_not_append
#print axioms Sag.Sanity.bad_step_expands
