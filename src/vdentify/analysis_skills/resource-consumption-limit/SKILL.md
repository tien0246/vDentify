---
name: resource-consumption-limit
description: Proof obligations for a resource-consumption hypothesis - an externally influenced count, size, or repetition driving consumption of a finite resource with no limit, throttle, or termination bound. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the finite resource and the operation that consumes or holds it, and what makes the
   resource finite in the evidence rather than by assumption.
2. Identify the value or path controlling how much, or how many times, that operation runs, and
   where the controlling value is produced.
3. Establish the range over which the controlling value is externally influenced, to the extent
   the evidence supports. A value merely originating outside the function is not an established
   range.
4. Show that no limit, quota, throttle, termination condition, or release-within-the-operation
   bounds the consumption over that established range — and that the bound is absent, not merely
   outside the changed region.
5. Show the effect, distinguishing the two shapes. For accumulation, show that outstanding or
   peak resource usage grows with the controlling value and is not returned before the operation
   completes. For unbounded work, show that operation count or total computational cost grows
   without an established termination or work bound; work need not hold a resource across
   iterations.
6. Show how the after side adds or corrects a bound on that same consumption, releases earlier,
   or shortens the resource's lifetime so the usage no longer accumulates.

Mark an obligation unresolved when the controlling value's range is not established, when the
resource's finiteness is not shown, when a release inside the repetition cannot be ruled out, or
when the bound may be enforced in a caller the evidence does not show. Do not infer this family
from a loop's presence, from an allocation inside a loop, from a recursive call, or from a name
suggesting retry; and do not treat a bound whose enforcement is not visible as absent. Do not
assign a classification.

One access outside one object's extent is bounds-capacity-guard; repeated consumption of a finite
pool is this procedure. A large size reaching an allocation is not by itself either one — decide
from whether the evidence establishes an access beyond an extent or an accumulation that is never
released.
