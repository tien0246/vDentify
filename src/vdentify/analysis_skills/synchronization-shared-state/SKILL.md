---
name: synchronization-shared-state
description: Proof obligations for a synchronization hypothesis - shared state two execution contexts can reach with conflicting accesses that no ordering, exclusion, or atomicity relation separates. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the shared object or state, and the representation showing it outlives or is
   reachable from more than one execution context.
2. Identify at least two contexts that can reach it, and what makes each reachable: a thread or
   task entry, an interrupt or signal path, a callback invoked elsewhere, or a re-entrant call.
   One context the evidence can show is not a concurrency claim.
3. Identify the conflicting accesses concretely — which are reads and which are writes, and the
   operations they belong to. Two reads do not conflict.
4. Establish that the two contexts can overlap or interleave during the claimed access
   interval. If execution ordering or scheduling semantics are unknown, mark the hypothesis
   unresolved.
5. Show that no ordering, exclusion, or atomicity relation separates that pair on the before
   side: no exclusion held across both accesses, no atomic operation covering the composite
   update, no ordering edge the evidence establishes.
6. Show how the after side adds synchronization, removes the conflicting access, eliminates
   shared reachability, or otherwise prevents the established interleaving, over the same shared
   state and across the interval the conflicting operations occupy, not merely somewhere nearby.
7. State the effect an interleaving produces — a lost or torn update, a pair of fields that
   disagree, a decision made on a value already replaced — rather than asserting a race in the
   abstract.

Mark an obligation unresolved when only one context can be shown to reach the state, when the
accesses cannot be shown to conflict, when the contexts cannot be shown to overlap, when the
interval is not established, or when the second context's representation is unavailable. Do not infer concurrency from an exclusion-like or
atomic-like name, from an exclusion field's presence in a structure, from a qualifier suggesting
volatility, or from a function that is merely callable more than once. Do not assign a
classification.

A precondition that must be *established* before an operation is
authorization-state-precondition. A property checked and then relied on after a window is
check-use-resource-stability, whose topology is more specific than this one; use that procedure
when the evidence has that shape and this one for conflicting accesses that do not.
