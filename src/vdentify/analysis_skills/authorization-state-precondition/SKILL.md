---
name: authorization-state-precondition
description: Proof obligations for an authorization-or-state-precondition hypothesis - a privileged or order-dependent operation the change newly gates. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the guarded operation and what makes it privileged or order-dependent: the object it
   acts on, the capability it exercises, or the state transition it performs.
2. Identify the precondition the claim says must hold — a permission bit, a role or identity
   check, a handshake or negotiation step, an initialization flag, or a sequence number — and
   the representation that shows where it is carried and where it is decided.
3. Connect the checked precondition to the operation by object identity, principal identity,
   capability, state transition, or another explicit semantic relation, and show that the check
   dominates the operation on the path being claimed. Storage identity is neither required nor
   sufficient: a role read from a session may legitimately govern an operation on a target
   object stored elsewhere, while two reads of one field prove no relation at all.
4. Show that the before side reaches the operation on a path where the precondition is not
   established, and name that path. A precondition enforced by an unreached caller, or by one
   caller among several, does not cover the operation.
5. State what the operation does when the precondition does not hold, and how the before and
   after sides differ — in the check, in the state it reads, or in the ordering of the transition.

Mark an obligation unresolved when the precondition cannot be related to the operation, when no
path reaches the operation without it, or when the check's placement relative to the operation
is not established. Do not infer a missing authorization or ordering requirement from an added
conditional, an error-return path, a permission-like or state-like name, a state enumeration's
existence, or from callers the evidence does not show; an unavailable tool result is not proof
that the precondition was absent. Do not assign a classification.

This procedure covers a precondition that must be *established* before an operation. It does
not cover one that must be *held across* an interval: proving lock or other synchronization
protection additionally requires the lock's identity, a successful acquire, that it is still
held at the operation, that nothing releases it in between, and the synchronization semantics
that make the interval atomic. Use synchronization-shared-state for that, and
check-use-resource-stability when a checked property can change before the operation relying on
it runs.
