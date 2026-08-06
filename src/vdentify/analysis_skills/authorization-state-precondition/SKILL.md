---
name: authorization-state-precondition
description: Proof obligations for an authorization-or-state-precondition hypothesis - a privileged or order-dependent operation the change newly gates. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the guarded operation and what makes it privileged or order-dependent: the object it
   acts on, the capability it exercises, or the state transition it performs.
2. Identify the precondition the claim says must hold — a permission bit, role or identity
   check, handshake or negotiation step, initialization flag, sequence number, or lock — and the
   storage that carries it.
3. Show where that precondition is decided and connect it to the operation: the same storage the
   check reads is the storage the operation depends on, and the check dominates the operation on
   the path being claimed.
4. Show that the before side reaches the operation on a path where the precondition is not
   established, and name that path. A precondition enforced by an unreached caller, or by one
   caller among several, does not cover the operation.
5. State what the operation does when the precondition does not hold, and how the before and
   after sides differ — in the check, in the state it reads, or in the ordering of the transition.

Mark an obligation unresolved when the precondition's storage cannot be connected to the
operation, when no path reaches the operation without it, or when the check's placement relative
to the operation is not established. Do not infer a missing authorization or ordering
requirement from an added conditional, an error-return path, a permission-like or lock-like
name, a state enumeration's existence, or from callers the evidence does not show; an
unavailable tool result is not proof that the precondition was absent. Do not assign a
classification.
