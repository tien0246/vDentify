---
name: resource-identity-control-sphere
description: Proof obligations for a resource-identity hypothesis - an externally influenced identifier resolved to a resource outside the sphere the operation intends, or to a resource other than the one a validation step examined. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the supplied identifier and the extent to which the evidence establishes external
   influence over it.
2. Identify the resolution the operation performs — a lookup, a composition, a normalization, an
   alias or indirection followed — and the identity it yields.
3. Identify the sphere the operation intends the resolved resource to stay inside: the namespace,
   container, table, or privilege domain. Establish it from evidence; an intended sphere the
   evidence does not pin is not a boundary that can be crossed.
4. Connect the resolved identity to the operation, showing the operation acts on what resolution
   produced rather than on the identifier as supplied.
5. Show a reachable before-side path where the resolved identity leaves that sphere, or differs
   from the identity a validation step examined. Validating one representation does not cover
   resolution of another unless their equivalence and identity binding are established.
6. Show how the after side constrains the identifier, the resolution, or the sphere check.

Mark an obligation unresolved when the intended sphere cannot be established, when the resolution
is not visible, or when the validated and resolved identities cannot be compared. Do not infer
this family from a composition of two strings, from a separator character, from a parameter whose
name suggests a path or a key, from a normalization call's presence, or from an identifier merely
arriving from outside. Do not assign a classification.

Whether data is what was verified is authenticity-integrity-binding; which resource an identifier
reaches is this procedure. Whether the actor may act at all is
authorization-state-precondition. Establish only the one the evidence supports.
