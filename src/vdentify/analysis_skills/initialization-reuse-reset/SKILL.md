---
name: initialization-reuse-reset
description: Proof obligations for an initialization-or-reset hypothesis - a buffer, field, or record read on a path where the change alters whether it was written first. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the storage the claim is about — the buffer, field, structure member, or
   register-backed local — and the representation that shows its extent and where it lives.
2. Identify the read that consumes it, and show that the value it reads is the one the claim
   says is uninitialized, stale, or incompletely reset.
3. Identify the initialization, reuse, or reset boundary that starts the logical instance whose
   value is later read.
4. Establish the path. Show a route from that boundary to the read on which no write covers the
   storage the read consumes for the current logical instance, and name the branch or early
   return that reaches it. A write on one path does not cover a read reached by another, and a
   write belonging to an earlier instance does not cover this one.
5. Distinguish absent initialization from partial initialization: state which bytes, fields, or
   elements the write covers and which the read consumes, because a partial write and no write
   at all are different weaknesses with different extents.
6. State what the read's consumer does with the value, and how the before and after sides
   differ — in the write, in its extent, or in a guard that decides whether the read happens.

Mark an obligation unresolved when the storage cannot be connected to the read, when no path
reaches the read without a covering write, or when the representation does not show the write's
extent. Do not infer missing initialization from an added memset-like call, a zeroing
constant, a constructor-like or cleanup-like name, or from a declaration without a visible
initializer. An unavailable tool result is evidence neither that the storage was written nor
that it was not: this family is the one where absence reads both ways, so an unproven write
leaves the obligation unresolved rather than supporting an uninitialized-read claim. Do not
assign a classification.

An absent write is this procedure. A producer that returned a contract-conforming failure or
absence value, which the consumer then used without establishing the precondition, is
return-status-nullability-contract. The storage holding a value it should not is not the same
causal primitive as the storage holding nothing.
