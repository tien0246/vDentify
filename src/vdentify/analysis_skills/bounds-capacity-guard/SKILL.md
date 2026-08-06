---
name: bounds-capacity-guard
description: Proof obligations for a bounds-or-capacity hypothesis - a memory access whose indexing or offsetting value the after side newly range-checks. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the object the access reads or writes — the allocation, buffer, or field it
   belongs to — and state its extent where the evidence shows it.
2. Identify the value that indexes or offsets the access, and where that value is produced.
3. Show that the before side performs the access without constraining that value against the
   object's extent.
4. Show how the after side constrains the value — a comparison, clamp, or capacity check —
   before the access, and connect the checked value to the accessed operand.
5. State whether the unconstrained access reads or writes, because a read past the extent and
   a write past it are different weaknesses.

Mark an obligation unresolved when its required representation is absent or does not connect
the checked value to the access or the access to memory outside the extent. Do not infer an
out-of-bounds access from an added comparison alone, from an allocator-like name, or from a
familiar size constant, and do not treat an unavailable tool result as proof of safety. Do
not assign a classification.
