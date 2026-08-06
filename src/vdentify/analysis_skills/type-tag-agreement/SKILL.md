---
name: type-tag-agreement
description: Proof obligations for a type-or-tag-agreement hypothesis - a value whose producer and consumer disagree about its type, tag, union arm, or layout. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the value and the discriminant that is supposed to govern how it is interpreted —
   a tag field, enum kind, class identifier, variant selector, union selector, or another value
   explicitly used to choose the consumer's interpretation or layout — and the representation
   that shows the discriminant exists. A length prefix governs extent, not interpretation, and
   belongs to bounds-capacity-guard; a function-pointer slot is a control-flow target or
   consumed datum, not a discriminant, unless the evidence shows a consumer selecting a layout
   from it.
2. Identify the producer: where the value is created or stored, and the type or layout it is
   given there.
3. Identify the consumer: where the value is read back, and the type or layout it is read under.
   Connect the two, so the value the consumer reads is the value the producer wrote.
4. Show the disagreement concretely, from type or microcode evidence rather than from rendered
   syntax: which field, offset, or width the consumer accesses, and what the producer's layout
   actually holds there.
5. State the effect at the consumer — a wrong-width access, a read or write outside the
   producer's object, or a control transfer through a slot the producer did not set — and how
   the before and after sides differ in the check, the tag, or the layout.

Mark an obligation unresolved when the discriminant cannot be located, when the producer and
consumer cannot be connected to the same storage, or when only pseudocode syntax distinguishes
the two types. Do not infer disagreement from a cast, from a name suggesting a type, from a
pointer parameter's declared type alone, or from a union's mere presence, and do not treat an
unavailable type-recovery result as evidence of a mismatch. Do not assign a classification.
