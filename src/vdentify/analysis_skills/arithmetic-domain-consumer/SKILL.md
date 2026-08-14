---
name: arithmetic-domain-consumer
description: Proof obligations for an arithmetic-domain hypothesis - a changed arithmetic operation or cast whose value reaches a size, index, length, or offset consumer. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the arithmetic or cast operation and the numeric domain it can violate: overflow,
   truncation, unintended sign conversion, or a zero divisor. A zero operand is a domain
   violation only where the operation's precondition excludes it, and a deliberate sign
   change is not one at all.
2. Identify the consumer whose behaviour the domain violation changes. Usually that is a later
   operation the value reaches — an allocation size, an index, a copy length, or a pointer
   offset — and the value must be connected to it. Where the violated precondition belongs to the
   arithmetic operation itself, as a zero divisor does, that operation is the consumer and the
   obligation is to establish its precondition rather than a downstream use.
3. Show, from evidence rather than assumption, an input under which the computation leaves the
   value wrong for that consumer.
4. State what the consumer does with a wrong value, and the extent of the object it then
   touches where the consumer is a memory operation; a wrong number is a defect only through what
   the consumer does with it. Where the operation itself is the consumer, state the effect at that
   operation instead.
5. Show how the before and after sides differ in the computation or in a guard on it.

Mark an obligation unresolved when the value cannot be connected to the consumer, when the
violating input range is not established, or when the consumer's use is not evidenced. Do not
infer overflow or truncation from rendered operand widths without type or microcode evidence,
do not assume attacker control from the computation alone, and do not treat a cast as a defect
without showing the consumer misuses its result. Do not assign a classification.

Where the consumer is a memory access, which procedure applies follows from the invariant the
evidence shows violated. A computation whose value is wrong for its consumer, with the access
itself staying inside the object, violates a numeric invariant and is this procedure. Once the
evidence establishes that the value drives an access outside the object's extent, the violated
invariant is the extent: the hypothesis is bounds-capacity-guard, and the defective computation
is a step in its causal chain rather than a second hypothesis. Reporting the computation there
would name the mechanism and leave the violated invariant unreported.

Use both procedures only for two genuinely separate primitives — a computation wrong for every
consumer, and an access unconstrained for inputs the computation handles correctly. One semantic
change backs one finding, so two hypotheses over one edit are competing readings and only one
survives; do not split a single cause-and-access claim into a pair.

That competition is between two descriptions of one access. It does not apply to distinct accesses
the same value reaches: those are separated by the instruction each occurs at, and a read past an
extent and a write past the same extent stay separate findings however they were reached.
