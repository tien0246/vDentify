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

Where the consumer is a memory access, this procedure covers the defective computation and
bounds-capacity-guard covers the access. Use both only when evidence establishes them as two
distinct causal primitives — for instance a computation wrong for every consumer, and an access
unconstrained for inputs the computation handles correctly. Do not restate one causal claim
under both procedures merely because a numeric value reaches a memory operation.
