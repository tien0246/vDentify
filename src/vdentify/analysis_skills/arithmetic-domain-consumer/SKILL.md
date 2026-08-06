---
name: arithmetic-domain-consumer
description: Proof obligations for an arithmetic-domain hypothesis - a changed arithmetic operation or cast whose value reaches a size, index, length, or offset consumer. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the arithmetic or cast operation and the numeric domain it can violate: overflow,
   truncation, sign change, or a zero operand.
2. Identify the operation that consumes the value — an allocation size, an index, a copy
   length, or a pointer offset — and connect the value to it.
3. Show, from evidence rather than assumption, an input under which the computation leaves the
   value wrong for that consumer.
4. State what the consumer does with a wrong value and the extent of the object it then
   touches; a wrong number is a defect only through what the consumer does with it.
5. Show how the before and after sides differ in the computation or in a guard on it.

Mark an obligation unresolved when the value cannot be connected to the consumer, when the
violating input range is not established, or when the consumer's use is not evidenced. Do not
infer overflow or truncation from rendered operand widths without type or microcode evidence,
do not assume attacker control from the computation alone, and do not treat a cast as a defect
without showing the consumer misuses its result. Do not assign a classification.
