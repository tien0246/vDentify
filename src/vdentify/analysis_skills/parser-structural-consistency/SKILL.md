---
name: parser-structural-consistency
description: Proof obligations for a format-consistency hypothesis - a relation between input fields that a parser must enforce, and an operation consuming a structure that violates it. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. State the relation the claim says must hold between fields: a declared count matching the
   elements present, nested structures closing in order, a required field being present, an offset
   or index table being ordered, two length or size fields agreeing, or a parser reaching a
   terminal state before its result is used.
2. Identify the input fields the relation holds between, and the representation showing the parser
   reads each of them.
3. Identify the operation that consumes the parsed structure and depends on the relation, and what
   it assumes about the structure.
4. Show a reachable before-side path on which input violating the relation reaches that operation,
   with no step rejecting it.
5. State what the consumer does with the inconsistent structure.
6. Show how the after side validates the relation over those same fields, before that same
   consumer.

Mark an obligation unresolved when the relation cannot be established as required rather than
merely usual, when the fields cannot be connected to the parser, or when the consumer's dependence
on the relation is not shown. A format the evidence does not pin has no relation to violate. Do
not infer this family from a name suggesting parsing, from a field whose name suggests a length or
a count, from a loop over elements, or from a comparison against a constant marker. Do not assign
a classification.

This procedure covers structural format invariants, including cross-field relations, required
presence, nesting, ordering, and valid terminal parser state. One value carrying an access beyond
one object's extent is bounds-capacity-guard; one field's computation being wrong for its consumer is
arithmetic-domain-consumer. A structural inconsistency is a distinct causal primitive from
either, so do not restate one of them here.
