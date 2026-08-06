---
name: return-status-nullability-contract
description: Proof obligations for a return-contract hypothesis - a consumer using a returned pointer, status, count, or sentinel without establishing the success or non-absence precondition the producer's contract requires. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Establish the producer's return contract from its body, its recovered type, or consistent
   caller behaviour: which values it can return, and which of those mark failure, absence, a
   sentinel, or a partial result.
2. Identify what the producer returns on each path out of it, and which paths yield a value the
   contract marks as unsuccessful or absent.
3. Connect the returned value to the consumer through direct use or value-preserving copies,
   and show it was not overwritten or replaced by an unrelated value.
4. Show a reachable before-side path where the consumer uses the value without first
   establishing the contract's precondition, and state what the consumer does with the
   unsuccessful value.
5. Show how the after side establishes the required precondition, changes the producer
   contract, or prevents the unsuccessful value from reaching the consumer.

Mark an obligation unresolved when the contract cannot be established, when the returned value
cannot be connected to the consumer, or when no path is shown to produce the unsuccessful value.
A return the evidence merely permits to be absent is not a contract. Do not infer a contract
from a pointer return type alone, from an error-enumeration's existence, from a name suggesting
fallibility, or from a caller that does check — that caller is the checked shape, not evidence
that another caller must check. An unavailable producer body leaves the contract unresolved
rather than presumed nullable. Do not assign a classification.

Storage that was never written is initialization-reuse-reset; a producer returning a
contract-conforming failure value is this procedure. The two are different causal primitives:
one is an absent write, the other a present value the consumer misuses. Do not restate one
under both.
