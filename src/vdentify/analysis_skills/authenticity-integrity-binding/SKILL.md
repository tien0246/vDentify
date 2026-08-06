---
name: authenticity-integrity-binding
description: Proof obligations for an authenticity or integrity hypothesis - data consumed without establishing that it is the data whose origin or content was verified. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the data or object whose authenticity or integrity the claim concerns, and what the
   consumer does with it.
2. Identify the verification operation, what it verifies against — a key, a digest, a trust
   anchor, a signature, a chain — and the result it produces.
3. Connect the verified content to the consumed content by object identity or an explicit
   value-preserving data-flow relation, and establish that the covered content was not modified
   after verification. A second read of a mutable source, or a buffer written after verification,
   is not the verified content.
4. Show that the verification result dominates the consumption on every path the hypothesis
   covers, and that an unsuccessful result prevents it.
5. Show a reachable before-side path where consumption happens with verification absent,
   skipped, its result unread, or its scope not covering the bytes the consumer uses.
6. Show how the after side adds, corrects, or rebinds the verification.

Mark an obligation unresolved when the verification cannot be located, when verified and consumed
objects cannot be related, when the trust anchor or the comparison is not visible, or when scope
coverage is not established. Do not infer verification from a digest-like or signature-like name,
or from a hash computation whose result no evidence compares against anything. A
corruption-detection check may establish content integrity, but it does not by itself establish
authenticity or origin. An unavailable body
leaves the verification unresolved rather than presumed absent. Do not assign a classification.

Authorization asks whether the actor may perform the operation; this asks whether the data is
what was verified. Which resource an identifier reaches is resource-identity-control-sphere. A
missing permission check, a missing signature check, and a resolution leaving its intended sphere
are three different causal primitives.
