---
name: object-lifetime-reclamation
description: Proof obligations for an object-lifetime-and-reclamation hypothesis - a retained reference across an operation that can release, reuse, or reclaim the object. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the object acquisition or pre-existing reference and the representation that proves it.
2. Show how the relevant execution context retains an alias, ownership marker, or reachability record.
3. Inspect the intervening operation's body or typed representation before asserting that it can release, reuse, or reclaim the relevant object or runtime state.
4. Show continued use of the retained alias or continued execution in its owning context after that boundary.
5. Explain how the after-side operation restores the missing protection and distinguish it from a defect in the fixed side.

Mark an obligation unresolved when its required representation is absent or does not connect the relevant object to the claimed event. Do not infer semantics from names, call adjacency, familiar allocation shapes, or unavailable tool output. Do not assign a classification.
