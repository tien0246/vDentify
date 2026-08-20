---
name: object-lifetime-reclamation
description: Proof obligations for an object-lifetime-and-reclamation hypothesis - a retained reference across an operation that can release, reuse, or reclaim the object. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the object acquisition or pre-existing reference and the representation that proves it.
2. Show how the relevant execution context retains an alias, ownership marker, or reachability record.
3. Inspect the intervening operation's body or typed representation before asserting that it can release, reuse, or reclaim the relevant object or runtime state.
4. Identify a post-boundary operation whose semantics require the same object, retained alias, or owning state to remain valid. Continued control flow alone does not establish a post-boundary use.
5. Determine whether the after-side operation enforces a validity, ownership, reachability, or ordering invariant. If it does, explain how the before side lacks that protection. Do not assume that the changed operation is remediation.

Mark an obligation unresolved when its required representation is absent or does not connect the relevant object to the claimed event. Do not infer semantics from names, call adjacency, familiar allocation shapes, or unavailable tool output. Do not assign a classification.

A call against a symbol imported from a shared library is not a name inference: the import survives stripping because the dynamic linker resolves it, and the library's published contract states what the call does to its argument. Such a call discharges the release obligation for the object passed to it, and an allocator import discharges the allocation obligation for the object it returns. A locally defined function, whatever the decompiler labelled it, still requires its body.

This procedure covers *use* across a boundary that invalidates the object. The count and ownership of releases — a release repeated, omitted, or performed by a context that transferred responsibility away — is resource-release-accounting. Both can hold for one resource, and they are different causal primitives, so establish each separately rather than restating one under the other.

Obligation 3 requires an operation at hand whose representation shows it can release, reuse, or reclaim the object. When reclamation would instead run from a runtime reached transitively through an intervening call — so that no body at the changed site can show it — that obligation cannot be discharged here and this is the wrong procedure. A value the runtime keeps alive only while it is recorded in a scanned root registry is managed-reachability-root, whose evidence is the registry, the bracketed span, and an allocating operation inside it rather than a release.
