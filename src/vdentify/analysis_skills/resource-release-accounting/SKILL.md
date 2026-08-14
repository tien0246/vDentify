---
name: resource-release-accounting
description: Proof obligations for a release-accounting hypothesis - a resource released zero times, more than once, or by a context that does not own it on some reachable path. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the resource and its identity through its acquisition, an incoming ownership
   transfer, or a pre-existing owned reference, together with the representation that
   distinguishes this instance from others of the same kind.
2. Identify what carries release responsibility — an ownership field, a reference or use count,
   a table or handle entry, or a transfer the evidence shows — and where that accounting is
   updated.
3. Enumerate every release, transfer, and accounting update the resource undergoes on each path
   the hypothesis covers, including error paths and early returns.
4. Identify the ownership or accounting boundary at which responsibility must have been
   transferred, released, or balanced, and establish the expected state at that boundary. A count
   above its balanced value is correct while the resource is still owned.
5. Show a reachable path whose accounting is wrong at that boundary, and state which way: no
   release once the ownership obligation ends, more than one release of the same instance, a
   release by a context that already transferred responsibility away, or a count that never
   returns to its balanced value.
6. Show how the after side changes the accounting, the transfer, or which paths cleanup covers.

A release that leaves an alias non-null establishes a stale alias, not by itself a second
release or a use after release. To establish a repeated-release primitive, show a later release
of the same resource identity on the same reachable path with no intervening reassignment,
ownership transfer, or nulling operation. To establish a use-after-release primitive, show the
later operation that consumes that same identity. An after-only nulling store is evidence about
the alias state the patch changes; its remediation shape does not supply either missing event.

Mark an obligation unresolved when the instance cannot be distinguished from another, when
release responsibility cannot be established, when a path's releases cannot be enumerated, or
when the accounting update is not visible. Do not infer a defect from a release-like or
cleanup-like name, from an error path that returns without a visible release — responsibility
may sit with a caller the evidence does not show — or from two releases that appear in the text
on mutually exclusive paths. An unavailable body leaves the enumeration unresolved rather than
incomplete-by-assumption. Do not assign a classification.

Use of a resource across a boundary that invalidates it is object-lifetime-reclamation; the
count and ownership of releases is this procedure. A release repeated and a use after release
are different causal primitives even on one resource, so establish both separately or claim only
the one the evidence supports.
