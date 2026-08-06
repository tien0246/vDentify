---
name: check-use-resource-stability
description: Proof obligations for a check-then-use hypothesis - a property established by a check that can change before the operation relying on it runs. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the check and the use, and show both apply to the same resource identity — the same
   object, handle, entry, or record. The same name or a second derivation does not by itself
   establish the same resource identity.
2. Identify the property the check establishes, and show it is the property the use depends on.
   A check of one property does not stabilise another.
3. Establish the window: an intervening operation, a released exclusion, or a concurrently
   reachable context that can change the property between the two points, and name what changes
   it.
4. Show that nothing binds the two across that window: no exclusion held over both, no stable
   handle or identity the use re-derives from the checked object, no operation combining check
   and use indivisibly.
5. State what the use does once the property no longer holds.
6. Show how the after side narrows or removes the window, holds an exclusion across it,
   stabilizes the property, binds the identity, or combines check and use indivisibly.

Mark an obligation unresolved when check and use cannot be shown to address one resource
identity, when the window cannot be established, or when no evidence names an agent that changes
the property. Do not infer this shape from a check and a use merely appearing in sequence, from
an identity resolved twice, from a name suggesting validation, or from a window whose changing
agent is only assumed. Do not assign a classification.

Conflicting accesses without this check-window-use shape are synchronization-shared-state. A
precondition that must hold at the operation, with no window claimed, is
authorization-state-precondition. Do not restate one causal claim under more than one of the
three.
