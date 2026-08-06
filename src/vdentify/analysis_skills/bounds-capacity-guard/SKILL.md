---
name: bounds-capacity-guard
description: Proof obligations for a bounds-or-capacity hypothesis - a memory access whose indexing or offsetting value the after side newly range-checks. Load before asserting such a hypothesis is established.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the object the access reads or writes — the allocation, buffer, or field it
   belongs to — and state its extent where the evidence shows it. State where it lives when
   the evidence shows that too: an allocator or reallocator call, a frame slot, a static
   object. The same access beyond the same extent is a different weakness depending on the
   storage, so leaving it unstated reports less than the evidence established.
2. Identify the value that indexes or offsets the access, and where that value is produced.
   Enumerate every access that value reaches before choosing which one the hypothesis is
   about, including the writes the changed function performs itself — a stored length, a
   terminator, a field update — and not only the ones it passes to a callee. Then carry the
   hypothesis on an access whose extent and operation the evidence reaches. An access behind
   an unresolved indirect call or an unavailable body cannot discharge these obligations, and
   settling on one abandons a claim another access on the same value would have established.
3. Show a before-side path to the access on which no constraint relates that value to the
   object's extent. A constraint on another path, on a different value, or on one of several
   accesses does not cover this one.
4. Establish a before-side value or value range for which the accessed region falls outside
   the object's extent. An absent constraint does not by itself establish that the access
   leaves the extent.

Reachability in obligations 3 and 4 is control flow inside the changed function: a path its
own branches admit and a value its own operations can produce. Whether an external input can
drive that value is a question about exploitability, not about the extent, and it is recorded
in uncertainty and in the verification state rather than gating the claim. Leaving the extent
claim unmade because no caller could be shown to supply the value reports the mechanism and
withholds the violated invariant.
5. Show that the after side's constraint — a comparison, clamp, or capacity check — dominates
   the claimed access on every path the hypothesis covers, and that the value it checks is the
   value that access uses. Reaching the constraint earlier in the text or in one predecessor is
   not domination.
6. State whether the unconstrained access reads or writes, because a read past the extent and
   a write past it are different weaknesses.

Mark an obligation unresolved when its required representation is absent or does not connect
the checked value to the access or the access to memory outside the extent. Do not infer an
out-of-bounds access from an added comparison alone, from an allocator-like name, or from a
familiar size constant, and do not treat an unavailable tool result as proof of safety. Do
not assign a classification.

Where the indexing value is produced by a changed computation, this procedure still owns the
hypothesis once the evidence establishes that the access leaves the extent: the extent is the
violated invariant and the computation is a step in the causal chain. arithmetic-domain-consumer
owns it only while the access stays inside the object and the defect is the value itself. Use
both procedures only for two genuinely separate primitives, and never to split one
cause-and-access claim into a pair — one semantic change backs one finding, so the pair competes
and only one survives.

Two further boundaries: repeated consumption of a finite pool, rather than one access beyond one
object's extent, is resource-consumption-limit; and an inconsistency between input fields, rather
than one value exceeding an extent, is parser-structural-consistency.
