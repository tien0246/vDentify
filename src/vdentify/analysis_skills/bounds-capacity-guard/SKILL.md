---
name: bounds-capacity-guard
description: Use when one side computes or compares a length, size, index, offset, or remaining-space quantity that reaches a copy, store, or indexed access, and the change alters that quantity, its comparison, or the base it is measured from. Loading is exploratory, and the obligations decide whether a before-side access can leave an object extent. An access introduced only on the after side together with its own capacity management does not by itself identify a before-side bounds weakness.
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
   Where the value reaches more than one such access, do not pick one. Carry a separate
   hypothesis for each, because accesses differ in the weakness they realise: reading past an
   extent and writing past the same extent are different records, as are releasing a resource
   a second time and using one already released. Choosing among them reports whichever the
   chain reached first rather than whichever the evidence establishes, and the unchosen access
   is then never classified at all. Where the after side's new constraint checks the value one
   of these accesses uses to index itself, that access is the one the change identifies as
   unsafe, and it is stated first.
3. Show a before-side path to the access on which no constraint relates that value to the
   object's extent. A constraint on another path, on a different value, or on one of several
   accesses does not cover this one.
4. Establish a before-side value or value range for which the accessed region falls outside
   the object's extent. An absent constraint does not by itself establish that the access
   leaves the extent.
   Where obligation 1 could not state the extent — a caller-supplied buffer names no
   allocation the changed function reaches — discharge this obligation on the relative
   extent instead: state the quantity the region the object is guaranteed to cover was
   derived from, state the quantity the access is indexed by, show they are different
   derivations, and show a before-side path on which they diverge. An access indexed by a
   value the guaranteed region was never derived from is not bounded by that region,
   whatever its absolute size, so this is a strong relative-extent signal that the
   access may leave it. Treat it as an inference when the absolute range is unavailable:
   state the two derivations, the path on which they diverge, and the uncertainty about
   the concrete runtime range. Naming two variables is not enough to confirm the access;
   the derivations and divergence still have to come from the evidence. An absolute
   extent, where the evidence shows one, remains the stronger form and is preferred.

Reachability in obligations 3 and 4 is control flow inside the changed function: a path its
own branches admit and a value its own operations can produce. Whether an external input can
drive that value is a question about exploitability, not about the extent, and it is recorded
in uncertainty and analysis status rather than gating the claim. Leaving the extent
claim unmade because no caller could be shown to supply the value reports the mechanism and
withholds the violated invariant.
5. Show that the after side's constraint — a comparison, clamp, or capacity check — dominates
   the claimed access on every path the hypothesis covers, and that the value it checks is the
   value that access uses. Reaching the constraint earlier in the text or in one predecessor is
   not domination.
6. State whether the unconstrained access reads or writes, because a read past the extent and
   a write past it are different weaknesses. A copy or move primitive performs both: the same
   length bounds a read of the source and a write of the destination. Decide from the extent
   the constraint measures, not from the primitive's name. Where the compared quantity is the
   space remaining in the object the primitive writes into — a difference taken from that
   object's base or cursor, a capacity held alongside it — the write is the access the change
   identifies, and a length that exceeds it stores outside that object. Where the compared
   quantity measures the span the primitive reads from, the read is that access. Where the
   evidence establishes both extents, each is its own claim.
7. If the complete vulnerable-side candidate body contains no corresponding access and the questioned access is introduced only on the other side, do not retain a bounds hypothesis for that access merely by searching unrelated helpers for an equivalent one. The procedure requires a vulnerable-side access.

Mark an obligation unresolved when its required representation is absent or does not connect
the checked value to the access or the access to memory outside the extent. Do not infer an
out-of-bounds access from an added comparison alone, from an allocator-like name, or from a
familiar size constant, and do not treat an unavailable tool result as proof of safety. Do
not assign a classification.

Where the indexing value is produced by a changed computation, this procedure still owns the
hypothesis once the evidence establishes that the access leaves the extent: the extent is the
violated invariant and the computation is a step in the causal chain. arithmetic-domain-consumer
owns it only while the access stays inside the object and the defect is the value itself. Use
both procedures for separate primitives. When the same syntax admits both readings and neither
set of obligations is complete, retain both as unresolved rivals. Once one procedure is
supported, it displaces an unresolved rival for the same primitive; do not split one established
cause-and-access chain into duplicate findings.

That competition is between two descriptions of one access. It does not apply to the distinct
accesses obligation 2 requires a hypothesis for: those are separated by the instruction each
occurs at, and a read past an extent and a write past the same extent stay separate findings
however they were reached.

Separate changed constraints can nevertheless establish separate bounds primitives at the same
access. Keep them separate only when each before-side relation independently admits a distinct
out-of-extent value range and each corresponding after-side change excludes its own range. Cite
the change and range for each hypothesis. If removing either change leaves exactly the same
cause-and-access claim, they are jointly fixing one primitive and must remain one hypothesis.

Two further boundaries: repeated consumption of a finite pool, rather than one access beyond one
object's extent, is resource-consumption-limit; and an inconsistency between input fields, rather
than one value exceeding an extent, is parser-structural-consistency.
