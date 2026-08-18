---
name: managed-reachability-root
description: Use when one side explicitly retains a produced reference in longer-lived tagged or cursor-managed storage across an execution span, then removes or restores that retention afterward. The procedure determines whether this is runtime reachability protection across collection or reclamation.
---

For a hypothesis using this procedure, establish every proof obligation separately.

1. Identify the registry: the storage the entries are written into, and the
   representation showing it is runtime-managed rather than storage local to this
   function — a cursor and a capacity held in longer-lived state, a routine that grows
   it, or entries carrying a discriminating tag. A stack buffer or an array whose extent
   this function owns is not a root registry.
2. Identify the recorded value and where it is produced, and show the entry holds that
   value rather than a copy whose relationship to it is unestablished.
3. Establish the span. Show where the entry is added and where it is removed, and that
   the two bracket a region of execution rather than sitting on unrelated paths.

A managed root registry may itself require bounded backing storage. Do not reject a
managed-reachability interpretation merely because the registry has a cursor, an
end/capacity value, or a growth routine. When one compared side stores a produced
reference into a tagged entry, advances a longer-lived cursor before an execution span,
and restores that cursor after the span, evaluate the registry, span, and reclamation
obligations before treating the change as a bounds-only guard. This shape activates the
questions; it does not establish that the registry is scanned or that reclamation occurs.

4. Show from the operation's body or runtime contract that it can trigger collection,
   scanning, or reclamation in the runtime that consumes the registry. Allocation in the
   same runtime is not sufficient by itself, and neither is the operation's position in
   the span.
5. Identify an operation inside the registered span whose semantics require the value to
   remain valid, including a use after the intervening reclamation-capable operation but
   before the entry is removed. State how that operation reaches the value — through the
   registry, through state the span was given, or through a retained local.
6. State which compared side records the value across that span and which does not,
   while showing that both hold the value across it. A side that does not hold the value
   there is not a side missing the record.

Mark an obligation unresolved when its required representation is absent or does not
connect the recorded value to the registry, the span, or the later use. Do not infer a
root registry from a write into a structure field, from a tag constant, or from a paired
add and remove alone. Do not conclude that the side performing the record is correcting a
defect: a record may serve ordering, iteration, debugging, or bookkeeping unrelated to
reclamation, so establish the registry's role from its own representation. Where the
representation shows the registry's structure but no operation reading it as a
reachability set, the hypothesis is unresolved and the missing reader belongs in
uncertainty. Do not assign a classification. Do not record such a hypothesis as
procedure_refutations either: a refutation (evidence_kind contradictory_evidence) must
name in contradicts_fact what the cited records positively establish against the
registry, the span, or the reclamation. A representation that has merely not been
established yet is absence_of_evidence — the pipeline keeps the procedure open and
schedules its deterministic evidence frontier.

This procedure covers a value the runtime may reclaim because nothing records it as
reachable. object-lifetime-reclamation covers a value that an identifiable operation
releases, reuses, or reclaims while a reference is retained. The evidence differs in both
directions: a release this procedure never requires, and a root registry that one does
not. Where reclamation would run from inside an intervening call rather than from an
operation at the changed site, this procedure applies and that one cannot be discharged.
