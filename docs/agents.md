# Agent Pipeline

vDentify analyzes each changed function on its own. Candidate selection and
evidence gathering are **deterministic** (no LLM); the LLM is used only for three
focused reasoning stages, all built on [CrewAI](https://github.com/crewAIInc/crewAI)
and exchanging validated Pydantic models. Orchestration lives in
`vdentify.cli.run_analysis` and `vdentify.agents.candidate_pipeline.CandidatePipeline`.

## Pipeline Overview

```
Deterministic BinDiff candidate selection        (no LLM, vdentify.tools.diff_builder)
        │
Deterministic compact evidence per candidate      (no LLM, vdentify.tools.codeql_builder)
        │
for each candidate  (CandidatePipeline, isolated LLM context, resumable):
   ① Investigation crew  → CandidateInvestigation   (evidence analysis + CWE hypotheses)
        │  (targeted deterministic evidence work orders fill gaps, bounded rounds)
   ② Classification crew → CandidateAssessment       (findings + CWE, scoped taxonomy)
        │
Frontier expansion (default 1 round)               (no LLM selection; new candidates)
        │
③ Evidence-report crew → VulnerabilityReport        (write from classified findings)
        │
Deterministic finalization                          (gate provenance and quality)
```

| Stage | Crew factory (`agents/crew.py`) | Agent LLM key | Output |
|-------|--------------------------------|---------------|--------|
| ① Investigation | `create_candidate_investigation_crew` | `candidate_analyst` | `CandidateInvestigation` |
| ② Classification | `create_candidate_classification_crew` | `candidate_analyst` | `CandidateAssessment` |
| ③ Report | `create_evidence_report_crew` | `report_writer` | `VulnerabilityReport` |

---

## Deterministic Candidate Selection (Preprocessing)

BinDiff candidate selection runs deterministically in the CLI before any agent
starts (`build_deterministic_diff_result_from_mcp`). Matched functions are filtered
to `confidence >= min_confidence` and `similarity < 1.0`, then ordered by a fixed
contract (similarity ascending, confidence descending, address ascending) and
deduplicated before the `--count` limit is applied. No LLM is involved, so candidate
selection is reproducible and cannot be reordered or hallucinated by a model.

For each selected function, `build_deterministic_evidence_bundle` collects a compact
`FunctionEvidencePair` (before/after code slices, changed call-graph edges, strings,
analysis status, and diff hunks) with a single MCP batch call. Functions with no
delta are dropped as semantic no-ops before any LLM runs.

---

## Stage ① — Candidate Investigation

**Crew:** `create_candidate_investigation_crew` · **Agent:** `create_candidate_analyst`
· **Tools:** focused BinQL MCP tools (`DEEP_ANALYSIS_TOOLS`: code slices, call
neighbours, value flow, chain verification, assembly/microcode, memory).

The analyst reasons over one candidate's compact evidence. It first reconstructs the
changed invariant, causal operation, demonstrated effect, external influence, and
evidence gaps as `DeepAnalysisEntry` records — **without** assigning a final CWE. It
then proposes a `WeaknessHypothesis` for each code-supported security concern, each
naming up to five candidate CWE IDs as *retrieval keys*, not classifications. When
evidence is missing it emits a precise `EvidenceRequest` instead of guessing.

The task states the **patch direction** — `before` to `after` — as an ordering and
nothing more. It does not say that `before` is vulnerable or that `after` is a fix:
whether the change remediates a weakness, alters behaviour without security impact, or
stays semantically ambiguous is a question the evidence answers. Added, removed, and
reordered operations are observations whose semantics must be established, so an
after-only operation is not assumed to be remediation and the before side is not
assumed to violate an invariant. `test_investigation_task_does_not_presuppose_patch_security_direction`
pins this: the phrases asserting either direction must stay out of both the task and
the analyst's backstory.

The invariant families worth testing are **the skill catalog** under
`src/vdentify/analysis_skills/` — one CrewAI skill per family, each naming the family it
covers and the shape of change that puts it in play. The task points at that catalog
rather than listing families itself, so there is one enumeration instead of two that can
drift; a family present in one and absent from the other privileged whichever set the
analyst read first.

CrewAI discloses each skill progressively: at agent setup the analyst sees only
`<skill name="…">description</skill>` for unselected procedures. Procedures chosen by
the deterministic selector are pre-activated at `INSTRUCTIONS` disclosure, so all of
their proof obligations enter that candidate's context before analysis starts. The
analyst evaluates every selected procedure whose required objects and operations are
present and compares their distinguishing obligations; selection is not a menu from
which it chooses the first plausible family. Unselected procedures remain loadable at
metadata level when later evidence identifies another family.

Coverage is typed rather than inferred from prose. Every selected procedure ID must
appear in a hypothesis' `procedure_ids` or in a `procedure_refutations` entry. A
refutation records one of two kinds. `contradictory_evidence` means the cited records
positively establish a fact against the procedure's application, and `contradicts_fact`
names that fact; that is the only kind that closes a procedure. `absence_of_evidence`
means a required representation has merely not been established yet: the pipeline keeps
that procedure open as unresolved coverage, never lets it dismiss a candidate, and
schedules its deterministic evidence frontier. A record claiming
`contradictory_evidence` without a named contradicting fact is downgraded to
`absence_of_evidence`. The deterministic round gate rejects omissions, unselected IDs,
and refutations whose evidence references resolve to nothing.

Prompt ownership is deliberate: the investigation task contains candidate scope,
evidence, selected-procedure comparison, history, and output intent only. Tool-specific
semantics live in MCP tool descriptions; field semantics live in Pydantic schemas; label,
procedure-coverage, status, and provenance invariants live in guardrails. Regression
tests cap the static investigation and classification templates at 900 and 600 words.

Fifteen families are covered:

| Family | Causal topology |
|--------|-----------------|
| `bounds-capacity-guard` | an access beyond one object's extent |
| `arithmetic-domain-consumer` | a computation wrong for the consumer that uses it |
| `object-lifetime-reclamation` | use across a boundary that invalidates the object |
| `managed-reachability-root` | a value unreachable from a scanned root across a span that can reclaim |
| `resource-release-accounting` | release count or ownership wrong on some path |
| `initialization-reuse-reset` | a read of storage no path writes first |
| `return-status-nullability-contract` | a contract-conforming failure value used as success |
| `type-tag-agreement` | producer and consumer disagree on interpretation or layout |
| `parser-structural-consistency` | a structural format invariant is unenforced |
| `authorization-state-precondition` | a precondition not established before the operation |
| `authenticity-integrity-binding` | data consumed is not the data that was verified |
| `resource-identity-control-sphere` | an identifier resolves outside its intended sphere |
| `synchronization-shared-state` | conflicting accesses with no ordering or exclusion |
| `check-use-resource-stability` | a checked property changes before the use relying on it |
| `resource-consumption-limit` | unbounded consumption of a finite resource |

A deterministic selector (`agents/analysis_skill_selection.py`) reads the candidate's
changed CTree operations and names the families its structure supports, and the task
states that list. Six families have an activation rule; the signal vocabulary is ten
generic operation classes, which cannot separate an exclusion failure from an
authorization one, so the other nine have none. The selection is therefore a pointer,
not a filter — every family stays loadable, because a selector that also decided what
the analyst may not read would answer by omission for the nine it cannot rule on.

Families are not CWEs, and a skill is added only for a distinct causal topology with its
own proof obligations — one skill can support many taxonomy records, and classification
stays in stage ②. Where two families can hold one chain (a wrong computation reaching a
memory access; a release repeated versus a use after release; an absent write versus a
returned failure value), **both** procedures state the boundary, because the analyst may
need to compare both rather than commit to the first syntactic fit.

Concurrency arrived late for a reason worth recording: `authorization-state-precondition`
originally claimed to cover locks, but establishing a precondition and holding one across
an interval have different proof models — lock protection additionally needs the lock's
identity, a successful acquire, continued hold, no intervening release, and atomicity
semantics. Domination establishes none of that.

The task opens with the candidate's **scope block**, which provides each side's function
name and hexadecimal address as separate fields. A finding must copy one scheduled
identity; the scope gate rejects callers, callees, neighbouring candidates, and composite
display labels rather than attempting to parse a model-generated identity string.

`CandidatePipeline` fulfils outstanding evidence requests deterministically and
runs bounded refinement rounds. When the budget is exhausted, an assessment that has
already passed the finding gate remains reportable; exhausting refinement does not
reverse evidence the run already accepted.

Every round receives the latest non-refuted revision of every standing hypothesis.
This lets the analyst continue the same causal claim through `refines=H<n>` instead
of creating a second digest when new evidence changes its wording.

The ledger reaches the analyst as labels (`H1`, `H2`, …), never as the content digests
it is keyed on. The prompt asks for an independent re-derivation from current evidence:
a prior is not presumed correct, but the same causal claim must refine its existing
label. A materially different claim receives a new hypothesis; contradictory evidence
uses the refutation channel. No later reconciliation step revives a hypothesis omitted
from the current answer.

A work order whose tool reports the record as **unobtainable** settles that request for
good. `cli._evidence_failure_payload` normalizes every tool failure to
`status="failure"`, moves the tool's own verdict to `tool_status`, and derives
`failure.retryable` from it — so `_evidence_unobtainable` reads `tool_status` and
`failure.retryable`, never `status` alone. A reader that inspected only `status` saw
nothing but `"failure"`, so `_dedupe_requests` re-issued the same impossible request
every round and `_unavailable_evidence_keys` matched nothing. The executor then returned
a byte-identical payload whose content-addressed `evidence_id` was already held, and the
no-new-evidence guard closed the candidate as `insufficient` — discarding a supported
hypothesis over evidence that could never have existed. A retryable failure is still a
missed attempt and is re-issued; only permanent unavailability closes the request.

Reachability (`verify_call_chain`) is kept
distinct from local def-use (`list_local_def_use_edges`,
`check_local_microcode_def_use`); only assembly-verified edges count as
direct machine-level transitions.

`CandidateInvestigation.conclusion` is derived from per-hypothesis
`evidence_status`. If any hypothesis is `supported`, the candidate conclusion is
`supported`; hypotheses whose required semantic edge is still missing keep the
conclusion `unresolved` even when no remaining tool can answer the gap. With no
hypothesis, an outstanding request is `unresolved` and no request is `rejected`.
An `absence_of_evidence` procedure record also keeps the conclusion `unresolved`:
the round evaluated the procedure but did not close it, so the deterministic
frontier still owes it evidence and the candidate cannot be dismissed as benign.
Only a round whose selected procedures are all positively contradicted, with no
hypothesis and no request, concludes `rejected`.

A hypothesis may be `supported` only when it cites evidence, names an
`exploitation_primitive`, and carries at least `CAUSAL_CHAIN_MIN_STEPS` ordered
steps. Missing structure downgrades that hypothesis to `unresolved`; absence of a
request never upgrades it.

The classification stage is offered a label only for a hypothesis satisfying that whole
gate condition — `vdentify.schemas.labels.classifiable`. Guaranteeing one complete
hypothesis does not stop the classifier choosing an incomplete one, and the label set is
closed, so withholding the label is what prevents a finding the gate would discard. The
prompt's enumeration and the resolution back to digests read the same filtered list:
labels are positional, so filtering one side and not the other would attach a finding to
a different claim than the one named.

**Output:** `CandidateInvestigation` (analyses, weakness hypotheses, evidence requests).

---

## Stage ② — Candidate Classification

**Crew:** `create_candidate_classification_crew` · **Agent:** `create_candidate_classifier`
· **Tools:** none (tool-free reasoning).

Runs only when the investigation produced weakness hypotheses. `knowledge_loader.py`
returns a **scoped** CWE reference — only the hypothesized CWEs plus their ancestors
and same-parent alternatives — and the classifier compares each hypothesis against
that neighbourhood. A final CWE is chosen only when its definition and abstraction
match the recorded invariant, causal operation, and effect. Findings that name a CWE
outside the retrieved scope, or reference a function outside the scheduled candidate,
are rejected as agent errors. The classification task repeats the candidate's scope
block and the patch direction, so a finding names the weakness the `before` side
carries under the `before` identity rather than the operation the `after` side adds.

Each hypothesis is classified at the end of the causal chain its evidence reaches. A
chain running from a defective value to the operation that consumes it names two
weaknesses, and they do not compete: the earlier one explains how the later one becomes
reachable. The record for the operation is selected and the earlier one is listed in
`rejected_cwe_ids`, so the adjudication shows the chain was weighed rather than that one
end of it was never considered. Treating such a pair as undecidable is what produced no
finding at all: on one candidate a cause and its consequence were offered together for
five consecutive rounds and the stage returned nothing each time.

The chain ends at the last operation the evidence reaches, never at the worst outcome
that operation could have. A static call or value-flow edge is provenance for a step,
not proof of taint, exploitability, or runtime impact, and no finding is returned only
when two candidates describe the same point and the evidence cannot separate them.

**Output:** `CandidateAssessment` (findings with CWE and qualitative severity).

Before any disposition is read off the finding list, `_gate_findings` keeps only the
findings their own structured evidence supports: the latest round must still support
the hypothesis, that hypothesis must cite evidence and name an exploitation primitive
with a causal chain, and the finding must carry exactly the CWE its adjudication
selected. Prose addresses are not interpreted as data operands or control-flow targets;
address roles are validated only through structured fields and tool evidence.
One semantic change may carry rival unresolved hypotheses until evidence distinguishes
them. `evidence_status` leads `_finding_rank`: a supported reading displaces an
unresolved rival, while supported rivals are resolved by evidence strength rather than
list position. Distinct established layers of one causal chain remain one hypothesis.
Which changes a hypothesis claims comes from its own `change_labels`. Every hypothesis
used to be handed the candidate's whole change list, because nothing asked the analyst
which change a claim explained, and this gate then read that as the first finding
claiming every change: a candidate with semantic change units could report at most one
weakness however many independent ones its evidence established.
The gate *selects* rather than vetoes: these are all per-finding properties, and a
whole-assessment veto meant one finding that contradicted its own adjudication, or
merely shared a change id with a sibling, dropped the candidate to `insufficient` and
took a well-supported finding down with it. Dropped findings are reported as
agent-output diagnostics, and a round whose findings are *all* dropped is retried
rather than read as evidence that the change is benign.

Every unresolved hypothesis carries its own `frontier_requests`. The deterministic
fallback expands cited and changed helpers side-by-side: read up to three helper bodies
per round, list their resolved callees, read relevant children, and search bounded call
paths to unresolved operations. Expansion is initially limited to two callee rings.
The managed-reachability frontier is triggered by structure, not by what a round
retained: when the changed hunks carry the managed-root signature (`call`, `control`,
`memory_write`, plus arithmetic or access updates) and the procedure is selected, the
frontier runs before the generic call-argument sweep unless the round positively
contradicted the procedure with a named fact. An unresolved hypothesis carrying the
procedure and an `absence_of_evidence` record both keep it alive, so a round that saw
the registry shape but could not show a scanner, reclamation, or later use receives the
body, flow, and callee evidence instead of being dismissed. Exhausting the
evidence-round budget preserves the unresolved finding and emits
`evidence_budget_exhausted`; it does not erase the remaining requests.

A candidate whose round concluded the change was not security relevant enters *negative
review*: `_derive_negative_review_work_orders` schedules the evidence that would prove
the negative, and the next round re-reads the change with it. That round is free to
overturn the conclusion — that is what negative review is for — but it cannot certify
itself. `state.negative_review_rounds` records that a negative review completed, and a
later round that reports findings lands on the candidate state `supported` rather than
`verified`: the same evidence just carried the opposite reading, so the reversal remains
visible for review.

Selecting at the end of the chain makes reaching that end an evidence obligation, so a
positive finding carries one of its own. `_consequence_requirements` demands the changed
value's def-use edges and the extent of the object its consumer touches, on both sides —
which side carries the weakness is the question, and one side cannot answer it. The
requirement is scoped like the rejection path's: a change confined to the call graph
raises no question about a computed value and owes nothing.

The gate reaches a fixpoint without a round counter, because a query that succeeds is
recorded as completed and one that cannot be answered is recorded as unavailable, and
`_outstanding_requests` stops proposing it either way. Dropping the request must not
also drop the obligation: `_consequence_is_blocked` reads the same requirement list, and
a candidate whose consumer nothing could trace lands on `supported` with a
`pipeline_limitation` diagnostic. Without it the gate would pass precisely when the
evidence is missing.

A capped result is the same gap wearing a success status, so it blocks too. Paging tools
report `has_more`, and the request carries no offset to follow it with — measured on one
candidate, listing def-use edges matched 2319 of them, returned the first 200, and the
gate read that prefix as the whole answer. Those 200 edges are also whole-function and
unordered with respect to the changed expression, which is why a truncated flow result
cannot carry a value to its consumer even when the consumer is inside the returned rows.

---

## Frontier Expansion

After the initial pass, vDentify deterministically discovers more functions to
analyze (`discover_frontier_functions`, no LLM): changed functions that are one-hop
call neighbours (in the vulnerable binary) of the current findings but were below the
initial `--count` cutoff, plus functions that exist only in the patched binary
(strong 1-day signals for newly added checks). Each round builds evidence for the new
functions and runs another `CandidatePipeline` with its own checkpoint, reusing the
same investigation/classification stages.

Expansion runs for `expand_frontier_depth` rounds (default 1; `--expand-depth 0`
disables it) and is capped at `expand_max_new_functions` per round. Because it adds
candidates, it increases the number of sequential LLM calls — relevant when the LLM
endpoint is TPM-limited.

## Projection into OpenTUI Work Units

The interactive frontend observes the existing candidate state machine; it does not replace
or reschedule it. Each candidate keeps its stable deterministic `candidate_id`. For every
analysis round, the backend projects three kinds of scoped work:

1. `candidate:<id>:investigation:r<round>` contains the candidate analyst operation and its
   evidence requests.
2. `candidate:<id>:work-orders:r<round>` contains deterministic evidence acquisition used to
   fill those requests. Cache hits and misses are explicit events and preserve the existing
   investigation checkpoint behavior.
3. `candidate:<id>:classification:r<round>` contains the tool-free scoped-CWE assessment.

The TUI collapses these backend scopes into one candidate-centric workflow row. Its detail
header shows `Evidence → Investigate → Refine → Classify`, and Activity combines the
candidate's LLM, tool, and work-order operations across rounds in timestamp order. This is
only a presentation projection; checkpoint and event scope identities remain unchanged.

Frontier work uses the same stage suffixes beneath
`frontier:<frontier-round>:candidate:<id>:...`, keeping initial and expansion activity
visually distinct. Investigation and classification output is exposed as artifacts for the
Result tab; failures and agent-output validation errors stay attached to the scope that
produced them.

The evidence-report crew appears as `report:writer`. Deterministic reconciliation,
report provenance, tool provenance, and quality gates
are separate finalization work units. This makes the displayed boundary match the actual
evidence contract: static call edges, value flow, exploitability, and runtime impact remain
distinct claims rather than being inferred from a shared progress label.

---

## Stage ③ — Evidence Report

**Crew:** `create_evidence_report_crew` · **Agent:**
`create_report_writer_agent` · **Tools:** none.

When no candidate produced a finding, the report is built deterministically by
`_build_report_without_findings` and no report agent runs. The builder receives every
candidate assessment, not only reportable ones: unresolved hypotheses and incomplete
analysis produce structured diagnostics plus “No reportable vulnerabilities”, while
“No vulnerabilities found” is reserved for a completed run with no remaining analysis
gap. Otherwise application code
collects the independently classified candidate findings into a `VulnAnalysisResult`
and embeds that closed finding set directly in the report task. There is no
cross-candidate merge stage.

The report writer authors `patch_description` and the run-level narrative sections.
`_reconcile_report_findings` re-pins every classified and evidence field from the
source candidate finding. A report entry therefore maps one-to-one to one candidate
finding; the report stage cannot combine, drop, or reclassify findings.

**Output:** `VulnerabilityReport` (executive summary, binary info, findings, risk
assessment, recommendations, diagnostics, quality score).

---

## Deterministic Finalization and Provenance Gating

Two deterministic gates run after report writing:

- **`_reconcile_report_findings` then `_validate_report_provenance`** — classified
  and evidence fields are copied from candidate findings, then the report finding
  multiset must match the candidate finding multiset exactly. Fabricated, dropped,
  duplicated, or silently reclassified findings raise an error.
- **`finalize_tool_provenance` then `finalize_quality` then
  `synchronize_result`** — unsupported source/sink claims are removed, diagnostics
  and a completeness `QualityScore` are attached, and the
  typed report is synchronized into every CrewAI result representation.

`CandidatePipeline.require_complete` runs before finalization and blocks only on
states that mean scheduling did not finish. Candidate diagnostics remain available
for unresolved or unavailable evidence.

---

## Knowledge Base Integration

Knowledge is retrieved after candidate investigation, never bulk-injected into an
agent backstory. The investigation stage first records the changed invariant, causal
operation, demonstrated effect, constraints, and uncertainty. It then proposes a small
set of CWE hypotheses. `knowledge_loader.py` returns only those taxonomy records plus
their ancestors, same-parent alternatives, **and the specializations of those
alternatives**. A separate tool-free classification stage compares that scoped
reference with the static evidence.

That last level matters because the taxonomy stage exists to correct the investigation's
classification, while its search space is derived from that same classification. Closing
only over a proposed record's own children made the correction circular: a hypothesis
that read a lifetime change as a bounds change reached the alternative describing an
expired pointer but never the use-after-free record one node below it, so the stage meant
to catch the error was bounded by the error. The reference now names those
specializations, and `cli` gates a finding's CWE on `shares_cwe_family` — the same root
family as a proposed record — rather than on membership in the proposed record's own
neighbourhood. Requiring that membership contradicted the task, which explicitly invites
selecting a record the hypothesis did not propose when it matches the evidence more
closely; a better abstraction is routinely just outside the neighbourhood. A genuinely
unrelated family is still refused.

Proposals are first reduced by `most_specific_cwe_ids`, which drops any proposed record
that is an ancestor of another proposed record. The stage is told to return no finding
when evidence cannot separate its candidates, and evidence can never separate a record
from its own ancestor — they are two abstraction levels of one claim, not competing
readings. Measured across every observed proposal: each one naming an ancestor/descendant
pair classified nothing (`CWE-416` with `CWE-672` produced no finding in five consecutive
rounds), and each one naming only unrelated records classified successfully. Pruning
removes the false choice without removing the option — the dropped ancestor is still
rendered in the survivor's ancestor chain, still inside `classification_scope`, and still
passes `shares_cwe_family` — and it shortens the reference rather than lengthening it.
Genuine siblings are both retained, because those are distinguishable claims.

The local `knowledge/cwe-catalog.json` is generated from MITRE's CWE Comprehensive
View. Refresh it with `uv run python tools/update_cwe_catalog.py`; analysis never
performs a runtime network request.

## Per-Agent LLM Configuration

Different stages can use different LLM backends, keyed by agent name:

```dotenv
VDENTIFY_LLM_AGENT_MODELS={"candidate_analyst":"anthropic/claude-sonnet-4-20250514","report_writer":"gpt-4o"}
```

A finding must not name a **Pillar**. Pillars are the most abstract nodes in MITRE's
hierarchy and exist to group Classes, so naming one states strictly less than the
evidence-derived hypothesis already did — one run retreated from `CWE-416` to the
`CWE-664` Pillar and reported "improper resource lifetime management", which is true of
every lifetime bug. `_gate_findings` drops such a finding, so the round is retried like
any other agent-output error. Class entries are deliberately left alone: evidence
genuinely cannot always narrow past a Class, and refusing those would trade a real
finding for none.
