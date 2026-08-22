# Agent Pipeline

vDentify analyzes each changed function on its own. Candidate selection and
evidence gathering are **deterministic** (no LLM); the LLM is used only for two
focused per-candidate reasoning stages built on [CrewAI](https://github.com/crewAIInc/crewAI)
and exchanging validated Pydantic models. Orchestration lives in
`vdentify.cli.run_analysis` and `vdentify.agents.candidate_pipeline.CandidatePipeline`.

## Pipeline Overview

```
Deterministic BinDiff candidate selection        (no LLM, vdentify.tools.diff_builder)
        │
Deterministic compact evidence per candidate     (no LLM, normalized pseudocode D-hunks)
        │
for each candidate (CandidatePipeline, isolated LLM context, resumable):
   ① Investigation crew  → CandidateInvestigation
        │  (one native tool-calling session + generic provenance gates)
   ② Classification crew → CandidateAssessment
        │
Optional frontier expansion (default 0)          (deterministic candidate discovery)
        │
Report narrative crew + deterministic finding reconciliation → VulnerabilityReport
        │
Deterministic finalization                        (report + tool provenance)
```

| Stage | Implementation | Agent LLM key | Output |
|-------|----------------|---------------|--------|
| ① Investigation | `create_candidate_investigation_crew` | `candidate_analyst` | `CandidateInvestigation` |
| ② Classification | `create_candidate_classification_crew` | `candidate_analyst` | `CandidateAssessment` |
| ③ Report | `create_evidence_report_crew` + `_reconcile_report_findings` | `report_writer` | `VulnerabilityReport` |

---

## Deterministic Candidate Selection (Preprocessing)

BinDiff candidate selection runs deterministically in the CLI before any agent
starts (`build_deterministic_diff_result_with_name_map_from_mcp`). The full BinDiff
match set first provides an unambiguous after-name → before-name map for pseudocode and
call-graph normalization. Candidate matches are then filtered
to `confidence >= min_confidence` and `similarity < 1.0`, then ordered by a fixed
contract (similarity ascending, confidence descending, address ascending) and
deduplicated before the `--count` limit is applied. No LLM is involved, so candidate
selection is reproducible and cannot be reordered or hallucinated by a model.

For each selected function, `build_deterministic_evidence_bundle` collects a compact
`FunctionEvidencePair` (before/after metadata, normalized pseudocode `D<n>` hunks,
changed call-graph edges, strings, analysis status, and stable code references) with a
single MCP batch call. Full pseudocode remains on the evidence server and is requested
only when needed. Functions with no representation delta are dropped before any LLM runs.

---

## Stage ① — Candidate Investigation

**Crew:** `create_candidate_investigation_crew` · **Agent:** `create_candidate_analyst`
· **Tools:** the BinQL tools, minus `compare_function_evidence_batch`.

**The analyst calls the evidence tools itself**, through native `tool_calls` inside one
crew kickoff:

```
LLM  ──tool_call──▶  BinQL MCP  ──result──▶  LLM  ──▶  CandidateInvestigation
                                                            │
                          deterministic gate  ◀─────────────┘
                                    │
                     VERIFIED / SUPPORTED / INSUFFICIENT / REJECTED
```

`analyst_tools` withholds one tool: `compare_function_evidence_batch` builds the paired
pseudocode diff this stage is *handed*, over any candidate set it is asked for, so
exposing it would let the analyst rebuild its own input or reach a candidate outside its
scope. The Diff MCP tools (`get_diff_summary`, `list_matched_functions`,
`list_unmatched_functions`) are orchestrator tools and are not offered here either.

What this replaced was a deterministic protocol: the analyst emitted typed
`EvidenceRequest` records, the pipeline converted them to work orders, executed them
against the MCP servers between rounds, and fed the results back. That was a
tool-calling loop with extra steps — one request schema, one dispatcher, one round
scheduler — and the questions it could express were a fixed subset of what the tools
already accept.

The measured failure that motivated it was real: one candidate under an agentic
planner/executor took 130 steps and 2.1M tokens and produced no hypothesis at all. That
was not caused by native tool calling; it was caused by an agent with no bound on how
far it could explore. The bounds now are:

- **One candidate of scope.** The changed function is already localized by BinDiff.
- **One iteration budget**, `VDENTIFY_AGENT_MAX_ITERATIONS`, covering reading evidence
  and producing the answer. There is no second tool-call budget layered on it.
- **Bounded output on every tool** — paging, hunk limits, memory read caps, and
  index-first call arguments. A single call returning 700 KB breaks a context however
  few calls were made, so these are a separate concern from the iteration count.
- **A deterministic gate** that decides whether what the session gathered supports what it
  claimed, and retains any shortfall as `SUPPORTED` or `INSUFFICIENT` without restarting.

**Proof gaps.** After the session, `_unresolved_proof_gaps` records exactly which claimed
relation lacks provenance. These diagnostics determine verification status; they are not
work orders for another investigation:

| Obligation | Named tool |
| --- | --- |
| A finding asserts a direct call transition no verified edge covers | `verify_call_chain` |
| A source/sink pair has no value-flow result, and no settled negative for that exact pair | `check_local_microcode_def_use` |
| A claim assigns behaviour to a function whose body was never read (capped at 3/round) | `get_pseudocode` |
| A rejection rests on the sides being equivalent, with no machine-level evidence | `get_microcode_slice`, or `get_assembly_diff` where microcode is unavailable |

A round that repeats the claim unchanged ends the way the last one did.

One consequence worth knowing when reading metrics: there is now a single counter,
`tool_calls`. `evidence_queries` counted the queries the deterministic executor
ran, and there is no such executor — every MCP query a run issues is an agent tool call,
which the tool-call hook sees.

Preflight requests one harmless native tool call and verifies the returned tool-call record.
This matches the candidate analyst, which receives BinQL tools directly; a plain completion
is not sufficient evidence that an endpoint can run the pipeline.

The analyst reasons over one candidate's compact evidence and proposes a
`WeaknessHypothesis` for each code-supported
security concern, each naming candidate CWE IDs as *retrieval keys*, not classifications.
When evidence is missing it calls the narrowest tool that would close the gap, and
records the gap in `missing` when no available representation closes it.
Before finalizing, every `missing` item about the current candidate or a directly named
helper must either have a tool result, be dynamic/outside static analysis, or remain only
because the iteration budget is exhausted. A readable helper body is not an unresolved
gap while `get_pseudocode` is still available.

That rule reads a `missing` item naming a `sub_*` function together with the word *body*
as a request for pseudocode, and it excludes the function the session is already about —
its decompiler name and address on both sides. A missing item naming the candidate's own
function is a settled negative about a body the session was handed, not a request for
one. Without the exclusion the rule was a bare regex that could not tell the two apart:
one measured candidate recorded that allocation provenance was *"not established by the
available sub_5F70 body"*, was told to fetch pseudocode it had already read on both sides
twice, restated the same gap in the same words, and lost the candidate on the exhausted
retry. Helpers the session never read are still reported — another candidate named two
unfetched helpers, read them on the retry, then named a third, and each was reported.
The equivalent check downstream,
`CandidatePipeline._unread_function_obligations`, has always excluded the candidate's own
sides, and it records the gap as a proof obligation instead of failing the candidate.

The rule also states itself only once per session. Each statement is a new round, so a
rule that fires every round can never be satisfied by an analyst that keeps finding
further helpers — which is the analyst working correctly. One measured candidate named
two helpers it had not fetched, read both on the retry, then named a third: the rule
fired again, the single retry was spent, and the candidate was lost with a complete
investigation in hand. One statement conveys the rule, and the proof obligation
downstream carries whatever gap is left.

The task states the **patch direction** — `before` to `after` — as an ordering and
nothing more. It does not say that `before` is vulnerable or that `after` is a fix:
whether the change remediates a weakness, alters behaviour without security impact, or
stays semantically ambiguous is a question the evidence answers. Added, removed, and
reordered operations are observations whose semantics must be established, so an
after-only operation is not assumed to be remediation and the before side is not
assumed to violate an invariant. `test_investigation_task_does_not_presuppose_patch_security_direction`
pins this: the phrases asserting either direction must stay out of both the task and
the analyst's backstory.

The analysis procedures are the **skill catalog** under
`src/vdentify/analysis_skills/`. The prompt exposes only activation descriptions; the
bounded `load_analysis_procedure` tool loads one full checklist in the same native agent
session when the normalized diff or later evidence raises its family-specific question.
When it uses a procedure it records the ID in `procedure_ids`. It is asked for the fewest
a change actually requires — one is the normal answer, two only when one changed operation
genuinely carries two readings whose obligations differ. Naming every procedure whose
question the operations raised is what the prompt used to ask for, and it turned the
catalog into a hypothesis generator rather than a checklist for verifying a claim already
held. Mere absence of a representation is not contradictory evidence and leaves the
investigation unresolved unless an explicit evidence request can close the gap.

Prompt ownership is deliberate: the investigation task contains candidate scope,
normalized pseudocode diff hunks, history, evidence results, and output intent. Tool
semantics live in MCP tool descriptions; field semantics live in Pydantic schemas; label,
status, and provenance invariants live in deterministic guardrails.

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

The candidate analyst fulfils evidence requests through its native tools in one session.
`CandidatePipeline` then applies provenance gates once; it does not run a correction crew.

A tool result that reports the record as **unobtainable** — `status` of `unavailable` or
`unsupported` — settles that question for good, and `_evidence_unobtainable` is what reads
it. The distinction determines reporting: an unanswerable question is a pipeline
limitation rather than an agent error. It is not negative proof, and it does not create a
blanket machine-evidence obligation for a rejection whose reasoning never depended on
that representation.

Two negatives are settled the same way but are not unobtainable. A
`check_local_microcode_def_use` that finds no direct same-block edge answers with
`status="not_found"` and `final: true`: the query is deterministic over a database that
does not change during a run, so the same pair asked again returns the same answer.
Measured across saved runs it answered this way 352 times against 79 successes, and the
same pair was re-asked in every later round. `_capture_tool_evidence` records the pair in
`value_flow_absences`, which is what stops the gate holding a claim open on a question
already closed against it — while keeping the bounded negative bounded: no direct
same-block edge is not proof that no longer or cross-block flow exists.

Reachability (`verify_call_chain`) is kept
distinct from local def-use (`list_local_def_use_edges`,
`check_local_microcode_def_use`); only assembly-verified edges count as
direct machine-level transitions.

`CandidateInvestigation.conclusion` is derived from per-hypothesis
`evidence_status`. If any hypothesis is `supported`, the candidate conclusion is
`supported`; hypotheses whose required semantic edge is still missing keep the
conclusion `unresolved` even when no remaining tool can answer the gap. A candidate
whose every hypothesis is `refuted` is `rejected`: a settled negative is an answer, and
reporting it unresolved would record an agent's correct negative result as a tool gap.
With no hypothesis, an outstanding request is `unresolved` and no request is `rejected`.
An `absence_of_evidence` procedure record also keeps the conclusion `unresolved`:
the round considered the procedure but did not close it. The analyst must emit an
executable evidence request for a closable gap; the pipeline no longer invents a
family-specific evidence frontier on its behalf. With no hypothesis, request, or open
procedure gap, the conclusion is `rejected`.

A hypothesis is `supported` only when every semantic edge it requires is closed,
`unresolved` while a required edge remains in `missing`, and `refuted` when evidence read
this round contradicts the claim. Absence of a request never upgrades it. A gap the
hypothesis' procedure assigns to exploitability rather than to its own obligations
belongs in `missing` and leaves a supported hypothesis supported; a validator that
downgraded any supported hypothesis naming a gap contradicted that instruction and
turned established weaknesses into unresolved ones.

`refuted` exists because refutation previously had no field to live in. The only way to
express a negative was a candidate-level `rejected`, which requires an empty hypothesis
set, so a round that opened two rival readings and disproved one had nowhere to record
it. One measured candidate wrote "Refuted for this candidate: ..." into the claim of a
hypothesis it left `supported`; the classifier was then asked which CWE a disproved
claim is, answered `taxonomy_gap`, and the candidate was lost on the exhausted retry.
A refuted hypothesis stays in `weakness_hypotheses` as the record of what was ruled out
and is shown to the classifier as context with an empty label. The investigation
guardrail requires it to cite the contradicting evidence, since refutation is the one
status that asserts a negative and so the one that cannot rest on an empty record. The separate `invariant`, `causal_operation`, `exploitation_primitive`,
`demonstrated_effect`, and `causal_chain` fields this used to require were collapsed
into a single `claim`.

The classification stage is offered a label only for a hypothesis that gives taxonomy
something to compare and still has a question outstanding —
`vdentify.schemas.labels.awaits_classification`, which is `finding_shape_ready` (a claim
of real length, at least one retrieval CWE, at least one cited evidence record, and
`identity_established`) plus `evidence_status != "refuted"`. Claim length alone was the whole gate, so a hypothesis reading
"this may potentially be an out-of-bounds write", with no evidence and no established
identity, consumed a classification call whose only available answer was
`insufficient_evidence`.

`evidence_status == "supported"` is deliberately not part of that gate. A weakness whose
mechanism is established but whose runtime reachability is not still has a CWE identity,
and the incompleteness is carried into the finding's `analysis_status` instead.

Because that gate runs first, the classification schema carries no
`insufficient_evidence`: the stage has no tools and no access to the binary, so it cannot
gather what would close an evidence gap, and the evidence judgement is the
investigation's. Its two answers are the record the established mechanism matches, or
`taxonomy_gap` when no supplied record covers those semantics. The value was briefly
kept in the schema and refused by the guardrail instead — a state invited and then
forbidden — which cost a re-prompt on every candidate that chose it.

`taxonomy_gap` is stated back once rather than refused, because the same declining
reason reappeared through it — a record read as requiring proof of the witness rather
than describing a mechanism. A repeated answer stands and is reported. A further rule
that stated back a selection naming an ancestor of a proposed record was withdrawn: see
[schemas.md](schemas.md#cweadjudication) for the measurement that removed it.

Every rule an answer breaks is reported together, numbered. A rejection re-runs the
whole task, so reporting one rule at a time charged a full round per broken rule, and
`Task.guardrail_max_retries` bounds rounds rather than rules: an answer breaking two
could exhaust the budget and fail the candidate while each rule had spoken only once.
A label that does not exist is still answered alone, because rules keyed on labels
would otherwise describe an answer that never arrived.

This does not cover violations that arrive in sequence. One measured candidate answered
H1 alone, was told H2 had no adjudication, added H2 as `taxonomy_gap` on the retry, and
lost the candidate to the restatement rule with the budget gone. The second violation
did not exist when the first was reported — the answer created it in response — so only
the round budget covers that shape.

A rule requiring a finding's `ordered_evidence` to include at least one `before`-role
event was tried and withdrawn. It was added after a candidate received both pseudocode
payloads with an explicit role field, recorded the before side as the one that kept
cleanup inside its state guard when the tool had returned the opposite under role
`before`, and reported the patched side as the weakness with all three ordered events
carrying role `after`. That was a real misreading. The rule was still wrong: the
investigation prompt states that *neither side is presumed vulnerable, fixed, or
security-relevant*, and the classification task says to copy the identity for **the side
the hypothesis describes**, so a weakness the `after` side carries is a permitted
outcome. A measured run raised exactly one — a hypothesis opening *"In the after binary,
the state dword is set to 2 before the frees"* — and had its evidence been one-sided the
rule would have refused a finding the architecture allows. Nothing distinguishes the two
structurally: the finding's own identity cannot say which side it is about, because a
stripped pair whose layout did not move carries the same name and address on both sides
(`sub_5F70` at `0x5f70`). What remains is the prompt telling the stage to read the `role`
field rather than infer the sides from which listing looks guarded, which addresses the
misreading without forbidding the shape.

Every record a hypothesis proposed in `candidate_cwe_ids` must end up as the selection,
a retained `cwe_chain` layer, or an entry in `rejected_cwe_ids`, and the guardrail
refuses an adjudication that leaves one out of all three. The rule is the deterministic
validator's, and it used to be enforced only there: a benchmark run selected CWE-805,
rejected ten records, omitted the two the hypothesis had proposed, and lost a complete
finding because a validator failure fails the whole candidate with no second call.
Neither the task text nor the guardrail mentioned the field, so the stage was never
asked for the comparison. Stating the rule in the prompt and checking it in the
guardrail spends one call on the same stage instead of the candidate; the validator
stays as the backstop. Discouraged and Pillar records are exempt for the same reason
they are exempt downstream — the reference substitutes them out, so demanding a decision
about one asks for a judgement the pipeline withheld.

The label set is closed, so withholding the label is what prevents a finding the gate
would discard. The prompt's enumeration and the resolution back to digests read the same
The single investigation result is authoritative for which claims stand. Hypothesis
labels (`H1`, `H2`, …) exist only while the classifier maps those claims to taxonomy;
pipeline-owned digests remain internal.

**Output:** `CandidateInvestigation` (weakness hypotheses and conclusion).

---

## Stage ② — Candidate Classification

**Crew:** `create_candidate_classification_crew` · **Agent:** `create_candidate_classifier`
· **Evidence tools:** none. `invoke_function` is only the typed output channel.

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


Before a disposition is accepted, `_gate_findings` keeps only findings supported by
their own latest non-refuted hypothesis, candidate-owned evidence, and a selected CWE
adjudication. Competing interpretations may
share a `D<n>` hunk while unresolved; independent hunks remain independently claimable.

Evidence acquisition is the analyst's own. What the pipeline adds is generic provenance
enforcement on claims already present in findings: a direct call-chain transition requires
verified call-edge evidence and a source/sink claim requires an exact local value-flow
pair. It cannot obtain either itself. With the default single investigation session, an
unclosed shortfall remains explicit and downgrades verification rather than restarting the
whole investigation; a second correction round is opt-in only.

Two obligations beyond that, both deterministic and neither speculative:

- **Unread bodies it named** (`_unread_function_obligations`). A claim may not assign a
  function a purpose, an allocation behaviour, or a write contract without body evidence
  for that function. Only retained hypotheses create this obligation; incidental function
  names in a rejected candidate's narrative do not reopen it. Only decompiler-generated
  names already known to the candidate are used, capped per round.
- **Microcode for a rejection that rests on equivalence**
  only when the conclusion depends on machine details that normalized pseudocode hides,
  such as operand width, signedness, or the exact memory operation. There is no blanket
  requirement to read both sides' microcode for every semantic change.

There is no managed-reachability special scheduler, no callee frontier, and no
family-specific deterministic planner. The callee frontier that expanded two
resolved-callee rings, and the negative-review checklist that demanded type context for
both sides plus callers and callees whenever the call structure changed, were both
removed: the checklist made a negative result cost up to six extra queries to establish
— more than a positive one — and because an unavailable query blocks a rejection, evidence
with no bearing on the change turned legitimately non-security candidates into lost ones.

Each candidate receives exactly one reasoning session. Native tool calls gather and
resolve evidence inside that session; deterministic gates retain any remaining gap as
`SUPPORTED` or `INSUFFICIENT` rather than restarting the investigation.

What the session *means* changed with native tool calling. It used to be a gather-then-resolve
step: the investigation named the evidence it wanted, the pipeline executed it between
rounds, and classification had to wait for the next one — which is how that four-round
candidate spent its budget. Gathering now happens inside one session, within the analyst's
iteration budget, so classification runs on the evidence that session obtained. A permanent
tool failure settles that question as unavailable; an unresolved claim is retained as
`insufficient` rather than converted into a negative finding.

---

## Frontier Expansion

After the initial pass, vDentify deterministically discovers more functions to
analyze (`discover_frontier_functions`, no LLM): changed functions that are one-hop
call neighbours (in the vulnerable binary) of the current findings but were below the
initial `--count` cutoff, plus functions that exist only in the patched binary
(strong 1-day signals for newly added checks). Each round builds evidence for the new
functions and runs another `CandidatePipeline` with its own checkpoint, reusing the
same investigation/classification stages.

Expansion runs only when `expand_frontier_depth` is positive (default 0;
`--expand-depth 0` keeps it disabled) and is capped at `expand_max_new_functions` per round. Because it adds
candidates, it increases the number of sequential LLM calls — relevant when the LLM
endpoint is TPM-limited.

## Projection into OpenTUI Work Units

The interactive frontend observes the existing candidate state machine; it does not replace
or reschedule it. Each candidate keeps its stable deterministic `candidate_id`. For every
For each candidate, the backend projects scoped work:

1. `candidate:<id>:investigation:r1` contains the candidate analyst operation and
   the tool calls it makes. Cache hits and misses are explicit events and preserve the
   existing investigation checkpoint behavior.
2. `candidate:<id>:classification:r1` contains the scoped-CWE assessment.

The TUI collapses these backend scopes into one candidate-centric workflow row. Its detail
header shows `Evidence → Investigate → Classify`, and Activity combines the
candidate's LLM and tool operations in timestamp order. This is
only a presentation projection; checkpoint and event scope identities remain unchanged.

Frontier work uses the same stage suffixes beneath
`frontier:<frontier-round>:candidate:<id>:...`, keeping initial and expansion activity
visually distinct. Investigation and classification output is exposed as artifacts for the
Result tab; failures and agent-output validation errors stay attached to the scope that
produced them.

Report assembly appears as `report:deterministic`. Report provenance and tool provenance
remain separate deterministic finalization work. This makes the displayed boundary match the actual
evidence contract: static call edges, value flow, exploitability, and runtime impact remain
distinct claims rather than being inferred from a shared progress label.

---

## Stage ③ — Deterministic Report Assembly

**Implementation:** `vdentify.cli._build_deterministic_report` · **LLM:** none.

Application code collects reportable `CandidateAssessment` records and copies every
classification/evidence field into `VulnerabilityReportEntry`. It adds a compact
`PatchDescription` from the candidate analysis when available and builds aggregate
summary/risk/recommendation text deterministically. The builder deliberately makes no
repair claim stronger than the source candidate evidence.

Only reportable assessments contribute findings. Unresolved hypotheses and incomplete
candidate states are still summarized through report diagnostics and incomplete-analysis
fields, so an empty finding list is not automatically presented as a clean verdict.

**Output:** `VulnerabilityReport` (structured findings, aggregate narrative, diagnostics).

---

## Deterministic Finalization and Provenance Gating

Deterministic gates run after report assembly:

- **`_validate_report_provenance`** — the report finding multiset must match the
  reportable candidate finding multiset exactly. Fabricated, dropped,
  duplicated, or silently reclassified findings raise an error.
- **`finalize_tool_provenance` then `synchronize_result`** — unsupported source/sink
  claims are removed, tool diagnostics are attached, and the typed report is
  synchronized into the result representations consumed by the CLI/runtime.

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
VDENTIFY_LLM_AGENT_MODELS={"candidate_analyst":"anthropic/claude-sonnet-4-20250514"}
```

A finding must not name a **Pillar**. Pillars are the most abstract nodes in MITRE's
hierarchy and exist to group Classes, so naming one states strictly less than the
evidence-derived hypothesis already did — one run retreated from `CWE-416` to the
`CWE-664` Pillar and reported "improper resource lifetime management", which is true of
every lifetime bug. `_gate_findings` drops such a finding, so the round is retried like
any other agent-output error. Class entries are deliberately left alone: evidence
genuinely cannot always narrow past a Class, and refusing those would trade a real
finding for none.
