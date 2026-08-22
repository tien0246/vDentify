# Pydantic Schema Reference

All inter-agent communication in vDentify uses typed Pydantic models. CrewAI's
`output_pydantic` parameter on Tasks forces the LLM to return structured, validated data.
Deterministic stages use the same models so that LLM output and non-LLM output are
interchangeable at every boundary.

All models are defined in `src/vdentify/schemas/models.py`. `vdentify.schemas.__init__`
re-exports the subset that callers outside the package need.

The pipeline is Investigation → Classification → Evidence Report; see
[agents.md](agents.md) for the stage descriptions this file mirrors.

Full field tables below are given only for the models that cross an agent boundary
(`DiffCheckResult`, `FunctionEvidencePair`, `ToolEvidence`, `CandidateInvestigation`,
`WeaknessHypothesis`, `CandidateAssessment`, `VulnerabilityFinding`,
`VulnerabilityReportEntry`, `VulnerabilityReport`). The remaining models are described in
prose with their producer and consumer, because their fields change with the deterministic
builders.

---

## Deterministic BinDiff Selection

Produced by `vdentify.tools.diff_builder` from Diff MCP results. No LLM is involved.

### `CandidateFunction`

A matched function pair that BinDiff reports as changed.

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `primary_name` | `str` | required | Function name in the vulnerable binary |
| `primary_address` | `str` | required | Hex address in the vulnerable binary |
| `secondary_name` | `str` | required | Function name in the patched binary |
| `secondary_address` | `str` | required | Hex address in the patched binary |
| `similarity` | `float` | `0.0 ≤ x ≤ 1.0` | BinDiff similarity score |
| `confidence` | `float` | `0.0 ≤ x ≤ 1.0` | BinDiff confidence score |

### `UnmatchedFunction`

A function present in only one binary version. `name` and `address` are required; `binary`
is `"vulnerable"` or `"patched"`. Produced by `build_unmatched_functions_from_mcp` and
consumed by frontier expansion, which treats patched-only functions as added-check signals.

### `DiffCheckResult`

The candidate frontier handed from CLI preprocessing to evidence building.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `total_functions` | `int` | required | Total matched functions in the diff |
| `candidate_functions` | `list[CandidateFunction]` | required | Candidates in the fixed deterministic order |
| `unmatched_functions` | `list[UnmatchedFunction]` | `[]` | Functions added or removed by the patch |
| `summary` | `str` | required | Brief summary of patch scope |

---

## Deterministic Compact Evidence

Produced by `vdentify.tools.codeql_builder.build_deterministic_evidence_bundle` from a
single batched BinQL MCP call, and consumed as the investigation stage's evidence task
output. No LLM is involved.

### `FunctionEvidencePair`

The evidence supplied to one candidate analysis. This is the primary deterministic → LLM
boundary.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `candidate_id` | `str` | required | Stable candidate identity derived from both addresses |
| `similarity` | `float` | required, `0.0 ≤ x ≤ 1.0` | BinDiff similarity |
| `confidence` | `float` | required, `0.0 ≤ x ≤ 1.0` | BinDiff confidence |
| `before` | `FunctionSideEvidence \| None` | `None` | Vulnerable-side metadata |
| `after` | `FunctionSideEvidence \| None` | `None` | Patched-side metadata |
| `pseudocode_diff_hunks` | `list[PseudocodeDiffHunk]` | `[]` | Grouped before/after pseudocode changes after conservative normalization |
| `changed_evidence` | `list[Literal[...]]` | `[]` | Which representations differ: `function`, `pseudocode`, `assembly`, `call_graph`, `strings`, `analysis_status` |
| `added_callers` / `removed_callers` | `list[str]` | `[]` | Canonicalized call-graph deltas |
| `added_callees` / `removed_callees` | `list[str]` | `[]` | Canonicalized callee deltas |
| `added_strings` / `removed_strings` | `list[str]` | `[]` | String-reference deltas |
| `has_more_pseudocode_diff_hunks` | `bool` | `False` | Whether additional hunks were not returned |
| `targeted_evidence` | `list[ToolEvidence]` | `[]` | Transcript of the tool calls made for this candidate |

The after-side function/caller/callee names are canonicalized through the global BinDiff
mapping before comparison. Pseudocode normalization intentionally does **not** normalize
locals, constants, operators, casts, types, member offsets, or string literals.

### `FunctionSideEvidence`

One side (`before` or `after`) of the comparison: function name and address, caller/callee
and string lists with their counts, a `context_truncated` flag, per-stage
`analysis_status`, an optional `code_reference`, and an `assembly_digest`. All fields are
defaulted, so a side can be reported as present but empty.

### `EvidenceReference`

Stable pointer to evidence retained outside the LLM context: `evidence_id`, `role`,
function name and address, `kind` (`decompiled_code`, `type_context`, `value_flow`,
`call_edge`), `line_count`, `content_digest`. Emitted by the BinQL MCP server's evidence
payload and parsed into `FunctionSideEvidence.code_reference`; the analyst cites its
`evidence_id` rather than reproducing content.

### `PseudocodeDiffHunk`

It contains a candidate-local `label` (`D1`, `D2`, ...),
`before_start`/`before_end`, `after_start`/`after_end`, readable `lines`, and `truncated`.
All bounds are non-negative.

The hunk is a grouped text diff rather than a structural-tree fingerprint. Its comparison key ignores only
conservative formatting/address-comment noise and BinDiff-matched after-side function-name
renames. The readable lines remain pseudocode-like so the analyst can reason directly from
the changed operations.

### `FunctionAnalysisStatus`

Extractor outcome for one stage (`decompile` or `microcode`) on one function: `status` of
`success` or `failure` plus `error_kind` and `message`. It lets the analyst distinguish
"no change" from "decompilation failed".

### `UnresolvedFunctionIdentity`

A BinExport/BinDiff selector (`candidate_id`, `role`, `selector`) with no matching CodeQL
function, so it could not enter analysis. Recorded rather than silently dropped.

### `EvidenceBundle`

The container for one evidence batch: `candidates`, `semantic_noops` (matched functions
with no representation delta, kept for metrics but excluded from LLM analysis), a
`source_candidate_digest` of the unfiltered batch, and `unresolved_identities`.

---

## Tool Evidence

### `ToolEvidence`

One native tool call the analyst made, and what the tool returned. A record of what
happened, not a request for something to happen: the analyst reaches the BinQL tools
itself, so the pipeline no longer decides which query runs and reads the transcript
afterwards instead.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `tool_name` | `str` | required | The tool that was called |
| `arguments` | `dict` | `{}` | Whatever the model sent, verbatim |
| `payload` | `dict` | required | The parsed tool result |
| `evidence_id` | `str` | derived | Content address, see below |

`arguments` is kept verbatim rather than normalized into a typed request, because its
purpose is to identify the call in an audit — and a rejected call is as much a part of
that record as an accepted one. `_evidence_selector` reads the subject back out of it
(`function_name_or_address`, `address`, `from_function`, or `before_function`) and
`_evidence_role` reads the side.

The `assign_evidence_id` model validator fills `evidence_id` with the first 24 hex
characters of the sha256 of the canonical JSON of `{tool_name, arguments, payload}` when
it is empty, so a call repeated with identical arguments that returns an identical
payload lands on an id already held and is dropped by `_capture_tool_evidence`.

The predecessor of this model was a pair: `EvidenceRequest`, a typed request the analyst
emitted, and `TargetedEvidence`, the work-order result the pipeline executed for it. Both
are gone along with the executor — see the Stage ① section of `agents.md`.

---

## Candidate State Machine

`vdentify.agents.candidate_pipeline.CandidatePipeline` owns these. They are checkpointed
to disk so a run can resume, and none of them are LLM output.

### `CandidateState`

String enum: `pending`, `context_ready`, `investigating`, `verified`, `supported`,
`rejected`, `insufficient`, `agent_error`.

### `CandidateWorkState`

Everything the pipeline needs to resume one candidate: `candidate_id`, `state`, the
accumulated `targeted_evidence` transcript, `failure_reason` and `failure_category`,
`metrics`, verified direct call edges and value-flow paths collected from tool results,
`value_flow_absences`, and `evidence_ids`.

### `CandidateRunMetrics`

Non-negative counters for one candidate: sessions, elapsed seconds, `tool_calls`,
prompt / completion / total tokens, evidence records, and hypothesis count.
Aggregated by the CLI into `analysis-metrics.json`. There used to be a second counter,
`evidence_queries`, for the queries a deterministic executor ran on the analyst's behalf;
there is no such executor, so every query a run issues is one of the analyst's own tool
calls.

### `HypothesisRevision`

The shared hypothesis record: `hypothesis_id`, `evidence_status`, `claim`,
`candidate_cwe_ids`, `evidence`, `missing`,
`procedure_ids`, `identity_established`. `WeaknessHypothesis` subclasses it to add
descriptions, defaults, and validators for LLM output.

The separate `invariant`, `causal_operation`, `exploitation_primitive`,
`demonstrated_effect`, and `causal_chain` fields were collapsed into one `claim`, and the
per-hypothesis `diff_hunk_labels`, `evidence_refs`, `evidence_ids`, and `uncertainty`
fields were removed. What `uncertainty` held — the semantic edges a claim has not closed
— is now `missing`.

In the one-session flow every emitted hypothesis is a current supported or unresolved
claim; there is no cross-round revision or refutation ledger.

### Labels — `vdentify.schemas.labels`

Opaque pipeline identifiers are not model-facing. Hypotheses use short prompt labels, while
pseudocode changes already carry deterministic candidate-local labels:

| Label | Space | Named in | Pattern |
|-------|-------|----------|---------|
| `H<n>` | investigation hypotheses, list order | `VulnerabilityFinding.hypothesis_label`, `CweAdjudication.hypothesis_label` | `^H[1-9][0-9]*$` |
| `D<n>` | the candidate's `pseudocode_diff_hunks` | prompt-side hunk labels only | `^D[1-9][0-9]*$` |

`H<n>` exists only between investigation and classification. `D<n>` is stable only inside one
candidate and label the pseudocode hunks the prompt enumerates. A label outside
the enumerated set is rejected by the task guardrail before the round is accepted.

`evidence_binding.strip_internal_identifiers` keeps opaque `candidate_id`, `hypothesis_id`,
`evidence_id`, `evidence_ids`, and `conclusion_evidence_ids` out of model prompts; these
are bound deterministically from candidate-owned evidence after parsing.

## Stage ① — Investigation Output

Produced by `create_candidate_investigation_crew` (agent LLM key `candidate_analyst`).

### `CandidateInvestigation`

The stage's `output_pydantic`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `candidate_id` | `str` | `""` (stamped) | `SkipJsonSchema`; set in code from the scheduled candidate |
| `weakness_hypotheses` | `list[WeaknessHypothesis]` | `[]` | Code-supported security concerns; the complete set that still stands, since omission is withdrawal |
| `conclusion` | `Literal["supported","rejected","unresolved"]` | `"unresolved"` | Session outcome |
| `conclusion_reason` | `str` | `""` | Rationale; `min_length=20` when `rejected` |

`validate_conclusion` aggregates `WeaknessHypothesis.evidence_status`: any supported
hypothesis makes the conclusion supported; otherwise any unresolved hypothesis keeps it
unresolved; a candidate whose every hypothesis is `refuted`, and one with no hypotheses
at all, is rejected. Refuted records are retained so the rejection is reviewable, but
they contribute no open question and do not hold the candidate open.

`candidate_id` is not echoed by the analyst. The digest of two addresses carries
nothing the analyst has, and cannot detect a mis-scoped answer: an analyst can copy it
perfectly and still analyse the wrong function. `_assessment_scope_error` is what
catches that, by comparing the function identities each record names against the
scheduled pair.

### `WeaknessHypothesis`

A candidate weakness awaiting taxonomy comparison. Subclass of `HypothesisRevision`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `hypothesis_id` | `str` | `""` (derived) | `SkipJsonSchema`; filled by `assign_hypothesis_id` |
| `evidence_status` | `Literal["supported","unresolved","refuted"]` | required | Whether every required semantic edge is established, an edge remains open, or this round's evidence contradicts the claim |
| `claim` | `str` | required, `min_length=10` | What the weakness is, its effect, and the causal chain, as one statement |
| `candidate_cwe_ids` | `list[str]` | `[]` | Retrieval keys, not classifications |
| `evidence` | `list[str]` | `[]` | Records this hypothesis relies on |
| `missing` | `list[str]` | `[]` | Gaps still open. A required semantic edge here means `unresolved`; a gap the hypothesis' procedure assigns to exploitability leaves a `supported` hypothesis supported |
| `identity_established` | `bool` | `False` | Whether the changed operations and the object they act on are pinned well enough for a procedure to name a weakness family. An assessment, not an instruction: it does not oblige the classifier to select a CWE |
| `procedure_ids` | `list[str]` | `[]` | Analysis procedures whose obligations this hypothesis evaluates |

Validators:

- `validate_candidate_cwe_ids` (field validator) accepts `CWE-<digits>` case-insensitively,
  strips leading zeros so `CWE-0416` normalises to `CWE-416`, deduplicates while
  preserving order, and raises `ValueError` on anything else.
- `assign_hypothesis_id` (model validator) sets `hypothesis_id` to the first 24 hex
  characters of the sha256 of the canonical JSON of `{claim}`. The digest is internal;
  the classifier receives positional `H<n>` labels.

Classification eligibility is `vdentify.schemas.labels.awaits_classification`, which is
`finding_shape_ready` plus `evidence_status != "refuted"`.

`finding_shape_ready` asks about shape: a claim of real length, at least one
`candidate_cwe_ids` entry, at least one `evidence` entry, and `identity_established`.
Claim length alone was the whole gate, which let a speculative claim with no evidence
consume a classification call whose only available answer was `insufficient_evidence`.
`evidence_status == "supported"` is deliberately not required — an established mechanism
with open runtime questions still has a CWE identity, and the incompleteness travels in
the finding's `analysis_status`.

The status check asks about standing. A refuted hypothesis keeps every part a finding is
built from, so the shape gate passes it; only the status records that the round already
answered it. Offering it anyway asks the classifier which CWE a disproved claim is, and
its truthful replies are to invent a classification or to decline — and declining on
evidence it holds is what its own task forbids, so one refuted rival costs the whole
candidate. Both label sets, in `cli.py` and in `create_candidate_classification_crew`,
are built from this same predicate: labels are positional, so filtering one side and not
the other would attach a finding to a different claim than the one named.

## Stage ② — Classification Output

Produced by `create_candidate_classification_crew` (agent LLM key `candidate_analyst`,
no tools).

### `CandidateClassification`

The stage's `output_pydantic` — only what the taxonomy comparison itself contributes.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `candidate_id` | `str` | `""` (stamped) | `SkipJsonSchema`; set in code from the scheduled candidate |
| `findings` | `list[VulnerabilityFinding]` | `[]` | Classified findings, possibly empty |
| `cwe_adjudications` | `list[CweAdjudication]` | `[]` | One decision per finding, keyed by `hypothesis_label` |

The selected CWE must lie inside `CweTaxonomy.classification_scope` of the hypotheses'
`candidate_cwe_ids` — which spans each seed's ancestors, children, and same-parent
alternatives. It need **not** be one of the seeds themselves: the seeds are retrieval
keys, and a relative that matches the evidence more closely is the correct answer. The
adjudication must still list every seed it did not select in `rejected_cwe_ids`.

### `CandidateAssessment`

The checkpointed result of one candidate, composed by the CLI from the investigation
plus the classification above. Not an LLM output: every field except `findings` and
`cwe_adjudications` is an evidence decision the investigation already made.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `candidate_id` | `str` | required | Candidate assessed |
| `findings` | `list[VulnerabilityFinding]` | required | From the classification |
| `weakness_hypotheses` | `list[WeaknessHypothesis]` | `[]` | Carried forward; the latest round's set is authoritative |
| `cwe_adjudications` | `list[CweAdjudication]` | `[]` | Taxonomy decisions per hypothesis |

### `VulnerabilityFinding`

A classified finding.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `function_name` | `str` | required | Affected function |
| `function_address` | `str` | required | Hex address |
| `hypothesis_label` | `str` | `""` | Label of the hypothesis this finding classifies |
| `hypothesis_id` | `str` | `""` | `SkipJsonSchema`; resolved from `hypothesis_label` |
| `vulnerability_type` | `str` | required, `min_length=3` | Evidence-derived weakness class |
| `cwe_id` | `str` | required | CWE chosen after taxonomy comparison |
| `root_cause` | `str` | required, `min_length=10` | Specific coding error |
| `severity` | `SeverityLevel` | required | Severity classification |
| `exploitability` | `str` | required, `min_length=5` | Effect, primitive, remaining uncertainty |
| `attack_vectors` | `list[str]` | `[]` | Evidence-supported vectors; empty when static evidence does not establish one |
| `confidence` | `float` | required, `0.0 ≤ x ≤ 1.0` | Agent confidence |
| `analysis_status` | `Literal["supported","unresolved"]` | `"unresolved"` | `SkipJsonSchema`; copied from the classified hypothesis in Python |
| `source_function` | `str \| None` | `None` | External influence entry point |
| `sink_function` | `str \| None` | `None` | Operation where the effect occurs |
| `call_chain` | `list[str]` | `[]` | Ordered reachability chain; not value-flow evidence |
| `edge_evidence` | `list[CallEdgeEvidence]` | `[]` | One record per adjacent `call_chain` pair |
| `ordered_evidence` | `list[StaticEvidenceStep]` | `[]` | Ordered events for local / temporal / lifetime bugs |
| `feature_context` | `str` | `""` | Affected subsystem |
| `trigger_analysis` | `str` | `""` | Entry point, prerequisite state, minimum input |
| `cwe_chain` | `list[str]` | `[]` | Taxonomy chain the adjudication recorded |
| `source_instruction_address` | `str \| None` | `None` | Exact local source for a value-flow claim |
| `sink_instruction_address` | `str \| None` | `None` | Exact local sink for a value-flow claim |

Validators:

- `validate_cwe_format` requires `CWE-NNN` (1–5 digits); unlike
  `WeaknessHypothesis.validate_candidate_cwe_ids` it does not normalise.

### `SeverityLevel`

Qualitative string enum used for both findings and report entries.

| Value | Description |
|-------|-------------|
| `critical` | Critical demonstrated impact |
| `high` | High demonstrated impact |
| `medium` | Medium demonstrated impact |
| `low` | Low demonstrated impact |
| `info` | Informational only |

### `WeaknessHypothesis`

One payload shape measured runs actually sent is read rather than refused: a sole list
entry that arrives as a bare string is read as a one-item list. One run sent its single
`evidence` line that way, and refusing it discarded the line and everything reasoned
from it over a bracket. A string and its one-item list carry the same content, so no
claim is added or weakened by the brackets.

Nothing semantic is filled in. `evidence_status` was briefly defaulted to `unresolved`
when absent, on the reasoning that the weaker value promotes nothing. It promotes
nothing, but it still states a conclusion about the evidence and attributes it to a
stage that never reached one, and every consumer downstream reads it as the analyst's
own answer. It is required, and a payload without it is refused so the stage says what
it found.

## `CweAdjudication`

The taxonomy decision for one hypothesis: `hypothesis_label` (resolved to
`hypothesis_id` in code), `selected_cwe_id`,
`rejected_cwe_ids`, at least one supporting `evidence_id`, and a `rationale`
(`min_length=20`). Both CWE fields must match `CWE-NNN` exactly, and
`validate_distinct_alternatives` rejects a selected CWE that also appears in
`rejected_cwe_ids`. In a non-empty `cwe_chain`, root-cause and impact roles are
optional semantic positions and may each appear at most once. The final link, or the
impact link when present, must carry `selected_cwe_id`.

`decision` is `selected` or `taxonomy_gap` — the schema offers no third answer.
`insufficient_evidence` existed once and the guardrail then spent a re-prompt refusing it
on every candidate that chose it: a state the schema invited and the code forbade. It is
gone from the type; a checkpoint or a model response still carrying it is read as
`taxonomy_gap`, which is indistinguishable downstream (no selection, no finding) and
keeps the old reason verbatim in `rationale`. Whether the
evidence establishes the weakness is decided upstream, by the investigation that held
the evidence and the tools; a hypothesis reaching classification has already passed
`awaits_classification`, and this stage has no tools and no access to the binary, so it
cannot gather what would close an evidence gap and does not re-decide that one exists.

What it decides is the taxonomy question: a supplied record matches the established
semantics (`selected`), or none does (`taxonomy_gap`). A gap about what happens at run
time — an extent actually exceeded, reclamation actually occurring during a span, a
value actually consumed later, an input actually reaching it — is an execution witness,
not grounds for declining; a hypothesis whose remaining gaps are all execution witnesses
still names its weakness distinctly, and the incompleteness travels in the finding's
`analysis_status`.

`taxonomy_gap` is not refused, because the established semantics genuinely may match no
supplied record. It is **stated back once** per hypothesis: a record's definition
describes a weakness rather than a proof obligation, so a record about referencing
released memory or about an access leaving an extent is not disqualified because the
release or the access was undemonstrated. A stage that answers `taxonomy_gap` again has
answered, and the decision is recorded.

A third rule was tried and withdrawn: a selection that named an **ancestor** of a
proposed record was stated back, on the ground that an open execution witness had pushed
the answer up the taxonomy. It is measurably harmful. `CWE-122` is a descendant of
`CWE-787`, so a hypothesis proposing both made a correct `CWE-787` selection look like
generalization, and the restatement drove the stage down to the heap specialization the
evidence had not established. Case `2560e7af6aca729d` went from 3/3 correct to 0/3 with
the rule in place and back to 3/3 without it. Abstraction is the stage's judgement to
make, and it was making it correctly.

### `CallEdgeEvidence`

Evidence for one call-chain transition: `caller`, `callee`, optional
`caller_address` and `callee_address`, `kind` matching
`^(direct|callback|interpreter_dispatch|inferred)$`, and `evidence`
(`min_length=10`).

Addresses identify the two functions; names do not. Provenance records both
endpoints' addresses, so a transition recorded by name alone could be satisfied
by an edge belonging to another function of the same name. A claim carrying
addresses must agree with them; a claim without them is accepted only when the
names resolve to exactly one recorded edge.

Only `direct` transitions can be established by this pipeline —
`verify_call_chain` resolves recorded call edges, and a callback, an interpreter
dispatch, or an inferred step is not one. A hypothesis depending on another kind
remains unresolved unless separate evidence establishes that semantic transition.

### `StaticEvidenceStep`

One ordered static event for bugs that are not source-to-sink flows: `role`,
`function_name`, `function_address`, a lowercase snake_case `kind` (allocation,
state_transition, lifetime, check, dereference, cleanup, …), an `evidence_id`
(`min_length=8`) and a `description` (`min_length=10`).

---

## Stage ③ — Report Output

The CLI builds `VulnerabilityReport` deterministically from reportable
`CandidateAssessment` records. There is no report-writing LLM stage in the primary path.

### `VulnAnalysisResult`

A list of independently classified candidate `findings`, retained as an aggregate model.

### `PatchDescription`

`what_changed` and `how_it_fixes`, both required. The deterministic builder uses the
candidate's `change_description` when available and deliberately avoids asserting a
stronger repair mechanism than the classified static evidence supports.

### `VulnerabilityReportEntry`

One vulnerability in the final report. Classification, root-cause, severity, call-chain,
ordered-evidence, source/sink, confidence, and CWE fields are copied from the source
`VulnerabilityFinding`; `patch_description` is added by the deterministic report builder.

### `VulnerabilityReport`

The final structured output of the pipeline.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `executive_summary` | `str` | required | Deterministic aggregate summary |
| `binary_info` | `str` | required | Target binary metadata |
| `total_findings` | `int` | required (overwritten) | Set to `len(findings)` by a validator |
| `findings` | `list[VulnerabilityReportEntry]` | required | Detailed entries copied from reportable assessments |
| `overall_risk_assessment` | `str` | required | Aggregate risk statement |
| `recommendations` | `list[str]` | `[]` | Evidence-bounded recommendations |
| `analysis_diagnostics` | `SkipJsonSchema[list[AnalysisDiagnostic]]` | `[]` | Agent errors and pipeline limitations |
| `unresolved_hypotheses` | `SkipJsonSchema[int]` | `0` | Retained unresolved hypotheses |
| `unresolved_hypothesis_summaries` | `SkipJsonSchema[list[str]]` | `[]` | Short descriptions of unresolved hypotheses |
| `analysis_incomplete` | `SkipJsonSchema[bool]` | `False` | Whether unresolved hypotheses or pipeline gaps remain |

`sync_total_findings` always overwrites `total_findings` with `len(findings)`. Finalization
then validates that report findings match the reportable candidate findings exactly and
removes unsupported source/sink claims that lack same-run local value-flow provenance.

An empty `findings` list is not a clean verdict by itself. Renderers use
`unresolved_hypotheses` and `analysis_incomplete` to distinguish “No reportable
vulnerabilities” from a completed clean result.

### `AnalysisDiagnostic` and `DiagnosticCategory`

`AnalysisDiagnostic` records `category`, a snake_case `code` matching
`^[a-z][a-z0-9_]*$`, and a `message` (`min_length=10`). `DiagnosticCategory` is a string
enum of `agent_error` and `pipeline_limitation`, so bad model output and missing analysis
capability remain machine-distinguishable.

Runtime report quality scoring was removed from this schema. The former heuristic now
lives in `vdentify.benchmark.scoring` as evaluation-only `report_quality_score`; it does
not gate or mutate production analysis.

## Example: Creating Models Programmatically

```python
from vdentify.schemas.models import SeverityLevel, VulnerabilityFinding

finding = VulnerabilityFinding(
    function_name="parse_record",
    function_address="0x401000",
    vulnerability_type="Out-of-bounds write",
    cwe_id="CWE-787",
    root_cause="A caller-controlled length reaches a fixed-size destination.",
    severity=SeverityLevel.HIGH,
    exploitability="The write can exceed the destination object extent.",
    attack_vectors=["Crafted input"],
    confidence=0.9,
)
```
