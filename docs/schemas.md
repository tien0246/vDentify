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
(`DiffCheckResult`, `FunctionEvidencePair`, `EvidenceRequest`, `CandidateInvestigation`,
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
| `targeted_evidence` | `list[TargetedEvidence]` | `[]` | Work-order results merged into the candidate |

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

## Targeted Evidence and Work Orders

### `EvidenceRequest`

Emitted by the analyst when the compact evidence is insufficient, and executed
deterministically by the BinQL work-order executor in `vdentify.cli`. This is the only
way an agent obtains additional evidence.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `kind` | `Literal[...]` | required | One of `pseudocode`, `type_context`, `value_flow`, `def_use_edges`, `def_use_summary`, `call_arguments`, `callers`, `callees`, `call_chain`, `call_path`, `assembly_diff`, `microcode_slice`, `memory`, `address_references` |
| `role` | `Literal["before", "after"]` | required | Which binary side to query |
| `function_name_or_address` | `str` | required | Target selector |
| `paired_function_name_or_address` | `str` | `""` | Counterpart selector for paired queries |
| `source_instruction_address` | `str` | `""` | Instruction the value flows from |
| `sink_instruction_address` | `str` | `""` | Instruction the value flows to |
| `length` | `int \| None` | `None`, `1 ≤ x ≤ 4096` | Byte length for memory reads |
| `max_depth` | `int \| None` | `None`, `1 ≤ x ≤ 12` | Bound for call-path traversal |
| `reason` | `str` | required, `min_length=10` | Why the evidence is needed |
| `related_functions` | `list[str]` | `[]` | Ordered functions for chain queries |

### `TargetedEvidence`

One bounded work-order result: the originating `request`, an opaque `payload` dict, and an
`evidence_id`. The `assign_evidence_id` model validator fills `evidence_id` with the first
24 hex characters of the sha256 of the canonical JSON of `{request, payload}` when it is
empty, so identical evidence is deduplicated across rounds.

---

## Candidate State Machine

`vdentify.agents.candidate_pipeline.CandidatePipeline` owns these. They are checkpointed
to disk so a run can resume, and none of them are LLM output.

### `CandidateState`

String enum: `pending`, `context_ready`, `investigating`, `verified`, `supported`,
`rejected`, `insufficient`, `agent_error`.

### `CandidateWorkState`

Everything the pipeline needs to resume one candidate: `candidate_id`, `state`, the
accumulated `evidence_requests` and `targeted_evidence`, `completed_work_orders`,
`failure_reason` and `failure_category`, `metrics`, verified direct call edges and
value-flow functions collected from tool results, the append-only `hypothesis_ledger`,
and `evidence_ids`.

### `CandidateRunMetrics`

Non-negative counters for one candidate: rounds, elapsed seconds, tool calls, prompt /
completion / total tokens, evidence records, and hypothesis revisions. Aggregated by the
CLI into `analysis-metrics.json`.

### `HypothesisRevision`

The append-only ledger entry: `hypothesis_id`, `action` (`propose`, `support`,
`refute`), `invariant`, `causal_operation`, `exploitation_primitive`,
`demonstrated_effect`, `causal_chain`, `candidate_cwe_ids` (1–6), `diff_hunk_labels`,
`evidence_refs`, `evidence_ids`, `uncertainty`. `WeaknessHypothesis` subclasses it to
add descriptions, defaults, and validators for LLM output.

`action` is assigned by the pipeline, never by the model. A round's hypotheses are all
claims it stands behind (`support`); withdrawal comes through
`CandidateInvestigation.hypothesis_refutations`, which `_merge_round_artifacts` turns
into a `refute` revision copied from the ledger entry it targets.
`_latest_hypothesis_actions` then treats the last revision per ID as the one in force,
and `_merge_assessments` drops every finding whose hypothesis stands refuted.

### `HypothesisEvidenceRef`

A hypothesis' citation to one evidence record, by natural key: `role`
(`before`/`after`), `function_name`, `function_address`. The model never quotes an
opaque `evidence_id`; `_bind_investigation_fields` resolves each citation against the
records the candidate owns, so naming a record that was never collected contributes
nothing rather than fabricating provenance. The changed function bodies are attributed
to every hypothesis automatically — only additional tool evidence needs citing.

### `HypothesisRefutation`

A withdrawal: `hypothesis_label` (a label from the task's hypothesis history) and
`reason` (`min_length=20`). `hypothesis_id` is `SkipJsonSchema` and resolved from the
label by `vdentify.cli._resolve_investigation_labels`.

### Labels — `vdentify.schemas.labels`

Opaque pipeline identifiers are not model-facing. Hypotheses use short prompt labels, while
pseudocode changes already carry deterministic candidate-local labels:

| Label | Space | Named in | Pattern |
|-------|-------|----------|---------|
| `H<n>` | distinct hypotheses, first-appearance order | `WeaknessHypothesis.refines`, `HypothesisRefutation.hypothesis_label`, `VulnerabilityFinding.hypothesis_label`, `CweAdjudication.hypothesis_label` | `^H[1-9][0-9]*$` |
| `D<n>` | the candidate's `pseudocode_diff_hunks` | `WeaknessHypothesis.diff_hunk_labels` | `^D[1-9][0-9]*$` |

Revisions of one claim share an `H<n>` label. `D<n>` labels are stable only inside one
candidate and identify the pseudocode hunks that a hypothesis explains. A label outside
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
| `analyses` | `list[DeepAnalysisEntry]` | required | Per-function change analysis |
| `weakness_hypotheses` | `list[WeaknessHypothesis]` | `[]` | Code-supported security concerns |
| `hypothesis_refutations` | `list[HypothesisRefutation]` | `[]` | Earlier hypotheses this round's evidence contradicts |
| `procedure_refutations` | `list[AnalysisProcedureRefutation]` | `[]` | Evidence-backed reasons a considered procedure does not apply; `absence_of_evidence` records keep the procedure open |
| `evidence_requests` | `list[EvidenceRequest]` | `[]` | Gaps to fill before the next round |
| `conclusion` | `Literal["supported","rejected","unresolved"]` | `"unresolved"` | Round outcome |
| `conclusion_reason` | `str` | `""` | Rationale; `min_length=20` when `rejected` |

`validate_conclusion` aggregates `WeaknessHypothesis.evidence_status`: any supported
hypothesis makes the conclusion supported; otherwise hypotheses, requests, or an
`absence_of_evidence` procedure record make it unresolved, and none of those makes it
rejected. A procedure recorded with `absence_of_evidence` is a gap the round left open, so it can
never dismiss a candidate. The analyst should emit a concrete evidence request when the
gap is closable; only positively contradicted evidence (`contradictory_evidence` with a
named `contradicts_fact`) closes the procedure. The validator also rejects a round that
both refutes a label and continues it through `refines`. The
comparison runs in label space because that is the only space both sides share at parse
time — comparing derived `hypothesis_id` values could not detect it at all, since
refining a claim's text changes its content digest.

`candidate_id` is not echoed by the analyst. The digest of two addresses carries
nothing the analyst has, and cannot detect a mis-scoped answer: an analyst can copy it
perfectly and still analyse the wrong function. `_assessment_scope_error` is what
catches that, by comparing the function identities each record names against the
scheduled pair.

### `WeaknessHypothesis`

A candidate weakness awaiting taxonomy comparison. Subclass of `HypothesisRevision`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `hypothesis_id` | `str` | `""` (derived) | `SkipJsonSchema`; filled by `assign_hypothesis_id`, or taken from `refines` |
| `refines` | `str` | `""` | Label of the earlier claim this continues; empty for a new claim |
| `action` | `Literal["propose","support","refute"]` | `"support"` | Ledger action; pipeline-assigned, hidden from the model |
| `evidence_status` | `Literal["supported","unresolved"]` | required | Whether every required semantic edge is established |
| `invariant` | `str` | required, `min_length=10` | Security invariant the evidence may establish |
| `causal_operation` | `str` | required, `min_length=5` | Operation that may violate the invariant |
| `exploitation_primitive` | `str` | `""` | Capability established by static evidence; required for a classifiable claim |
| `demonstrated_effect` | `str` | required, `min_length=5` | Effect the evidence supports |
| `causal_chain` | `list[str]` | `[]` | Ordered steps from violation to effect; `CAUSAL_CHAIN_MIN_STEPS` for a classifiable claim |
| `chain_terminal_cwe_id` | `str` | `""` | Weakness semantics established by the final causal step; may be empty while unresolved |
| `candidate_cwe_ids` | `list[str]` | required, 1–6 entries | Retrieval keys, not classifications |
| `diff_hunk_labels` | `list[str]` | `[]` | Candidate-local `D<n>` pseudocode hunks this claim explains |
| `evidence_refs` | `list[HypothesisEvidenceRef]` | `[]` | Records this hypothesis relies on, cited by side and function |
| `evidence_ids` | `list[str]` | `[]` | Resolved from `evidence_refs`; pipeline-assigned |
| `uncertainty` | `str` | `""` | Evidence gap distinguishing the alternatives |
| `frontier_requests` | `list[EvidenceRequest]` | `[]` | Executable requests for this unresolved hypothesis' missing semantic edges |
| `procedure_ids` | `list[str]` | `[]` | On-demand analysis procedures whose obligations this hypothesis evaluates |

Validators:

- `validate_candidate_cwe_ids` (field validator) accepts `CWE-<digits>` case-insensitively,
  strips leading zeros so `CWE-0416` normalises to `CWE-416`, deduplicates while
  preserving order, and raises `ValueError` on anything else.
- `validate_diff_hunk_labels` (field validator) requires `D<n>` form and deduplicates.
- `scope_covers_the_chain_terminal` (model validator) canonicalises
  `chain_terminal_cwe_id` and appends it to `candidate_cwe_ids` when it is absent, so
  an established terminal record is always in the classification scope.
- `supported_status_requires_a_complete_claim` downgrades a status to unresolved when
  the exploitation primitive or minimum causal chain is missing.
- `assign_hypothesis_id` (model validator) sets `hypothesis_id` to the first 24 hex
  characters of the sha256 of the canonical JSON of `{invariant, causal_operation,
  demonstrated_effect}`, so an unchanged claim keeps one identity across rounds. That
  digest changes the moment any of those three fields is reworded, which is what
  `refines` covers: `_resolve_investigation_labels` overwrites the derived digest with
  the identity of the claim the label names, so a refinement continues one hypothesis
  instead of forking a competing one while the original stays unrefuted.

`diff_hunk_labels` scopes each hypothesis to the concrete normalized pseudocode hunks it
explains. When the candidate has pseudocode hunks, a proposed or supported hypothesis must
name at least one valid `D<n>` label; this prevents one claim from silently absorbing every
change in the function.

### `DeepAnalysisEntry`

One function's change analysis: `function_name`, `function_address`,
`change_description`, `reasoning`, `interesting_patterns`, and `summary`. It deliberately
carries no CWE or severity — classification is a separate stage.

### `DeepAnalysisResult`

`analyses` plus `total_functions_explored`. Retained as the aggregate analysis container
used by deterministic report assembly and output formatting.

---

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
| `evidence_requests` | `list[EvidenceRequest]` | `[]` | Evidence still needed to separate taxonomy candidates |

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
| `analyses` | `list[DeepAnalysisEntry]` | required | Carried forward from investigation |
| `findings` | `list[VulnerabilityFinding]` | required | From the classification |
| `evidence_requests` | `list[EvidenceRequest]` | `[]` | Investigation and classification gaps, deduplicated |
| `weakness_hypotheses` | `list[WeaknessHypothesis]` | `[]` | Carried forward, minus refuted ones |
| `hypothesis_refutations` | `list[HypothesisRefutation]` | `[]` | Carried forward to the ledger |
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
| `attack_vectors` | `list[str]` | required, `min_length=1` | Attack vectors |
| `confidence` | `float` | required, `0.0 ≤ x ≤ 1.0` | Agent confidence |
| `analysis_status` | `Literal["supported","unresolved"]` | `"unresolved"` | `SkipJsonSchema`; copied from the classified hypothesis in Python |
| `source_function` | `str \| None` | `None` | External influence entry point |
| `sink_function` | `str \| None` | `None` | Operation where the effect occurs |
| `call_chain` | `list[str]` | `[]` | Ordered reachability chain; not value-flow evidence |
| `edge_evidence` | `list[CallEdgeEvidence]` | `[]` | One record per adjacent `call_chain` pair |
| `ordered_evidence` | `list[StaticEvidenceStep]` | `[]` | Ordered events for local / temporal / lifetime bugs |
| `feature_context` | `str` | `""` | Affected subsystem |
| `exploitation_primitive` | `str` | `""` | Primitive supported by the evidence |
| `trigger_analysis` | `str` | `""` | Entry point, prerequisite state, minimum input |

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

### `CweAdjudication`

The taxonomy decision for one hypothesis: `hypothesis_label` (resolved to
`hypothesis_id` in code), `selected_cwe_id`,
`rejected_cwe_ids`, at least one supporting `evidence_id`, and a `rationale`
(`min_length=20`). Both CWE fields must match `CWE-NNN` exactly, and
`validate_distinct_alternatives` rejects a selected CWE that also appears in
`rejected_cwe_ids`. In a non-empty `cwe_chain`, root-cause and impact roles are
optional semantic positions and may each appear at most once. The final link, or the
impact link when present, must carry `selected_cwe_id`.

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
