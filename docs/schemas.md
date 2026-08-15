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
| `structured_diff_hunks` | `list[CodeDiffHunk]` | `[]` | Bounded changed regions of the paired CTree root-operation diff, with local-variable spelling normalized across the pair |
| `changed_evidence` | `list[Literal[...]]` | `[]` | Which representations differ: `function`, `pseudocode`, `assembly`, `call_graph`, `strings`, `analysis_status` |
| `added_callers` | `list[str]` | `[]` | Callers present only in the patched binary |
| `removed_callers` | `list[str]` | `[]` | Callers present only in the vulnerable binary |
| `added_callees` | `list[str]` | `[]` | Callees present only in the patched binary |
| `removed_callees` | `list[str]` | `[]` | Callees present only in the vulnerable binary |
| `added_strings` | `list[str]` | `[]` | String references added by the patch |
| `removed_strings` | `list[str]` | `[]` | String references removed by the patch |
| `has_more_structured_diff_hunks` | `bool` | `False` | Whether hunks were truncated |
| `targeted_evidence` | `list[TargetedEvidence]` | `[]` | Work-order results merged into the candidate |
| `change_units` | `list[SemanticChangeUnit]` | `[]` | Semantic operations attributed to this candidate |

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

### `CodeDiffHunk`

A bounded changed region: `before_start`/`before_end`, `after_start`/`after_end`, the
`lines` themselves, and `truncated`. All bounds are `ge=0`.

Two further fields are deterministic derivations the orchestrator consumes and
`_labelled_evidence_context` strips before the hunk reaches an agent, so neither is ever
part of what the analyst is shown:

- `semantic_fingerprint`: opaque hash of the changed canonical CTree operations, with
  local indices abstracted, used to group identical changes across candidates.
- `selection_signals`: `list[StructuredSignalProfile]`, one per side that changed. Each
  carries `side`, the extractor-emitted `signals` (`arithmetic`, `call`, `comparison`,
  `control`, `conversion`, `loop`, `memory_access`, `memory_write`, `return`, `update`),
  and an `operation_count` (`ge=1`). Read only by
  `vdentify.agents.analysis_skill_selection` to pick candidate-local analysis procedures.

### `SemanticChangeUnit` / `SemanticChangeInstance`

`_attach_semantic_changes` groups the CTree operation delta so that repeated identical
patch operations collapse into one content-addressed unit. A `SemanticChangeUnit` carries
`change_id`, `fingerprint`, at least one `SemanticChangeInstance`, an `occurrence_count`
(`ge=1`), and a `provenance` of `normalized_ctree` or `representation_delta`. Each
instance names the `candidate_id`, the affected line ranges, and which representations
show the change. The `change_id` is what a hypothesis' `change_ids` and the negative-review scoping in
`CandidatePipeline._negative_review_requirements` refer to.

### `FunctionAnalysisStatus`

Extractor outcome for one stage (`decompile` or `microcode`) on one function: `status` of
`success` or `failure` plus `error_kind` and `message`. It lets the analyst distinguish
"no change" from "decompilation failed".

### `UnresolvedFunctionIdentity`

A BinExport/BinDiff selector (`candidate_id`, `role`, `selector`) with no matching CodeQL
function, so it could not enter analysis. Recorded rather than silently dropped.

### `EvidenceBundle`

The container for one frontier round: `candidates`, `semantic_noops` (matched functions
with no delta, kept for metrics but excluded from LLM analysis), a
`source_candidate_digest` of the unfiltered batch, `unresolved_identities`, and
`semantic_changes` across the whole frontier.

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
completion / total tokens, evidence records, hypothesis revisions, and semantic changes
covered. Aggregated by the CLI into `analysis-metrics.json`.

### `HypothesisRevision`

The append-only ledger entry: `hypothesis_id`, `action` (`propose`, `support`,
`refute`), `invariant`, `causal_operation`, `exploitation_primitive`,
`demonstrated_effect`, `causal_chain`, `candidate_cwe_ids` (1–6), `change_ids`,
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

No agent authors or copies a pipeline identifier. A `hypothesis_id` is 24 hex
characters of a content digest and a `change_id` is a full sha256; one wrong character
is indistinguishable from a different record, and those digests key the append-only
ledger. A garbled one either invents a second identity for one claim or resolves to
nothing and drops a finding the evidence supported.

Every identifier an agent has to *name* is therefore enumerated in the prompt as a
short label and resolved back in code:

| Label | Space | Named in | Pattern |
|-------|-------|----------|---------|
| `H<n>` | distinct hypotheses, first-appearance order | `WeaknessHypothesis.refines`, `HypothesisRefutation.hypothesis_label`, `VulnerabilityFinding.hypothesis_label`, `CweAdjudication.hypothesis_label` | `^H[1-9][0-9]*$` |
| `C<n>` | the candidate's `change_units` | `WeaknessHypothesis.change_labels` | `^C[1-9][0-9]*$` |

Revisions of one claim share a label: the label names the claim, and the revisions are
its history. A label outside the enumerated set is rejected by the task guardrail
(`crew._typed_output_guardrail`), which re-prompts with the valid set before the round
is spent — the point of the design, since downstream an unresolved reference is either
a discarded round or a silently dropped finding.

`evidence_binding.strip_internal_identifiers` keeps `candidate_id`, `hypothesis_id`,
`change_ids`, `evidence_id`, `evidence_ids`, and `conclusion_evidence_ids` out of every
prompt: `SkipJsonSchema` hides a field from the schema an agent must satisfy, but
`model_dump` still emits it, and reading a digest is the first step to quoting it back.

---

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
| `evidence_requests` | `list[EvidenceRequest]` | `[]` | Gaps to fill before the next round |
| `conclusion` | `Literal["supported","rejected","unresolved"]` | `"unresolved"` | Round outcome |
| `conclusion_reason` | `str` | `""` | Rationale; `min_length=20` when `rejected` |

`validate_conclusion` requires a hypothesis for `supported`, forbids hypotheses and
evidence requests for `rejected`, requires an evidence request for `unresolved`, and
rejects a round that both refutes a label and continues it through `refines`. The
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
| `invariant` | `str` | required, `min_length=10` | Security invariant the evidence may establish |
| `causal_operation` | `str` | required, `min_length=5` | Operation that may violate the invariant |
| `exploitation_primitive` | `str` | `""` | Capability established by static evidence; required for a classifiable claim |
| `demonstrated_effect` | `str` | required, `min_length=5` | Effect the evidence supports |
| `causal_chain` | `list[str]` | `[]` | Ordered steps from violation to effect; `CAUSAL_CHAIN_MIN_STEPS` for a classifiable claim |
| `chain_terminal_cwe_id` | `str` | `""` | Record for the operation the last `causal_chain` step performs |
| `candidate_cwe_ids` | `list[str]` | required, 1–6 entries | Retrieval keys, not classifications |
| `change_labels` | `list[str]` | `[]` | Labels of the change units this claim explains |
| `change_ids` | `list[str]` | `[]` | `SkipJsonSchema`; resolved from `change_labels` |
| `evidence_refs` | `list[HypothesisEvidenceRef]` | `[]` | Records this hypothesis relies on, cited by side and function |
| `evidence_ids` | `list[str]` | `[]` | Resolved from `evidence_refs`; pipeline-assigned |
| `uncertainty` | `str` | `""` | Evidence gap distinguishing the alternatives |

Validators:

- `validate_candidate_cwe_ids` (field validator) accepts `CWE-<digits>` case-insensitively,
  strips leading zeros so `CWE-0416` normalises to `CWE-416`, deduplicates while
  preserving order, and raises `ValueError` on anything else.
- `validate_change_labels` (field validator) requires `C<n>` form and deduplicates.
- `scope_covers_the_chain_terminal` (model validator) canonicalises
  `chain_terminal_cwe_id` and appends it to `candidate_cwe_ids` when it is absent, so
  the record for the operation the chain ends at is always in the scope the
  classification stage may select from. An empty answer is accepted here because the
  same model restores checkpoints; `_investigation_label_check` is what asks the model
  for it, and only once `causal_chain` has steps.
- `assign_hypothesis_id` (model validator) sets `hypothesis_id` to the first 24 hex
  characters of the sha256 of the canonical JSON of `{invariant, causal_operation,
  demonstrated_effect}`, so an unchanged claim keeps one identity across rounds. That
  digest changes the moment any of those three fields is reworded, which is what
  `refines` covers: `_resolve_investigation_labels` overwrites the derived digest with
  the identity of the claim the label names, so a refinement continues one hypothesis
  instead of forking a competing one while the original stays unrefuted.

`change_labels` is what makes `change_ids` a per-hypothesis claim. Every hypothesis
used to be handed the candidate's entire `change_id` list, because nothing ever asked
which change a claim explained. `_gate_findings` reads that list as "the changes this
finding claims" and keeps one finding per change, so identical lists meant the first
finding claimed every change and every sibling was dropped: a candidate with semantic
change units could report at most one weakness, however many independent ones its
evidence established.

### `DeepAnalysisEntry`

One function's change analysis: `function_name`, `function_address`,
`change_description`, `reasoning`, `interesting_patterns`, and `summary`. It deliberately
carries no CWE or severity — classification is a separate stage.

### `DeepAnalysisResult`

`analyses` plus `total_functions_explored`. Used by the report crew to present the
accumulated investigation results to the report writer.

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
| `cvss_estimate` | `float` | required, `0.0 ≤ x ≤ 10.0` | CVSS 3.1 base score |
| `cvss_metrics` | `CVSS31Metrics` | **required** | Metrics used to recompute the score in code |
| `exploitability` | `str` | required, `min_length=5` | Effect, primitive, remaining uncertainty |
| `attack_vectors` | `list[str]` | required, `min_length=1` | Attack vectors |
| `confidence` | `float` | required, `0.0 ≤ x ≤ 1.0` | Agent confidence |
| `source_function` | `str \| None` | `None` | External influence entry point |
| `sink_function` | `str \| None` | `None` | Operation where the effect occurs |
| `call_chain` | `list[str]` | `[]` | Ordered reachability chain; not value-flow evidence |
| `edge_evidence` | `list[CallEdgeEvidence]` | `[]` | One record per adjacent `call_chain` pair |
| `ordered_evidence` | `list[StaticEvidenceStep]` | `[]` | Ordered events for local / temporal / lifetime bugs |
| `feature_context` | `str` | `""` | Affected subsystem |
| `verified` | `bool` | `False` | Whether targeted queries confirmed the condition |
| `verification_evidence` | `str` | `""` | Concrete static evidence behind `verified` |
| `exploitation_primitive` | `str` | `""` | Primitive supported by the evidence |
| `trigger_analysis` | `str` | `""` | Entry point, prerequisite state, minimum input |
| `correlated_from` | `list[CorrelatedComponent]` | `[]` | Candidate findings subsumed by a cross-function finding |

Validators:

- `validate_cwe_format` requires `CWE-NNN` (1–5 digits); unlike
  `WeaknessHypothesis.validate_candidate_cwe_ids` it does not normalise.
- `validate_exploitation_evidence` **downgrades** `verified` to `False` rather than
  raising when the claim is unsupported: `verification_evidence` shorter than 40
  characters, a `call_chain` whose adjacent pairs are not each backed by a non-`inferred`
  `edge_evidence` record, or no `call_chain` and fewer than two `ordered_evidence` steps.
  `VulnerabilityReportEntry` applies the same rules but raises instead.

### `CVSS31Metrics`

The eight CVSS 3.1 base metrics the agent selects: `attack_vector`,
`attack_complexity`, `privileges_required`, `user_interaction`, `scope`,
`confidentiality`, `integrity`, `availability`. All are required literals. The numeric
score is computed in code from these during finalization, so `cvss_estimate` is never
trusted as reported.

### `SeverityLevel`

String enum used for both findings and report entries.

| Value | Description |
|-------|-------------|
| `critical` | CVSS 9.0-10.0 |
| `high` | CVSS 7.0-8.9 |
| `medium` | CVSS 4.0-6.9 |
| `low` | CVSS 0.1-3.9 |
| `info` | Informational only |

### `CweAdjudication`

The taxonomy decision for one hypothesis: `hypothesis_label` (resolved to
`hypothesis_id` in code), `selected_cwe_id`,
`rejected_cwe_ids`, at least one supporting `evidence_id`, and a `rationale`
(`min_length=20`). Both CWE fields must match `CWE-NNN` exactly, and
`validate_distinct_alternatives` rejects a selected CWE that also appears in
`rejected_cwe_ids`.

### `CandidateAssessmentBundle`

A list of `assessments`. This is the compact cross-candidate input to the report crew.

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
dispatch, or an inferred step is not one. A finding carrying any other kind is
reported as supported rather than verified.

### `StaticEvidenceStep`

One ordered static event for bugs that are not source-to-sink flows: `role`,
`function_name`, `function_address`, a lowercase snake_case `kind` (allocation,
state_transition, lifetime, check, dereference, cleanup, …), an `evidence_id`
(`min_length=8`) and a `description` (`min_length=10`).

---

## Stage ③ — Report Output

Produced by `create_evidence_report_crew`: a correlation agent (LLM key `vuln_analysis`)
emitting `VulnAnalysisResult`, then a report writer (LLM key `report_writer`) emitting
`VulnerabilityReport`. Both stages are skipped when the candidate findings make them
provably redundant — see *Stage ③* in `agents.md`.

### `VulnAnalysisResult`

A list of `findings`. The correlation agent's output: every candidate finding appears
exactly once, either standalone or subsumed into a cross-function finding.

### `CorrelatedComponent`

The identity of a candidate finding subsumed by a correlated finding: `function_name`,
`function_address`, `vulnerability_type` (`min_length=3`), `cwe_id`, and `verified`. Its
`validate_cwe_format` field validator requires `CWE-NNN`. The report-provenance gate
matches each component to exactly one real candidate finding, which is why the identity
fields are duplicated here rather than referenced by index.

### `PatchDescription`

`what_changed` and `how_it_fixes`, both required. Written by the report writer from the
investigation analyses.

### `VulnerabilityReportEntry`

One vulnerability in the final report.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `function_name` | `str` | required | Affected function |
| `function_address` | `str` | required | Hex address |
| `vulnerability_type` | `str` | required, `min_length=3` | Vulnerability class |
| `cwe_id` | `str` | required | CWE identifier |
| `root_cause` | `str` | required, `min_length=10` | Root cause |
| `patch_description` | `PatchDescription` | required | What changed and how it fixes |
| `severity` | `SeverityLevel` | required | Severity classification |
| `cvss_estimate` | `float` | required, `0.0 ≤ x ≤ 10.0` | CVSS 3.1 estimate |
| `cvss_metrics` | `CVSS31Metrics` | **required** | Metrics recomputed during finalization |
| `exploitability` | `str` | required, `min_length=5` | Exploitability assessment |
| `attack_vectors` | `list[str]` | required, `min_length=1` | Attack vectors |
| `source_function` | `str \| None` | `None` | Input source / entry point |
| `sink_function` | `str \| None` | `None` | Sink operation |
| `call_chain` | `list[str]` | `[]` | Ordered reachability chain |
| `edge_evidence` | `list[CallEdgeEvidence]` | `[]` | Evidence per call-chain transition |
| `ordered_evidence` | `list[StaticEvidenceStep]` | `[]` | Ordered static events |
| `confidence` | `float \| None` | `None`, `0.0 ≤ x ≤ 1.0` | Agent confidence |
| `feature_context` | `str` | `""` | Affected subsystem |
| `verified` | `bool` | `False` | Verified by targeted queries |
| `verification_evidence` | `str` | `""` | Evidence behind `verified` |
| `exploitation_primitive` | `str` | `""` | Exploitation primitive |
| `trigger_analysis` | `str` | `""` | How to trigger from external input |
| `correlated_from` | `list[CorrelatedComponent]` | `[]` | Subsumed candidate findings |

`validate_cwe_format` requires `CWE-NNN`. `validate_exploitation_evidence` **raises**
`ValueError` when `verified=True` is not backed by 40+ characters of
`verification_evidence` plus either a fully edge-backed `call_chain` or at least two
`ordered_evidence` steps. Note the difference from `VulnerabilityFinding`, which silently
downgrades `verified` instead.

### `VulnerabilityReport`

The final structured output of the pipeline.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `executive_summary` | `str` | required | High-level summary of all findings |
| `binary_info` | `str` | required | Target binary metadata |
| `total_findings` | `int` | required (overwritten) | Set to `len(findings)` by a validator |
| `findings` | `list[VulnerabilityReportEntry]` | required | Detailed entries |
| `overall_risk_assessment` | `str` | required | Overall risk evaluation |
| `recommendations` | `list[str]` | `[]` | Remediation recommendations |
| `analysis_diagnostics` | `SkipJsonSchema[list[AnalysisDiagnostic]]` | `[]` | Agent errors and pipeline limitations |
| `analysis_quality` | `SkipJsonSchema[AnalysisQuality \| None]` | `None` | Final quality score |

`sync_total_findings` is a model validator that always overwrites `total_findings` with
`len(findings)`, so the field cannot disagree with the list even if the LLM miscounts.

`analysis_diagnostics` and `analysis_quality` are annotated `SkipJsonSchema`: they are
deliberately absent from the JSON schema shown to the LLM, and are filled in afterwards by
deterministic finalization in `vdentify.agents.analysis_loop`. The LLM is never asked to
grade its own output.

### `AnalysisDiagnostic` and `DiagnosticCategory`

`AnalysisDiagnostic` records `category`, a snake_case `code` matching
`^[a-z][a-z0-9_]*$`, and a `message` (`min_length=10`). `DiagnosticCategory` is a string
enum of `agent_error` (the model produced bad output) and `pipeline_limitation` (a
capability was missing), so the two failure modes stay machine-distinguishable.

A supported investigation whose classification returned no finding reports which of the
two applies. Evidence requests left outstanding mean the round ended with the classifier
still waiting, and whether any tool could have served the request is a property of the
pipeline, so that is `hypothesis_unclassified_pending_evidence`. No requests means it
declined without asking, which its task forbids:
`hypothesis_unclassified_without_reason`.

### `AnalysisQuality`

`score` and `acceptance_threshold` (both `0.0 ≤ x ≤ 1.0`) plus `meets_threshold`. Computed
against `report_quality_threshold`; reported, not used to drive a re-run loop.

---

## Example: Creating Models Programmatically

```python
from vdentify.schemas.models import (
    CVSS31Metrics,
    PatchDescription,
    SeverityLevel,
    VulnerabilityReport,
    VulnerabilityReportEntry,
)

report = VulnerabilityReport(
    executive_summary="Analysis reveals a critical path traversal...",
    binary_info="httpd 2.4.49 -> 2.4.50 (ELF x86_64)",
    total_findings=0,  # overwritten by sync_total_findings
    findings=[
        VulnerabilityReportEntry(
            function_name="ap_normalize_path",
            function_address="0x4a1230",
            vulnerability_type="Path Traversal",
            cwe_id="CWE-22",
            root_cause="Insufficient path normalization allows /../ bypass",
            patch_description=PatchDescription(
                what_changed="Added recursive normalization loop",
                how_it_fixes="Ensures all /../ sequences are fully resolved",
            ),
            severity=SeverityLevel.CRITICAL,
            cvss_estimate=9.8,
            cvss_metrics=CVSS31Metrics(
                attack_vector="network",
                attack_complexity="low",
                privileges_required="none",
                user_interaction="none",
                scope="changed",
                confidentiality="high",
                integrity="high",
                availability="high",
            ),
            exploitability="Remote code execution via crafted URI path",
            attack_vectors=["HTTP GET with path traversal payload"],
        )
    ],
    overall_risk_assessment="Critical - immediate patching required",
    recommendations=["Update to patched version", "Deploy WAF rules"],
)

assert report.total_findings == 1
print(report.model_dump_json(indent=2))
```
