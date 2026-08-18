"""Pydantic output models for all CrewAI agent tasks.

These models define the structured output schemas that replace BAML.
CrewAI's `output_pydantic` parameter on Tasks forces the LLM to
return validated, typed data conforming to these schemas.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic.json_schema import SkipJsonSchema

from vdentify.schemas.labels import (
    CHANGE_LABEL_PATTERN,
    HYPOTHESIS_LABEL_PATTERN,
    OPTIONAL_HYPOTHESIS_LABEL_PATTERN,
)

REJECTION_RATIONALE_MIN_CHARS = 20
"""Shortest ``conclusion_reason`` that can justify dismissing a candidate.

Dismissal is terminal for a candidate, so it has to state why the change is
safe rather than assert it. A reason below this length names no operation and
no reason, and the investigation is asked for another round instead.
"""

CAUSAL_CHAIN_MIN_STEPS = 2
"""Ordered steps a hypothesis needs before a finding may be classified from it.

One step is the claim restated. The gate in
:meth:`~vdentify.agents.candidate_pipeline.CandidatePipeline._gate_findings` reads the
same constant, so the conclusion a run reaches and the findings it keeps cannot drift.
"""


# --- Diff Check Agent Output ---


class CandidateFunction(BaseModel):
    """A function pair identified as potentially security-relevant by BinDiff analysis."""

    primary_name: str = Field(description="Function name in vulnerable binary")
    primary_address: str = Field(description="Hex address in vulnerable binary")
    secondary_name: str = Field(description="Function name in patched binary")
    secondary_address: str = Field(description="Hex address in patched binary")
    similarity: float = Field(ge=0.0, le=1.0, description="BinDiff similarity score 0.0-1.0")
    confidence: float = Field(ge=0.0, le=1.0, description="BinDiff confidence score 0.0-1.0")


class UnmatchedFunction(BaseModel):
    """A function present in only one binary version (added or removed by patch)."""

    name: str = Field(description="Function name")
    address: str = Field(description="Hex address")
    binary: Literal["vulnerable", "patched"] = Field(
        description="Binary side containing the function",
    )


class DiffCheckResult(BaseModel):
    """Output of the Diff Check Agent: prioritized list of candidate functions."""

    total_functions: int = Field(description="Total matched functions in diff")
    candidate_functions: list[CandidateFunction] = Field(
        description="Prioritized candidate functions sorted by security relevance",
    )
    unmatched_functions: list[UnmatchedFunction] = Field(
        default_factory=list,
        description="Functions present in only one version (added/removed by patch)",
    )
    summary: str = Field(description="Brief summary of patch scope and characteristics")


# --- CodeQL Query Agent Output ---


class FunctionAnalysisStatus(BaseModel):
    """Extractor outcome for one analysis stage on a function."""

    stage: Literal["decompile", "microcode"]
    status: Literal["success", "failure"]
    error_kind: str = ""
    message: str = ""


class EvidenceReference(BaseModel):
    """Stable reference to evidence retained outside the LLM context."""

    evidence_id: str
    role: Literal["before", "after"]
    function_name: str
    function_address: str
    kind: Literal["decompiled_code", "type_context", "value_flow", "call_edge"]
    line_count: int = Field(default=0, ge=0)
    content_digest: str = ""


StructuredOperationSignal = Literal[
    "arithmetic",
    "call",
    "comparison",
    "control",
    "conversion",
    "loop",
    "memory_access",
    "memory_write",
    "return",
    "update",
]


class StructuredSignalProfile(BaseModel):
    """Side-specific semantic facts derived from changed CTree operations."""

    side: Literal["before", "after"]
    signals: list[StructuredOperationSignal]
    operation_count: int = Field(ge=1)


class CodeDiffHunk(BaseModel):
    """Bounded changed region from paired pseudocode."""

    before_start: int = Field(ge=0)
    before_end: int = Field(ge=0)
    after_start: int = Field(ge=0)
    after_end: int = Field(ge=0)
    lines: list[str]
    truncated: bool = False
    semantic_fingerprint: str = Field(
        default="",
        description=(
            "Opaque fingerprint derived from canonical CTree operations; used "
            "for deterministic grouping and omitted from the LLM context"
        ),
    )
    selection_signals: list[StructuredSignalProfile] = Field(
        default_factory=list,
        description=(
            "Deterministic CTree semantics used only to select candidate-local "
            "analysis procedures; omitted from the LLM evidence context"
        ),
    )


class SemanticChangeInstance(BaseModel):
    """One concrete occurrence of a normalized semantic patch operation."""

    candidate_id: str
    before_start: int = Field(default=0, ge=0)
    before_end: int = Field(default=0, ge=0)
    after_start: int = Field(default=0, ge=0)
    after_end: int = Field(default=0, ge=0)
    representations: list[
        Literal[
            "function",
            "pseudocode",
            "assembly",
            "call_graph",
            "strings",
            "analysis_status",
        ]
    ] = Field(default_factory=list)


class SemanticChangeUnit(BaseModel):
    """Content-addressed semantic operation shared by one or more patch instances."""

    change_id: str
    fingerprint: str
    instances: list[SemanticChangeInstance] = Field(min_length=1)
    occurrence_count: int = Field(ge=1)
    provenance: Literal["normalized_ctree", "representation_delta"]


class FunctionSideEvidence(BaseModel):
    """Compact metadata for one side of a function comparison."""

    role: Literal["before", "after"]
    function_name: str = ""
    function_address: str = ""
    callers: list[str] = Field(default_factory=list)
    callees: list[str] = Field(default_factory=list)
    string_references: list[str] = Field(default_factory=list)
    caller_count: int = Field(default=0, ge=0)
    callee_count: int = Field(default=0, ge=0)
    string_reference_count: int = Field(default=0, ge=0)
    context_truncated: bool = False
    analysis_status: list[FunctionAnalysisStatus] = Field(default_factory=list)
    code_reference: EvidenceReference | None = None
    assembly_digest: str = ""


class FunctionEvidencePair(BaseModel):
    """Compact deterministic evidence supplied to one candidate analysis."""

    candidate_id: str
    similarity: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    before: FunctionSideEvidence | None = None
    after: FunctionSideEvidence | None = None
    structured_diff_hunks: list[CodeDiffHunk] = Field(
        default_factory=list,
        description=(
            "Paired CTree root-operation diff. Lines include the side and instruction "
            "address, and are the structural view of the delta. Local-variable spelling "
            "is normalized across the pair, so differing names denote the same local."
        ),
    )
    changed_evidence: list[
        Literal[
            "function",
            "pseudocode",
            "assembly",
            "call_graph",
            "strings",
            "analysis_status",
        ]
    ] = Field(default_factory=list)
    added_callers: list[str] = Field(default_factory=list)
    removed_callers: list[str] = Field(default_factory=list)
    added_callees: list[str] = Field(default_factory=list)
    removed_callees: list[str] = Field(default_factory=list)
    added_strings: list[str] = Field(default_factory=list)
    removed_strings: list[str] = Field(default_factory=list)
    has_more_structured_diff_hunks: bool = False
    targeted_evidence: list[TargetedEvidence] = Field(default_factory=list)
    change_units: list[SemanticChangeUnit] = Field(default_factory=list)


class UnresolvedFunctionIdentity(BaseModel):
    """A BinExport/BinDiff function selector absent from the CodeQL database."""

    candidate_id: str
    role: Literal["before", "after"]
    selector: str


class EvidenceBundle(BaseModel):
    """Deterministic compact evidence for a candidate frontier."""

    candidates: list[FunctionEvidencePair]
    semantic_noops: list[FunctionEvidencePair] = Field(
        default_factory=list,
        description=(
            "Matched functions with no pseudocode, graph, string, or analysis-status "
            "delta; retained for metrics but excluded from LLM analysis"
        ),
    )
    source_candidate_digest: str = Field(
        default="",
        description="Digest of the unfiltered deterministic candidate batch",
    )
    unresolved_identities: list[UnresolvedFunctionIdentity] = Field(
        default_factory=list,
        description=(
            "BinExport/BinDiff candidate selectors that have no internal CodeQL "
            "function and therefore could not enter analysis"
        ),
    )
    semantic_changes: list[SemanticChangeUnit] = Field(
        default_factory=list,
        description=(
            "Normalized semantic operations across the complete candidate frontier; "
            "repeated inline instances share one change_id"
        ),
    )


class EvidenceRequest(BaseModel):
    """One targeted request emitted by an analyst for missing evidence."""

    kind: Literal[
        "pseudocode",
        "type_context",
        "value_flow",
        "def_use_edges",
        "def_use_summary",
        "call_arguments",
        "callers",
        "callees",
        "call_chain",
        "call_path",
        "assembly_diff",
        "microcode_slice",
        "memory",
        "address_references",
    ]
    role: Literal["before", "after"]
    function_name_or_address: str
    paired_function_name_or_address: str = ""
    source_instruction_address: str = ""
    sink_instruction_address: str = ""
    length: int | None = Field(default=None, ge=1, le=4096)
    max_depth: int | None = Field(default=None, ge=1, le=12)
    reason: str = Field(min_length=10)
    related_functions: list[str] = Field(default_factory=list)


class TargetedEvidence(BaseModel):
    """Bounded tool result produced for one deterministic work order."""

    request: EvidenceRequest
    payload: dict
    evidence_id: str = ""

    @model_validator(mode="after")
    def assign_evidence_id(self) -> TargetedEvidence:
        if self.evidence_id:
            return self
        encoded = json.dumps(
            {
                "request": self.request.model_dump(mode="json"),
                "payload": self.payload,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self.evidence_id = hashlib.sha256(encoded).hexdigest()[:24]
        return self


class HypothesisEvidenceRef(BaseModel):
    """A natural-key citation from one hypothesis to one evidence record.

    Hypotheses cite evidence the same way :class:`StaticEvidenceStep` does: by
    naming the side and the function it came from, never by quoting an opaque
    ``evidence_id``. The pipeline resolves the citation against the records the
    candidate actually owns, so a reference to evidence that was never collected
    contributes nothing rather than fabricating provenance.
    """

    role: Literal["before", "after"]
    function_name: str = Field(
        default="",
        description="Function whose evidence supports this hypothesis",
    )
    function_address: str = Field(
        default="",
        description="Hex address of that function, when known",
    )
    kind: str = Field(
        default="",
        description=(
            "Which record of that function is cited -- pseudocode, type_context, "
            "call_chain, value_flow, and so on. A function usually owns several "
            "at once, so a citation without this names all of them and lets "
            "evidence unrelated to the claim stand behind it. Leave empty only "
            "when the claim genuinely rests on every record of the function"
        ),
    )


class HypothesisRefutation(BaseModel):
    """Withdrawal of an earlier hypothesis that new evidence contradicts.

    The target is named by the label the prompt enumerated;
    :func:`vdentify.cli._resolve_investigation_labels` resolves it to
    ``hypothesis_id``.
    """

    hypothesis_label: str = Field(
        pattern=HYPOTHESIS_LABEL_PATTERN,
        description=(
            "Label of the earlier hypothesis that no longer holds, copied from the "
            "hypothesis history in the task"
        ),
    )
    hypothesis_id: SkipJsonSchema[str] = ""
    reason: str = Field(
        min_length=20,
        description=(
            "Evidence that contradicts the hypothesis. Absence of a demonstrated "
            "exploit is not a contradiction; name the record that disproves it"
        ),
    )


class AnalysisProcedureRefutation(BaseModel):
    """Evidence-backed reason a selected analysis procedure does not apply.

    ``evidence_kind`` separates a refutation from a gap. ``contradictory_evidence``
    means the cited records positively establish a fact that contradicts the
    procedure's application, and ``contradicts_fact`` names that fact. Anything
    short of that — a required representation no tool supplied yet, a body no
    record establishes — is ``absence_of_evidence``: the pipeline keeps such a
    procedure open as unresolved coverage, schedules its deterministic evidence
    frontier, and never lets it close a candidate. A record claiming
    ``contradictory_evidence`` without a named contradicting fact is treated as
    absence of evidence.
    """

    procedure_id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    evidence_kind: Literal["contradictory_evidence", "absence_of_evidence"] = Field(
        default="absence_of_evidence",
        description=(
            "contradictory_evidence only when the cited records positively contradict "
            "the procedure's application; absence_of_evidence when a required "
            "representation has merely not been established yet"
        ),
    )
    contradicts_fact: str = Field(
        default="",
        description=(
            "The specific fact the cited records establish that contradicts the "
            "procedure's application. Required for contradictory_evidence; leave "
            "empty for absence_of_evidence"
        ),
    )
    reason: str = Field(min_length=20)
    evidence_refs: list[HypothesisEvidenceRef] = Field(min_length=1)
    evidence_ids: SkipJsonSchema[list[str]] = Field(default_factory=list)

    @model_validator(mode="after")
    def contradictory_kind_requires_a_named_fact(self) -> AnalysisProcedureRefutation:
        if self.evidence_kind == "contradictory_evidence" and not self.contradicts_fact.strip():
            # Absence of a named contradiction is absence of evidence: the record
            # stays valid, but as an open evaluation instead of a refutation, so a
            # round can never be dismissed on a claim it could not substantiate.
            self.evidence_kind = "absence_of_evidence"
        return self


#: Six, not five: five proposals plus the record for the operation the chain ends
#: at, which :meth:`WeaknessHypothesis.scope_covers_the_chain_terminal` adds when
#: the model left it out. Shared by the answer and the ledger entry it becomes, so
#: a record the one accepts is never a record the other refuses.
MAX_CANDIDATE_CWE_IDS = 6


class HypothesisRevision(BaseModel):
    """One immutable update to an evidence-derived weakness hypothesis."""

    hypothesis_id: str
    action: Literal["propose", "support", "refute"]
    evidence_status: Literal["supported", "unresolved"] = "unresolved"
    claim: str = Field(min_length=10)
    candidate_cwe_ids: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    missing: list[str] = Field(default_factory=list)
    procedure_ids: list[str] = Field(default_factory=list)


class CandidateState(StrEnum):
    PENDING = "pending"
    CONTEXT_READY = "context_ready"
    INVESTIGATING = "investigating"
    VERIFIED = "verified"
    SUPPORTED = "supported"
    REJECTED = "rejected"
    INSUFFICIENT = "insufficient"
    AGENT_ERROR = "agent_error"


class CandidateRunMetrics(BaseModel):
    """Accumulated resource usage for one checkpointable candidate."""

    rounds: int = Field(default=0, ge=0)
    elapsed_seconds: float = Field(default=0.0, ge=0.0)
    tool_calls: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    evidence_records: int = Field(default=0, ge=0)
    hypothesis_revisions: int = Field(default=0, ge=0)


class AnalysisSkillProvenance(BaseModel):
    """One deterministically selected analysis procedure and its exact content."""

    skill_id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    content_digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class CandidateWorkState(BaseModel):
    """Checkpointable state for one deterministic candidate."""

    candidate_id: str
    state: CandidateState = CandidateState.PENDING
    evidence_requests: list[EvidenceRequest] = Field(default_factory=list)
    targeted_evidence: list[TargetedEvidence] = Field(default_factory=list)
    completed_work_orders: list[str] = Field(default_factory=list)
    failure_reason: str = ""
    metrics: CandidateRunMetrics = Field(default_factory=CandidateRunMetrics)
    verified_direct_edges: list[tuple[str, str, str, str, str]] = Field(
        default_factory=list,
    )
    value_flow_paths: list[tuple[str, str, str, str, str]] = Field(
        default_factory=list,
    )
    value_flow_absences: list[tuple[str, str, str, str]] = Field(
        default_factory=list,
        description=(
            "Instruction pairs the def-use query answered by reporting no direct "
            "same-block edge, keyed by role, function address, source, and sink. "
            "The query is deterministic over a fixed database, so asking again "
            "returns the same answer: the pair is settled, not still open"
        ),
    )
    failure_category: Literal["", "agent_error", "pipeline_limitation"] = ""
    hypothesis_ledger: list[HypothesisRevision] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    selected_analysis_skills: list[AnalysisSkillProvenance] = Field(
        default_factory=list,
    )
    gate_rejections: list[str] = Field(
        default_factory=list,
        description=(
            "Why the deterministic finding gate dropped each finding of the previous "
            "round. Carried into the next classification so a retry is told what its "
            "own last answer failed on instead of being asked the same question again"
        ),
    )
    negative_review_rounds: int = Field(
        default=0,
        ge=0,
        description=(
            "Rounds that concluded the change was not security relevant and then "
            "entered negative review. A later round may still report a finding, but "
            "one that contradicts a completed negative review is not self-verifying"
        ),
    )


# --- Function Research Agent Output ---


class CallEdgeEvidence(BaseModel):
    """Evidence for one transition in a reported call chain."""

    caller: str
    callee: str
    #: Addresses identify the two functions; names do not. Two functions can
    #: share a name at different addresses, and a transition recorded by name
    #: alone matched provenance belonging to the other one. Optional because a
    #: claim that omits them is still checkable — the pipeline then requires the
    #: names to resolve to exactly one recorded edge.
    caller_address: str = ""
    callee_address: str = ""
    kind: str = Field(
        description=(
            "Transition kind: direct, callback, interpreter_dispatch, or inferred"
        ),
        pattern="^(direct|callback|interpreter_dispatch|inferred)$",
    )
    evidence: str = Field(
        min_length=10,
        description=(
            "CodeQL edge result for direct calls, or concrete static code evidence "
            "for indirect transitions"
        ),
    )


class StaticEvidenceStep(BaseModel):
    """One ordered static event supporting a local or temporal root cause."""

    role: Literal["before", "after"]
    function_name: str
    function_address: str = ""
    kind: str = Field(
        min_length=2,
        pattern=r"^[a-z][a-z0-9_]*$",
        description=(
            "Evidence event category such as allocation, state_transition, "
            "lifetime, check, dereference, or cleanup"
        ),
    )
    evidence_id: SkipJsonSchema[str] = ""
    description: str = Field(
        min_length=10,
        description="Concrete code-level event and its role in the ordered sequence",
    )


# --- Deep Code Analyst Output (merged Function Research + Code Analysis) ---


class DeepAnalysisEntry(BaseModel):
    """Combined call-chain and code-change analysis for one function."""

    function_name: str
    function_address: str = Field(default="")

    change_description: str = Field(description="What specifically changed in the code")
    reasoning: str = Field(
        description=(
            "Evidence-backed interpretation of the change without a duplicate "
            "security disposition"
        ),
    )
    interesting_patterns: list[str] = Field(default_factory=list)
    summary: str = Field(default="")


class DeepAnalysisResult(BaseModel):
    """Output of the Deep Code Analyst: combined structural + security analysis."""

    analyses: list[DeepAnalysisEntry]
    total_functions_explored: int = Field(default=0)


# --- Vulnerability Analysis Agent Output ---


class SeverityLevel(StrEnum):
    """Qualitative severity levels for an evidence-backed finding."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def __str__(self) -> str:
        return self.value


class WeaknessHypothesis(HypothesisRevision):
    """Current evidence-derived weakness hypothesis awaiting taxonomy comparison."""

    hypothesis_id: SkipJsonSchema[str] = ""
    refines: str = Field(
        default="",
        pattern=OPTIONAL_HYPOTHESIS_LABEL_PATTERN,
        description=(
            "Label of the earlier hypothesis this claim continues, when it refines "
            "one from the hypothesis history. Empty for a claim proposed here for "
            "the first time"
        ),
    )
    action: SkipJsonSchema[Literal["propose", "support", "refute"]] = "support"
    evidence_status: Literal["supported", "unresolved"] = Field(
        description=(
            "supported only when every semantic edge required by this hypothesis "
            "is established; unresolved when a concrete operation and invariant "
            "relationship exist but a required semantic edge remains missing"
        ),
    )
    claim: str = Field(
        min_length=10,
        description="The detailed claim regarding what the vulnerability is, its effect, and the causal chain.",
    )
    candidate_cwe_ids: list[str] = Field(
        default_factory=list,
        description=(
            "Plausible CWE identifiers to compare after evidence analysis; these are "
            "hypotheses, not final classifications."
        ),
    )
    evidence: list[str] = Field(
        default_factory=list,
        description="List of evidence strings or references supporting this hypothesis.",
    )
    missing: list[str] = Field(
        default_factory=list,
        description="List of strings describing what evidence is missing to fully support this claim.",
    )
    procedure_ids: list[str] = Field(
        default_factory=list,
        description=(
            "Pre-activated analysis procedures whose proof obligations this "
            "hypothesis evaluates"
        ),
    )

    @field_validator("candidate_cwe_ids")
    @classmethod
    def validate_candidate_cwe_ids(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            match = re.fullmatch(r"CWE-0*([0-9]+)", value, flags=re.IGNORECASE)
            if match is None:
                msg = f"Invalid CWE hypothesis: {value!r}"
                raise ValueError(msg)
            canonical = f"CWE-{int(match.group(1))}"
            if canonical not in normalized:
                normalized.append(canonical)
        return normalized

    @model_validator(mode="after")
    def supported_status_requires_a_complete_claim(self) -> WeaknessHypothesis:
        if self.evidence_status == "supported" and self.missing:
            self.evidence_status = "unresolved"
        return self

    @model_validator(mode="after")
    def assign_hypothesis_id(self) -> WeaknessHypothesis:
        if not self.hypothesis_id:
            encoded = json.dumps(
                {"claim": self.claim},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            self.hypothesis_id = hashlib.sha256(encoded).hexdigest()[:24]
        return self


class CandidateInvestigation(BaseModel):
    """Evidence-first candidate result produced before formal classification."""

    candidate_id: SkipJsonSchema[str] = ""
    summary: str = Field(default="", description="Summary of the investigation findings.")
    weakness_hypotheses: list[WeaknessHypothesis] = Field(default_factory=list)
    evidence_requests: list[EvidenceRequest] = Field(default_factory=list)
    conclusion: Literal["supported", "rejected", "unresolved"] = "unresolved"
    conclusion_reason: str = ""
    conclusion_evidence_ids: SkipJsonSchema[list[str]] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_conclusion(self) -> CandidateInvestigation:
        if any(
            h.evidence_status == "supported" for h in self.weakness_hypotheses
        ):
            self.conclusion = "supported"
            return self
        if self.evidence_requests or self.weakness_hypotheses:
            self.conclusion = "unresolved"
            return self
        if self.conclusion != "rejected":
            self.conclusion = "unresolved"
        return self


class VulnerabilityFinding(BaseModel):
    """A classified vulnerability finding with full assessment."""

    function_name: str
    function_address: str
    hypothesis_label: str = Field(
        default="",
        pattern=OPTIONAL_HYPOTHESIS_LABEL_PATTERN,
        description=(
            "Label of the investigation hypothesis this finding classifies, copied "
            "from the investigation's hypothesis list"
        ),
    )
    # Resolved from hypothesis_label in code. _gate_findings and _merge_assessments
    # key on this digest, and drop a finding whose digest resolves to nothing.
    hypothesis_id: SkipJsonSchema[str] = ""
    vulnerability_type: str = Field(
        min_length=3,
        description="Evidence-derived weakness classification",
    )
    cwe_id: str = Field(description="CWE identifier selected after taxonomy comparison")
    root_cause: str = Field(
        min_length=10,
        description="Specific coding error enabling the vulnerability",
    )
    severity: SeverityLevel
    exploitability: str = Field(
        min_length=5,
        description="Demonstrated effect, feasible primitive, and remaining uncertainty",
    )
    attack_vectors: list[str] = Field(
        min_length=1, description="Potential attack vectors",
    )
    confidence: float = Field(
        ge=0.0, le=1.0, description="Agent confidence in this classification",
    )
    analysis_status: SkipJsonSchema[Literal["supported", "unresolved"]] = "unresolved"
    source_function: str | None = Field(
        default=None,
        description="Evidence-backed external influence entry point",
    )
    sink_function: str | None = Field(
        default=None,
        description="Evidence-backed operation where the relevant effect occurs",
    )
    source_instruction_address: str | None = Field(
        default=None,
        description=(
            "Instruction address for the local value-flow source inside this finding's "
            "function"
        ),
    )
    sink_instruction_address: str | None = Field(
        default=None,
        description=(
            "Instruction address for the local value-flow sink inside this finding's "
            "function"
        ),
    )
    call_chain: list[str] = Field(
        default_factory=list,
        description=(
            "Ordered reachability chain relevant to the finding. This is not a "
            "substitute for value-flow evidence and need not begin at source_function "
            "or end at sink_function"
        ),
    )
    edge_evidence: list[CallEdgeEvidence] = Field(
        default_factory=list,
        description="One evidence record for each adjacent pair in call_chain",
    )
    ordered_evidence: list[StaticEvidenceStep] = Field(
        default_factory=list,
        description=(
            "Ordered static events for local, temporal, lifetime, and state bugs "
            "that are not naturally represented as source-to-sink flow"
        ),
    )
    feature_context: str = Field(
        default="",
        description=(
            "Application feature or subsystem affected by the code change; "
            "keep impact claims separate from subsystem identification"
        ),
    )
    trigger_analysis: str = Field(
        default="",
        description=(
            "How to trigger this vulnerability: entry point, prerequisite state, "
            "required authentication, and minimum input sequence to reach the "
            "vulnerable code path. Empty if trigger path is unknown."
        ),
    )
    # Copied from this finding's CweAdjudication by
    # vdentify.agents.evidence_binding, never authored here: the classifier decides
    # the chain once, and re-asking for it on the finding would let a second draw
    # disagree with the adjudication the pipeline validated.
    cwe_chain: SkipJsonSchema[list[CweChainLink]] = Field(
        default_factory=list,
        description="Weakness layers of this finding's causal chain, root cause first",
    )

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, v: str) -> str:
        if not re.match(r"^CWE-\d{1,5}$", v):
            msg = f"Invalid CWE format: {v!r} (expected CWE-NNN)"
            raise ValueError(msg)
        return v

class VulnAnalysisResult(BaseModel):
    """Output of the Vulnerability Analysis Agent: classified findings."""

    findings: list[VulnerabilityFinding]


CWE_CHAIN_ROLE_ORDER = ("root_cause", "intermediate", "impact")
"""Causal order of the layers one weakness chain can carry.

A chain runs from the earliest demonstrated weakness that creates the invalid
state, through whatever distinct mechanism propagates or transforms it, to the
operation the last established step performs. Linking the roles in that fixed
order is what lets a reader tell a root cause from the effect it leads to
without re-reading the rationale of every link.
"""


class CweChainLink(BaseModel):
    """One weakness layer along an established causal chain.

    A chain that is compressed into a single taxonomy decision loses whichever
    layers were not selected. One measured candidate established an unchecked
    modifier quantity, a size calculation that accounted for it inconsistently,
    and a write past the resulting extent — three distinct weakness semantics
    with three distinct records — and the report could name only one of them.
    Splitting them into competing hypotheses instead is worse: the deterministic
    gate reads two readings of one semantic change as rivals and drops all but
    the best-supported, so the chain would be lost there rather than here.
    """

    role: Literal["root_cause", "intermediate", "impact"] = Field(
        description=(
            "This layer's place in the causal chain: root_cause for the earliest "
            "demonstrated weakness creating the invalid state, intermediate for a "
            "distinct demonstrated weakness that propagates or transforms it, "
            "impact for the most downstream demonstrated weakness the chain performs"
        ),
    )
    cwe_id: str = Field(
        description="Taxonomy record matching this layer alone, not the chain as a whole",
    )
    rationale: str = Field(
        min_length=10,
        description="Why this record matches the named steps and not a neighbouring one",
    )

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_id(cls, value: str) -> str:
        if re.fullmatch(r"CWE-\d{1,5}", value) is None:
            msg = "CWE adjudication IDs must use CWE-NNN format"
            raise ValueError(msg)
        return value


class CweAdjudication(BaseModel):
    """Taxonomy decision anchored to an evidence-supported causal hypothesis."""

    hypothesis_label: str = Field(
        pattern=OPTIONAL_HYPOTHESIS_LABEL_PATTERN,
        description=(
            "Label of the hypothesis this decision classifies, copied from the "
            "investigation's hypothesis list"
        ),
    )
    # The field carries no default, so the response schema still requires the
    # classifier to emit it; only the value the pipeline itself writes back once the
    # label has been resolved into ``hypothesis_id`` is additionally accepted.
    # Requiring a live label here as well meant a checkpointed assessment could not
    # be read back, because reloading it re-validated a field the pipeline had
    # already consumed. An adjudication that arrives without a label is refused by
    # the classification guardrail, where the retry can name the valid labels.
    hypothesis_id: SkipJsonSchema[str] = ""
    decision: Literal["selected", "insufficient_evidence", "taxonomy_gap"]
    selected_cwe_id: str | None = Field(
        default=None,
        description=(
            "For decision=selected, the most downstream demonstrated reportable "
            "weakness in the hypothesis' causal chain, or its established "
            "specialization. Null for every non-selected decision"
        ),
    )
    cwe_chain: list[CweChainLink] = Field(
        default_factory=list,
        description=(
            "The weakness layers of one established causal chain, ordered from root "
            "cause toward the selected layer. Emit links only for layers whose "
            "semantics are distinct and demonstrated; the final link is the selected record, and "
            "an earlier link never invents a weakness the evidence did not establish. "
            "Leave empty for a hypothesis with a single demonstrated layer"
        ),
    )
    rejected_cwe_ids: list[str] = Field(
        default_factory=list,
        description=(
            "Alternative readings of one causal layer that the evidence does not "
            "support. A record kept in cwe_chain is an earlier weakness, not a "
            "rejected alternative, and never belongs here"
        ),
    )
    evidence_ids: SkipJsonSchema[list[str]] = Field(default_factory=list)
    rationale: str = Field(min_length=20)

    @model_validator(mode="before")
    @classmethod
    def restore_checkpoint_decision(cls, value: Any) -> Any:
        """Read checkpoints written before adjudications carried an explicit decision."""
        if isinstance(value, dict) and "decision" not in value:
            selected = value.get("selected_cwe_id")
            if isinstance(selected, str) and re.fullmatch(r"CWE-\d{1,5}", selected):
                return {**value, "decision": "selected"}
        return value

    @field_validator("rejected_cwe_ids")
    @classmethod
    def validate_rejected_cwe_ids(cls, values: list[str]) -> list[str]:
        if any(re.fullmatch(r"CWE-\d{1,5}", value) is None for value in values):
            msg = "CWE adjudication IDs must use CWE-NNN format"
            raise ValueError(msg)
        return values

    @model_validator(mode="after")
    def validate_distinct_alternatives(self) -> CweAdjudication:
        if self.decision == "selected":
            if (
                self.selected_cwe_id is None
                or re.fullmatch(r"CWE-\d{1,5}", self.selected_cwe_id) is None
            ):
                msg = "A selected decision requires a valid CWE-NNN selected_cwe_id"
                raise ValueError(msg)
        else:
            if self.selected_cwe_id is not None:
                msg = f"A {self.decision} decision must not select a CWE"
                raise ValueError(msg)
            if self.cwe_chain:
                msg = "A non-selected adjudication cannot carry a CWE chain"
                raise ValueError(msg)
            return self
        if self.selected_cwe_id in self.rejected_cwe_ids:
            msg = "Selected CWE cannot also be a rejected alternative"
            raise ValueError(msg)
        if not self.cwe_chain:
            return self
        chain_ids = [link.cwe_id for link in self.cwe_chain]
        if len(set(chain_ids)) != len(chain_ids):
            msg = "A CWE record can hold a causal chain layer only once"
            raise ValueError(msg)
        ranks = [CWE_CHAIN_ROLE_ORDER.index(link.role) for link in self.cwe_chain]
        if ranks != sorted(ranks):
            msg = "A causal chain is ordered from root cause toward impact"
            raise ValueError(msg)
        roots = [link for link in self.cwe_chain if link.role == "root_cause"]
        impacts = [link for link in self.cwe_chain if link.role == "impact"]
        if len(roots) > 1:
            msg = "A causal chain names at most one root-cause layer"
            raise ValueError(msg)
        if len(impacts) > 1:
            msg = "A causal chain names at most one impact layer"
            raise ValueError(msg)
        selected_layer = impacts[0] if impacts else self.cwe_chain[-1]
        if selected_layer.cwe_id != self.selected_cwe_id:
            msg = "The final selected layer of the causal chain is the selected CWE"
            raise ValueError(msg)
        rejected_layers = sorted(set(chain_ids) & set(self.rejected_cwe_ids))
        if rejected_layers:
            msg = (
                "A causal chain layer is an earlier weakness, not a rejected "
                f"alternative: {', '.join(rejected_layers)}"
            )
            raise ValueError(msg)
        return self


class CandidateAssessment(BaseModel):
    """Checkpointable output of one isolated candidate analysis."""

    candidate_id: str
    analyses: list[DeepAnalysisEntry]
    findings: list[VulnerabilityFinding]
    evidence_requests: list[EvidenceRequest] = Field(default_factory=list)
    weakness_hypotheses: list[WeaknessHypothesis] = Field(default_factory=list)
    # Carried through from the investigation, never authored by the classifier:
    # withdrawing a hypothesis is an evidence decision, not a taxonomy decision.
    hypothesis_refutations: SkipJsonSchema[list[HypothesisRefutation]] = Field(
        default_factory=list,
    )
    procedure_refutations: SkipJsonSchema[list[AnalysisProcedureRefutation]] = Field(
        default_factory=list,
    )
    conclusion: Literal["supported", "rejected", "unresolved"] = "unresolved"
    conclusion_reason: str = ""
    conclusion_evidence_ids: SkipJsonSchema[list[str]] = Field(default_factory=list)
    cwe_adjudications: list[CweAdjudication] = Field(default_factory=list)


class CandidateClassification(BaseModel):
    """What the taxonomy stage alone contributes to a candidate's assessment.

    The classifier used to return a whole :class:`CandidateAssessment`, including
    the analyses, hypotheses, and conclusion the investigation had already
    established — all of which the pipeline overwrote from the investigation
    immediately afterwards. Re-deriving them cost tokens, widened the schema the
    model had to satisfy, and invited the classifier to quietly reword an
    evidence decision that was not its to make.

    ``candidate_id`` is stamped in code for the reason given on
    :class:`CandidateInvestigation`.
    """

    candidate_id: SkipJsonSchema[str] = ""
    findings: list[VulnerabilityFinding] = Field(
        default_factory=list,
        description=(
            "One finding per evidence-backed hypothesis that a taxonomy record "
            "matches. Empty when the evidence cannot distinguish the candidates"
        ),
    )
    cwe_adjudications: list[CweAdjudication] = Field(
        default_factory=list,
        description=(
            "Exactly one taxonomy decision per finding-shape-ready retained hypothesis, "
            "keyed by its hypothesis_label"
        ),
    )

    @model_validator(mode="after")
    def validate_selected_findings(self) -> CandidateClassification:
        selected_labels = {
            adjudication.hypothesis_label
            for adjudication in self.cwe_adjudications
            if adjudication.decision == "selected"
        }
        finding_labels = {finding.hypothesis_label for finding in self.findings}
        if finding_labels != selected_labels:
            msg = "Findings must correspond exactly to selected CWE adjudications"
            raise ValueError(msg)
        return self


# --- Report Writer Agent Output ---


class PatchDescription(BaseModel):
    """Description of how a patch addresses a vulnerability."""

    what_changed: str = Field(description="Summary of the code change")
    how_it_fixes: str = Field(
        description="How the patch addresses the vulnerability",
    )


class VulnerabilityReportEntry(BaseModel):
    """A single entry in the final vulnerability report."""

    function_name: str
    function_address: str
    vulnerability_type: str = Field(min_length=3)
    cwe_id: str
    root_cause: str = Field(min_length=10)
    patch_description: PatchDescription
    severity: SeverityLevel
    exploitability: str = Field(min_length=5)
    attack_vectors: list[str] = Field(min_length=1)
    # Worded as on VulnerabilityFinding, which these are copied from: a static edge is
    # provenance for a step, not proof of attacker control.
    source_function: str | None = Field(
        default=None,
        description="Evidence-backed external influence entry point",
    )
    sink_function: str | None = Field(
        default=None,
        description="Evidence-backed operation where the relevant effect occurs",
    )
    source_instruction_address: str | None = Field(
        default=None,
        description="Instruction address for the local value-flow source",
    )
    sink_instruction_address: str | None = Field(
        default=None,
        description="Instruction address for the local value-flow sink",
    )
    call_chain: list[str] = Field(
        default_factory=list,
        description=(
            "Ordered reachability chain relevant to the finding; source/sink "
            "semantics are established separately by value-flow evidence"
        ),
    )
    edge_evidence: list[CallEdgeEvidence] = Field(
        default_factory=list,
        description="Evidence and dispatch kind for every call-chain transition",
    )
    ordered_evidence: list[StaticEvidenceStep] = Field(
        default_factory=list,
        description="Ordered static events supporting a local or temporal root cause",
    )
    confidence: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Agent confidence in this classification (0.0-1.0)",
    )
    analysis_status: SkipJsonSchema[Literal["supported", "unresolved"]] = "unresolved"
    feature_context: str = Field(
        default="",
        description=(
            "Application feature or subsystem affected by the code change"
        ),
    )
    trigger_analysis: str = Field(
        default="",
        description="How to trigger this vulnerability from external input.",
    )
    # Re-pinned from the source finding by vdentify.cli, as the other evidence
    # fields are. The report stage narrates; it does not redraw taxonomy.
    cwe_chain: SkipJsonSchema[list[CweChainLink]] = Field(
        default_factory=list,
        description="Weakness layers of this finding's causal chain, root cause first",
    )

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, v: str) -> str:
        if not re.match(r"^CWE-\d{1,5}$", v):
            msg = f"Invalid CWE format: {v!r} (expected CWE-NNN)"
            raise ValueError(msg)
        return v

class DiagnosticCategory(StrEnum):
    """Origin of an analysis diagnostic."""

    AGENT_ERROR = "agent_error"
    PIPELINE_LIMITATION = "pipeline_limitation"


class AnalysisDiagnostic(BaseModel):
    """Machine-readable distinction between bad output and missing capability."""

    category: DiagnosticCategory
    code: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    message: str = Field(min_length=10)


class AnalysisQuality(BaseModel):
    """Final evidence-aware report quality relative to the configured gate."""

    score: float = Field(ge=0.0, le=1.0)
    acceptance_threshold: float = Field(ge=0.0, le=1.0)
    meets_threshold: bool


class VulnerabilityReport(BaseModel):
    """Structured report completed by deterministic provenance and quality gates."""

    executive_summary: str = Field(
        description="High-level summary of all findings",
    )
    binary_info: str = Field(description="Target binary metadata")
    total_findings: int
    findings: list[VulnerabilityReportEntry]
    overall_risk_assessment: str
    recommendations: list[str] = Field(default_factory=list)
    analysis_diagnostics: SkipJsonSchema[list[AnalysisDiagnostic]] = Field(
        default_factory=list,
        description=(
            "Detected agent-output errors and pipeline capability limitations"
        ),
    )
    analysis_quality: SkipJsonSchema[AnalysisQuality | None] = Field(
        default=None,
        description="Final quality score after evidence gating and refinement",
    )
    unresolved_hypotheses: SkipJsonSchema[int] = Field(default=0, ge=0)
    unresolved_hypothesis_summaries: SkipJsonSchema[list[str]] = Field(
        default_factory=list,
        description="Short descriptions of retained hypotheses that still need evidence",
    )
    analysis_incomplete: SkipJsonSchema[bool] = False

    @model_validator(mode="after")
    def sync_total_findings(self) -> VulnerabilityReport:
        """Ensure total_findings matches the actual findings list length."""
        self.total_findings = len(self.findings)
        return self
