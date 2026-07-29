"""Pydantic output models for all CrewAI agent tasks.

These models define the structured output schemas that replace BAML.
CrewAI's `output_pydantic` parameter on Tasks forces the LLM to
return validated, typed data conforming to these schemas.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic.json_schema import SkipJsonSchema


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
        description="Binary side containing the function"
    )


class DiffCheckResult(BaseModel):
    """Output of the Diff Check Agent: prioritized list of candidate functions."""

    total_functions: int = Field(description="Total matched functions in diff")
    candidate_functions: list[CandidateFunction] = Field(
        description="Prioritized candidate functions sorted by security relevance"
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


class CodeDiffHunk(BaseModel):
    """Bounded changed region from paired pseudocode."""

    before_start: int = Field(ge=0)
    before_end: int = Field(ge=0)
    after_start: int = Field(ge=0)
    after_end: int = Field(ge=0)
    lines: list[str]
    truncated: bool = False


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
    provenance: Literal["normalized_pseudocode", "representation_delta"]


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
    diff_hunks: list[CodeDiffHunk] = Field(default_factory=list)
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
    has_more_diff_hunks: bool = False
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
        "code_slice",
        "type_context",
        "value_flow",
        "callers",
        "callees",
        "call_chain",
        "assembly_diff",
        "microcode_slice",
        "memory",
        "address_references",
    ]
    role: Literal["before", "after"]
    function_name_or_address: str
    paired_function_name_or_address: str = ""
    length: int | None = Field(default=None, ge=1, le=4096)
    start_line: int = Field(default=1, ge=1)
    line_count: int = Field(default=80, ge=1, le=200)
    reason: str = Field(min_length=10)
    related_functions: list[str] = Field(default_factory=list)
    obligation_id: str = Field(
        default="",
        description="Proof obligation that requires this evidence",
    )


class TargetedEvidence(BaseModel):
    """Bounded tool result produced for one deterministic work order."""

    request: EvidenceRequest
    payload: dict
    evidence_id: str = ""

    @model_validator(mode="after")
    def assign_evidence_id(self) -> "TargetedEvidence":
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


class ChangeCoverage(BaseModel):
    """Evidence-backed disposition of one semantic change unit."""

    change_id: str
    status: Literal["unresolved", "supports", "non_security"]
    operation_kind: Literal[
        "unknown",
        "control_flow",
        "memory_access",
        "memory_lifetime",
        "arithmetic",
        "type_conversion",
        "resource_state",
        "call_target",
        "data_representation",
        "other",
    ] = "unknown"
    control_flow_effect: Literal[
        "unresolved",
        "not_present",
        "preserved",
        "changed",
    ] = "unresolved"
    memory_effect: Literal[
        "unresolved",
        "not_present",
        "preserved",
        "changed",
    ] = "unresolved"
    evidence_ids: list[str] = Field(
        default_factory=list,
        description=(
            "Evidence record IDs from the supplied evidence ledger; never a "
            "semantic change_id"
        ),
    )
    rationale: str = Field(min_length=10)

    @model_validator(mode="after")
    def validate_negative_proof(self) -> "ChangeCoverage":
        if self.status == "non_security" and (
            self.operation_kind == "unknown"
            or self.control_flow_effect == "unresolved"
            or self.memory_effect == "unresolved"
        ):
            raise ValueError(
                "non_security coverage requires an inspected operation and resolved "
                "control-flow and memory effects"
            )
        return self


class ProofObligation(BaseModel):
    """A concrete evidence requirement that gates candidate adjudication."""

    obligation_id: str
    kind: Literal[
        "change_coverage",
        "root_cause",
        "causal_chain",
        "primitive",
        "reachability",
        "value_flow",
        "classification",
    ]
    change_id: str = ""
    hypothesis_id: str = ""
    status: Literal["open", "satisfied", "blocked"] = "open"
    evidence_ids: list[str] = Field(default_factory=list)
    description: str = Field(min_length=10)


class HypothesisRevision(BaseModel):
    """One immutable update to an evidence-derived weakness hypothesis."""

    hypothesis_id: str
    action: Literal["propose", "support", "refute", "supersede"]
    invariant: str = Field(min_length=10)
    causal_operation: str = Field(min_length=5)
    exploitation_primitive: str = Field(default="")
    demonstrated_effect: str = Field(min_length=5)
    causal_chain: list[str] = Field(default_factory=list)
    candidate_cwe_ids: list[str] = Field(min_length=1, max_length=5)
    change_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    supersedes: list[str] = Field(default_factory=list)
    uncertainty: str = ""


class CandidateState(str, Enum):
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
    semantic_changes_covered: int = Field(default=0, ge=0)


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
        default_factory=list
    )
    value_flow_functions: list[tuple[str, str, str]] = Field(default_factory=list)
    failure_category: Literal["", "agent_error", "pipeline_limitation"] = ""
    hypothesis_ledger: list[HypothesisRevision] = Field(default_factory=list)
    change_coverage: list[ChangeCoverage] = Field(default_factory=list)
    proof_obligations: list[ProofObligation] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    progress_digest: str = ""


class FunctionContext(BaseModel):
    """Semantic context extracted for a candidate function from CodeQL databases."""

    function_name: str
    address: str
    patched_function_name: str = ""
    patched_address: str = ""
    vuln_decompiled_code: str = Field(
        description="Decompiled C pseudo-code from vulnerable version"
    )
    patched_decompiled_code: str = Field(
        description="Decompiled C pseudo-code from patched version"
    )
    callers: list[str] = Field(
        default_factory=list,
        description="Functions that call the vulnerable function",
    )
    callees: list[str] = Field(
        default_factory=list,
        description="Functions called by the vulnerable function",
    )
    string_references: list[str] = Field(
        default_factory=list,
        description="String literals referenced by the vulnerable function",
    )
    patched_callers: list[str] = Field(default_factory=list)
    patched_callees: list[str] = Field(default_factory=list)
    patched_string_references: list[str] = Field(default_factory=list)
    vulnerable_code_truncated: bool = False
    patched_code_truncated: bool = False
    vulnerable_analysis_status: list[FunctionAnalysisStatus] = Field(
        default_factory=list,
        description="Extractor outcomes for the vulnerable function",
    )
    patched_analysis_status: list[FunctionAnalysisStatus] = Field(
        default_factory=list,
        description="Extractor outcomes for the patched function",
    )
    context_changes: list[str] = Field(
        default_factory=list,
        description="Changed evidence categories retained beyond the pseudocode diff",
    )
    caller_chain: list[str] = Field(
        default_factory=list,
        description=(
            "All traced caller chains from entry points to this function, "
            "deduplicated and ranked by structural directness."
        ),
    )
    callee_chain: list[str] = Field(
        default_factory=list,
        description=(
            "All traced callee chains from this function to downstream sinks, "
            "deduplicated and ranked by structural directness."
        ),
    )
    code_diff: str = Field(
        default="",
        description="Unified diff between vulnerable and patched decompiled code",
    )
    feature_context: str = Field(
        default="",
        description=(
            "Application feature context derived from web search grounding. "
            "Maps the function to a high-level application capability, e.g. "
            "'scripting engine — script parsing and compilation' or "
            "'network server — client request handling'."
        ),
    )


class CodeQLQueryResult(BaseModel):
    """Output of the CodeQL Query Agent: semantic context for all candidate functions."""

    function_contexts: list[FunctionContext]


# --- Function Research Agent Output ---


class CallEdgeEvidence(BaseModel):
    """Evidence for one transition in a reported call chain."""

    caller: str
    callee: str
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
    evidence_id: str = Field(
        min_length=8,
        description="Stable EvidenceReference identifier supporting this event",
    )
    description: str = Field(
        min_length=10,
        description="Concrete code-level event and its role in the ordered sequence",
    )


class DataFlowPath(BaseModel):
    """A single traced data flow path from source to sink."""

    source_function: str = Field(
        description="Evidence-backed entry point where external influence enters"
    )
    sink_function: str = Field(
        description="Evidence-backed operation where the relevant effect occurs"
    )
    call_chain: list[str] = Field(
        min_length=2,
        description=(
            "Complete ordered list of functions from source to sink"
        ),
    )
    edge_evidence: list[CallEdgeEvidence] = Field(
        default_factory=list,
        description="One evidence record for each adjacent pair in call_chain",
    )
    taint_description: str = Field(
        description=(
            "How attacker-controlled data transforms through each hop: "
            "what variable/argument carries the taint at each step"
        ),
    )
    reaches_vuln_function: bool = Field(
        default=True,
        description="Whether this path passes through the candidate vulnerability function",
    )
    confidence: float = Field(
        ge=0.0, le=1.0,
        description="Confidence that this path is reachable with attacker-controlled data",
    )


class CallChainAnalysis(BaseModel):
    """Deep-dive research result for a single candidate function."""

    function_name: str
    function_address: str = Field(default="")
    data_flow_paths: list[DataFlowPath] = Field(
        default_factory=list,
        description="All traced source→sink paths through or near this function",
    )
    callers_explored: list[str] = Field(
        default_factory=list,
        description="All caller functions explored during deep tracing (by name)",
    )
    callees_explored: list[str] = Field(
        default_factory=list,
        description="All callee functions explored during deep tracing (by name)",
    )
    max_caller_depth: int = Field(
        default=0,
        description="Maximum depth reached tracing callers upward",
    )
    max_callee_depth: int = Field(
        default=0,
        description="Maximum depth reached tracing callees downward",
    )
    interesting_patterns: list[str] = Field(
        default_factory=list,
        description="Notable relationships reconstructed from candidate evidence",
    )
    summary: str = Field(
        description=(
            "Concise summary of the research findings for this function: "
            "the changed invariant, relevant paths or sequences, demonstrated effect, "
            "constraints, and unresolved evidence gaps"
        ),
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
        )
    )
    needs_more_context: bool = Field(default=False)
    additional_functions_needed: list[str] = Field(default_factory=list)

    # From CallChainAnalysis
    data_flow_paths: list[DataFlowPath] = Field(default_factory=list)
    callers_explored: list[str] = Field(default_factory=list)
    callees_explored: list[str] = Field(default_factory=list)
    max_caller_depth: int = Field(default=0)
    max_callee_depth: int = Field(default=0)
    interesting_patterns: list[str] = Field(default_factory=list)
    summary: str = Field(default="")


class DeepAnalysisResult(BaseModel):
    """Output of the Deep Code Analyst: combined structural + security analysis."""

    analyses: list[DeepAnalysisEntry]
    total_functions_explored: int = Field(default=0)


# --- Vulnerability Analysis Agent Output ---


class SeverityLevel(str, Enum):
    """CVSS-aligned severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def __str__(self) -> str:
        return self.value


class CVSS31Metrics(BaseModel):
    """Agent-selected CVSS metrics; the numeric score is computed in code."""

    attack_vector: Literal["network", "adjacent", "local", "physical"]
    attack_complexity: Literal["low", "high"]
    privileges_required: Literal["none", "low", "high"]
    user_interaction: Literal["none", "required"]
    scope: Literal["unchanged", "changed"]
    confidentiality: Literal["none", "low", "high"]
    integrity: Literal["none", "low", "high"]
    availability: Literal["none", "low", "high"]


class WeaknessHypothesis(HypothesisRevision):
    """Evidence-derived weakness hypothesis awaiting taxonomy comparison."""

    hypothesis_id: str = ""
    action: Literal["propose", "support", "refute", "supersede"] = "propose"
    invariant: str = Field(
        min_length=10,
        description="Security invariant that the before/after evidence may establish",
    )
    causal_operation: str = Field(
        min_length=5,
        description="Operation or state transition that may violate the invariant",
    )
    exploitation_primitive: str = Field(
        default="",
        description="Concrete operation capability established by static evidence",
    )
    demonstrated_effect: str = Field(
        min_length=5,
        description="Effect directly supported by the current static evidence",
    )
    causal_chain: list[str] = Field(
        default_factory=list,
        description="Ordered evidence-backed steps from invariant violation to effect",
    )
    candidate_cwe_ids: list[str] = Field(
        min_length=1,
        max_length=5,
        description=(
            "Plausible CWE identifiers to compare after evidence analysis; these are "
            "hypotheses, not final classifications"
        ),
    )
    change_ids: list[str] = Field(
        default_factory=list,
        description="Semantic change units participating in this causal hypothesis",
    )
    uncertainty: str = Field(
        default="",
        description="Evidence gap that distinguishes the proposed classifications",
    )
    evidence_ids: list[str] = Field(
        default_factory=list,
        description="Evidence records supporting this revision",
    )
    supersedes: list[str] = Field(
        default_factory=list,
        description="Earlier hypothesis IDs explicitly replaced by this revision",
    )

    @field_validator("candidate_cwe_ids")
    @classmethod
    def validate_candidate_cwe_ids(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            match = re.fullmatch(r"CWE-0*([0-9]+)", value, flags=re.IGNORECASE)
            if match is None:
                raise ValueError(f"Invalid CWE hypothesis: {value!r}")
            canonical = f"CWE-{int(match.group(1))}"
            if canonical not in normalized:
                normalized.append(canonical)
        return normalized

    @model_validator(mode="after")
    def assign_hypothesis_id(self) -> "WeaknessHypothesis":
        if not self.hypothesis_id:
            encoded = json.dumps(
                {
                    "invariant": self.invariant,
                    "causal_operation": self.causal_operation,
                    "demonstrated_effect": self.demonstrated_effect,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            self.hypothesis_id = hashlib.sha256(encoded).hexdigest()[:24]
        if self.action in {"refute", "supersede"} and not self.evidence_ids:
            raise ValueError(
                f"{self.action} hypothesis revision requires contradictory evidence"
            )
        if self.action == "supersede" and not self.supersedes:
            raise ValueError("supersede hypothesis revision requires supersedes IDs")
        return self


class CandidateInvestigation(BaseModel):
    """Evidence-first candidate result produced before formal classification."""

    candidate_id: str
    analyses: list[DeepAnalysisEntry]
    weakness_hypotheses: list[WeaknessHypothesis] = Field(default_factory=list)
    evidence_requests: list[EvidenceRequest] = Field(default_factory=list)
    change_coverage: list[ChangeCoverage] = Field(default_factory=list)


class CorrelatedComponent(BaseModel):
    """One candidate finding subsumed by a cross-function correlated finding.

    The fields together form the identity of the subsumed candidate finding
    (function name, address, vulnerability type, CWE, and verification state) so
    the report-provenance gate can match each component to exactly one candidate
    finding and reject fabricated components.
    """

    function_name: str
    function_address: str
    vulnerability_type: str = Field(
        min_length=3, description="Vulnerability type of the subsumed candidate finding"
    )
    cwe_id: str = Field(description="CWE of the subsumed candidate finding")
    verified: bool = Field(
        default=False, description="Verification state of the subsumed candidate finding"
    )

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, v: str) -> str:
        if not re.match(r"^CWE-\d{1,5}$", v):
            raise ValueError(f"Invalid CWE format: {v!r} (expected CWE-NNN)")
        return v


class VulnerabilityFinding(BaseModel):
    """A classified vulnerability finding with full assessment."""

    function_name: str
    function_address: str
    hypothesis_id: str = Field(
        default="",
        description="Evidence-ledger hypothesis selected for this finding",
    )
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
    cvss_estimate: float = Field(
        ge=0.0, le=10.0, description="Estimated CVSS 3.1 base score"
    )
    cvss_metrics: CVSS31Metrics = Field(
        description="CVSS 3.1 metrics used for deterministic score calculation",
    )
    exploitability: str = Field(
        min_length=5,
        description="Demonstrated effect, feasible primitive, and remaining uncertainty",
    )
    attack_vectors: list[str] = Field(
        min_length=1, description="Potential attack vectors"
    )
    confidence: float = Field(
        ge=0.0, le=1.0, description="Agent confidence in this classification"
    )
    source_function: Optional[str] = Field(
        default=None,
        description="Evidence-backed external influence entry point",
    )
    sink_function: Optional[str] = Field(
        default=None,
        description="Evidence-backed operation where the relevant effect occurs",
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
    verified: bool = Field(
        default=False,
        description=(
            "Whether this finding has been verified by targeted CodeQL queries "
            "confirming the actual exploitable condition (not just diff-level "
            "pattern matching). A verified finding has traced the vulnerable "
            "code path and confirmed the specific bug class."
        ),
    )
    verification_evidence: str = Field(
        default="",
        description=(
            "Concrete static evidence supporting the invariant, causal operation, "
            "effect, and claimed transitions. Empty if not yet verified."
        ),
    )
    exploitation_primitive: str = Field(
        default="",
        description=(
            "The specific primitive supported or hypothesized by static evidence, "
            "including externally influenced entity, affected operation, constraints, "
            "and effect. Empty when not established."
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
    correlated_from: list[CorrelatedComponent] = Field(
        default_factory=list,
        description=(
            "Candidate findings this cross-function finding subsumes. Empty for a "
            "standalone single-function finding. When set, every component must be a "
            "real candidate finding, its (vulnerability_type, cwe_id) pair is "
            "carried by a component, and verified direct call edges connect the "
            "component functions."
        ),
    )

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, v: str) -> str:
        if not re.match(r"^CWE-\d{1,5}$", v):
            raise ValueError(f"Invalid CWE format: {v!r} (expected CWE-NNN)")
        return v

    @model_validator(mode="after")
    def validate_exploitation_evidence(self):
        if self.verified:
            if len(self.verification_evidence) < 40:
                self.verified = False
                return self
            if self.call_chain:
                expected = list(zip(self.call_chain, self.call_chain[1:]))
                actual = [(edge.caller, edge.callee) for edge in self.edge_evidence]
                if len(expected) == 0 or actual != expected or any(
                    edge.kind == "inferred" for edge in self.edge_evidence
                ):
                    self.verified = False
            elif len(self.ordered_evidence) < 2:
                self.verified = False
        return self


class VulnAnalysisResult(BaseModel):
    """Output of the Vulnerability Analysis Agent: classified findings."""

    findings: list[VulnerabilityFinding]


class CweAdjudication(BaseModel):
    """Taxonomy decision anchored to an evidence-supported causal hypothesis."""

    hypothesis_id: str
    selected_cwe_id: str
    rejected_cwe_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(
        min_length=1,
        description="Evidence record IDs supporting this taxonomy decision",
    )
    rationale: str = Field(min_length=20)

    @field_validator("selected_cwe_id")
    @classmethod
    def validate_selected_cwe_id(cls, value: str) -> str:
        if re.fullmatch(r"CWE-\d{1,5}", value) is None:
            raise ValueError("CWE adjudication IDs must use CWE-NNN format")
        return value

    @field_validator("rejected_cwe_ids")
    @classmethod
    def validate_rejected_cwe_ids(cls, values: list[str]) -> list[str]:
        if any(re.fullmatch(r"CWE-\d{1,5}", value) is None for value in values):
            raise ValueError("CWE adjudication IDs must use CWE-NNN format")
        return values

    @model_validator(mode="after")
    def validate_distinct_alternatives(self) -> "CweAdjudication":
        if self.selected_cwe_id in self.rejected_cwe_ids:
            raise ValueError("Selected CWE cannot also be a rejected alternative")
        return self


class CandidateAssessment(BaseModel):
    """Checkpointable output of one isolated candidate analysis."""

    candidate_id: str
    analyses: list[DeepAnalysisEntry]
    findings: list[VulnerabilityFinding]
    evidence_requests: list[EvidenceRequest] = Field(default_factory=list)
    weakness_hypotheses: list[WeaknessHypothesis] = Field(default_factory=list)
    change_coverage: list[ChangeCoverage] = Field(default_factory=list)
    cwe_adjudications: list[CweAdjudication] = Field(default_factory=list)


class CandidateAssessmentBundle(BaseModel):
    """Compact cross-candidate input for correlation and reporting."""

    assessments: list[CandidateAssessment]


# --- Report Writer Agent Output ---


class PatchDescription(BaseModel):
    """Description of how a patch addresses a vulnerability."""

    what_changed: str = Field(description="Summary of the code change")
    how_it_fixes: str = Field(
        description="How the patch addresses the vulnerability"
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
    cvss_estimate: float = Field(ge=0.0, le=10.0)
    cvss_metrics: CVSS31Metrics
    exploitability: str = Field(min_length=5)
    attack_vectors: list[str] = Field(min_length=1)
    source_function: Optional[str] = Field(
        default=None, description="Input source / entry point where attacker data enters"
    )
    sink_function: Optional[str] = Field(
        default=None, description="Dangerous sink operation triggered by tainted data"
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
    confidence: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Agent confidence in this classification (0.0-1.0)",
    )
    feature_context: str = Field(
        default="",
        description=(
            "Application feature or subsystem affected by the code change"
        ),
    )
    verified: bool = Field(
        default=False,
        description=(
            "Whether this finding was verified by targeted CodeQL queries "
            "confirming the actual exploitable condition."
        ),
    )
    verification_evidence: str = Field(
        default="",
        description=(
            "Concrete evidence confirming the vulnerability: specific code "
            "constructs verified, missing checks confirmed, data flow traced."
        ),
    )
    exploitation_primitive: str = Field(
        default="",
        description=(
            "The specific exploitation primitive: what attacker controls, "
            "what gets corrupted, and how."
        ),
    )
    trigger_analysis: str = Field(
        default="",
        description="How to trigger this vulnerability from external input.",
    )
    correlated_from: list[CorrelatedComponent] = Field(
        default_factory=list,
        description=(
            "Candidate findings this cross-function finding subsumes. Empty for a "
            "standalone single-function finding. When set, every component must be a "
            "real candidate finding, its (vulnerability_type, cwe_id) pair is "
            "carried by a component, and verified direct call edges connect the "
            "component functions."
        ),
    )

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, v: str) -> str:
        if not re.match(r"^CWE-\d{1,5}$", v):
            raise ValueError(f"Invalid CWE format: {v!r} (expected CWE-NNN)")
        return v

    @model_validator(mode="after")
    def validate_exploitation_evidence(self):
        if self.verified:
            if len(self.verification_evidence) < 40:
                raise ValueError(
                    "verified=true requires concrete verification_evidence"
                )
            if self.call_chain:
                expected = list(zip(self.call_chain, self.call_chain[1:]))
                actual = [(edge.caller, edge.callee) for edge in self.edge_evidence]
                if len(expected) == 0 or actual != expected or any(
                    edge.kind == "inferred" for edge in self.edge_evidence
                ):
                    raise ValueError(
                        "verified=true requires one non-inferred edge_evidence "
                        "record for every adjacent call_chain pair"
                    )
            elif len(self.ordered_evidence) < 2:
                raise ValueError(
                    "verified=true requires a supported call_chain or at least "
                    "two ordered_evidence steps"
                )
        return self


class DiagnosticCategory(str, Enum):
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
        description="High-level summary of all findings"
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

    @model_validator(mode="after")
    def sync_total_findings(self) -> "VulnerabilityReport":
        """Ensure total_findings matches the actual findings list length."""
        self.total_findings = len(self.findings)
        return self


# --- Tool Error ---


class ToolError(BaseModel):
    """Structured error from a tool invocation.

    Tools return this instead of raising exceptions, so agents can
    reason about failures and retry or adjust their approach.
    """

    tool_name: str = Field(description="Name of the tool that failed")
    error_type: str = Field(
        description="Error category: timeout, invalid_input, not_found, internal"
    )
    message: str = Field(description="Human-readable error message")
    retryable: bool = Field(default=True, description="Whether the tool call can be retried")
    suggestion: str = Field(
        default="",
        description="Suggested corrective action for the agent",
    )
