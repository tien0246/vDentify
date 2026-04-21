"""Pydantic output models for all CrewAI agent tasks.

These models define the structured output schemas that replace BAML.
CrewAI's `output_pydantic` parameter on Tasks forces the LLM to
return validated, typed data conforming to these schemas.
"""

import re
from dataclasses import dataclass, field as dc_field
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator, model_validator


# --- CVE Input Context ---


class CVEContext(BaseModel):
    """CVE information provided as input to enrich vulnerability analysis."""

    cve_id: str = Field(description="CVE identifier, e.g., CVE-2024-1234")
    description: str = Field(default="", description="CVE description from NVD")
    cvss_score: Optional[float] = Field(
        default=None, ge=0.0, le=10.0, description="Official CVSS 3.1 base score"
    )
    cvss_severity: Optional[str] = Field(
        default=None, description="Official severity: CRITICAL, HIGH, MEDIUM, LOW"
    )
    cvss_vector: Optional[str] = Field(
        default=None, description="CVSS vector string"
    )
    cwes: list[str] = Field(
        default_factory=list, description="CWE identifiers from NVD"
    )
    references: list[str] = Field(
        default_factory=list, description="Reference URLs (advisories, patches)"
    )
    epss_score: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="EPSS exploitation probability score (0.0-1.0)",
    )
    epss_percentile: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="EPSS percentile ranking",
    )
    in_cisa_kev: bool = Field(
        default=False, description="Whether CVE is in CISA KEV catalog"
    )
    has_public_exploits: bool = Field(
        default=False, description="Whether public PoCs or exploits exist"
    )
    exploit_count: int = Field(
        default=0, description="Number of known public exploits"
    )
    priority_rating: Optional[str] = Field(
        default=None,
        description="Patching priority rating: A+ (critical) to D (low)",
    )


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
    binary: str = Field(description="Which binary: 'vulnerable' or 'patched'")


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


class FunctionContext(BaseModel):
    """Semantic context extracted for a candidate function from CodeQL databases."""

    function_name: str
    address: str
    vuln_decompiled_code: str = Field(
        description="Decompiled C pseudo-code from vulnerable version"
    )
    patched_decompiled_code: str = Field(
        description="Decompiled C pseudo-code from patched version"
    )
    callers: list[str] = Field(
        default_factory=list, description="Functions that call this function"
    )
    callees: list[str] = Field(
        default_factory=list, description="Functions called by this function"
    )
    string_references: list[str] = Field(
        default_factory=list, description="String literals referenced in this function"
    )
    caller_chain: list[str] = Field(
        default_factory=list,
        description=(
            "All traced caller chains from entry points to this function, "
            "ranked by security relevance. Each entry is a formatted string "
            "like 'recv → parse_cmd → target_func'. Chains containing known "
            "source functions (e.g. recv, read, main) are ranked first."
        ),
    )
    callee_chain: list[str] = Field(
        default_factory=list,
        description=(
            "All traced callee chains from this function to downstream sinks, "
            "ranked by security relevance. Each entry is a formatted string "
            "like 'target_func → helper → free'. Chains containing "
            "known sink functions (e.g. memcpy, free, system) are ranked first."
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


class DataFlowPath(BaseModel):
    """A single traced data flow path from source to sink."""

    source_function: str = Field(
        description="Entry point where external/attacker data enters (e.g., recv, read, main)"
    )
    sink_function: str = Field(
        description="Dangerous operation at the end of the path (e.g., memcpy, free, system)"
    )
    call_chain: list[str] = Field(
        min_length=2,
        description=(
            "Complete ordered list of functions from source to sink, "
            "e.g., ['recv', 'parse_request', 'process_cmd', 'memcpy']"
        ),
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
        description=(
            "Notable patterns found during research: e.g., "
            "'malloc in caller A, free in callee B — possible UAF', "
            "'unchecked size parameter passed from network input'"
        ),
    )
    summary: str = Field(
        description=(
            "Concise summary of the research findings for this function: "
            "what attack surfaces exist, which paths are most dangerous, "
            "and what the likely exploitation scenario is"
        ),
    )

# --- Deep Code Analyst Output (merged Function Research + Code Analysis) ---


class DeepAnalysisEntry(BaseModel):
    """Combined call chain analysis + security-relevant code change for a function."""

    function_name: str
    function_address: str = Field(default="")

    # Security-relevant code change fields
    change_description: str = Field(description="What specifically changed in the code")
    is_security_relevant: bool = Field(description="Whether this change appears security-related")
    reasoning: str = Field(description="Why this is or isn't security-relevant")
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


class VulnerabilityFinding(BaseModel):
    """A classified vulnerability finding with full assessment."""

    function_name: str
    function_address: str
    vulnerability_type: str = Field(
        min_length=3,
        description="e.g., Buffer Overflow, Use-After-Free, Integer Overflow",
    )
    cwe_id: str = Field(description="CWE identifier, e.g., CWE-120, CWE-416")
    cve_id: Optional[str] = Field(
        default=None, description="Associated CVE ID if known"
    )
    root_cause: str = Field(
        min_length=10,
        description="Specific coding error enabling the vulnerability",
    )
    severity: SeverityLevel
    cvss_estimate: float = Field(
        ge=0.0, le=10.0, description="Estimated CVSS 3.1 base score"
    )
    exploitability: str = Field(
        min_length=5,
        description="What attack primitives this enables: DoS, info leak, RCE, etc.",
    )
    attack_vectors: list[str] = Field(
        min_length=1, description="Potential attack vectors"
    )
    confidence: float = Field(
        ge=0.0, le=1.0, description="Agent confidence in this classification"
    )
    source_function: Optional[str] = Field(
        default=None,
        description="Entry point / input source where attacker data enters (e.g., recv, read, parse_request)",
    )
    sink_function: Optional[str] = Field(
        default=None,
        description="Dangerous operation where tainted data triggers the bug (e.g., memcpy, free, eval)",
    )
    call_chain: list[str] = Field(
        default_factory=list,
        description="Function call chain from source to sink, e.g., ['recv', 'parse_cmd', 'process_buf', 'memcpy']",
    )
    feature_context: str = Field(
        default="",
        description=(
            "Application feature that this vulnerability affects, derived from "
            "web search grounding. E.g. 'scripting engine — EVAL command "
            "parsing allows remote code execution via crafted scripts'."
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
            "Concrete evidence that confirms the vulnerability: specific code "
            "constructs queried, bounds/NULL/free checks verified as missing in "
            "vuln version and present in patched version, data flow traced from "
            "source to sink. Empty if not yet verified."
        ),
    )
    exploitation_primitive: str = Field(
        default="",
        description=(
            "The specific exploitation primitive this vulnerability provides: "
            "e.g. 'attacker controls 3rd arg (length) to memcpy, enabling "
            "stack buffer overflow of up to N bytes past canary', "
            "'freed chunk at offset+0x18 is reused by attacker-controlled "
            "allocation, giving type-confused vtable pointer'. "
            "Empty if exploitation path not yet determined."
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

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, v: str) -> str:
        if not re.match(r"^CWE-\d{1,5}$", v):
            raise ValueError(f"Invalid CWE format: {v!r} (expected CWE-NNN)")
        return v

    @field_validator("cve_id")
    @classmethod
    def validate_cve_format(cls, v: str | None) -> str | None:
        if v is not None and v != "" and not re.match(r"^CVE-\d{4}-\d{4,}$", v):
            raise ValueError(f"Invalid CVE format: {v!r} (expected CVE-YYYY-NNNNN)")
        return v or None


class VulnAnalysisResult(BaseModel):
    """Output of the Vulnerability Analysis Agent: classified findings."""

    findings: list[VulnerabilityFinding]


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
    cve_id: Optional[str] = Field(default=None, description="Associated CVE ID")
    root_cause: str = Field(min_length=10)
    patch_description: PatchDescription
    severity: SeverityLevel
    cvss_estimate: float = Field(ge=0.0, le=10.0)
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
        description="Function call chain from source to sink",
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
            "Application feature this vulnerability affects, e.g. "
            "'scripting engine — EVAL command parsing'."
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

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, v: str) -> str:
        if not re.match(r"^CWE-\d{1,5}$", v):
            raise ValueError(f"Invalid CWE format: {v!r} (expected CWE-NNN)")
        return v

    @field_validator("cve_id")
    @classmethod
    def validate_cve_format(cls, v: str | None) -> str | None:
        if v is not None and v != "" and not re.match(r"^CVE-\d{4}-\d{4,}$", v):
            raise ValueError(f"Invalid CVE format: {v!r} (expected CVE-YYYY-NNNNN)")
        return v or None


class VulnerabilityReport(BaseModel):
    """Final structured vulnerability report - output of the Report Writer Agent."""

    cve_id: Optional[str] = Field(
        default=None, description="Associated CVE ID for this analysis"
    )
    executive_summary: str = Field(
        description="High-level summary of all findings"
    )
    binary_info: str = Field(description="Target binary metadata")
    total_findings: int
    findings: list[VulnerabilityReportEntry]
    overall_risk_assessment: str
    cve_correlation: str = Field(
        default="",
        description="How findings correlate with the input CVE advisory",
    )
    recommendations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def sync_total_findings(self) -> "VulnerabilityReport":
        """Ensure total_findings matches the actual findings list length."""
        self.total_findings = len(self.findings)
        return self


# --- CVE Correlation Agent Output ---


class CVEMatch(BaseModel):
    """Result of correlating analysis findings with a known CVE."""

    cve_id: str = Field(description="The CVE being matched against")
    matched: bool = Field(description="Whether findings match the CVE")
    confidence: float = Field(
        ge=0.0, le=1.0,
        description="Confidence in the match (0.0 = no match, 1.0 = certain)",
    )
    matched_finding: Optional[str] = Field(
        default=None,
        description="Function name of the finding that best matches the CVE",
    )
    reasoning: str = Field(
        description="Detailed explanation of why findings do or don't match the CVE"
    )
    cwe_match: bool = Field(
        default=False,
        description="Whether the discovered CWE matches the CVE's official CWE",
    )
    cvss_delta: Optional[float] = Field(
        default=None,
        description="Difference between estimated and official CVSS scores",
    )

    @field_validator("cve_id")
    @classmethod
    def validate_cve_format(cls, v: str) -> str:
        if not re.match(r"^CVE-\d{4}-\d{4,}$", v):
            raise ValueError(f"Invalid CVE format: {v!r}")
        return v


# --- Exploit Synthesis Agent Output ---


class TriggerStep(BaseModel):
    """A single step in an exploit trigger sequence."""

    step_number: int = Field(ge=1, description="Sequence number")
    action: str = Field(description="What to do (e.g., 'send HTTP POST to /api/eval')")
    purpose: str = Field(description="Why this step is needed")
    input_data: str = Field(
        default="",
        description="Specific input bytes/payload for this step",
    )
    expected_state: str = Field(
        default="",
        description="Expected program state after this step",
    )


class ExploitArtifact(BaseModel):
    """Proof-of-concept exploit generated for a confirmed vulnerability."""

    target_finding: str = Field(
        description="Function name of the vulnerability being exploited"
    )
    vulnerability_type: str = Field(
        description="Type of vulnerability (e.g., Use-After-Free, Buffer Overflow)"
    )
    trigger_steps: list[TriggerStep] = Field(
        min_length=1,
        description="Ordered sequence of steps to trigger the vulnerability",
    )
    input_bytes: str = Field(
        default="",
        description="Raw input payload (hex-encoded or base64) that triggers the bug",
    )
    crash_signature: str = Field(
        default="",
        description="Expected crash: signal, register state, crash address pattern",
    )
    exploitation_strategy: str = Field(
        description="High-level strategy: what primitive is leveraged and how"
    )
    prerequisites: list[str] = Field(
        default_factory=list,
        description="Required conditions (auth, state, config) before exploitation",
    )
    mitigations: list[str] = Field(
        default_factory=list,
        description="Active mitigations that may prevent exploitation (ASLR, canary, CFI)",
    )
    poc_code: str = Field(
        default="",
        description="Python/C proof-of-concept code (if feasible to generate)",
    )
    confidence: float = Field(
        ge=0.0, le=1.0,
        description="Confidence that this PoC would work against the vulnerable binary",
    )


# --- TRAP Report (Final Pipeline Output) ---


class PipelineMetadata(BaseModel):
    """Metadata about the analysis pipeline run."""

    vuln_binary_hash: str = Field(default="", description="SHA-256 of vulnerable binary")
    patched_binary_hash: str = Field(default="", description="SHA-256 of patched binary")
    vuln_binary_name: str = Field(default="", description="Filename of vulnerable binary")
    patched_binary_name: str = Field(default="", description="Filename of patched binary")
    tool_versions: dict[str, str] = Field(
        default_factory=dict,
        description="Versions of tools used (ida, codeql, bindiff, llm_model)",
    )
    total_duration_seconds: float = Field(
        default=0.0, description="Total pipeline wall-clock time"
    )
    iterations: int = Field(default=1, description="Number of analysis loop iterations")
    quality_score: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Final quality score"
    )


class TRAPReport(BaseModel):
    """Final structured output of the entire PatchPOC pipeline.

    TRAP = Triage, Research, Analysis, and PoC — the four phases of the pipeline.
    """

    metadata: PipelineMetadata = Field(default_factory=PipelineMetadata)
    diff_result: Optional[DiffCheckResult] = Field(
        default=None, description="Diff triage results"
    )
    vulnerability_report: Optional[VulnerabilityReport] = Field(
        default=None, description="Full vulnerability analysis report"
    )
    cve_match: Optional[CVEMatch] = Field(
        default=None, description="CVE correlation result (if CVE was provided)"
    )
    exploit_artifacts: list[ExploitArtifact] = Field(
        default_factory=list, description="Generated PoC/exploit artifacts"
    )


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


# --- Shared Pipeline State ---


@dataclass
class AnalysisContext:
    """Shared mutable state passed through the analysis pipeline.

    This replaces agents reading files directly. Each pipeline stage
    reads from and writes to this context object.
    """

    # Input configuration
    vuln_binary: str = ""
    patched_binary: str = ""
    cve_id: str = ""
    output_dir: str = ""

    # Preprocessing artifacts
    vuln_db: str = ""
    patched_db: str = ""
    diff_path: str = ""
    vuln_binexport: str = ""
    patched_binexport: str = ""

    # Pipeline state (populated as pipeline progresses)
    cve_context: Optional[CVEContext] = None
    diff_result: Optional[DiffCheckResult] = None
    codeql_result: Optional[CodeQLQueryResult] = None
    deep_analysis: Optional[DeepAnalysisResult] = None
    vuln_analysis: Optional[VulnAnalysisResult] = None
    cve_match: Optional[CVEMatch] = None
    report: Optional[VulnerabilityReport] = None
    exploit_artifacts: list = dc_field(default_factory=list)

    # Metadata
    iteration: int = 0
    quality_score: float = 0.0
