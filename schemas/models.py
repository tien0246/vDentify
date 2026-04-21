"""Pydantic output models for all CrewAI agent tasks.

These models define the structured output schemas that replace BAML.
CrewAI's `output_pydantic` parameter on Tasks forces the LLM to
return validated, typed data conforming to these schemas.
"""

from enum import Enum

from pydantic import BaseModel, Field


# --- Diff Check Agent Output ---


class CandidateFunction(BaseModel):
    """A function pair identified as potentially security-relevant by BinDiff analysis."""

    primary_name: str = Field(description="Function name in vulnerable binary")
    primary_address: str = Field(description="Hex address in vulnerable binary")
    secondary_name: str = Field(description="Function name in patched binary")
    secondary_address: str = Field(description="Hex address in patched binary")
    similarity: float = Field(description="BinDiff similarity score 0.0-1.0")
    confidence: float = Field(description="BinDiff confidence score 0.0-1.0")


class DiffCheckResult(BaseModel):
    """Output of the Diff Check Agent: prioritized list of candidate functions."""

    total_functions: int = Field(description="Total matched functions in diff")
    candidate_functions: list[CandidateFunction] = Field(
        description="Prioritized candidate functions sorted by security relevance"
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


class CodeQLQueryResult(BaseModel):
    """Output of the CodeQL Query Agent: semantic context for all candidate functions."""

    function_contexts: list[FunctionContext]


# --- Code Analysis Agent Output ---


class CodeChange(BaseModel):
    """Analysis of a specific code change between vulnerable and patched versions."""

    function_name: str
    change_description: str = Field(
        description="What specifically changed in the code"
    )
    is_security_relevant: bool = Field(
        description="Whether this change appears security-related"
    )
    reasoning: str = Field(
        description="Why this is or isn't security-relevant"
    )
    needs_more_context: bool = Field(
        default=False,
        description="Whether additional callee context is needed for analysis",
    )
    additional_functions_needed: list[str] = Field(
        default_factory=list,
        description="Functions to query for more context if needs_more_context is True",
    )


class CodeAnalysisResult(BaseModel):
    """Output of the Code Analysis Agent: differential analysis of all changes."""

    changes: list[CodeChange]


# --- Vulnerability Analysis Agent Output ---


class SeverityLevel(str, Enum):
    """CVSS-aligned severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnerabilityFinding(BaseModel):
    """A classified vulnerability finding with full assessment."""

    function_name: str
    function_address: str
    vulnerability_type: str = Field(
        description="e.g., Buffer Overflow, Use-After-Free, Integer Overflow"
    )
    cwe_id: str = Field(description="CWE identifier, e.g., CWE-120, CWE-416")
    root_cause: str = Field(
        description="Specific coding error enabling the vulnerability"
    )
    severity: SeverityLevel
    cvss_estimate: float = Field(
        ge=0.0, le=10.0, description="Estimated CVSS 3.1 base score"
    )
    exploitability: str = Field(
        description="What attack primitives this enables: DoS, info leak, RCE, etc."
    )
    attack_vectors: list[str] = Field(description="Potential attack vectors")
    confidence: float = Field(
        ge=0.0, le=1.0, description="Agent confidence in this classification"
    )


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
    vulnerability_type: str
    cwe_id: str
    root_cause: str
    patch_description: PatchDescription
    severity: SeverityLevel
    cvss_estimate: float
    exploitability: str
    attack_vectors: list[str]


class VulnerabilityReport(BaseModel):
    """Final structured vulnerability report — output of the Report Writer Agent."""

    executive_summary: str = Field(
        description="High-level summary of all findings"
    )
    binary_info: str = Field(description="Target binary metadata")
    total_findings: int
    findings: list[VulnerabilityReportEntry]
    overall_risk_assessment: str
    recommendations: list[str] = Field(default_factory=list)
