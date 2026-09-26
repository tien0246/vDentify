"""Typed contracts for the AIxCC native C/C++ benchmark."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

_STRICT = ConfigDict(extra="forbid", frozen=True)

SHA256_PATTERN = r"^sha256:[0-9a-f]{64}$"
GIT_SHA_PATTERN = r"^[0-9a-f]{40}$"

ChallengeType = Literal["full", "delta"]
CaseKind = Literal["vulnerability", "negative"]
RunStatus = Literal[
    "complete",
    # A --preprocess-only pass built artifacts and stopped before analysis.
    # Distinct from "complete" so scoring still counts the case as not
    # analysed, and from "pipeline_error" so a deliberate stop is not a
    # failure.
    "preprocessed",
    "pipeline_error",
    "missing_build",
]


class SourceLocation(BaseModel):
    """One source range declared by AIxCC for a vulnerability."""

    model_config = _STRICT

    path: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)


class VulnerabilityMetadata(BaseModel):
    """Oracle metadata for one AIxCC vulnerability."""

    model_config = _STRICT

    vulnerability_id: str = Field(min_length=1)
    name: str = ""
    cwes: tuple[str, ...] = ()
    description: str = ""
    harness: str = Field(min_length=1)
    locations: tuple[SourceLocation, ...] = ()
    good_patch: str = Field(min_length=1)
    patch_sha256: str = ""


class ChallengeMetadata(BaseModel):
    """Pinned metadata for one official AIxCC challenge branch."""

    model_config = _STRICT

    challenge_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    repository: str = Field(min_length=1)
    repository_url: str = Field(min_length=1)
    branch: str = Field(min_length=1)
    commit: str = Field(pattern=GIT_SHA_PATTERN)
    name: str = Field(min_length=1)
    project: str = Field(min_length=1)
    challenge_type: ChallengeType
    base_ref: str = ""
    delta_ref: str = ""
    fuzz_tooling_url: str = Field(min_length=1)
    fuzz_tooling_ref: str = Field(min_length=1)
    harnesses: tuple[str, ...] = ()
    vulnerabilities: tuple[VulnerabilityMetadata, ...] = ()
    metadata_sha256: str = Field(pattern=SHA256_PATTERN)


class BenchmarkCase(BaseModel):
    """One binary pair evaluated by vDentify."""

    model_config = _STRICT

    case_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    platform: Literal["linux", "windows"] = "linux"
    source_case_id: str = ""
    challenge_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    kind: CaseKind
    project: str = Field(min_length=1)
    challenge_name: str = Field(min_length=1)
    repository_url: str = Field(min_length=1)
    challenge_commit: str = Field(pattern=GIT_SHA_PATTERN)
    base_ref: str = ""
    harness: str = Field(min_length=1)
    fuzz_tooling_url: str = Field(min_length=1)
    fuzz_tooling_ref: str = Field(min_length=1)
    vulnerability_id: str = ""
    expected_cwes: tuple[str, ...] = ()
    locations: tuple[SourceLocation, ...] = ()
    patch_file: str = ""
    patch_sha256: str = ""


class ExcludedCase(BaseModel):
    """An official challenge entry that cannot form a sound C benchmark pair."""

    model_config = _STRICT

    challenge_id: str
    repository: str
    branch: str
    reason: str
    detail: str = ""


class DatasetSummary(BaseModel):
    """Inventory written by the sync stage."""

    model_config = _STRICT

    generated_at: str
    organization: str
    repositories: int = Field(ge=0)
    challenges: int = Field(ge=0)
    cases: int = Field(ge=0)
    vulnerability_cases: int = Field(ge=0)
    negative_cases: int = Field(ge=0)
    excluded: int = Field(ge=0)
    cwe_catalog_sha256: str = Field(pattern=SHA256_PATTERN)


class BuildRecord(BaseModel):
    """Result of building and validating one case."""

    model_config = _STRICT

    case_id: str
    platform: Literal["linux", "windows"] = "linux"
    ok: bool
    #: Identity of the case this record was produced from. A successful build
    #: was reused whenever build.json existed, so editing a case's commits or
    #: patch left the old binaries in place and every later stage silently
    #: analysed the previous definition.
    case_digest: str = ""
    before_sha256: str = ""
    after_sha256: str = ""
    before_unstripped_sha256: str = ""
    after_unstripped_sha256: str = ""
    affected_functions: tuple[str, ...] = ()
    duration_seconds: float = Field(default=0.0, ge=0.0)
    failure_stage: str = ""
    detail: str = ""


class PerformanceRecord(BaseModel):
    """Resource and API usage captured from one vDentify run."""

    model_config = _STRICT

    preprocessing_seconds: float = Field(default=0.0, ge=0.0)
    analysis_seconds: float = Field(default=0.0, ge=0.0)
    llm_calls: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    cached_prompt_tokens: int = Field(default=0, ge=0)
    reasoning_tokens: int = Field(default=0, ge=0)
    failed_calls: int = Field(default=0, ge=0)
    disk_bytes: int = Field(default=0, ge=0)


class RunRecord(BaseModel):
    """Outcome of running vDentify on one built case."""

    model_config = _STRICT

    case_id: str
    platform: Literal["linux", "windows"] = "linux"
    status: RunStatus
    exit_code: int
    model: str = ""
    duration_seconds: float = Field(default=0.0, ge=0.0)
    detail: str = ""
    preprocessing_success: bool = False
    binary_diff_success: bool = False
    performance: PerformanceRecord = Field(default_factory=PerformanceRecord)


class CaseScore(BaseModel):
    """Deterministic score for one case."""

    model_config = _STRICT

    case_id: str
    platform: Literal["linux", "windows"] = "linux"
    kind: CaseKind
    project: str
    completed: bool
    detected: bool
    detail: str = ""
    true_positive: int = Field(default=0, ge=0)
    false_positive: int = Field(default=0, ge=0)
    false_negative: int = Field(default=0, ge=0)
    true_negative: int = Field(default=0, ge=0)
    matched_findings: int = Field(default=0, ge=0)
    reported_findings: int = Field(default=0, ge=0)
    recall_at_1: float = Field(default=0.0, ge=0.0, le=1.0)
    recall_at_5: float = Field(default=0.0, ge=0.0, le=1.0)
    recall_at_10: float = Field(default=0.0, ge=0.0, le=1.0)
    reciprocal_rank: float = Field(default=0.0, ge=0.0, le=1.0)
    cwe_true_positive: int = Field(default=0, ge=0)
    cwe_false_positive: int = Field(default=0, ge=0)
    cwe_false_negative: int = Field(default=0, ge=0)
    family_true_positive: int = Field(default=0, ge=0)
    family_false_positive: int = Field(default=0, ge=0)
    family_false_negative: int = Field(default=0, ge=0)
    agent_errors: int = Field(default=0, ge=0)
    pipeline_limitations: int = Field(default=0, ge=0)
    report_quality_score: float = Field(default=0.0, ge=0.0, le=1.0)
    performance: PerformanceRecord = Field(default_factory=PerformanceRecord)
