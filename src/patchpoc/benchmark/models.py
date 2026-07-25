"""Strict Pydantic models for the PatchPOC research benchmark.

Every model forbids unknown fields and runs in Pydantic strict mode so that a
manifest written by one PatchPOC revision either loads unchanged or fails
loudly. Models are frozen: benchmark stages produce new records rather than
mutating shared state.

The models describe capabilities and evidence only. They carry no per-project,
per-advisory, or per-bug logic.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# --- Shared configuration ---

_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

SHA256_PATTERN = r"^sha256:[0-9a-f]{64}$"
GIT_SHA_PATTERN = r"^[0-9a-f]{40}$"

Language = Literal["c", "c++"]
FuzzEngine = Literal["libfuzzer", "afl", "honggfuzz"]
Sanitizer = Literal["asan", "msan", "ubsan"]

SplitName = Literal["gold", "silver"]

FailureStage = Literal["dataset", "build", "pipeline", "agent", "infrastructure"]

RejectionReason = Literal[
    # Static, decided from ARVO metadata alone.
    "unsupported_language",
    "multi_commit_fix",
    "malformed_fix_commit",
    "submodule_fix",
    "missing_repository",
    "missing_fuzz_target",
    "out_of_scope_crash_family",
    # Git-verified, decided from the cloned repository.
    "merge_commit",
    "unknown_commit",
    "empty_source_diff",
    # Build-verified.
    "build_failed",
    "sanitizer_instrumented",
    "binary_unchanged",
    "patch_not_in_binary",
    "mapping_ambiguous",
    "preprocessing_failed",
]

STATIC_REJECTION_REASONS: frozenset[str] = frozenset(
    {
        "unsupported_language",
        "multi_commit_fix",
        "malformed_fix_commit",
        "submodule_fix",
        "missing_repository",
        "missing_fuzz_target",
        "out_of_scope_crash_family",
    }
)


# --- ARVO import ---


class ArvoRelease(BaseModel):
    """A pinned ARVO dataset release and the exact database it must resolve to."""

    model_config = _STRICT

    tag: str = Field(min_length=1, description="ARVO-Meta release tag, e.g. v3.0.0")
    db_url: str = Field(min_length=1, description="Download URL for arvo.db")
    db_sha256: str = Field(
        pattern=SHA256_PATTERN, description="Expected SHA-256 of arvo.db"
    )
    record_count: int = Field(ge=1, description="Expected row count of the arvo table")


class ArvoRecord(BaseModel):
    """One ARVO row, narrowed to the fields the benchmark contract depends on.

    ``crash_output`` is deliberately absent: it is sanitizer output and must
    never reach an agent workspace. ``crash_type`` is retained as a dataset
    label because it feeds the impact-family annotation, which lives in the
    oracle rather than in agent input.
    """

    model_config = _STRICT

    local_id: int = Field(ge=0, description="ARVO localId, the OSS-Fuzz issue number")
    project: str = Field(min_length=1, description="OSS-Fuzz project name")
    repo_addr: str = Field(description="Upstream repository URL; may be absent")
    fix_commit: str = Field(description="Raw ARVO fix_commit string; may be absent")
    fuzz_target: str = Field(description="OSS-Fuzz fuzz target name; may be absent")
    fuzz_engine: FuzzEngine
    sanitizer: Sanitizer
    crash_type: str = Field(description="ARVO crash label, used only as an oracle label")
    severity: str = Field(description="ARVO severity label")
    language: Language
    submodule_bug: bool
    report: str = Field(default="", description="OSS-Fuzz issue URL")
    patch_url: str = Field(default="", description="Upstream patch URL")


# --- Qualified cases ---


class BenchmarkCase(BaseModel):
    """One benchmark case: a (repository, fix_commit, fuzz_target) triple.

    A case is not an OSS-Fuzz issue. Several ARVO records that share the same
    patch and target collapse into one multi-label case.
    """

    model_config = _STRICT

    case_id: str = Field(
        pattern=r"^[0-9a-f]{16}$", description="Deterministic identity of the case"
    )
    project: str = Field(min_length=1)
    repo_url: str = Field(min_length=1, description="Normalized repository URL")
    fix_commit: str = Field(pattern=GIT_SHA_PATTERN)
    parent_commit: str = Field(
        default="",
        description="Sole parent of fix_commit; empty until git qualification runs",
    )
    fuzz_target: str = Field(min_length=1)
    language: Language
    arvo_local_ids: tuple[int, ...] = Field(
        min_length=1, description="Every ARVO record merged into this case"
    )
    crash_types: tuple[str, ...] = Field(default=())
    sanitizers: tuple[Sanitizer, ...] = Field(default=())
    fuzz_engines: tuple[FuzzEngine, ...] = Field(default=())
    severities: tuple[str, ...] = Field(default=())
    source_diff_sha256: str = Field(
        default="", description="SHA-256 of the parent->fix source diff"
    )

    def with_git_qualification(
        self, *, parent_commit: str, source_diff_sha256: str, language: str = ""
    ) -> "BenchmarkCase":
        """Return a validated copy carrying the resolved parent and diff digest.

        ``language`` replaces the imported ARVO value with the language of the
        code the patch actually changes, which is what the benchmark scopes on.
        """
        payload: dict[str, object] = dict(self.model_dump())
        payload["parent_commit"] = parent_commit
        payload["source_diff_sha256"] = source_diff_sha256
        if language:
            payload["language"] = language
        return BenchmarkCase.model_validate(payload)

    @field_validator("parent_commit")
    @classmethod
    def validate_parent_commit(cls, value: str) -> str:
        if value and not re.fullmatch(GIT_SHA_PATTERN, value):
            raise ValueError(f"parent_commit must be a full git SHA: {value!r}")
        return value

    @field_validator("source_diff_sha256")
    @classmethod
    def validate_source_diff_sha256(cls, value: str) -> str:
        if value and not re.fullmatch(SHA256_PATTERN, value):
            raise ValueError(f"source_diff_sha256 must be sha256:<hex>: {value!r}")
        return value


class RejectedRecord(BaseModel):
    """One ARVO record or case excluded from the benchmark, with its reason."""

    model_config = _STRICT

    local_ids: tuple[int, ...] = Field(min_length=1)
    case_id: str = Field(default="", description="Set when a qualified case is rejected later")
    project: str = Field(min_length=1)
    reason: RejectionReason
    detail: str = Field(default="", description="Concrete evidence for the rejection")


class QualificationStats(BaseModel):
    """Aggregate yield of one qualification pass."""

    model_config = _STRICT

    input_records: int = Field(ge=0)
    rejected_records: int = Field(ge=0)
    accepted_records: int = Field(ge=0)
    cases: int = Field(ge=0)
    merged_records: int = Field(ge=0, description="Records folded into an existing case")
    rejections_by_reason: dict[str, int] = Field(default_factory=dict)

    @property
    def qualification_yield(self) -> float:
        """Accepted records divided by input records."""
        if self.input_records == 0:
            return 0.0
        return self.accepted_records / self.input_records


class QualificationResult(BaseModel):
    """Full output of a qualification pass over an ARVO snapshot."""

    model_config = _STRICT

    release_tag: str = Field(min_length=1)
    db_sha256: str = Field(pattern=SHA256_PATTERN)
    cases: tuple[BenchmarkCase, ...] = Field(default=())
    rejected: tuple[RejectedRecord, ...] = Field(default=())
    stats: QualificationStats


# --- Selection ---


class RankedCase(BaseModel):
    """One case in the deterministic global ranking."""

    model_config = _STRICT

    rank: int = Field(ge=0)
    case_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    project: str = Field(min_length=1)
    selection_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    project_round: int = Field(ge=0, description="Round-robin round that placed this case")
    split: Literal["gold", "silver", "unselected"]
    pinned: bool = Field(default=False, description="Split carried over from a prior selection")


class SelectionResult(BaseModel):
    """The complete deterministic ranking and the analysed subset."""

    model_config = _STRICT

    salt: str = Field(min_length=1)
    gold_size: int = Field(ge=0)
    silver_size: int = Field(ge=0)
    ranking: tuple[RankedCase, ...] = Field(default=())

    def split_of(self, case_id: str) -> str:
        for entry in self.ranking:
            if entry.case_id == case_id:
                return entry.split
        raise KeyError(f"Case not present in ranking: {case_id}")

    def case_ids(self, split: SplitName) -> tuple[str, ...]:
        return tuple(entry.case_id for entry in self.ranking if entry.split == split)
