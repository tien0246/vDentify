"""Re-qualification of ARVO records into benchmark cases.

ARVO's published patch-location accuracy is 89.4%, so every record is
re-checked here instead of being trusted. Qualification runs in two tiers:

* Static qualification uses only the ARVO row: language, a single well-formed
  fix commit, and a non-submodule fix.
* Git qualification uses a cloned repository to confirm the commit exists, has
  exactly one parent, and produces a non-empty source diff.

All rules are generic. No rule references a project, an advisory, a function
name, or a file suffix.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TypeVar
from urllib.parse import urlsplit, urlunsplit

from patchpoc.benchmark.crashtype import excluded_families, is_qualified
from patchpoc.benchmark.models import (
    ArvoRecord,
    BenchmarkCase,
    FuzzEngine,
    Language,
    QualificationResult,
    QualificationStats,
    RejectedRecord,
    RejectionReason,
    Sanitizer,
)

LabelT = TypeVar("LabelT", bound=str)

logger = logging.getLogger(__name__)

_GIT_SHA = re.compile(r"^[0-9a-f]{40}$")

# Languages accepted from the ARVO row. This is deliberately permissive: ARVO's
# `language` column records the OSS-Fuzz project setting, not the language of the
# patched file -- curl, libarchive, lcms, and net-snmp are C projects it labels
# `c++`. The benchmark's real C-only rule is applied against the diff and the
# built binary, in `patchpoc.benchmark.language`.
QUALIFIED_LANGUAGES: tuple[Language, ...] = ("c", "c++")

# Bumped whenever the case-identity inputs change, so old and new case IDs
# never collide silently.
CASE_ID_VERSION = "patchpoc-benchmark-case/1"


def normalize_repo_url(raw: str) -> str:
    """Return a canonical repository URL so mirrors of one repo merge cleanly.

    Normalization drops the credential and fragment components, lowercases the
    scheme and host, removes a trailing ``.git`` and trailing slashes, and
    collapses the default port. It never rewrites a host to another host.
    """
    value = raw.strip()
    if not value:
        return ""

    parts = urlsplit(value if "://" in value else f"https://{value}")
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    if parts.port is not None and parts.port not in (80, 443):
        host = f"{host}:{parts.port}"

    path = re.sub(r"/+", "/", parts.path).rstrip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")]

    scheme = (parts.scheme or "https").lower()
    if scheme in ("git+https", "git"):
        scheme = "https"
    return urlunsplit((scheme, host, path, parts.query, ""))


def compute_case_id(repo_url: str, fix_commit: str, fuzz_target: str) -> str:
    """Deterministic 16-hex identity of a (repository, fix_commit, target) triple."""
    payload = "\x1f".join((CASE_ID_VERSION, repo_url, fix_commit, fuzz_target))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _static_rejection(
    record: ArvoRecord, languages: tuple[Language, ...]
) -> tuple[RejectionReason, str] | None:
    """Return ``(reason, detail)`` when a record fails static qualification."""
    if record.language not in languages:
        return (
            "unsupported_language",
            f"language={record.language!r}; the benchmark covers "
            f"{', '.join(languages)}",
        )
    if record.submodule_bug:
        return "submodule_fix", "ARVO marks this fix as landing in a submodule"

    repo_url = normalize_repo_url(record.repo_addr)
    if not repo_url:
        return "missing_repository", f"repo_addr={record.repo_addr!r}"
    if not record.fuzz_target.strip():
        return "missing_fuzz_target", "fuzz_target is empty"

    commit = record.fix_commit.strip()
    if not commit:
        return "malformed_fix_commit", "fix_commit is empty"
    tokens = commit.split()
    if len(tokens) > 1:
        return (
            "multi_commit_fix",
            f"fix_commit carries {len(tokens)} tokens; a case needs exactly one commit",
        )
    if not _GIT_SHA.fullmatch(tokens[0]):
        return "malformed_fix_commit", f"fix_commit={tokens[0]!r} is not a full git SHA"
    return None


def _append_unique(target: list[LabelT], addition: LabelT) -> None:
    """Append ``addition`` if it is non-empty and not already present."""
    if addition and addition not in target:
        target.append(addition)


@dataclass
class _CaseAccumulator:
    """Mutable staging area for one case while duplicate records are merged."""

    project: str
    repo_url: str
    fix_commit: str
    fuzz_target: str
    language: Language
    local_ids: list[int] = field(default_factory=list)
    crash_types: list[str] = field(default_factory=list)
    sanitizers: list[Sanitizer] = field(default_factory=list)
    fuzz_engines: list[FuzzEngine] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)

    def absorb(self, record: ArvoRecord) -> None:
        self.local_ids.append(record.local_id)
        _append_unique(self.crash_types, record.crash_type)
        _append_unique(self.sanitizers, record.sanitizer)
        _append_unique(self.fuzz_engines, record.fuzz_engine)
        _append_unique(self.severities, record.severity)

    def build(self, case_id: str) -> BenchmarkCase:
        return BenchmarkCase(
            case_id=case_id,
            project=self.project,
            repo_url=self.repo_url,
            fix_commit=self.fix_commit,
            fuzz_target=self.fuzz_target,
            language=self.language,
            arvo_local_ids=tuple(self.local_ids),
            crash_types=tuple(self.crash_types),
            sanitizers=tuple(self.sanitizers),
            fuzz_engines=tuple(self.fuzz_engines),
            severities=tuple(self.severities),
        )


def qualify_records(
    records: Iterable[ArvoRecord],
    *,
    release_tag: str,
    db_sha256: str,
    languages: tuple[Language, ...] = QUALIFIED_LANGUAGES,
) -> QualificationResult:
    """Apply static qualification and merge duplicate patch/target records.

    Records sharing a (normalized repository, fix commit, fuzz target) triple
    collapse into one multi-label case. Ordering is fully determined by ARVO
    ``localId``, so the same snapshot always yields the same case IDs.

    ``languages`` selects which source languages qualify; the benchmark covers
    C only.
    """
    ordered = sorted(records, key=lambda record: record.local_id)

    accepted: dict[str, _CaseAccumulator] = {}
    rejected: list[RejectedRecord] = []
    rejections_by_reason: dict[str, int] = {}

    for record in ordered:
        failure = _static_rejection(record, languages)
        if failure is not None:
            reason, detail = failure
            rejected.append(
                RejectedRecord(
                    local_ids=(record.local_id,),
                    project=record.project,
                    reason=reason,
                    detail=detail,
                )
            )
            rejections_by_reason[reason] = rejections_by_reason.get(reason, 0) + 1
            continue

        repo_url = normalize_repo_url(record.repo_addr)
        fix_commit = record.fix_commit.strip()
        fuzz_target = record.fuzz_target.strip()
        case_id = compute_case_id(repo_url, fix_commit, fuzz_target)

        current = accepted.get(case_id)
        if current is None:
            current = _CaseAccumulator(
                project=record.project,
                repo_url=repo_url,
                fix_commit=fix_commit,
                fuzz_target=fuzz_target,
                language=record.language,
            )
            accepted[case_id] = current
        current.absorb(record)

    # Crash-family scoping runs after merging, because deduplication is what
    # gives a case its full label set: a record excluded on its own may share a
    # patch with one that is in scope.
    built = [
        accumulator.build(case_id) for case_id, accumulator in sorted(accepted.items())
    ]
    cases_in_scope: list[BenchmarkCase] = []
    for case in built:
        if is_qualified(case.crash_types):
            cases_in_scope.append(case)
            continue
        reason = "out_of_scope_crash_family"
        rejected.append(
            RejectedRecord(
                local_ids=case.arvo_local_ids,
                case_id=case.case_id,
                project=case.project,
                reason=reason,
                detail=(
                    "no covered crash family; labels: "
                    + ", ".join(excluded_families(case.crash_types))
                ),
            )
        )
        rejections_by_reason[reason] = rejections_by_reason.get(reason, 0) + 1

    cases = tuple(cases_in_scope)
    accepted_records = sum(len(case.arvo_local_ids) for case in cases)
    # A rejection entry covers one record when it was rejected before merging and
    # every merged record when a whole case was rejected, so records are counted
    # rather than entries; otherwise accepted + rejected would not equal input.
    rejected_records = sum(len(entry.local_ids) for entry in rejected)
    stats = QualificationStats(
        input_records=len(ordered),
        rejected_records=rejected_records,
        accepted_records=accepted_records,
        cases=len(cases),
        merged_records=sum(len(case.arvo_local_ids) - 1 for case in cases),
        rejections_by_reason=dict(sorted(rejections_by_reason.items())),
    )
    return QualificationResult(
        release_tag=release_tag,
        db_sha256=db_sha256,
        cases=cases,
        rejected=tuple(rejected),
        stats=stats,
    )
