"""Human review of completed candidate assessments.

Analysis produces one :class:`CandidateAssessment` per candidate. A reviewer reads
those, records ``ACCEPT``, ``REJECT``, or ``NEEDS_EVIDENCE`` for each, and only an
accepted assessment contributes confirmed findings to the final report.

The exchange is two JSON files in the run directory: analysis writes
``review-queue.json``, and the reviewer writes ``review-decisions.json`` beside it.
Every decision carries the digest of the assessment it was made against, so a
decision can never be applied to an assessment that has since been re-analysed.

The review happens on the completed assessment. Nothing here interrupts a run, and
no decision feeds back into an agent.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from vdentify.schemas.models import CandidateAssessment

#: What a reviewer may say about one completed assessment.
ReviewDecisionValue = Literal["ACCEPT", "REJECT", "NEEDS_EVIDENCE"]


class ReviewError(Exception):
    """A review-decisions file that cannot be applied to this run."""


def assessment_digest(assessment: CandidateAssessment) -> str:
    """Return the identity of an assessment's reviewable content.

    A decision is made about one specific conclusion and its findings. Re-analysing
    the candidate produces a different assessment, and carrying the old decision
    over to it would attribute a judgement to evidence the reviewer never saw.
    """
    payload = json.dumps(
        assessment.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


class ReviewQueueFinding(BaseModel):
    """One classified finding as the reviewer sees it in the queue."""

    function_name: str
    function_address: str
    cwe_id: str
    vulnerability_type: str


class ReviewQueueItem(BaseModel):
    """One completed assessment offered for review."""

    candidate_id: str
    assessment_digest: str
    conclusion: str
    conclusion_reason: str = ""
    findings: list[ReviewQueueFinding] = Field(default_factory=list)


class ReviewDecision(BaseModel):
    """One reviewer judgement about one completed assessment.

    Extra keys are ignored rather than rejected so a reviewer can copy
    ``review-queue.json``, add a ``decision`` to each entry, and save the result as
    ``review-decisions.json`` without stripping the context they just read.
    """

    candidate_id: str
    assessment_digest: str
    decision: ReviewDecisionValue
    reason_code: str = ""
    note: str = ""


@dataclass(frozen=True)
class ReviewOutcome:
    """Assessments grouped by what the review decided about them.

    ``undecided`` is kept apart from ``needs_evidence``: a reviewer who read the
    evidence and could not decide has told us something a reviewer who never opened
    the candidate has not.
    """

    accepted: tuple[CandidateAssessment, ...]
    rejected: tuple[CandidateAssessment, ...]
    needs_evidence: tuple[CandidateAssessment, ...]
    undecided: tuple[CandidateAssessment, ...]


def generate_review_queue(
    assessments: Sequence[CandidateAssessment],
) -> list[ReviewQueueItem]:
    """Build the review queue for every assessment a run completed."""
    return [
        ReviewQueueItem(
            candidate_id=assessment.candidate_id,
            assessment_digest=assessment_digest(assessment),
            conclusion=assessment.conclusion,
            conclusion_reason=assessment.conclusion_reason,
            findings=[
                ReviewQueueFinding(
                    function_name=finding.function_name,
                    function_address=finding.function_address,
                    cwe_id=finding.cwe_id,
                    vulnerability_type=finding.vulnerability_type,
                )
                for finding in assessment.findings
            ],
        )
        for assessment in sorted(
            assessments,
            key=lambda assessment: assessment.candidate_id,
        )
    ]


def write_review_queue(
    path: Path,
    assessments: Sequence[CandidateAssessment],
) -> list[ReviewQueueItem]:
    """Write the review queue for this run and return what it contains."""
    items = generate_review_queue(assessments)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps([item.model_dump(mode="json") for item in items], indent=2) + "\n",
        encoding="utf-8",
    )
    return items


def load_review_decisions(path: Path) -> list[ReviewDecision]:
    """Read and type a reviewer-authored decisions file.

    The file is hand-edited, so its shape is an external boundary: the top-level
    structure is checked here rather than assumed, and every malformed entry is
    reported at once so one pass over the file fixes all of them.
    """
    try:
        payload: Any = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        msg = f"Cannot read review decisions from {path}: {error}"
        raise ReviewError(msg) from error
    except ValueError as error:
        msg = f"Review decisions in {path} are not valid JSON: {error}"
        raise ReviewError(msg) from error
    if not isinstance(payload, list):
        msg = f"Review decisions in {path} must be a JSON array of decision objects"
        raise ReviewError(msg)

    decisions: list[ReviewDecision] = []
    problems: list[str] = []
    for index, entry in enumerate(payload):
        try:
            decisions.append(ReviewDecision.model_validate(entry))
        except ValidationError as error:
            problems.append(f"decision {index}: {error}")
    if problems:
        joined = "\n".join(problems)
        msg = f"Review decisions in {path} are not usable:\n{joined}"
        raise ReviewError(msg)
    return decisions


def apply_review_decisions(
    assessments: Sequence[CandidateAssessment],
    decisions: Sequence[ReviewDecision],
) -> ReviewOutcome:
    """Group this run's assessments by the reviewer's decisions.

    Raises:
        ReviewError: A decision names a candidate this run did not assess, repeats
            a candidate, or was made against a different assessment of it.

    """
    by_candidate = {assessment.candidate_id: assessment for assessment in assessments}
    problems: list[str] = []
    seen: set[str] = set()
    resolved: dict[str, ReviewDecisionValue] = {}
    for decision in decisions:
        assessment = by_candidate.get(decision.candidate_id)
        if assessment is None:
            problems.append(
                f"{decision.candidate_id}: this run produced no assessment to review",
            )
            continue
        if decision.candidate_id in seen:
            problems.append(f"{decision.candidate_id}: decided more than once")
            continue
        seen.add(decision.candidate_id)
        current = assessment_digest(assessment)
        if decision.assessment_digest != current:
            problems.append(
                f"{decision.candidate_id}: STALE REVIEW — decided against assessment "
                f"{decision.assessment_digest}, but this run holds {current}",
            )
            continue
        resolved[decision.candidate_id] = decision.decision
    if problems:
        joined = "\n".join(problems)
        msg = f"Review decisions cannot be applied to this run:\n{joined}"
        raise ReviewError(msg)

    grouped: dict[str, list[CandidateAssessment]] = {
        "ACCEPT": [],
        "REJECT": [],
        "NEEDS_EVIDENCE": [],
        "": [],
    }
    for assessment in assessments:
        grouped[resolved.get(assessment.candidate_id, "")].append(assessment)
    return ReviewOutcome(
        accepted=tuple(grouped["ACCEPT"]),
        rejected=tuple(grouped["REJECT"]),
        needs_evidence=tuple(grouped["NEEDS_EVIDENCE"]),
        undecided=tuple(grouped[""]),
    )


def reinvestigation_notes(
    decisions: Sequence[ReviewDecision],
) -> dict[str, str]:
    """Return the candidates a reviewer asked to be worked again, by direction.

    ``NEEDS_EVIDENCE`` says the evidence did not settle the question. A note
    alongside it says which question, which is the one thing the analyst can act
    on, so that pairing — and only that pairing — reopens the candidate. A bare
    ``NEEDS_EVIDENCE`` withholds the findings and asks for nothing.
    """
    return {
        decision.candidate_id: decision.note.strip()
        for decision in decisions
        if decision.decision == "NEEDS_EVIDENCE" and decision.note.strip()
    }


def without_candidates(
    outcome: ReviewOutcome,
    candidate_ids: Collection[str],
) -> ReviewOutcome:
    """Drop candidates whose reviewed assessment this run has already replaced."""
    def keep(group: tuple[CandidateAssessment, ...]) -> tuple[CandidateAssessment, ...]:
        return tuple(
            assessment
            for assessment in group
            if assessment.candidate_id not in candidate_ids
        )

    return ReviewOutcome(
        accepted=keep(outcome.accepted),
        rejected=keep(outcome.rejected),
        needs_evidence=keep(outcome.needs_evidence),
        undecided=keep(outcome.undecided),
    )


def reinvestigation_diagnostics(
    candidate_ids: Collection[str],
) -> tuple[tuple[str, str, str], ...]:
    """Report the candidates this run re-investigated under a reviewer's direction.

    Their conclusion is new, so no decision stands over it yet and nothing from
    them reaches the report. Saying so keeps a reviewed run from reading as though
    the reviewer had already passed on what it now contains.
    """
    named = sorted(candidate_ids)
    if not named:
        return ()
    return ((
        "pipeline_limitation",
        "review_reinvestigated",
        (
            f"{len(named)} candidate(s) were investigated again under reviewer "
            f"direction: {', '.join(named)}. Their new conclusions are unreviewed, "
            "so they contribute no confirmed finding until the next review."
        ),
    ),)


def review_diagnostics(outcome: ReviewOutcome) -> tuple[tuple[str, str, str], ...]:
    """Report the classified findings the review kept out of the final report.

    Only assessments that carry findings are named. An assessment with none
    withholds nothing from the report, so a decision about it changes no output and
    reporting it would just be noise.
    """
    diagnostics: list[tuple[str, str, str]] = []
    for category, code, group, cause in (
        (
            "agent_error",
            "review_rejected",
            outcome.rejected,
            "the reviewer rejected the conclusion as unsupported by the evidence",
        ),
        (
            "pipeline_limitation",
            "review_needs_evidence",
            outcome.needs_evidence,
            "the reviewer found the evidence insufficient to decide",
        ),
        (
            "pipeline_limitation",
            "review_undecided",
            outcome.undecided,
            "no reviewer decision was recorded for it",
        ),
    ):
        withheld = [assessment for assessment in group if assessment.findings]
        if not withheld:
            continue
        finding_count = sum(len(assessment.findings) for assessment in withheld)
        named = ", ".join(sorted(assessment.candidate_id for assessment in withheld))
        diagnostics.append((
            category,
            code,
            (
                f"{finding_count} classified finding(s) from candidate(s) {named} "
                f"are absent from the final report: {cause}."
            ),
        ))
    return tuple(diagnostics)
