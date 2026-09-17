"""Human review of completed candidate assessments."""

import json

import pytest

from vdentify.review import (
    ReviewDecision,
    ReviewError,
    apply_review_decisions,
    assessment_digest,
    generate_review_queue,
    load_review_decisions,
    reinvestigation_diagnostics,
    reinvestigation_notes,
    review_diagnostics,
    without_candidates,
    write_review_queue,
)
from vdentify.schemas.models import CandidateAssessment, VulnerabilityFinding


def _finding(cwe_id: str = "CWE-120") -> VulnerabilityFinding:
    return VulnerabilityFinding(
        function_name="copy_field",
        function_address="0x1000",
        vulnerability_type="Buffer Overflow",
        cwe_id=cwe_id,
        root_cause="A caller-controlled length reaches a fixed-size copy.",
        exploitability="A long argument terminates the process.",
        confidence=0.9,
    )


def _assessment(
    candidate_id: str = "cand-1",
    *,
    conclusion: str = "supported",
    findings: list[VulnerabilityFinding] | None = None,
) -> CandidateAssessment:
    return CandidateAssessment(
        candidate_id=candidate_id,
        findings=[_finding()] if findings is None else findings,
        conclusion=conclusion,
        conclusion_reason="The copy leaves the destination extent.",
    )


def _decision(assessment: CandidateAssessment, decision: str) -> ReviewDecision:
    return ReviewDecision(
        candidate_id=assessment.candidate_id,
        assessment_digest=assessment_digest(assessment),
        decision=decision,
    )


def test_digest_survives_a_serialization_round_trip() -> None:
    """A checkpointed assessment is still the one the reviewer decided about."""
    assessment = _assessment()
    restored = CandidateAssessment.model_validate(assessment.model_dump(mode="json"))

    assert assessment_digest(restored) == assessment_digest(assessment)


def test_digest_changes_when_the_conclusion_changes() -> None:
    """Re-analysis that reaches a different conclusion invalidates the review."""
    supported = _assessment(conclusion="supported")
    rejected = _assessment(conclusion="rejected")

    assert assessment_digest(supported) != assessment_digest(rejected)


def test_queue_lists_every_assessment_with_its_findings() -> None:
    queue = generate_review_queue([
        _assessment("cand-2", findings=[]),
        _assessment("cand-1"),
    ])

    assert [item.candidate_id for item in queue] == ["cand-1", "cand-2"]
    assert queue[0].conclusion == "supported"
    assert [finding.cwe_id for finding in queue[0].findings] == ["CWE-120"]
    assert queue[1].findings == []


def test_queue_file_becomes_a_decisions_file_by_adding_a_decision(tmp_path) -> None:
    """The reviewer answers in place instead of retyping the queue."""
    queue_path = tmp_path / "review-queue.json"
    assessment = _assessment()
    write_review_queue(queue_path, [assessment])

    answered = json.loads(queue_path.read_text(encoding="utf-8"))
    for entry in answered:
        entry["decision"] = "ACCEPT"
    decisions_path = tmp_path / "review-decisions.json"
    decisions_path.write_text(json.dumps(answered), encoding="utf-8")

    outcome = apply_review_decisions(
        [assessment],
        load_review_decisions(decisions_path),
    )

    assert outcome.accepted == (assessment,)


def test_decisions_are_grouped_by_what_the_reviewer_said() -> None:
    accepted = _assessment("cand-1")
    rejected = _assessment("cand-2")
    unclear = _assessment("cand-3")
    unread = _assessment("cand-4")

    outcome = apply_review_decisions(
        [accepted, rejected, unclear, unread],
        [
            _decision(accepted, "ACCEPT"),
            _decision(rejected, "REJECT"),
            _decision(unclear, "NEEDS_EVIDENCE"),
        ],
    )

    assert outcome.accepted == (accepted,)
    assert outcome.rejected == (rejected,)
    assert outcome.needs_evidence == (unclear,)
    assert outcome.undecided == (unread,)


def test_a_decision_about_a_different_assessment_is_stale() -> None:
    reviewed = _assessment(conclusion="supported")
    reanalyzed = _assessment(conclusion="rejected")

    with pytest.raises(ReviewError, match="STALE REVIEW"):
        apply_review_decisions([reanalyzed], [_decision(reviewed, "ACCEPT")])


def test_a_decision_about_an_unknown_candidate_is_rejected() -> None:
    assessment = _assessment("cand-1")
    stray = _decision(_assessment("cand-9"), "ACCEPT")

    with pytest.raises(ReviewError, match="cand-9: this run produced no assessment"):
        apply_review_decisions([assessment], [stray])


def test_a_candidate_cannot_be_decided_twice() -> None:
    assessment = _assessment()

    with pytest.raises(ReviewError, match="decided more than once"):
        apply_review_decisions(
            [assessment],
            [_decision(assessment, "ACCEPT"), _decision(assessment, "REJECT")],
        )


def test_every_unusable_decision_is_reported_at_once() -> None:
    """One pass over the file fixes the whole file."""
    assessment = _assessment("cand-1")
    stale = _decision(_assessment("cand-1", conclusion="rejected"), "ACCEPT")
    unknown = _decision(_assessment("cand-9"), "REJECT")

    with pytest.raises(ReviewError) as error:
        apply_review_decisions([assessment], [stale, unknown])

    assert "STALE REVIEW" in str(error.value)
    assert "cand-9" in str(error.value)


def test_an_unreadable_decisions_file_is_named(tmp_path) -> None:
    missing = tmp_path / "review-decisions.json"

    with pytest.raises(ReviewError, match="Cannot read review decisions"):
        load_review_decisions(missing)


def test_decisions_must_be_a_json_array(tmp_path) -> None:
    path = tmp_path / "review-decisions.json"
    path.write_text(json.dumps({"cand-1": "ACCEPT"}), encoding="utf-8")

    with pytest.raises(ReviewError, match="must be a JSON array"):
        load_review_decisions(path)


def test_an_unknown_decision_word_is_rejected(tmp_path) -> None:
    path = tmp_path / "review-decisions.json"
    path.write_text(
        json.dumps([
            {
                "candidate_id": "cand-1",
                "assessment_digest": "0" * 16,
                "decision": "LGTM",
            },
        ]),
        encoding="utf-8",
    )

    with pytest.raises(ReviewError, match="decision 0"):
        load_review_decisions(path)


def test_withheld_findings_are_reported_as_diagnostics() -> None:
    rejected = _assessment("cand-1")
    unclear = _assessment("cand-2")
    unread = _assessment("cand-3")

    outcome = apply_review_decisions(
        [rejected, unclear, unread],
        [_decision(rejected, "REJECT"), _decision(unclear, "NEEDS_EVIDENCE")],
    )
    diagnostics = review_diagnostics(outcome)

    assert [(category, code) for category, code, _ in diagnostics] == [
        ("agent_error", "review_rejected"),
        ("pipeline_limitation", "review_needs_evidence"),
        ("pipeline_limitation", "review_undecided"),
    ]
    assert "cand-1" in diagnostics[0][2]


def test_a_decision_that_withholds_nothing_produces_no_diagnostic() -> None:
    """An assessment with no findings keeps nothing out of the report."""
    accepted = _assessment("cand-1")
    empty = _assessment("cand-2", conclusion="unresolved", findings=[])

    outcome = apply_review_decisions(
        [accepted, empty],
        [_decision(accepted, "ACCEPT"), _decision(empty, "REJECT")],
    )

    assert review_diagnostics(outcome) == ()


def _note_decision(
    assessment: CandidateAssessment,
    decision: str,
    note: str,
) -> ReviewDecision:
    return ReviewDecision(
        candidate_id=assessment.candidate_id,
        assessment_digest=assessment_digest(assessment),
        decision=decision,
        note=note,
    )


def test_a_note_on_needs_evidence_asks_for_another_investigation() -> None:
    assessment = _assessment()

    assert reinvestigation_notes(
        [_note_decision(assessment, "NEEDS_EVIDENCE", "  Establish the free site.  ")],
    ) == {"cand-1": "Establish the free site."}


def test_a_bare_needs_evidence_asks_for_nothing() -> None:
    """Without a note there is no question for the analyst to work on."""
    assessment = _assessment()

    assert reinvestigation_notes([_decision(assessment, "NEEDS_EVIDENCE")]) == {}


def test_a_note_on_any_other_decision_is_not_a_request() -> None:
    """Accepting or rejecting settles the candidate; the note is just the reason."""
    assessment = _assessment()

    assert reinvestigation_notes([
        _note_decision(assessment, "ACCEPT", "Looks right to me."),
        _note_decision(_assessment("cand-2"), "REJECT", "Wrong callee."),
    ]) == {}


def test_a_reopened_candidate_no_longer_carries_its_decision() -> None:
    """Its conclusion was replaced, so the judgement made about the old one is spent."""
    reopened = _assessment("cand-1")
    kept = _assessment("cand-2")
    outcome = apply_review_decisions(
        [reopened, kept],
        [_decision(reopened, "ACCEPT"), _decision(kept, "ACCEPT")],
    )

    standing = without_candidates(outcome, {"cand-1"})

    assert standing.accepted == (kept,)
    assert review_diagnostics(standing) == ()


def test_a_re_investigated_candidate_is_reported_as_unreviewed() -> None:
    diagnostics = reinvestigation_diagnostics({"cand-2", "cand-1"})

    assert len(diagnostics) == 1
    category, code, message = diagnostics[0]
    assert (category, code) == ("pipeline_limitation", "review_reinvestigated")
    assert "cand-1, cand-2" in message
    assert reinvestigation_diagnostics(set()) == ()
