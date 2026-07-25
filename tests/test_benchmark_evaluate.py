"""Evaluator tests driven by synthetic reports.

Each test constructs a report with one known defect -- a missing finding, an
extra finding, a wrong function, a sibling or ancestor CWE, an incomplete run --
and asserts the score moves the way the metric definition says it should.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from patchpoc.benchmark.evaluate import (
    EvaluationError,
    affected_functions,
    annotation_agreement,
    build_trial_result,
    evidence_quality,
    failed_trial,
    load_diff_candidates,
    load_performance,
    load_report,
    parse_address,
    ranked_functions,
    resolve_function,
    score_stability,
    score_trial,
    unmatched_function_names,
)
from patchpoc.benchmark.oracle import (
    AddressRange,
    BinaryOracle,
    FunctionRange,
    SectionDigest,
)
from patchpoc.benchmark.results import GoldAnnotation, PerformanceRecord, weakness_family
from patchpoc.schemas.models import (
    CVSS31Metrics,
    CandidateFunction,
    DiffCheckResult,
    PatchDescription,
    SeverityLevel,
    StaticEvidenceStep,
    UnmatchedFunction,
    VulnerabilityReport,
    VulnerabilityReportEntry,
)

DIGEST = "sha256:" + "0" * 64
CASE_ID = "0123456789abcdef"

VULN_FUNCTION = "read_header"
OTHER_FUNCTION = "parse_body"
ADDED_FUNCTION = "validate_length"


def make_oracle(
    role: str,
    functions: dict[str, tuple[int, int]],
    changed: dict[str, tuple[int, int]],
) -> BinaryOracle:
    return BinaryOracle(
        role=role,
        unstripped_sha256=DIGEST,
        text=SectionDigest(name=".text", address=0x1000, size=0x1000, sha256=DIGEST),
        functions=tuple(
            FunctionRange(name=name, start=start, end=end)
            for name, (start, end) in sorted(functions.items())
        ),
        line_map_size=100,
        compiled_files=("/src/p/target.c",),
        changed_ranges=tuple(
            AddressRange(start=start, end=end, function=name)
            for name, (start, end) in sorted(changed.items())
        ),
        changed_functions=tuple(sorted(changed)),
    )


@pytest.fixture
def before_oracle() -> BinaryOracle:
    return make_oracle(
        "before",
        {VULN_FUNCTION: (0x1000, 0x1100), OTHER_FUNCTION: (0x1100, 0x1200)},
        {VULN_FUNCTION: (0x1010, 0x1020)},
    )


@pytest.fixture
def after_oracle() -> BinaryOracle:
    return make_oracle(
        "after",
        {
            VULN_FUNCTION: (0x2000, 0x2100),
            OTHER_FUNCTION: (0x2100, 0x2200),
            ADDED_FUNCTION: (0x2200, 0x2280),
        },
        {VULN_FUNCTION: (0x2010, 0x2030)},
    )


def make_candidates(
    ranked: list[tuple[str, str]], unmatched: list[tuple[str, str]] | None = None
) -> DiffCheckResult:
    return DiffCheckResult(
        total_functions=len(ranked),
        candidate_functions=[
            CandidateFunction(
                primary_name=f"sub_{primary}",
                primary_address=primary,
                secondary_name=f"sub_{secondary}",
                secondary_address=secondary,
                similarity=0.9,
                confidence=0.9,
            )
            for primary, secondary in ranked
        ],
        unmatched_functions=[
            UnmatchedFunction(name=f"sub_{address}", address=address, binary=side)
            for address, side in (unmatched or [])
        ],
        summary="synthetic",
    )


def ordered_evidence(address: str) -> list[StaticEvidenceStep]:
    """Two ordered static events, the minimum the report contract accepts."""
    return [
        StaticEvidenceStep(
            role="before",
            function_name=f"sub_{address}",
            function_address=f"0x{address}",
            kind="check",
            evidence_id=f"evidence-{address}-check",
            description="The declared length is compared against nothing before use.",
        ),
        StaticEvidenceStep(
            role="before",
            function_name=f"sub_{address}",
            function_address=f"0x{address}",
            kind="dereference",
            evidence_id=f"evidence-{address}-deref",
            description="The unbounded length indexes the heap buffer.",
        ),
    ]


def make_finding(
    address: str,
    cwe: str,
    *,
    verified: bool = False,
    verification_evidence: str = "",
) -> VulnerabilityReportEntry:
    return VulnerabilityReportEntry(
        function_name=f"sub_{address}",
        function_address=f"0x{address}",
        vulnerability_type="Out-of-bounds read",
        cwe_id=cwe,
        root_cause="Length is read from input and never bounded before use.",
        patch_description=PatchDescription(
            what_changed="Added a bound check", how_it_fixes="Rejects oversized lengths"
        ),
        severity=SeverityLevel.HIGH,
        cvss_estimate=7.5,
        cvss_metrics=CVSS31Metrics(
            attack_vector="network",
            attack_complexity="low",
            privileges_required="none",
            user_interaction="none",
            scope="unchanged",
            confidentiality="high",
            integrity="none",
            availability="none",
        ),
        exploitability="Reachable from the fuzz entry point",
        attack_vectors=["crafted input file"],
        ordered_evidence=ordered_evidence(address) if verified else [],
        verified=verified,
        verification_evidence=verification_evidence,
    )


def make_report(findings: list[VulnerabilityReportEntry]) -> VulnerabilityReport:
    return VulnerabilityReport(
        executive_summary="synthetic",
        binary_info="synthetic",
        total_findings=len(findings),
        findings=findings,
        overall_risk_assessment="synthetic",
    )


@pytest.fixture
def annotation() -> GoldAnnotation:
    return GoldAnnotation(
        case_id=CASE_ID,
        changed_invariant="Declared length must not exceed the buffer size.",
        root_cause="The length field is trusted without an upper bound check.",
        affected_functions=(VULN_FUNCTION,),
        impact_family="memory-safety",
        primary_cwe="CWE-125",
        acceptable_ancestors=("CWE-119",),
        reviewers=("reviewer-a", "reviewer-b"),
        adjudicated_by="reviewer-c",
    )


def build(
    before: BinaryOracle,
    after: BinaryOracle,
    candidates: DiffCheckResult,
    report: VulnerabilityReport,
    annotation: GoldAnnotation | None = None,
    trial_index: int = 0,
):
    return build_trial_result(
        case_id=CASE_ID,
        project="example",
        split="gold",
        model_identifier="model-x",
        trial_index=trial_index,
        before=before,
        after=after,
        candidates=candidates,
        report=report,
        performance=PerformanceRecord(analysis_seconds=10.0, total_tokens=1000),
        annotation=annotation,
    )


# --- Address resolution ---


@pytest.mark.parametrize(
    "value, expected",
    [
        ("0x401000", 0x401000),
        ("401000", 0x401000),
        ("sub_401A20", 0x401A20),
        ("loc_deadbeef", 0xDEADBEEF),
        ("", None),
        ("not_an_address", None),
        # A symbolic name whose tail merely looks hexadecimal is not an address.
        ("encode", None),
        ("decode", None),
        ("free", None),
        ("0xdeadbeef", 0xDEADBEEF),
    ],
)
def test_parse_address(value: str, expected: int | None) -> None:
    assert parse_address(value) == expected


def test_a_symbolic_name_is_never_resolved_to_a_function(
    before_oracle, after_oracle
) -> None:
    # Reading "encode" as 0xde would attribute a finding to whatever function
    # covers that address, which is worse than leaving it unresolved.
    assert resolve_function("encode", before_oracle, after_oracle) == ""


def test_resolution_prefers_the_analysed_before_binary(before_oracle, after_oracle) -> None:
    assert resolve_function("0x1050", before_oracle, after_oracle) == VULN_FUNCTION


def test_a_function_only_in_the_after_binary_still_resolves(
    before_oracle, after_oracle
) -> None:
    assert resolve_function("0x2240", before_oracle, after_oracle) == ADDED_FUNCTION


def test_an_address_in_no_function_resolves_to_nothing(before_oracle, after_oracle) -> None:
    assert resolve_function("0x9999", before_oracle, after_oracle) == ""


# --- Ground truth selection ---


def test_oracle_supplies_ground_truth_without_an_annotation(
    before_oracle, after_oracle
) -> None:
    assert affected_functions(before_oracle, after_oracle) == (VULN_FUNCTION,)


def test_an_adjudicated_annotation_overrides_the_oracle(
    before_oracle, after_oracle, annotation
) -> None:
    adjusted = annotation.model_copy(update={"affected_functions": (OTHER_FUNCTION,)})
    assert affected_functions(before_oracle, after_oracle, adjusted) == (OTHER_FUNCTION,)


def test_annotation_agreement_is_reported_for_dataset_review(
    before_oracle, after_oracle, annotation
) -> None:
    assert annotation_agreement(annotation, before_oracle, after_oracle) == pytest.approx(1.0)

    disagreeing = annotation.model_copy(update={"affected_functions": (OTHER_FUNCTION,)})
    assert annotation_agreement(disagreeing, before_oracle, after_oracle) == pytest.approx(0.0)


# --- Candidate ranking resolution ---


def test_ranking_resolves_to_oracle_functions(before_oracle, after_oracle) -> None:
    candidates = make_candidates([("1050", "2050"), ("1150", "2150")])
    resolved, unresolved = ranked_functions(candidates, before_oracle, after_oracle)

    assert resolved == (VULN_FUNCTION, OTHER_FUNCTION)
    assert unresolved == 0


def test_unresolvable_candidates_are_counted_not_hidden(before_oracle, after_oracle) -> None:
    candidates = make_candidates([("9999", "9999"), ("1050", "2050")])
    resolved, unresolved = ranked_functions(candidates, before_oracle, after_oracle)

    assert resolved == (VULN_FUNCTION,)
    assert unresolved == 1


def test_unmatched_functions_resolve_against_the_after_binary(
    before_oracle, after_oracle
) -> None:
    candidates = make_candidates([], unmatched=[("2240", "patched")])
    assert unmatched_function_names(candidates, before_oracle, after_oracle) == (
        ADDED_FUNCTION,
    )


# --- Synthetic report defects ---


def test_a_perfect_report_scores_top_marks(
    before_oracle, after_oracle, annotation
) -> None:
    trial = build(
        before_oracle,
        after_oracle,
        make_candidates([("1050", "2050")]),
        make_report([make_finding("1050", "CWE-125")]),
        annotation,
    )
    score = score_trial(trial, affected_functions(before_oracle, after_oracle, annotation), annotation)

    assert score.detected
    assert score.localization.recall_at_1 == pytest.approx(1.0)
    assert score.attribution.f1 == pytest.approx(1.0)
    assert score.classification.exact
    assert score.weakness_family == weakness_family("CWE-125")


def test_a_missing_finding_loses_detection_and_recall(
    before_oracle, after_oracle, annotation
) -> None:
    trial = build(
        before_oracle,
        after_oracle,
        make_candidates([("1050", "2050")]),
        make_report([]),
        annotation,
    )
    targets = affected_functions(before_oracle, after_oracle, annotation)
    score = score_trial(trial, targets, annotation)

    assert not score.detected
    assert score.attribution.recall == pytest.approx(0.0)
    # Localization is scored separately: the ranking still found the function.
    assert score.localization.recall_at_1 == pytest.approx(1.0)


def test_an_extra_finding_costs_precision_only(
    before_oracle, after_oracle, annotation
) -> None:
    trial = build(
        before_oracle,
        after_oracle,
        make_candidates([("1050", "2050")]),
        make_report([make_finding("1050", "CWE-125"), make_finding("1150", "CWE-125")]),
        annotation,
    )
    score = score_trial(trial, affected_functions(before_oracle, after_oracle, annotation), annotation)

    assert score.detected
    assert score.attribution.recall == pytest.approx(1.0)
    assert score.attribution.precision == pytest.approx(0.5)


def test_a_wrong_function_scores_no_detection(
    before_oracle, after_oracle, annotation
) -> None:
    trial = build(
        before_oracle,
        after_oracle,
        make_candidates([("1150", "2150")]),
        make_report([make_finding("1150", "CWE-125")]),
        annotation,
    )
    score = score_trial(trial, affected_functions(before_oracle, after_oracle, annotation), annotation)

    assert not score.detected
    assert score.attribution.matched == 0
    assert score.localization.recall_at_10 == pytest.approx(0.0)
    # The CWE was still right, and classification is scored independently.
    assert score.classification.exact


def test_an_ancestor_cwe_is_accepted_but_not_exact(
    before_oracle, after_oracle, annotation
) -> None:
    trial = build(
        before_oracle,
        after_oracle,
        make_candidates([("1050", "2050")]),
        make_report([make_finding("1050", "CWE-119")]),
        annotation,
    )
    score = score_trial(trial, affected_functions(before_oracle, after_oracle, annotation), annotation)

    assert not score.classification.exact
    assert score.classification.accepted
    assert 0.0 < score.classification.hierarchy_score < 1.0


def test_an_unrelated_cwe_scores_zero_hierarchy(
    before_oracle, after_oracle, annotation
) -> None:
    trial = build(
        before_oracle,
        after_oracle,
        make_candidates([("1050", "2050")]),
        make_report([make_finding("1050", "CWE-79")]),
        annotation,
    )
    score = score_trial(trial, affected_functions(before_oracle, after_oracle, annotation), annotation)

    assert not score.classification.accepted
    assert score.classification.hierarchy_score == pytest.approx(0.0)
    # Detection is independent of classification.
    assert score.detected


def test_an_incomplete_run_is_recorded_with_its_failure_stage() -> None:
    trial = failed_trial(
        case_id=CASE_ID,
        project="example",
        split="silver",
        model_identifier="model-x",
        trial_index=0,
        stage="infrastructure",
        detail="MCP server never became healthy",
    )
    score = score_trial(trial, (VULN_FUNCTION,))

    assert not score.completed
    assert score.failure_stage == "infrastructure"
    assert score.localization is None
    assert score.attribution is None
    assert not score.detected


def test_a_silver_case_is_scored_without_classification(
    before_oracle, after_oracle
) -> None:
    trial = build(
        before_oracle,
        after_oracle,
        make_candidates([("1050", "2050")]),
        make_report([make_finding("1050", "CWE-125")]),
        annotation=None,
    )
    score = score_trial(trial, affected_functions(before_oracle, after_oracle))

    assert score.detected
    assert score.classification is None
    assert score.weakness_family == ""


# --- Evidence quality ---


def test_a_verified_and_correct_finding_counts_as_accurate(
    before_oracle, after_oracle
) -> None:
    report = make_report(
        [
            make_finding(
                "1050",
                "CWE-125",
                verified=True,
                verification_evidence="x" * 60,
            )
        ]
    )
    quality = evidence_quality(report, [VULN_FUNCTION], {VULN_FUNCTION})

    assert quality.verified_findings == 1
    assert quality.verified_and_correct == 1
    assert quality.verified_accuracy == pytest.approx(1.0)
    assert quality.unsupported_claims == 0


def test_a_verified_but_wrong_finding_lowers_verified_accuracy(
    before_oracle, after_oracle
) -> None:
    report = make_report(
        [
            make_finding(
                "1150", "CWE-125", verified=True, verification_evidence="x" * 60
            )
        ]
    )
    quality = evidence_quality(report, [OTHER_FUNCTION], {VULN_FUNCTION})

    assert quality.verified_findings == 1
    assert quality.verified_and_correct == 0
    assert quality.verified_accuracy == pytest.approx(0.0)


def test_a_downgraded_claim_is_counted_as_unsupported() -> None:
    # The provenance gate clears `verified` but leaves the prose behind.
    report = make_report(
        [
            make_finding(
                "1050", "CWE-125", verified=False, verification_evidence="x" * 60
            )
        ]
    )
    quality = evidence_quality(report, [VULN_FUNCTION], {VULN_FUNCTION})

    assert quality.unsupported_claims == 1
    assert quality.unsupported_claim_rate == pytest.approx(1.0)


def test_diagnostics_split_agent_error_from_pipeline_limitation() -> None:
    from patchpoc.schemas.models import AnalysisDiagnostic, DiagnosticCategory

    report = make_report([make_finding("1050", "CWE-125")])
    report.analysis_diagnostics = [
        AnalysisDiagnostic(
            category=DiagnosticCategory.AGENT_ERROR,
            code="unsupported_static_verification",
            message="Verified without supporting direct edges.",
        ),
        AnalysisDiagnostic(
            category=DiagnosticCategory.PIPELINE_LIMITATION,
            code="microcode_unavailable",
            message="Microcode extraction is unavailable for this function.",
        ),
    ]
    quality = evidence_quality(report, [VULN_FUNCTION], {VULN_FUNCTION})

    assert quality.agent_errors == 1
    assert quality.pipeline_limitations == 1
    assert not quality.provenance_gate_passed


def test_a_clean_report_passes_the_provenance_gate() -> None:
    report = make_report([make_finding("1050", "CWE-125")])
    assert evidence_quality(report, [VULN_FUNCTION], {VULN_FUNCTION}).provenance_gate_passed


# --- Stability ---


def test_identical_trials_are_perfectly_stable(
    before_oracle, after_oracle, annotation
) -> None:
    trials = [
        build(
            before_oracle,
            after_oracle,
            make_candidates([("1050", "2050")]),
            make_report([make_finding("1050", "CWE-125")]),
            annotation,
            trial_index=index,
        )
        for index in range(3)
    ]
    stability = score_stability(trials)

    assert stability.trials == 3
    assert stability.finding_set_jaccard == pytest.approx(1.0)
    assert stability.cwe_agreement == pytest.approx(1.0)
    assert stability.total_tokens_stdev == pytest.approx(0.0)


def test_disagreeing_trials_lower_stability(
    before_oracle, after_oracle, annotation
) -> None:
    reports = [
        make_report([make_finding("1050", "CWE-125")]),
        make_report([make_finding("1150", "CWE-787")]),
    ]
    trials = [
        build(
            before_oracle,
            after_oracle,
            make_candidates([("1050", "2050")]),
            report,
            annotation,
            trial_index=index,
        )
        for index, report in enumerate(reports)
    ]
    stability = score_stability(trials)

    assert stability.finding_set_jaccard == pytest.approx(0.0)
    assert stability.cwe_agreement == pytest.approx(0.0)


def test_one_trial_has_nothing_to_disagree_with(
    before_oracle, after_oracle, annotation
) -> None:
    trial = build(
        before_oracle,
        after_oracle,
        make_candidates([("1050", "2050")]),
        make_report([make_finding("1050", "CWE-125")]),
        annotation,
    )
    assert score_stability([trial]).finding_set_jaccard == pytest.approx(1.0)


def test_stability_refuses_to_mix_cases() -> None:
    first = failed_trial(
        case_id=CASE_ID,
        project="p",
        split="gold",
        model_identifier="m",
        trial_index=0,
        stage="build",
        detail="x",
    )
    second = first.model_copy(update={"case_id": "f" * 16})
    with pytest.raises(EvaluationError, match="one case under one model"):
        score_stability([first, second])


def test_stability_of_nothing_is_an_error() -> None:
    with pytest.raises(EvaluationError, match="at least one trial"):
        score_stability([])


# --- Artifact loading ---


def test_candidate_and_report_artifacts_round_trip(tmp_path: Path) -> None:
    candidates = make_candidates([("1050", "2050")])
    report = make_report([make_finding("1050", "CWE-125")])

    candidates_path = tmp_path / "diff-candidates.json"
    candidates_path.write_text(json.dumps(candidates.model_dump(mode="json")))
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report.model_dump(mode="json")))

    assert load_diff_candidates(candidates_path).candidate_functions[0].primary_address == "1050"
    assert load_report(report_path).findings[0].cwe_id == "CWE-125"


def test_a_missing_artifact_is_reported_clearly(tmp_path: Path) -> None:
    with pytest.raises(EvaluationError, match="Candidate ranking not found"):
        load_diff_candidates(tmp_path / "absent.json")
    with pytest.raises(EvaluationError, match="Report not found"):
        load_report(tmp_path / "absent.json")


def test_a_malformed_artifact_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "diff-candidates.json"
    path.write_text('{"total_functions": "not a number"}')
    with pytest.raises(EvaluationError, match="not a valid DiffCheckResult"):
        load_diff_candidates(path)


def test_performance_is_read_from_the_pipeline_metrics(tmp_path: Path) -> None:
    metrics = tmp_path / "analysis-metrics.json"
    metrics.write_text(
        json.dumps(
            {
                "aggregate": {
                    "candidates": 4,
                    "wall_elapsed_seconds": 120.5,
                    "rounds": 9,
                    "tool_calls": 42,
                    "prompt_tokens": 1000,
                    "completion_tokens": 200,
                    "total_tokens": 1200,
                }
            }
        )
    )
    performance = load_performance(metrics, preprocessing_seconds=30.0)

    assert performance.analysis_seconds == pytest.approx(120.5)
    assert performance.candidates == 4
    assert performance.tool_calls == 42
    assert performance.total_tokens == 1200
    assert performance.preprocessing_seconds == pytest.approx(30.0)
    assert performance.seconds_per_candidate == pytest.approx(120.5 / 4)


def test_absent_metrics_still_yield_a_record(tmp_path: Path) -> None:
    performance = load_performance(tmp_path / "absent.json", preprocessing_seconds=5.0)
    assert performance.analysis_seconds == 0.0
    assert performance.preprocessing_seconds == pytest.approx(5.0)
    assert performance.seconds_per_candidate == 0.0
