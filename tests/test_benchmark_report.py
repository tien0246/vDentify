"""Report aggregation and rendering tests."""

from __future__ import annotations

import pytest

from patchpoc.benchmark.metrics import (
    score_classification,
    score_function_attribution,
    score_localization,
)
from patchpoc.benchmark.report import NOT_SCORED, DatasetSummary, build_report, render_report
from patchpoc.benchmark.results import (
    CaseScore,
    EvidenceQuality,
    PerformanceRecord,
    StabilityScore,
)

RESAMPLES = 200


_counter = [0]


def make_score(
    project: str,
    case_index: int | None = None,
    *,
    trial_index: int = 0,
    hit: bool = True,
    completed: bool = True,
    failure_stage=None,
    expected_cwe: str = "CWE-125",
) -> CaseScore:
    if case_index is None:
        _counter[0] += 1
        case_index = _counter[0]
    case_id = f"{case_index:016x}"
    affected = ("target",)
    if not completed:
        return CaseScore(
            case_id=case_id,
            project=project,
            split="gold",
            model_identifier="model-x",
            trial_index=trial_index,
            completed=False,
            failure_stage=failure_stage,
            affected_functions=affected,
        )

    ranked = ["target"] if hit else ["elsewhere"]
    reported = ["target"] if hit else ["elsewhere"]
    return CaseScore(
        case_id=case_id,
        project=project,
        split="gold",
        model_identifier="model-x",
        trial_index=trial_index,
        completed=True,
        affected_functions=affected,
        detected=hit,
        localization=score_localization(ranked, affected),
        attribution=score_function_attribution(reported, affected),
        classification=score_classification(
            [expected_cwe] if hit else ["CWE-79"], expected_cwe
        ),
        weakness_family="CWE-119",
        evidence=EvidenceQuality(
            findings=1,
            verified_findings=1 if hit else 0,
            verified_and_correct=1 if hit else 0,
            provenance_gate_passed=True,
            quality_score=0.9 if hit else 0.2,
            meets_threshold=hit,
        ),
        performance=PerformanceRecord(
            analysis_seconds=60.0, candidates=5, total_tokens=5000, tool_calls=20
        ),
    )


def test_report_counts_cases_trials_and_projects() -> None:
    scores = [
        make_score("alpha", 1, trial_index=0),
        make_score("alpha", 1, trial_index=1),
        make_score("beta", 2, trial_index=0),
    ]
    report = build_report(
        split="gold", model_identifier="model-x", scores=scores, resamples=RESAMPLES
    )

    assert report.cases == 2
    assert report.trials == 3
    assert report.completed_trials == 3
    assert report.projects == 2


def test_every_headline_metric_reports_macro_and_micro_with_intervals() -> None:
    scores = [make_score("alpha", 1), make_score("beta", 2, hit=False)]
    report = build_report(
        split="gold", model_identifier="model-x", scores=scores, resamples=RESAMPLES
    )

    groups = (
        report.localization
        + report.findings
        + report.classification
        + report.evidence
        + report.performance
    )
    assert groups
    for aggregate in groups:
        assert aggregate.macro.lower <= aggregate.macro.point <= aggregate.macro.upper
        assert aggregate.micro.lower <= aggregate.micro.point <= aggregate.micro.upper
        assert aggregate.macro.confidence == pytest.approx(0.95)


def test_macro_average_is_not_dominated_by_one_busy_project() -> None:
    scores = [make_score("busy", index, hit=False) for index in range(1, 20)]
    scores.append(make_score("quiet", 100, hit=True))
    report = build_report(
        split="gold", model_identifier="model-x", scores=scores, resamples=RESAMPLES
    )

    detection = next(entry for entry in report.findings if entry.name == "detection-recall")
    assert detection.macro.point == pytest.approx(0.5)
    assert detection.micro.point == pytest.approx(1 / 20)


def test_localization_and_detection_are_reported_separately() -> None:
    scores = [make_score("alpha", 1)]
    report = build_report(
        split="gold", model_identifier="model-x", scores=scores, resamples=RESAMPLES
    )

    assert {entry.name for entry in report.localization} == {
        "recall@1",
        "recall@5",
        "recall@10",
        "mrr",
        "ndcg@10",
        "unmatched-hit-rate",
    }
    assert {entry.name for entry in report.findings} == {
        "detection-recall",
        "function-precision",
        "function-recall",
        "function-f1",
    }


def test_failures_are_attributed_to_a_stage() -> None:
    scores = [
        make_score("alpha", 1),
        make_score("alpha", 2, completed=False, failure_stage="build"),
        make_score("beta", 3, completed=False, failure_stage="infrastructure"),
        make_score("beta", 4, completed=False, failure_stage="build"),
    ]
    report = build_report(
        split="gold", model_identifier="model-x", scores=scores, resamples=RESAMPLES
    )

    assert report.failures_by_stage == {"build": 2, "infrastructure": 1}
    assert report.completed_trials == 1


def test_a_failure_without_a_stage_is_still_visible() -> None:
    scores = [make_score("alpha", 1, completed=False, failure_stage=None)]
    report = build_report(
        split="gold", model_identifier="model-x", scores=scores, resamples=RESAMPLES
    )
    assert report.failures_by_stage == {"unclassified": 1}


def test_failed_trials_do_not_enter_the_scored_aggregates() -> None:
    scores = [
        make_score("alpha", 1, hit=True),
        make_score("alpha", 2, completed=False, failure_stage="build"),
    ]
    report = build_report(
        split="gold", model_identifier="model-x", scores=scores, resamples=RESAMPLES
    )

    detection = next(entry for entry in report.findings if entry.name == "detection-recall")
    assert detection.observations == 1
    assert detection.macro.point == pytest.approx(1.0)


def test_stability_is_aggregated_when_supplied() -> None:
    stability = [
        StabilityScore(
            case_id=f"{index:016x}",
            project="alpha",
            model_identifier="model-x",
            trials=3,
            finding_set_jaccard=0.5,
            cwe_agreement=1.0,
            total_tokens_stdev=100.0,
            analysis_seconds_stdev=5.0,
        )
        for index in range(1, 4)
    ]
    report = build_report(
        split="gold",
        model_identifier="model-x",
        scores=[make_score("alpha", 1)],
        stability=stability,
        resamples=RESAMPLES,
    )

    names = {entry.name for entry in report.stability}
    assert names == {
        "finding-set-jaccard",
        "cwe-agreement",
        "total-tokens-stdev",
        "analysis-seconds-stdev",
    }
    jaccard = next(entry for entry in report.stability if entry.name == "finding-set-jaccard")
    assert jaccard.macro.point == pytest.approx(0.5)


# --- Macro-F1 support floor ---


def test_a_single_case_family_is_excluded_from_the_macro_average() -> None:
    """At n=1 an F1 can only be 0 or 1; averaging that in reports the sampling."""
    from patchpoc.benchmark.report import classification_macro_f1

    scores = [make_score("alpha", index, expected_cwe="CWE-125") for index in range(10)]
    # One lone case of another family, answered wrongly.
    scores.append(make_score("beta", 99, hit=False, expected_cwe="CWE-476"))

    result = classification_macro_f1(scores, "family", minimum_support=10)

    assert result.reported_classes == 1
    assert result.macro_f1 == pytest.approx(1.0)
    assert result.excluded_support == 1
    assert len(result.excluded_classes) == 1


def test_the_floor_changes_the_headline_number() -> None:
    """Without a floor the lone family halves the macro average."""
    from patchpoc.benchmark.report import classification_macro_f1

    scores = [make_score("alpha", index, expected_cwe="CWE-125") for index in range(10)]
    scores.append(make_score("beta", 99, hit=False, expected_cwe="CWE-476"))

    with_floor = classification_macro_f1(scores, "family", minimum_support=10)
    without_floor = classification_macro_f1(scores, "family", minimum_support=1)

    assert with_floor.macro_f1 == pytest.approx(1.0)
    assert without_floor.macro_f1 < with_floor.macro_f1
    assert without_floor.excluded_classes == ()


def test_a_class_only_ever_predicted_is_not_listed_as_a_family() -> None:
    """A wrong prediction invents no family; the error is already a false negative."""
    from patchpoc.benchmark.report import classification_macro_f1

    scores = [
        make_score("alpha", index, hit=False, expected_cwe="CWE-125")
        for index in range(10)
    ]
    result = classification_macro_f1(scores, "family", minimum_support=1)

    assert all(group.support > 0 for group in result.groups)
    assert result.reported_classes == 1
    assert result.macro_f1 == pytest.approx(0.0)


def test_excluded_classes_are_named_with_their_support() -> None:
    from patchpoc.benchmark.report import classification_macro_f1

    scores = [make_score("alpha", index, expected_cwe="CWE-125") for index in range(10)]
    scores.append(make_score("beta", 99, expected_cwe="CWE-476"))

    result = classification_macro_f1(scores, "family", minimum_support=10)
    below = [group for group in result.groups if not group.reported]

    assert below
    assert all(group.support < 10 for group in below)
    assert set(result.excluded_classes) == {group.name for group in below}


def test_nothing_above_the_floor_is_reported_as_not_measurable() -> None:
    from patchpoc.benchmark.report import classification_macro_f1

    scores = [make_score("alpha", 1, expected_cwe="CWE-125")]
    result = classification_macro_f1(scores, "family", minimum_support=10)

    assert not result.measurable
    assert result.reported_classes == 0


def test_a_report_names_the_families_its_macro_average_omits() -> None:
    scores = [make_score("alpha", index, expected_cwe="CWE-125") for index in range(10)]
    scores.append(make_score("beta", 99, hit=False, expected_cwe="CWE-476"))
    report = build_report(
        split="gold",
        model_identifier="model-x",
        scores=scores,
        resamples=RESAMPLES,
        minimum_class_support=10,
    )
    rendered = render_report(report)

    assert "CWE macro-F1 by weakness family" in rendered
    assert "excluded from the macro average" in rendered
    assert "pooled F1" in rendered
    # The floor itself must be stated, not left implicit.
    assert ">= 10 cases" in rendered


def test_a_report_says_so_when_no_family_is_measurable() -> None:
    report = build_report(
        split="gold",
        model_identifier="model-x",
        scores=[make_score("alpha", 1, expected_cwe="CWE-125")],
        resamples=RESAMPLES,
        minimum_class_support=10,
    )
    assert "not measurable" in render_report(report)


def test_the_support_floor_must_be_positive() -> None:
    from patchpoc.benchmark.report import classification_macro_f1

    with pytest.raises(ValueError, match="at least 1"):
        classification_macro_f1([], "family", minimum_support=0)


def test_report_states_what_it_does_not_score() -> None:
    report = build_report(
        split="gold", model_identifier="model-x", scores=[], resamples=RESAMPLES
    )
    joined = " ".join(report.not_scored)

    assert report.not_scored == NOT_SCORED
    assert "cvss" in joined
    assert "false-positive rate" in joined


def test_an_empty_split_produces_a_report_rather_than_an_error() -> None:
    report = build_report(
        split="silver", model_identifier="model-x", scores=[], resamples=RESAMPLES
    )
    assert report.cases == 0
    assert report.trials == 0
    rendered = render_report(report)
    assert "split=silver" in rendered


def test_rendered_report_puts_macro_before_micro() -> None:
    report = build_report(
        split="gold",
        model_identifier="model-x",
        scores=[make_score("alpha", 1), make_score("beta", 2, hit=False)],
        dataset=DatasetSummary(
            arvo_release="v3.0.0",
            input_records=6138,
            qualified_cases=721,
            qualification_yield=0.9283,
            build_attempted=10,
            build_succeeded=8,
            patch_in_binary=7,
            preprocessing_succeeded=6,
        ),
        resamples=RESAMPLES,
    )
    rendered = render_report(report)

    assert rendered.index("macro (by project)") < rendered.index("micro (by case)")
    assert "Dataset and build" in rendered
    assert "v3.0.0" in rendered
    assert "Localization" in rendered
    assert "Classification" in rendered
    assert "Evidence quality" in rendered
    assert "Not scored" in rendered
    assert "qualification yield     0.9283" in rendered


def test_rendered_report_shows_the_failure_breakdown() -> None:
    report = build_report(
        split="gold",
        model_identifier="model-x",
        scores=[make_score("alpha", 1, completed=False, failure_stage="agent")],
        resamples=RESAMPLES,
    )
    rendered = render_report(report)
    assert "Failures by stage" in rendered
    assert "agent" in rendered


def test_report_round_trips_through_json() -> None:
    report = build_report(
        split="gold",
        model_identifier="model-x",
        scores=[make_score("alpha", 1)],
        resamples=RESAMPLES,
    )
    from patchpoc.benchmark.report import BenchmarkReport

    assert BenchmarkReport.model_validate_json(report.model_dump_json()) == report
