"""End-to-end evaluate and report over a synthetic workspace.

Builds a complete workspace by hand -- manifest, selection, oracles, trial
outputs -- then drives the evaluate and report stages, so the wiring between
them is exercised rather than only their parts.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from patchpoc.benchmark.manifest import BenchmarkManifest, write_jsonl
from patchpoc.benchmark.models import BenchmarkCase
from patchpoc.benchmark.prepare import CaseBuildRecord, CaseOracle, write_case_artifacts
from patchpoc.benchmark.qualify import compute_case_id
from patchpoc.benchmark.results import GoldAnnotation
from patchpoc.benchmark.selection import select_cases
from patchpoc.benchmark.stages import (
    ANNOTATIONS_FILENAME,
    build_dataset_summary,
    case_build_records,
    model_slug,
    read_scores,
    run_evaluate_stage,
    run_report_stage,
    split_cases,
)
from patchpoc.benchmark.workspace import BenchmarkWorkspace
from tests.test_benchmark_evaluate import (
    make_candidates,
    make_finding,
    make_oracle as make_binary_oracle,
    make_report,
)
from tests.test_benchmark_workspace import make_strip

MODEL = "model-x"
DIGEST = "sha256:" + "0" * 64


def make_case(project: str, index: int) -> BenchmarkCase:
    repo = f"https://github.com/{project}/repo"
    commit = f"{index:040x}"
    target = f"{project}_fuzzer"
    return BenchmarkCase(
        case_id=compute_case_id(repo, commit, target),
        project=project,
        repo_url=repo,
        fix_commit=commit,
        parent_commit=f"{index + 1000:040x}",
        fuzz_target=target,
        language="c",
        arvo_local_ids=(index,),
        source_diff_sha256=DIGEST,
    )


def case_oracle(case: BenchmarkCase) -> CaseOracle:
    return CaseOracle(
        case_id=case.case_id,
        fuzz_target=case.fuzz_target,
        parent_commit=case.parent_commit,
        fix_commit=case.fix_commit,
        source_diff_sha256=case.source_diff_sha256,
        changed_source_files=("src/target.c",),
        before=make_binary_oracle(
            "before",
            {"read_header": (0x1000, 0x1100), "parse_body": (0x1100, 0x1200)},
            {"read_header": (0x1010, 0x1020)},
        ),
        after=make_binary_oracle(
            "after",
            {"read_header": (0x2000, 0x2100)},
            {"read_header": (0x2010, 0x2030)},
        ),
        strip_before=make_strip(),
        strip_after=make_strip(),
    )


def write_trial(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    trial_index: int,
    *,
    hit: bool,
    cwe: str = "CWE-125",
) -> None:
    trial_dir = workspace.trial_dir(model_slug(MODEL), case.case_id, trial_index)
    trial_dir.mkdir(parents=True, exist_ok=True)

    address = "1050" if hit else "1150"
    (trial_dir / "diff-candidates.json").write_text(
        json.dumps(make_candidates([(address, "2050")]).model_dump(mode="json"))
    )
    (trial_dir / "report.json").write_text(
        json.dumps(make_report([make_finding(address, cwe)]).model_dump(mode="json"))
    )
    (trial_dir / "analysis-metrics.json").write_text(
        json.dumps(
            {
                "model": MODEL,
                "aggregate": {
                    "candidates": 1,
                    "wall_elapsed_seconds": 42.0,
                    "rounds": 3,
                    "tool_calls": 12,
                    "prompt_tokens": 900,
                    "completion_tokens": 100,
                    "total_tokens": 1000,
                },
                "llm_usage": {
                    "calls": 8,
                    "prompt_tokens": 900,
                    "completion_tokens": 100,
                    "total_tokens": 1000,
                    "cached_prompt_tokens": 300,
                    "reasoning_tokens": 50,
                    "failed_calls": 2,
                },
            }
        )
    )


@pytest.fixture
def populated(tmp_path: Path) -> tuple[BenchmarkWorkspace, list[BenchmarkCase]]:
    workspace = BenchmarkWorkspace(tmp_path / "bench")
    workspace.ensure()

    cases = [make_case("alpha", 1), make_case("beta", 2)]
    manifest = BenchmarkManifest(workspace.manifest_dir)
    manifest.write_cases(cases)
    manifest.write_selection(select_cases(cases, gold_size=2, silver_size=0))

    for case in cases:
        write_case_artifacts(
            workspace,
            CaseBuildRecord(
                case_id=case.case_id,
                project=case.project,
                fuzz_target=case.fuzz_target,
                image="n132/arvo:1-fix",
                ok=True,
                affected_functions=("read_header",),
            ),
            case_oracle(case),
        )
        artifacts = workspace.case_artifacts_dir(case.case_id)
        for side in ("before", "after"):
            side_dir = artifacts / "inputs" / side
            side_dir.mkdir(parents=True, exist_ok=True)
            (side_dir / f"{side}.BinExport").write_text("export")
        database = artifacts / "codeql-db" / "db-binary"
        database.mkdir(parents=True, exist_ok=True)
        (database / "binary.dbscheme").write_text("scheme")
        (artifacts / "codeql-db" / "codeql-database.yml").write_text("db: 1")
        (artifacts / "diff.BinDiff").write_text("d")

    write_jsonl(
        workspace.manifest_dir / ANNOTATIONS_FILENAME,
        [
            GoldAnnotation(
                case_id=case.case_id,
                changed_invariant="Declared length must not exceed the buffer size.",
                root_cause="The length field is trusted without an upper bound check.",
                affected_functions=("read_header",),
                impact_family="memory-safety",
                primary_cwe="CWE-125",
                acceptable_ancestors=("CWE-119",),
                reviewers=("reviewer-a", "reviewer-b"),
                adjudicated_by="reviewer-c",
            )
            for case in cases
        ],
    )
    workspace.qualification_path.write_text(
        json.dumps(
            {
                "release_tag": "v3.0.0",
                "db_sha256": DIGEST,
                "qualified_cases": 2,
                "stats": {
                    "input_records": 10,
                    "accepted_records": 8,
                    "rejections_by_reason": {"merge_commit": 2},
                },
            }
        )
    )
    return workspace, cases


def test_split_cases_follows_the_selection_ranking(populated) -> None:
    workspace, cases = populated
    selected = split_cases(workspace, "gold")

    assert len(selected) == 2
    assert {case.case_id for case in selected} == {case.case_id for case in cases}


def test_a_selection_referencing_an_unbuilt_case_is_reported(populated) -> None:
    workspace, cases = populated
    BenchmarkManifest(workspace.manifest_dir).write_cases(cases[:1])

    from patchpoc.benchmark.stages import StageError

    with pytest.raises(StageError, match="absent from the case manifest"):
        split_cases(workspace, "gold")


def test_evaluate_then_report_produces_a_rendered_result(populated) -> None:
    workspace, cases = populated
    for case in cases:
        for trial_index in range(3):
            write_trial(workspace, case, trial_index, hit=case.project == "alpha")

    trials, scores, stability = run_evaluate_stage(
        workspace, cases, split="gold", model_identifier=MODEL
    )

    assert len(trials) == 6
    assert len(scores) == 6
    assert len(stability) == 2
    assert all(score.completed for score in scores)
    assert sum(1 for score in scores if score.detected) == 3

    reloaded_scores, reloaded_stability = read_scores(workspace, "gold", MODEL)
    assert len(reloaded_scores) == 6
    assert len(reloaded_stability) == 2

    dataset = build_dataset_summary(workspace, case_build_records(workspace, cases))
    assert dataset.arvo_release == "v3.0.0"
    assert dataset.build_succeeded == 2
    assert dataset.patch_in_binary == 2
    assert dataset.preprocessing_succeeded == 2
    assert dataset.qualification_yield == pytest.approx(0.8)

    text_path = run_report_stage(
        workspace,
        split="gold",
        model_identifier=MODEL,
        scores=reloaded_scores,
        stability=reloaded_stability,
        dataset=dataset,
        resamples=100,
    )
    rendered = text_path.read_text()

    assert "PatchPOC benchmark" in rendered
    assert "macro (by project)" in rendered
    assert "detection-recall" in rendered
    assert "Not scored" in rendered
    assert (workspace.reports_dir / f"gold-{model_slug(MODEL)}-report.json").is_file()


def test_a_missing_trial_is_scored_as_a_failure_with_a_stage(populated) -> None:
    workspace, cases = populated
    write_trial(workspace, cases[0], 0, hit=True)

    _, scores, _ = run_evaluate_stage(
        workspace, cases[:1], split="gold", model_identifier=MODEL
    )

    assert len(scores) == 3
    completed = [score for score in scores if score.completed]
    failed = [score for score in scores if not score.completed]
    assert len(completed) == 1
    assert {score.failure_stage for score in failed} == {"infrastructure"}


def test_a_corrupt_report_is_a_pipeline_failure_not_a_crash(populated) -> None:
    workspace, cases = populated
    write_trial(workspace, cases[0], 0, hit=True)
    trial_dir = workspace.trial_dir(model_slug(MODEL), cases[0].case_id, 0)
    (trial_dir / "report.json").write_text("{ not json")

    _, scores, _ = run_evaluate_stage(
        workspace, cases[:1], split="gold", model_identifier=MODEL
    )

    failures = [score for score in scores if not score.completed]
    assert "pipeline" in {score.failure_stage for score in failures}


def test_a_bad_annotation_stops_evaluation(populated) -> None:
    workspace, cases = populated
    write_jsonl(
        workspace.manifest_dir / ANNOTATIONS_FILENAME,
        [
            GoldAnnotation(
                case_id="f" * 16,
                changed_invariant="Declared length must not exceed the buffer size.",
                root_cause="The length field is trusted without an upper bound check.",
                affected_functions=("read_header",),
                impact_family="memory-safety",
                primary_cwe="CWE-125",
                reviewers=("reviewer-a", "reviewer-b"),
                adjudicated_by="reviewer-c",
            )
        ],
    )

    from patchpoc.benchmark.stages import StageError

    with pytest.raises(StageError, match="not a case in this split"):
        run_evaluate_stage(workspace, cases, split="gold", model_identifier=MODEL)


def test_a_limited_re_evaluation_does_not_discard_the_other_cases(populated) -> None:
    """`--limit` recomputes a subset; it must not delete the rest of the run."""
    workspace, cases = populated
    for case in cases:
        for trial_index in range(3):
            write_trial(workspace, case, trial_index, hit=True)

    run_evaluate_stage(workspace, cases, split="gold", model_identifier=MODEL)
    full_scores, _ = read_scores(workspace, "gold", MODEL)
    assert len(full_scores) == 6

    # Re-evaluate only the first case, as `--limit 1` would.
    run_evaluate_stage(workspace, cases[:1], split="gold", model_identifier=MODEL)
    merged_scores, merged_stability = read_scores(workspace, "gold", MODEL)

    assert len(merged_scores) == 6
    assert {score.case_id for score in merged_scores} == {
        case.case_id for case in cases
    }
    assert len(merged_stability) == 2


def test_re_evaluating_replaces_rather_than_duplicates_a_trial(populated) -> None:
    workspace, cases = populated
    for trial_index in range(3):
        write_trial(workspace, cases[0], trial_index, hit=True)

    run_evaluate_stage(workspace, cases[:1], split="gold", model_identifier=MODEL)
    first, _ = read_scores(workspace, "gold", MODEL)
    assert sum(1 for score in first if score.detected) == 3

    for trial_index in range(3):
        write_trial(workspace, cases[0], trial_index, hit=False)
    run_evaluate_stage(workspace, cases[:1], split="gold", model_identifier=MODEL)
    second, _ = read_scores(workspace, "gold", MODEL)

    assert len(second) == len(first)
    assert sum(1 for score in second if score.detected) == 0


def test_a_trial_served_by_another_model_is_rejected(populated) -> None:
    """Requesting a model does not prove one served the run.

    A silently mislabelled trial would corrupt every cross-model comparison
    while looking entirely healthy, so the recorded model is verified.
    """
    workspace, cases = populated
    write_trial(workspace, cases[0], 0, hit=True)
    trial_dir = workspace.trial_dir(model_slug(MODEL), cases[0].case_id, 0)
    metrics = json.loads((trial_dir / "analysis-metrics.json").read_text())
    metrics["model"] = "some-other-model"
    (trial_dir / "analysis-metrics.json").write_text(json.dumps(metrics))

    _, scores, _ = run_evaluate_stage(
        workspace, cases[:1], split="gold", model_identifier=MODEL
    )

    scored = [score for score in scores if score.trial_index == 0]
    assert not scored[0].completed
    assert scored[0].failure_stage == "infrastructure"


def test_a_trial_served_by_the_requested_model_is_scored(populated) -> None:
    workspace, cases = populated
    write_trial(workspace, cases[0], 0, hit=True)
    trial_dir = workspace.trial_dir(model_slug(MODEL), cases[0].case_id, 0)
    metrics = json.loads((trial_dir / "analysis-metrics.json").read_text())
    metrics["model"] = MODEL
    (trial_dir / "analysis-metrics.json").write_text(json.dumps(metrics))

    _, scores, _ = run_evaluate_stage(
        workspace, cases[:1], split="gold", model_identifier=MODEL
    )

    scored = [score for score in scores if score.trial_index == 0]
    assert scored[0].completed
    assert scored[0].detected


def test_cache_and_reasoning_tokens_reach_the_performance_record(populated) -> None:
    workspace, cases = populated
    write_trial(workspace, cases[0], 0, hit=True)

    trials, _, _ = run_evaluate_stage(
        workspace, cases[:1], split="gold", model_identifier=MODEL
    )
    performance = trials[0].performance

    assert performance.cached_prompt_tokens == 300
    assert performance.reasoning_tokens == 50
    assert performance.failed_calls == 2
    assert performance.llm_calls == 8
    assert performance.cache_hit_rate == pytest.approx(300 / 900)


def test_a_report_without_metrics_is_a_pipeline_failure(populated) -> None:
    """The pipeline writes metrics before its report, so a report alone means
    the run did not finish; scoring it would contribute zeros as if measured."""
    workspace, cases = populated
    write_trial(workspace, cases[0], 0, hit=True)
    trial_dir = workspace.trial_dir(model_slug(MODEL), cases[0].case_id, 0)
    (trial_dir / "analysis-metrics.json").unlink()

    _, scores, _ = run_evaluate_stage(
        workspace, cases[:1], split="gold", model_identifier=MODEL
    )

    scored = [score for score in scores if score.trial_index == 0]
    assert not scored[0].completed
    assert scored[0].failure_stage == "pipeline"


def test_build_stage_reuses_existing_records_at_any_concurrency(populated) -> None:
    """Already-built cases are reported without rebuilding, serial or parallel."""
    from patchpoc.benchmark.stages import run_build_stage

    workspace, cases = populated
    for jobs in (1, 4):
        records, rejected = run_build_stage(workspace, cases, jobs=jobs)

        assert len(records) == len(cases)
        assert [record.case_id for record in records] == [
            case.case_id for case in cases
        ]
        assert all(record.ok for record in records)
        assert rejected == []


def test_build_stage_preserves_case_order_when_parallel(populated) -> None:
    from patchpoc.benchmark.stages import run_build_stage

    workspace, cases = populated
    serial, _ = run_build_stage(workspace, cases, jobs=1)
    parallel, _ = run_build_stage(workspace, cases, jobs=8)

    assert [record.case_id for record in serial] == [
        record.case_id for record in parallel
    ]


def test_a_build_rejection_is_recorded_for_the_next_qualification(populated) -> None:
    """Some exclusions are only knowable after a build.

    Feeding them back is what keeps the published split equal to the set that
    can actually be analysed; otherwise a rejected case keeps its slot and gold
    holds fewer usable cases than it claims.
    """
    from patchpoc.benchmark.models import RejectedRecord
    from patchpoc.benchmark.stages import read_build_rejections, write_build_rejections

    workspace, cases = populated
    rejected = RejectedRecord(
        local_ids=cases[0].arvo_local_ids,
        case_id=cases[0].case_id,
        project=cases[0].project,
        reason="sanitizer_instrumented",
        detail="links the address sanitizer runtime",
    )
    write_build_rejections(workspace, [], [rejected])

    stored = read_build_rejections(workspace)
    assert set(stored) == {cases[0].case_id}
    assert stored[cases[0].case_id].reason == "sanitizer_instrumented"


def test_a_case_that_builds_after_a_fix_stops_being_rejected(populated) -> None:
    """A rejection states a fact about the current code, not a permanent verdict."""
    from patchpoc.benchmark.models import RejectedRecord
    from patchpoc.benchmark.prepare import CaseBuildRecord
    from patchpoc.benchmark.stages import read_build_rejections, write_build_rejections

    workspace, cases = populated
    case = cases[0]
    write_build_rejections(
        workspace,
        [],
        [
            RejectedRecord(
                local_ids=case.arvo_local_ids,
                case_id=case.case_id,
                project=case.project,
                reason="preprocessing_failed",
                detail="TRAP extraction failed",
            )
        ],
    )
    assert case.case_id in read_build_rejections(workspace)

    # The extractor is fixed and the case now builds.
    succeeded = CaseBuildRecord(
        case_id=case.case_id,
        project=case.project,
        fuzz_target=case.fuzz_target,
        image="n132/arvo:1-fix",
        ok=True,
        affected_functions=("target",),
    )
    write_build_rejections(workspace, [succeeded], [])

    assert case.case_id not in read_build_rejections(workspace)


def test_rejections_for_other_cases_survive_a_partial_rebuild(populated) -> None:
    from patchpoc.benchmark.models import RejectedRecord
    from patchpoc.benchmark.prepare import CaseBuildRecord
    from patchpoc.benchmark.stages import read_build_rejections, write_build_rejections

    workspace, cases = populated
    entries = [
        RejectedRecord(
            local_ids=case.arvo_local_ids,
            case_id=case.case_id,
            project=case.project,
            reason="sanitizer_instrumented",
            detail="forced by the project build script",
        )
        for case in cases
    ]
    write_build_rejections(workspace, [], entries)

    fixed = CaseBuildRecord(
        case_id=cases[0].case_id,
        project=cases[0].project,
        fuzz_target=cases[0].fuzz_target,
        image="n132/arvo:1-fix",
        ok=True,
    )
    write_build_rejections(workspace, [fixed], [])

    remaining = read_build_rejections(workspace)
    assert cases[0].case_id not in remaining
    assert cases[1].case_id in remaining


def test_reporting_before_evaluating_is_refused(populated) -> None:
    workspace, _ = populated
    from patchpoc.benchmark.stages import StageError

    with pytest.raises(StageError, match="run evaluate first"):
        read_scores(workspace, "gold", MODEL)
