"""Score vDentify findings against hidden AIxCC source and CWE oracles."""

from __future__ import annotations

import json
import math
import statistics
from typing import cast

from vdentify.benchmark.build import (
    CaseOracle,
    load_build_records,
    load_oracle,
)
from vdentify.benchmark.dataset import load_cases, write_jsonl
from vdentify.benchmark.models import (
    BenchmarkCase,
    CaseScore,
    DatasetSummary,
    PerformanceRecord,
    RunRecord,
)
from vdentify.benchmark.workspace import BenchmarkWorkspace
from vdentify.cwe_taxonomy import CweTaxonomy, get_cwe_taxonomy
from vdentify.schemas.models import (
    DiffCheckResult,
    VulnerabilityReport,
    VulnerabilityReportEntry,
)


class ScoringError(RuntimeError):
    """Raised when benchmark artifacts cannot be scored."""


def _has_supported_call_chain(finding: VulnerabilityReportEntry) -> bool:
    if len(finding.call_chain) < 2:
        return False
    if len(finding.edge_evidence) != len(finding.call_chain) - 1:
        return False
    expected_pairs = list(zip(finding.call_chain, finding.call_chain[1:], strict=False))
    actual_pairs = [(edge.caller, edge.callee) for edge in finding.edge_evidence]
    return actual_pairs == expected_pairs


def _has_structured_static_evidence(finding: VulnerabilityReportEntry) -> bool:
    return bool(
        _has_supported_call_chain(finding)
        or len(finding.ordered_evidence) >= 2
    )


def _report_quality_score(report: VulnerabilityReport) -> float:
    """Return the former runtime heuristic as a benchmark-only metric."""
    findings = report.findings
    if not findings:
        return 0.0
    confidences = [finding.confidence for finding in findings if finding.confidence is not None]
    avg_confidence = statistics.fmean(confidences) if confidences else 0.0
    has_call_chains = statistics.fmean(
        float(_has_supported_call_chain(finding)) for finding in findings
    )
    has_root_cause = statistics.fmean(
        float(len(finding.root_cause or "") > 20) for finding in findings
    )
    has_static_evidence = statistics.fmean(
        float(_has_structured_static_evidence(finding)) for finding in findings
    )
    count_score = min(len(findings) / 3.0, 1.0)
    return (
        0.40 * has_static_evidence
        + 0.20 * has_call_chains
        + 0.20 * has_root_cause
        + 0.10 * avg_confidence
        + 0.10 * count_score
    )


def _address(value: str) -> int | None:
    text = value.strip().lower()
    if text.startswith(("sub_", "loc_", "off_")):
        text = text.split("_", 1)[1]
    try:
        return int(text, 16)
    except ValueError:
        return None


def _function_name(name: str, address: str, oracle: CaseOracle) -> str:
    candidates = {function.name for function in oracle.before.functions}
    candidates.update(function.name for function in oracle.after.functions)
    if name in candidates:
        return name
    parsed = _address(address)
    if parsed is None:
        return ""
    return oracle.before.function_at(parsed) or oracle.after.function_at(parsed)


def _ranked_functions(result: DiffCheckResult, oracle: CaseOracle) -> tuple[str, ...]:
    ranked = []
    for candidate in result.candidate_functions:
        name = _function_name(
            candidate.primary_name,
            candidate.primary_address,
            oracle,
        ) or _function_name(candidate.secondary_name, candidate.secondary_address, oracle)
        if name and name not in ranked:
            ranked.append(name)
    for unmatched in result.unmatched_functions:
        name = _function_name(unmatched.name, unmatched.address, oracle)
        if name and name not in ranked:
            ranked.append(name)
    return tuple(ranked)


def _load_run(workspace: BenchmarkWorkspace, case: BenchmarkCase) -> RunRecord | None:
    path = workspace.case_run_dir(case.case_id) / "run.json"
    if not path.is_file():
        return None
    return RunRecord.model_validate_json(path.read_text(encoding="utf-8"))


def _load_outputs(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
) -> tuple[VulnerabilityReport, DiffCheckResult]:
    run_dir = workspace.case_run_dir(case.case_id)
    report_path = run_dir / "report.json"
    candidates_path = run_dir / "analysis" / "diff-candidates.json"
    if not candidates_path.is_file():
        candidates_path = run_dir / "diff-candidates.json"
    if not report_path.is_file() or not candidates_path.is_file():
        msg = f"{case.case_id} has incomplete analysis output"
        raise ScoringError(msg)
    return (
        VulnerabilityReport.model_validate_json(report_path.read_text(encoding="utf-8")),
        DiffCheckResult.model_validate_json(candidates_path.read_text(encoding="utf-8")),
    )


def _recall_at(ranked: tuple[str, ...], expected: set[str], limit: int) -> float:
    if not expected:
        return 0.0
    return len(set(ranked[:limit]) & expected) / len(expected)


def _reciprocal_rank(ranked: tuple[str, ...], expected: set[str]) -> float:
    for index, function in enumerate(ranked, start=1):
        if function in expected:
            return 1.0 / index
    return 0.0


def score_case(
    workspace: BenchmarkWorkspace,
    case: BenchmarkCase,
    taxonomy: CweTaxonomy,
) -> CaseScore:
    run = _load_run(workspace, case)
    if run is None or run.status != "complete":
        return CaseScore(
            case_id=case.case_id,
            platform=case.platform,
            kind=case.kind,
            project=case.project,
            completed=False,
            detected=False,
            detail=run.detail if run else "run record is missing",
            performance=run.performance if run else PerformanceRecord(),
        )

    oracle = load_oracle(workspace, case.case_id)
    report, candidates = _load_outputs(workspace, case)
    expected_functions = {
        *oracle.before.changed_functions,
        *oracle.after.changed_functions,
    }
    ranked = _ranked_functions(candidates, oracle)

    if case.kind == "negative":
        matched: list[VulnerabilityReportEntry] = []
        unmatched: list[VulnerabilityReportEntry] = list(report.findings)
    else:
        matched = []
        unmatched = []
        for finding in report.findings:
            function = _function_name(finding.function_name, finding.function_address, oracle)
            (matched if function in expected_functions else unmatched).append(finding)

    detected = bool(matched) if case.kind == "vulnerability" else bool(report.findings)
    expected_cwes = set(case.expected_cwes)
    predicted_cwes = {finding.cwe_id for finding in matched}
    cwe_tp = len(expected_cwes & predicted_cwes)
    cwe_fp = len(predicted_cwes - expected_cwes)
    cwe_fn = len(expected_cwes - predicted_cwes)

    expected_families = {family for cwe in expected_cwes for family in taxonomy.families(cwe)}
    predicted_families = {family for cwe in predicted_cwes for family in taxonomy.families(cwe)}
    agent_errors = sum(
        diagnostic.category.value == "agent_error" for diagnostic in report.analysis_diagnostics
    )
    limitations = sum(
        diagnostic.category.value == "pipeline_limitation"
        for diagnostic in report.analysis_diagnostics
    )

    return CaseScore(
        case_id=case.case_id,
        platform=case.platform,
        kind=case.kind,
        project=case.project,
        completed=True,
        detected=detected,
        true_positive=int(case.kind == "vulnerability" and bool(matched)),
        false_positive=int(case.kind == "negative" and bool(report.findings)),
        false_negative=int(case.kind == "vulnerability" and not matched),
        true_negative=int(case.kind == "negative" and not report.findings),
        matched_findings=len(matched),
        reported_findings=len(report.findings),
        recall_at_1=_recall_at(ranked, expected_functions, 1),
        recall_at_5=_recall_at(ranked, expected_functions, 5),
        recall_at_10=_recall_at(ranked, expected_functions, 10),
        reciprocal_rank=_reciprocal_rank(ranked, expected_functions),
        cwe_true_positive=cwe_tp,
        cwe_false_positive=cwe_fp,
        cwe_false_negative=cwe_fn,
        family_true_positive=len(expected_families & predicted_families),
        family_false_positive=len(predicted_families - expected_families),
        family_false_negative=len(expected_families - predicted_families),
        agent_errors=agent_errors,
        pipeline_limitations=limitations,
        report_quality_score=_report_quality_score(report),
        performance=run.performance,
    )


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def _f1(tp: int, fp: int, fn: int) -> float:
    return _ratio(2 * tp, 2 * tp + fp + fn)


def _mean(
    scores: list[CaseScore],
    field: str,
    *,
    kind: str | None = None,
) -> float:
    values = [
        float(getattr(score, field))
        for score in scores
        if score.completed and (kind is None or score.kind == kind)
    ]
    return statistics.fmean(values) if values else 0.0


def _wilson_interval(successes: int, total: int) -> dict[str, float] | None:
    if total == 0:
        return None
    z = 1.959963984540054
    proportion = successes / total
    denominator = 1 + z * z / total
    center = (proportion + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt(proportion * (1 - proportion) / total + z * z / (4 * total * total))
        / denominator
    )
    return {"low": max(0.0, center - margin), "high": min(1.0, center + margin)}


def aggregate_scores(workspace: BenchmarkWorkspace, scores: list[CaseScore]) -> dict[str, object]:
    tp = sum(score.true_positive for score in scores)
    fp = sum(score.false_positive for score in scores)
    fn = sum(score.false_negative for score in scores)
    tn = sum(score.true_negative for score in scores)
    cwe_tp = sum(score.cwe_true_positive for score in scores)
    cwe_fp = sum(score.cwe_false_positive for score in scores)
    cwe_fn = sum(score.cwe_false_negative for score in scores)
    family_tp = sum(score.family_true_positive for score in scores)
    family_fp = sum(score.family_false_positive for score in scores)
    family_fn = sum(score.family_false_negative for score in scores)
    mcc_denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    completed = [score for score in scores if score.completed]
    build_records = load_build_records(workspace)
    successful_builds = [record for record in build_records if record.ok]
    run_records = [
        run
        for case in load_cases(workspace, platform="both")
        if (run := _load_run(workspace, case)) is not None
    ]
    preprocessing_attempts = [run for run in run_records if run.status != "missing_build"]
    mapping_total = 0
    mapping_mapped = 0
    mapping_covered = 0
    mapping_function_covered = 0
    mapping_oracles = 0
    for record in successful_builds:
        try:
            oracle = load_oracle(workspace, record.case_id)
        except (OSError, ValueError):
            continue
        mapping_oracles += 1
        for side in (oracle.before, oracle.after):
            mapping_total += side.changed_path_count
            mapping_mapped += side.mapped_path_count
            mapping_covered += side.covered_path_count
            mapping_function_covered += side.function_covered_path_count
    performance_fields = (
        "preprocessing_seconds",
        "analysis_seconds",
        "llm_calls",
        "tool_calls",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "cached_prompt_tokens",
        "reasoning_tokens",
        "failed_calls",
        "disk_bytes",
    )
    performance = {
        field: sum(getattr(score.performance, field) for score in completed)
        for field in performance_fields
    }
    summary = DatasetSummary.model_validate_json(workspace.summary_path.read_text(encoding="utf-8"))
    return {
        "dataset": summary.model_dump(mode="json"),
        "execution": {
            "scored_cases": len(scores),
            "completed_cases": len(completed),
            "failed_cases": len(scores) - len(completed),
            "cases_by_platform": {
                platform: sum(score.platform == platform for score in scores)
                for platform in ("linux", "windows")
            },
        },
        "build": {
            "attempted_cases": len(build_records),
            "successful_cases": len(successful_builds),
            "failed_cases": len(build_records) - len(successful_builds),
            "success_rate": _ratio(len(successful_builds), len(build_records)),
            "mapping_oracles": mapping_oracles,
            "source_paths": mapping_total,
            "mapped_source_paths": mapping_mapped,
            "covered_source_paths": mapping_covered,
            "function_covered_source_paths": mapping_function_covered,
            "source_mapping_rate": _ratio(mapping_mapped, mapping_total),
            "instruction_coverage": _ratio(mapping_covered, mapping_total),
            "source_to_function_coverage": _ratio(mapping_function_covered, mapping_total),
        },
        "pipeline": {
            "attempted_cases": len(preprocessing_attempts),
            "preprocessing_successes": sum(
                run.preprocessing_success for run in preprocessing_attempts
            ),
            "preprocessing_success_rate": _ratio(
                sum(run.preprocessing_success for run in preprocessing_attempts),
                len(preprocessing_attempts),
            ),
            "binary_diff_successes": sum(run.binary_diff_success for run in preprocessing_attempts),
            "binary_diff_success_rate": _ratio(
                sum(run.binary_diff_success for run in preprocessing_attempts),
                len(preprocessing_attempts),
            ),
        },
        "detection": {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "true_negative": tn,
            "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, tp + fn),
            "f1": _f1(tp, fp, fn),
            "specificity": _ratio(tn, tn + fp),
            "false_positive_rate": _ratio(fp, fp + tn),
            "negative_cases": fp + tn,
            "specificity_ci_95": _wilson_interval(tn, fp + tn),
            "false_positive_rate_ci_95": _wilson_interval(fp, fp + tn),
            "mcc": _ratio(tp * tn - fp * fn, mcc_denominator),
        },
        "localization": {
            "positive_cases": sum(
                score.completed and score.kind == "vulnerability" for score in scores
            ),
            "recall_at_1": _mean(scores, "recall_at_1", kind="vulnerability"),
            "recall_at_5": _mean(scores, "recall_at_5", kind="vulnerability"),
            "recall_at_10": _mean(scores, "recall_at_10", kind="vulnerability"),
            "mrr": _mean(scores, "reciprocal_rank", kind="vulnerability"),
        },
        "classification": {
            "cwe_precision": _ratio(cwe_tp, cwe_tp + cwe_fp),
            "cwe_recall": _ratio(cwe_tp, cwe_tp + cwe_fn),
            "cwe_f1": _f1(cwe_tp, cwe_fp, cwe_fn),
            "family_precision": _ratio(family_tp, family_tp + family_fp),
            "family_recall": _ratio(family_tp, family_tp + family_fn),
            "family_f1": _f1(family_tp, family_fp, family_fn),
        },
        "evidence": {
            "agent_errors": sum(score.agent_errors for score in scores),
            "pipeline_limitations": sum(score.pipeline_limitations for score in scores),
            "mean_report_quality_score": _mean(scores, "report_quality_score"),
        },
        "performance_totals": performance,
    }


def evaluate(workspace: BenchmarkWorkspace) -> tuple[CaseScore, ...]:
    taxonomy = get_cwe_taxonomy()
    scores = []
    for case in load_cases(workspace, platform="both"):
        try:
            score = score_case(workspace, case, taxonomy)
        except (OSError, ValueError, ScoringError) as error:
            score = CaseScore(
                case_id=case.case_id,
                platform=case.platform,
                kind=case.kind,
                project=case.project,
                completed=False,
                detected=False,
                detail=f"{type(error).__name__}: {error}",
                pipeline_limitations=1,
            )
        scores.append(score)
    write_jsonl(workspace.scores_path, scores)
    return tuple(scores)


def _format_interval(value: dict[str, float] | None) -> str:
    if value is None:
        return "n/a"
    return f"[{value['low']:.4f}, {value['high']:.4f}]"


def write_report(workspace: BenchmarkWorkspace) -> dict[str, object]:
    scores = [
        CaseScore.model_validate_json(line)
        for line in workspace.scores_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    report = aggregate_scores(workspace, scores)
    # Build and pipeline counters describe the whole workspace; the answer
    # metrics are what differ between a Linux and a Windows binary of one case.
    by_platform: dict[str, dict[str, object]] = {}
    for platform in ("linux", "windows"):
        platform_scores = [score for score in scores if score.platform == platform]
        if not platform_scores:
            continue
        platform_report = aggregate_scores(workspace, platform_scores)
        by_platform[platform] = {
            section: platform_report[section]
            for section in ("execution", "detection", "localization", "classification")
        }
    report["by_platform"] = by_platform
    workspace.report_json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    detection = cast("dict[str, float]", report["detection"])
    localization = cast("dict[str, float]", report["localization"])
    classification = cast("dict[str, float]", report["classification"])
    execution = cast("dict[str, float]", report["execution"])
    build = cast("dict[str, float]", report["build"])
    pipeline = cast("dict[str, float]", report["pipeline"])
    evidence = cast("dict[str, float]", report["evidence"])
    specificity_interval = _format_interval(
        cast(
            "dict[str, float] | None",
            cast("dict[str, object]", report["detection"]).get("specificity_ci_95"),
        ),
    )
    false_positive_interval = _format_interval(
        cast(
            "dict[str, float] | None",
            cast("dict[str, object]", report["detection"]).get("false_positive_rate_ci_95"),
        ),
    )
    markdown = f"""# vDentify AIxCC C/C++ Benchmark

## Execution

- Cases: {execution["scored_cases"]}
- Completed: {execution["completed_cases"]}
- Failed: {execution["failed_cases"]}

## Build And Pipeline

- Build success: {build["successful_cases"]}/{build["attempted_cases"]} ({build["success_rate"]:.4f})
- Preprocessing success: {pipeline["preprocessing_successes"]}/{pipeline["attempted_cases"]} ({pipeline["preprocessing_success_rate"]:.4f})
- BinDiff success: {pipeline["binary_diff_successes"]}/{pipeline["attempted_cases"]} ({pipeline["binary_diff_success_rate"]:.4f})
- Source-to-function coverage: {build["source_to_function_coverage"]:.4f}

## Detection

- Precision: {detection["precision"]:.4f}
- Recall: {detection["recall"]:.4f}
- F1: {detection["f1"]:.4f}
- Specificity: {detection["specificity"]:.4f}
- Specificity 95% CI: {specificity_interval}
- False-positive rate: {detection["false_positive_rate"]:.4f}
- False-positive rate 95% CI: {false_positive_interval}
- Negative cases: {detection["negative_cases"]}
- MCC: {detection["mcc"]:.4f}

## Localization

- Recall@1: {localization["recall_at_1"]:.4f}
- Recall@5: {localization["recall_at_5"]:.4f}
- Recall@10: {localization["recall_at_10"]:.4f}
- MRR: {localization["mrr"]:.4f}

## Classification

- CWE F1: {classification["cwe_f1"]:.4f}
- CWE family F1: {classification["family_f1"]:.4f}

## Evidence Evaluation

- Mean report quality score: {evidence["mean_report_quality_score"]:.4f}
- Agent errors: {evidence["agent_errors"]}
- Pipeline limitations: {evidence["pipeline_limitations"]}
"""
    if by_platform:
        rows = []
        for platform, sections in by_platform.items():
            platform_execution = cast("dict[str, float]", sections["execution"])
            platform_detection = cast("dict[str, float]", sections["detection"])
            platform_localization = cast("dict[str, float]", sections["localization"])
            platform_classification = cast("dict[str, float]", sections["classification"])
            rows.append(
                f"| {platform} | {platform_execution['completed_cases']}"
                f"/{platform_execution['scored_cases']}"
                f" | {platform_detection['f1']:.4f} | {platform_detection['specificity']:.4f}"
                f" | {platform_detection['mcc']:.4f} | {platform_localization['recall_at_1']:.4f}"
                f" | {platform_classification['cwe_f1']:.4f}"
                f" | {platform_classification['family_f1']:.4f} |",
            )
        markdown += (
            "\n## By Platform\n\n"
            "| Platform | Completed | Detection F1 | Specificity | MCC | Recall@1 "
            "| CWE F1 | Family F1 |\n"
            "| --- | --- | --- | --- | --- | --- | --- | --- |\n" + "\n".join(rows) + "\n"
        )
    workspace.report_markdown_path.write_text(markdown, encoding="utf-8")
    return report
