#!/usr/bin/env python3
"""PatchPOC Benchmark Evaluation Script.

Reads dataset.json (ground truth) and the current run's raw reports,
computes metrics using CWE hierarchy-aware matching, and outputs a
formatted evaluation report.

Metrics:
  - VIR: Vulnerability Identification Rate (binary: found or not)
  - VCA-exact: Exact CWE match rate
  - VCA-hierarchy: Hierarchy-aware CWE match (cwe_match_score >= 0.6)
  - Mean CVSS delta
  - Mean confidence
  - Per-project breakdown
  - Per-CWE-category breakdown
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

from pydantic import BaseModel, ConfigDict

# Add src to path for CWE taxonomy import
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchpoc.cwe_taxonomy import (  # noqa: E402
    canonical_cwe_id,
    cwe_match_score,
)


BENCH_DIR = Path(__file__).resolve().parents[1]
DATASET_PATH = BENCH_DIR / "dataset.json"
SUMMARY_PATH = BENCH_DIR / "reports" / "summary.json"
CURRENT_REPORTS_PATH = BENCH_DIR / "reports" / "current"


class ReportFinding(BaseModel):
    model_config = ConfigDict(extra="ignore")

    cwe_id: str = ""
    vulnerability_type: str = ""
    cvss_estimate: float | None = None
    severity: str | None = None
    confidence: float | None = None


class AnalysisReport(BaseModel):
    model_config = ConfigDict(extra="ignore")

    cve_id: str | None = None
    findings: list[ReportFinding]
    analysis_quality: dict | None = None

# CWE category definitions for breakdown reporting
CWE_CATEGORIES = {
    "memory_safety": {
        "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-124", "CWE-125",
        "CWE-126", "CWE-127", "CWE-787", "CWE-805", "CWE-806",
    },
    "integer_issues": {
        "CWE-190", "CWE-191", "CWE-681", "CWE-194", "CWE-195", "CWE-196",
    },
    "use_after_free": {
        "CWE-416", "CWE-415", "CWE-825",
    },
    "null_pointer": {
        "CWE-476", "CWE-252",
    },
    "logic_dos": {
        "CWE-835", "CWE-400", "CWE-369", "CWE-617", "CWE-770",
    },
    "other": {
        "CWE-78", "CWE-843", "CWE-776", "CWE-287", "CWE-295", "CWE-330",
        "CWE-668", "CWE-611", "CWE-20", "CWE-362",
    },
}


def categorize_cwe(cwe_id: str) -> str:
    """Map a CWE-ID to its category name."""
    for category, cwe_set in CWE_CATEGORIES.items():
        if cwe_id in cwe_set:
            return category
    return "other"


def load_dataset() -> list[dict]:
    """Load ground truth dataset."""
    with open(DATASET_PATH) as f:
        data = json.load(f)
    return data["dataset"]


def load_results(dataset: list[dict]) -> list[dict]:
    """Normalize raw vulnerability reports produced by the current run."""
    ground_truth = {entry["cve"]: entry for entry in dataset}
    results: dict[str, dict] = {}
    for report_path in sorted(CURRENT_REPORTS_PATH.glob("*.json")):
        report = AnalysisReport.model_validate_json(
            report_path.read_text(encoding="utf-8")
        )
        cve = report.cve_id
        if not cve or cve not in ground_truth:
            continue
        if cve in results:
            raise ValueError(f"Duplicate raw benchmark reports for {cve}")

        primary = max(
            report.findings,
            key=lambda finding: finding.confidence or 0.0,
            default=ReportFinding(),
        )
        results[cve] = {
            "project": ground_truth[cve]["project"],
            "cve": cve,
            "vir": bool(report.findings),
            "findings": len(report.findings),
            "detected_cwe": primary.cwe_id,
            "detected_type": primary.vulnerability_type,
            "cvss_est": primary.cvss_estimate,
            "severity": primary.severity,
            "confidence": primary.confidence,
            "analysis_quality": report.analysis_quality,
            "source_report": report_path.name,
        }
    return list(results.values())


def evaluate(dataset: list[dict], results: list[dict]) -> dict:
    """Compute all evaluation metrics."""
    # Build lookup from CVE to result
    result_map = {r["cve"]: r for r in results}

    total = len(dataset)
    vir_count = 0
    vca_exact_count = 0
    vca_hierarchy_count = 0
    cvss_deltas = []
    confidences = []
    analysis_times = []

    per_project = defaultdict(lambda: {
        "total": 0, "vir": 0, "vca_exact": 0, "vca_hierarchy": 0,
        "cvss_deltas": [], "confidences": [],
    })
    per_category = defaultdict(lambda: {
        "total": 0, "vir": 0, "vca_exact": 0, "vca_hierarchy": 0,
    })

    missing_cves = []

    for entry in dataset:
        cve = entry["cve"]
        project = entry["project"]
        gt_cwe = entry["gt_cwe"]
        category = categorize_cwe(gt_cwe)

        per_project[project]["total"] += 1
        per_category[category]["total"] += 1

        if cve not in result_map:
            missing_cves.append(cve)
            continue

        result = result_map[cve]

        # VIR: vulnerability identified?
        vir = result.get("vir", False)
        if vir:
            vir_count += 1
            per_project[project]["vir"] += 1
            per_category[category]["vir"] += 1

        # VCA-exact compares identity only. Semantic aliases are hierarchy-only.
        exact_detected_cwe = canonical_cwe_id(result.get("detected_cwe", "") or "")
        exact_gt_cwe = canonical_cwe_id(gt_cwe)
        exact_match = exact_detected_cwe == exact_gt_cwe and exact_detected_cwe != ""
        if exact_match:
            vca_exact_count += 1
            per_project[project]["vca_exact"] += 1
            per_category[category]["vca_exact"] += 1

        # VCA-hierarchy: hierarchy-aware match (score >= 0.6)
        if exact_detected_cwe and exact_gt_cwe:
            score = cwe_match_score(exact_detected_cwe, exact_gt_cwe)
        else:
            score = 0.0
        hierarchy_match = score >= 0.6
        if hierarchy_match:
            vca_hierarchy_count += 1
            per_project[project]["vca_hierarchy"] += 1
            per_category[category]["vca_hierarchy"] += 1

        # CVSS delta
        cvss_est = result.get("cvss_est")
        if cvss_est is not None:
            cvss_delta = abs(cvss_est - entry["gt_cvss"])
            cvss_deltas.append(cvss_delta)
            per_project[project]["cvss_deltas"].append(cvss_delta)

        # Confidence
        conf = result.get("confidence")
        if conf is not None:
            confidences.append(conf)
            per_project[project]["confidences"].append(conf)

        # Analysis time
        if "analysis_time" in result:
            analysis_times.append(result["analysis_time"])

    # Compute aggregate metrics
    evaluated = total - len(missing_cves)
    metrics = {
        "total_cves": total,
        "evaluated_cves": evaluated,
        "missing_cves": missing_cves,
        "vir": f"{vir_count}/{evaluated}",
        "vir_pct": round(100 * vir_count / evaluated, 1) if evaluated else 0,
        "vca_exact": f"{vca_exact_count}/{evaluated}",
        "vca_exact_pct": round(100 * vca_exact_count / evaluated, 1) if evaluated else 0,
        "vca_hierarchy": f"{vca_hierarchy_count}/{evaluated}",
        "vca_hierarchy_pct": round(100 * vca_hierarchy_count / evaluated, 1) if evaluated else 0,
        "mean_cvss_delta": round(sum(cvss_deltas) / len(cvss_deltas), 2) if cvss_deltas else 0,
        "mean_confidence": round(sum(confidences) / len(confidences), 2) if confidences else 0,
        "mean_analysis_time_s": round(sum(analysis_times) / len(analysis_times), 1) if analysis_times else 0,
    }

    # Per-project breakdown
    project_breakdown = {}
    for proj, stats in sorted(per_project.items()):
        t = stats["total"]
        project_breakdown[proj] = {
            "total": t,
            "vir": f"{stats['vir']}/{t}",
            "vir_pct": round(100 * stats["vir"] / t, 1) if t else 0,
            "vca_exact": f"{stats['vca_exact']}/{t}",
            "vca_exact_pct": round(100 * stats["vca_exact"] / t, 1) if t else 0,
            "vca_hierarchy": f"{stats['vca_hierarchy']}/{t}",
            "vca_hierarchy_pct": round(100 * stats["vca_hierarchy"] / t, 1) if t else 0,
            "mean_cvss_delta": round(sum(stats["cvss_deltas"]) / len(stats["cvss_deltas"]), 2) if stats["cvss_deltas"] else 0,
            "mean_confidence": round(sum(stats["confidences"]) / len(stats["confidences"]), 2) if stats["confidences"] else 0,
        }

    # Per-category breakdown
    category_breakdown = {}
    for cat, stats in sorted(per_category.items()):
        t = stats["total"]
        category_breakdown[cat] = {
            "total": t,
            "vir": f"{stats['vir']}/{t}",
            "vir_pct": round(100 * stats["vir"] / t, 1) if t else 0,
            "vca_exact": f"{stats['vca_exact']}/{t}",
            "vca_exact_pct": round(100 * stats["vca_exact"] / t, 1) if t else 0,
            "vca_hierarchy": f"{stats['vca_hierarchy']}/{t}",
            "vca_hierarchy_pct": round(100 * stats["vca_hierarchy"] / t, 1) if t else 0,
        }

    return {
        "metrics": metrics,
        "per_project": project_breakdown,
        "per_category": category_breakdown,
    }


def format_table(headers: list[str], rows: list[list[str]], align: list[str] | None = None) -> str:
    """Format a table with aligned columns."""
    if align is None:
        align = ["<"] * len(headers)

    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            col_widths[i] = max(col_widths[i], len(str(cell)))

    def fmt_row(cells):
        parts = []
        for i, cell in enumerate(cells):
            w = col_widths[i]
            if align[i] == ">":
                parts.append(str(cell).rjust(w))
            else:
                parts.append(str(cell).ljust(w))
        return "  ".join(parts)

    lines = [fmt_row(headers)]
    lines.append("  ".join("-" * w for w in col_widths))
    for row in rows:
        lines.append(fmt_row(row))
    return "\n".join(lines)


def print_report(evaluation: dict) -> None:
    """Print formatted evaluation report to stdout."""
    m = evaluation["metrics"]

    print("=" * 72)
    print("  PatchPOC Benchmark Evaluation Report")
    print("=" * 72)
    print()

    # Aggregate metrics
    print("┌─ Aggregate Metrics ─────────────────────────────────────────────────┐")
    print(f"│  Total CVEs evaluated:    {m['evaluated_cves']}/{m['total_cves']}")
    print(f"│  VIR (identification):    {m['vir']} ({m['vir_pct']}%)")
    print(f"│  VCA-exact (CWE match):   {m['vca_exact']} ({m['vca_exact_pct']}%)")
    print(f"│  VCA-hierarchy (≥0.6):    {m['vca_hierarchy']} ({m['vca_hierarchy_pct']}%)")
    print(f"│  Mean CVSS delta:         {m['mean_cvss_delta']}")
    print(f"│  Mean confidence:         {m['mean_confidence']}")
    print(f"│  Mean analysis time:      {m['mean_analysis_time_s']}s")
    print("└──────────────────────────────────────────────────────────────────────┘")
    print()

    # Hierarchy improvement
    if m["vca_exact_pct"] > 0:
        improvement = m["vca_hierarchy_pct"] - m["vca_exact_pct"]
        print(f"  ★ CWE hierarchy matching improves VCA by +{improvement:.1f} percentage points")
        print()

    # Per-project breakdown
    print("┌─ Per-Project Breakdown ──────────────────────────────────────────────┐")
    headers = ["Project", "N", "VIR%", "VCA-exact%", "VCA-hier%", "ΔCVSS", "Conf"]
    rows = []
    for proj, stats in sorted(evaluation["per_project"].items()):
        rows.append([
            proj,
            str(stats["total"]),
            f"{stats['vir_pct']}",
            f"{stats['vca_exact_pct']}",
            f"{stats['vca_hierarchy_pct']}",
            f"{stats['mean_cvss_delta']}",
            f"{stats['mean_confidence']}",
        ])
    print(format_table(headers, rows, align=["<", ">", ">", ">", ">", ">", ">"]))
    print()

    # Per-category breakdown
    print("┌─ Per-CWE-Category Breakdown ─────────────────────────────────────────┐")
    headers = ["Category", "N", "VIR%", "VCA-exact%", "VCA-hier%"]
    rows = []
    for cat, stats in sorted(evaluation["per_category"].items()):
        rows.append([
            cat,
            str(stats["total"]),
            f"{stats['vir_pct']}",
            f"{stats['vca_exact_pct']}",
            f"{stats['vca_hierarchy_pct']}",
        ])
    print(format_table(headers, rows, align=["<", ">", ">", ">", ">"]))
    print()

    # Missing CVEs
    if m["missing_cves"]:
        print(f"  ⚠  Missing results for {len(m['missing_cves'])} CVE(s):")
        for cve in m["missing_cves"]:
            print(f"     - {cve}")
        print()

    print("=" * 72)


def update_summary(evaluation: dict, results: list[dict]) -> None:
    """Replace normalized results and metrics with data from raw reports."""
    with open(SUMMARY_PATH) as f:
        summary_data = json.load(f)

    summary_data["results"] = results
    summary_data["evaluation"] = {
        "metrics": evaluation["metrics"],
        "per_project": evaluation["per_project"],
        "per_category": evaluation["per_category"],
    }

    with open(SUMMARY_PATH, "w") as f:
        json.dump(summary_data, f, indent=2)
        f.write("\n")

    print(f"  ✓ Updated {SUMMARY_PATH} with evaluation metrics")


def main():
    if not DATASET_PATH.exists():
        print(f"ERROR: Dataset not found at {DATASET_PATH}", file=sys.stderr)
        sys.exit(1)
    if not SUMMARY_PATH.exists():
        print(f"ERROR: Results not found at {SUMMARY_PATH}", file=sys.stderr)
        sys.exit(1)

    dataset = load_dataset()
    results = load_results(dataset)
    if not results:
        print("ERROR: No raw benchmark reports found", file=sys.stderr)
        sys.exit(1)

    print(f"  Loaded {len(dataset)} ground-truth entries from dataset.json")
    print(f"  Normalized {len(results)} raw reports from benchmark/reports")
    print()

    evaluation = evaluate(dataset, results)
    print_report(evaluation)
    update_summary(evaluation, results)


if __name__ == "__main__":
    main()
