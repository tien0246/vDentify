"""Regression tests for benchmark configuration and run isolation."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest


@pytest.fixture
def benchmark_modules(monkeypatch):
    monkeypatch.syspath_prepend(str(Path("benchmark/scripts").resolve()))
    sys.modules.pop("evaluate", None)
    sys.modules.pop("model_eval", None)
    return importlib.import_module("evaluate"), importlib.import_module("model_eval")


def test_model_eval_configuration_comes_from_env(tmp_path, benchmark_modules):
    _, model_eval = benchmark_modules
    env_file = tmp_path / ".env"
    env_file.write_text(
        "PATCHPOC_LLM_BASE_URL=https://llm.example/v1\n"
        "PATCHPOC_LLM_API_KEY=test-key\n"
        'PATCHPOC_BENCHMARK_MODELS=["provider/model-a","provider/model-b"]\n'
        "PATCHPOC_BENCHMARK_MAX_RETRIES=3\n",
        encoding="utf-8",
    )

    config = model_eval._load_config(env_file)

    assert config.models == ["provider/model-a", "provider/model-b"]
    assert config.max_retries == 3


def test_evaluator_reads_only_current_run_reports(tmp_path, benchmark_modules, monkeypatch):
    evaluate, _ = benchmark_modules
    reports_dir = tmp_path / "reports"
    current_dir = reports_dir / "current"
    current_dir.mkdir(parents=True)
    legacy_report = {
        "cve_id": "CVE-2025-1000",
        "findings": [{"cwe_id": "CWE-999", "confidence": 1.0}],
    }
    current_report = {
        "cve_id": "CVE-2025-1000",
        "findings": [{"cwe_id": "CWE-120", "confidence": 0.8}],
    }
    (reports_dir / "legacy.json").write_text(json.dumps(legacy_report), encoding="utf-8")
    (current_dir / "project-CVE-2025-1000.json").write_text(
        json.dumps(current_report),
        encoding="utf-8",
    )
    monkeypatch.setattr(evaluate, "CURRENT_REPORTS_PATH", current_dir)

    results = evaluate.load_results(
        [{"project": "project", "cve": "CVE-2025-1000"}]
    )

    assert len(results) == 1
    assert results[0]["detected_cwe"] == "CWE-120"
    assert results[0]["source_report"] == "project-CVE-2025-1000.json"


def test_vca_exact_does_not_use_semantic_aliases(benchmark_modules):
    evaluate, _ = benchmark_modules
    dataset = [{
        "project": "project",
        "cve": "CVE-2025-1000",
        "gt_cwe": "CWE-787",
        "gt_cvss": 7.5,
    }]
    results = [{
        "cve": "CVE-2025-1000",
        "vir": True,
        "detected_cwe": "CWE-125",
        "cvss_est": None,
        "confidence": None,
    }]

    metrics = evaluate.evaluate(dataset, results)

    assert metrics["metrics"]["vca_exact"] == "0/1"
    assert metrics["metrics"]["vca_hierarchy"] == "0/1"


def test_model_eval_keeps_distinct_cwe_identities(benchmark_modules):
    _, model_eval = benchmark_modules

    score = model_eval.score_result(
        {"cwe": "CWE-369", "cvss": 5.0},
        {"gt_cwe": "CWE-190", "gt_cvss": 5.0},
    )

    assert score["cwe_exact"] is False
    assert score["cwe_hierarchy_match"] is False
    assert score["detected_cwe"] == "CWE-369"
