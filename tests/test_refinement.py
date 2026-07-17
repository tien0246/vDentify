"""Tests for CLI refinement loop helpers."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from patchpoc.cli import _extract_context_gaps, _extract_findings, _merge_findings

CVSS_METRICS = {
    "attack_vector": "network",
    "attack_complexity": "low",
    "privileges_required": "none",
    "user_interaction": "none",
    "scope": "unchanged",
    "confidentiality": "high",
    "integrity": "high",
    "availability": "high",
}


class TestExtractContextGaps:
    """Tests for _extract_context_gaps()."""

    def _make_result(self, changes):
        """Build a mock crew result with DeepAnalysisResult-like task output."""
        task_out = SimpleNamespace(
            pydantic=SimpleNamespace(changes=changes)
        )
        return SimpleNamespace(tasks_output=[task_out])

    def test_no_gaps(self):
        result = self._make_result([
            SimpleNamespace(needs_more_context=False, additional_functions_needed=[]),
        ])
        assert _extract_context_gaps(result, set()) == []

    def test_extracts_needed_functions(self):
        result = self._make_result([
            SimpleNamespace(
                needs_more_context=True,
                additional_functions_needed=["foo", "bar"],
            ),
        ])
        gaps = _extract_context_gaps(result, set())
        assert gaps == ["foo", "bar"]

    def test_deduplicates(self):
        result = self._make_result([
            SimpleNamespace(
                needs_more_context=True,
                additional_functions_needed=["foo", "bar"],
            ),
            SimpleNamespace(
                needs_more_context=True,
                additional_functions_needed=["bar", "baz"],
            ),
        ])
        gaps = _extract_context_gaps(result, set())
        assert gaps == ["foo", "bar", "baz"]

    def test_skips_already_queried(self):
        result = self._make_result([
            SimpleNamespace(
                needs_more_context=True,
                additional_functions_needed=["foo", "bar"],
            ),
        ])
        gaps = _extract_context_gaps(result, {"foo"})
        assert gaps == ["bar"]

    def test_no_tasks_output(self):
        result = SimpleNamespace(tasks_output=[])
        assert _extract_context_gaps(result, set()) == []

    def test_task_without_pydantic(self):
        task_out = SimpleNamespace(pydantic=None)
        result = SimpleNamespace(tasks_output=[task_out])
        assert _extract_context_gaps(result, set()) == []

    def test_task_without_changes(self):
        task_out = SimpleNamespace(pydantic=SimpleNamespace(changes=None))
        result = SimpleNamespace(tasks_output=[task_out])
        assert _extract_context_gaps(result, set()) == []

    def test_empty_function_names_skipped(self):
        result = self._make_result([
            SimpleNamespace(
                needs_more_context=True,
                additional_functions_needed=["", "foo", ""],
            ),
        ])
        gaps = _extract_context_gaps(result, set())
        assert gaps == ["foo"]


class TestExtractFindings:
    """Tests for _extract_findings()."""

    def test_from_pydantic_with_model_dump(self):
        finding = MagicMock()
        finding.model_dump.return_value = {"function_name": "foo", "severity": "high"}
        result = SimpleNamespace(
            pydantic=SimpleNamespace(findings=[finding]),
            tasks_output=[],
        )
        findings = _extract_findings(result)
        assert len(findings) == 1
        assert findings[0]["function_name"] == "foo"

    def test_from_pydantic_with_dict(self):
        result = SimpleNamespace(
            pydantic=SimpleNamespace(
                findings=[{"function_name": "bar", "severity": "low"}]
            ),
            tasks_output=[],
        )
        findings = _extract_findings(result)
        assert len(findings) == 1
        assert findings[0]["function_name"] == "bar"

    def test_from_tasks_output_fallback(self):
        finding = MagicMock()
        finding.model_dump.return_value = {"function_name": "baz"}
        task_out = SimpleNamespace(
            pydantic=SimpleNamespace(findings=[finding])
        )
        result = SimpleNamespace(pydantic=None, tasks_output=[task_out])
        findings = _extract_findings(result)
        assert len(findings) == 1
        assert findings[0]["function_name"] == "baz"

    def test_no_findings(self):
        result = SimpleNamespace(pydantic=None, tasks_output=[])
        assert _extract_findings(result) == []

    def test_empty_findings_list(self):
        result = SimpleNamespace(
            pydantic=SimpleNamespace(findings=[]),
            tasks_output=[],
        )
        assert _extract_findings(result) == []


class TestMergeFindings:
    """Tests for _merge_findings()."""

    def _make_report(self, findings):
        """Build a mock result with VulnerabilityReport-like pydantic output."""
        entries = []
        for f in findings:
            entry = SimpleNamespace(**f)
            entries.append(entry)
        pydantic_out = SimpleNamespace(
            findings=entries,
            total_findings=len(entries),
        )
        return SimpleNamespace(pydantic=pydantic_out, raw="")

    @staticmethod
    def _valid_finding(**overrides):
        payload = {
            "function_name": "foo",
            "function_address": "0x401000",
            "vulnerability_type": "Buffer Overflow",
            "cwe_id": "CWE-121",
            "root_cause": "A caller-controlled length exceeds the destination buffer.",
            "patch_description": {
                "what_changed": "Added a bounds check",
                "how_it_fixes": "Rejects lengths larger than the destination",
            },
            "severity": "high",
            "cvss_estimate": 8.0,
            "cvss_metrics": {
                "attack_vector": "network",
                "attack_complexity": "low",
                "privileges_required": "none",
                "user_interaction": "none",
                "scope": "unchanged",
                "confidentiality": "high",
                "integrity": "high",
                "availability": "high",
            },
            "exploitability": "A crafted input can reach the unsafe copy",
            "attack_vectors": ["Submit an oversized input"],
            "confidence": 0.4,
        }
        payload.update(overrides)
        return payload

    def test_stronger_duplicate_replaces_existing_finding(self):
        from patchpoc.schemas.models import VulnerabilityReport, VulnerabilityReportEntry

        existing = VulnerabilityReportEntry.model_validate(self._valid_finding())
        report = VulnerabilityReport(
            executive_summary="One finding",
            binary_info="test binary",
            total_findings=1,
            findings=[existing],
            overall_risk_assessment="High risk",
        )
        result = SimpleNamespace(pydantic=report, raw="")

        _merge_findings(result, [self._valid_finding(confidence=0.9)])

        assert result.pydantic.total_findings == 1
        assert result.pydantic.findings[0].confidence == 0.9

    def test_weaker_duplicate_does_not_replace_existing_finding(self):
        from patchpoc.schemas.models import VulnerabilityReport, VulnerabilityReportEntry

        existing = VulnerabilityReportEntry.model_validate(
            self._valid_finding(confidence=0.9)
        )
        report = VulnerabilityReport(
            executive_summary="One finding",
            binary_info="test binary",
            total_findings=1,
            findings=[existing],
            overall_risk_assessment="High risk",
        )
        result = SimpleNamespace(pydantic=report, raw="")

        _merge_findings(result, [self._valid_finding(confidence=0.2)])

        assert result.pydantic.findings[0].confidence == 0.9

    def test_unobserved_refinement_cannot_replace_verified_finding(self):
        from patchpoc.schemas.models import VulnerabilityReport, VulnerabilityReportEntry

        existing_payload = self._valid_finding(
            verified=True,
            verification_evidence=(
                "CodeQL confirmed the direct caller-to-target edge and guarded copy."
            ),
            call_chain=["entry", "foo"],
            edge_evidence=[{
                "caller": "entry",
                "callee": "foo",
                "kind": "direct",
                "evidence": "Observed direct call edge in the vulnerable database",
            }],
        )
        existing = VulnerabilityReportEntry.model_validate(existing_payload)
        report = VulnerabilityReport(
            executive_summary="One verified finding",
            binary_info="test binary",
            total_findings=1,
            findings=[existing],
            overall_risk_assessment="High risk",
        )
        result = SimpleNamespace(pydantic=report, raw="")
        fabricated = self._valid_finding(
            verified=True,
            confidence=1.0,
            verification_evidence="Agent-authored claim with enough text but no observed edge. " * 2,
            call_chain=["invented", "foo"],
            edge_evidence=[{
                "caller": "invented",
                "callee": "foo",
                "kind": "direct",
                "evidence": "Claimed direct edge that was not returned by BinQL",
            }],
        )

        _merge_findings(
            result,
            [fabricated],
            verified_direct_edges=frozenset({
                ("before", "entry", "0x400000", "foo", "0x401000")
            }),
        )

        assert result.pydantic.findings[0].call_chain == ["entry", "foo"]
        assert result.pydantic.findings[0].verified is True

    def test_merge_new_finding(self):
        result = self._make_report([
            {"function_name": "foo", "vulnerability_type": "Buffer Overflow"},
        ])
        extra = [
            {
                "function_name": "bar",
                "function_address": "0x401000",
                "vulnerability_type": "UAF",
                "cwe_id": "CWE-416",
                "root_cause": "Use after free",
                "patch_description": {"what_changed": "fix", "how_it_fixes": "safe"},
                "severity": "high",
                "cvss_estimate": 7.5,
                "cvss_metrics": CVSS_METRICS,
                "exploitability": "Remote code execution possible",
                "attack_vectors": ["Send crafted input"],
            },
        ]
        merged = _merge_findings(result, extra)
        assert merged.pydantic.total_findings == 2

    def test_dedup_existing_finding(self):
        result = self._make_report([
            {"function_name": "foo", "vulnerability_type": "Buffer Overflow"},
        ])
        extra = [
            {
                "function_name": "foo",
                "function_address": "0x401000",
                "vulnerability_type": "Buffer Overflow",
                "cwe_id": "CWE-121",
                "root_cause": "Stack overflow",
                "patch_description": {"what_changed": "dup", "how_it_fixes": "dup"},
                "severity": "high",
                "cvss_estimate": 9.0,
                "exploitability": "RCE",
                "attack_vectors": ["test"],
            },
        ]
        merged = _merge_findings(result, extra)
        assert merged.pydantic.total_findings == 1

    def test_merge_rejects_missing_patch_description(self):
        result = self._make_report([])
        extra = [
            {
                "function_name": "foo",
                "function_address": "0x401000",
                "vulnerability_type": "UAF",
                "cwe_id": "CWE-416",
                "root_cause": "Use after free",
                "patch_description": None,
                "severity": "high",
                "cvss_estimate": 7.5,
                "cvss_metrics": CVSS_METRICS,
                "exploitability": "RCE",
                "attack_vectors": ["test"],
            },
        ]
        merged = _merge_findings(result, extra)
        assert merged.pydantic.total_findings == 0

    def test_merge_requires_validated_report(self):
        result = SimpleNamespace(pydantic=None, raw="{}")
        extra = [
            {"function_name": "bar", "vulnerability_type": "UAF"},
        ]
        with pytest.raises(RuntimeError, match="validated VulnerabilityReport"):
            _merge_findings(result, extra)

    def test_merge_empty_extra_findings_is_noop(self):
        result = self._make_report([
            {"function_name": "foo", "vulnerability_type": "BOF"},
        ])
        merged = _merge_findings(result, [])
        assert merged.pydantic.total_findings == 1

    def test_merge_multi_iteration_accumulates(self):
        """Simulates two refinement iterations adding distinct findings."""
        result = self._make_report([
            {"function_name": "foo", "vulnerability_type": "BOF"},
        ])
        # Iteration 1 adds bar
        extra1 = [
            {
                "function_name": "bar",
                "function_address": "0x401000",
                "vulnerability_type": "UAF",
                "cwe_id": "CWE-416",
                "root_cause": "Use after free",
                "patch_description": {"what_changed": "fix", "how_it_fixes": "safe"},
                "severity": "high",
                "cvss_estimate": 7.5,
                "exploitability": "Remote code execution possible",
                "attack_vectors": ["Send crafted input"],
            },
        ]
        # Iteration 2 adds baz AND a dup of bar
        extra2 = [
            {
                "function_name": "baz",
                "function_address": "0x402000",
                "vulnerability_type": "NPD",
                "cwe_id": "CWE-476",
                "root_cause": "Null deref",
                "patch_description": {"what_changed": "guard", "how_it_fixes": "null check"},
                "severity": "medium",
                "cvss_estimate": 5.0,
                "cvss_metrics": CVSS_METRICS,
                "exploitability": "Denial of service via crash",
                "attack_vectors": ["Send malformed request"],
            },
            {
                "function_name": "bar",
                "function_address": "0x401000",
                "vulnerability_type": "UAF",
                "cwe_id": "CWE-416",
                "root_cause": "Use after free dup",
                "patch_description": {"what_changed": "dup", "how_it_fixes": "dup"},
                "severity": "high",
                "cvss_estimate": 7.5,
                "cvss_metrics": CVSS_METRICS,
                "exploitability": "Remote code execution possible",
                "attack_vectors": ["Send crafted input"],
            },
        ]
        all_extra = extra1 + extra2
        merged = _merge_findings(result, all_extra)
        # Should have foo + bar + baz = 3 (not 4, bar dup skipped)
        assert merged.pydantic.total_findings == 3
