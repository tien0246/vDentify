"""Structured backend keeps stdout protocol-only and writes the typed result."""

from __future__ import annotations

import json
from types import SimpleNamespace

from vdentify.cli import ExecutionResult
from vdentify.schemas.models import VulnerabilityReport


def _report() -> VulnerabilityReport:
    return VulnerabilityReport(
        executive_summary="No verified finding",
        binary_info="test fixture",
        total_findings=0,
        findings=[],
        overall_risk_assessment="No verified finding",
        recommendations=[],
    )


def _arguments(tmp_path) -> list[str]:
    return [
        "--vuln",
        str(tmp_path / "before"),
        "--patched",
        str(tmp_path / "after"),
        "--output",
        str(tmp_path / "output"),
    ]


def test_success_stdout_is_ndjson_and_writes_tui_result(monkeypatch, tmp_path, capsys):
    from vdentify.runtime import structured_backend

    monkeypatch.setattr(
        structured_backend,
        "execute",
        lambda args, runtime: ExecutionResult(
            result=SimpleNamespace(pydantic=_report()), elapsed_seconds=1.25,
        ),
    )

    assert structured_backend.main(_arguments(tmp_path)) == 0

    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [event["name"] for event in events] == [
        "run.started",
        "scope.created",
        "artifact.ready",
        "scope.completed",
        "run.completed",
    ]
    result = json.loads((tmp_path / "output" / "tui-result.json").read_text())
    assert result == _report().model_dump(mode="json")
    audit_events = (tmp_path / "output" / "audit" / "tui-events.jsonl").read_text()
    assert len(audit_events.splitlines()) == 5


def test_failure_emits_failed_event_and_uses_stderr(monkeypatch, tmp_path, capsys):
    from vdentify.runtime import structured_backend

    def fail(args, runtime):
        # The subject of this test: stray library output must reach stderr so it
        # cannot corrupt the NDJSON event stream on stdout.
        print("library chatter")
        raise RuntimeError("boom")

    monkeypatch.setattr(structured_backend, "execute", fail)

    assert structured_backend.main(_arguments(tmp_path)) == 1

    captured = capsys.readouterr()
    events = [json.loads(line) for line in captured.out.splitlines()]
    assert [event["name"] for event in events] == ["run.started", "run.failed"]
    assert "library chatter" in captured.err
    assert "RuntimeError: boom" in captured.err


def test_interrupt_emits_cancelled(monkeypatch, tmp_path, capsys):
    from vdentify.runtime import structured_backend

    def interrupt(args, runtime):
        raise KeyboardInterrupt

    monkeypatch.setattr(structured_backend, "execute", interrupt)

    assert structured_backend.main(_arguments(tmp_path)) == 130
    names = [json.loads(line)["name"] for line in capsys.readouterr().out.splitlines()]
    assert names == ["run.started", "run.cancelled"]
