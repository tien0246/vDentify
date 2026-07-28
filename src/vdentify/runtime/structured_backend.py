"""NDJSON-only backend used by the OpenTUI process."""

from __future__ import annotations

import json
import os
import sys
import traceback
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from vdentify.cli import ExecutionError, RuntimeOptions, build_parser, execute
from vdentify.runtime import (
    CompositeEventSink,
    EventCategory,
    EventGroup,
    EventStatus,
    JsonlEventSink,
    StdoutEventSink,
    build_scope_id,
    configure_event_sink,
    emit_event,
    event_scope,
    install_scoped_logging_bridge,
    reset_event_sink,
)


def _typed_result(result: object) -> Any:
    """Read the documented CrewOutput boundary and return its typed report."""

    pydantic_result = getattr(result, "pydantic", None)
    if pydantic_result is None:
        raise RuntimeError("analysis produced no typed VulnerabilityReport")
    return pydantic_result


def _write_session(output_dir: Path, run_id: str, status: str) -> None:
    audit_dir = output_dir / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "tui-session.json").write_text(
        json.dumps({"schema_version": 1, "run_id": run_id, "status": status}, indent=2),
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    """Run the shared CLI execution while reserving stdout for protocol events."""

    args = build_parser().parse_args(argv)
    os.environ["VDENTIFY_STRUCTURED_RUNTIME"] = "1"
    run_id = str(uuid.uuid4())
    protocol_stdout = sys.stdout
    sink = CompositeEventSink(
        JsonlEventSink.for_output(args.output),
        StdoutEventSink(protocol_stdout),
    )
    configure_event_sink(sink)
    install_scoped_logging_bridge()
    _write_session(args.output, run_id, "running")
    try:
        with event_scope(
            run_id=run_id,
            scope_id=build_scope_id("run"),
            parent_scope_id=None,
            group=EventGroup.SYSTEM,
            stage="run",
        ):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="run.started",
                status=EventStatus.RUNNING,
                message="vDentify analysis started",
                data={
                    "before_binary": str(args.before),
                    "after_binary": str(args.after),
                    "output_dir": str(args.output),
                },
            )
            with redirect_stdout(sys.stderr):
                execution = execute(
                    args,
                    RuntimeOptions(
                        mode="structured",
                        event_sink=sink,
                        render_final_report=False,
                        capture_stderr=True,
                    ),
                )
            if execution.result is not None:
                report = _typed_result(execution.result)
                result_path = args.output / "tui-result.json"
                result_path.parent.mkdir(parents=True, exist_ok=True)
                result_path.write_text(
                    json.dumps(report.model_dump(mode="json"), indent=2),
                    encoding="utf-8",
                )
                with event_scope(
                    scope_id=build_scope_id("final-report"),
                    parent_scope_id=build_scope_id("run"),
                    group=EventGroup.REPORT,
                    stage="report",
                ):
                    emit_event(
                        category=EventCategory.LIFECYCLE,
                        name="scope.created",
                        status=EventStatus.PENDING,
                        message="Final Report",
                        data={"name": "Final Report", "stage": "report"},
                    )
                    emit_event(
                        category=EventCategory.ARTIFACT,
                        name="artifact.ready",
                        status=EventStatus.COMPLETED,
                        message="Final report ready",
                        data={"artifact_type": "final_report", "path": "tui-result.json"},
                    )
                    emit_event(
                        category=EventCategory.LIFECYCLE,
                        name="scope.completed",
                        status=EventStatus.COMPLETED,
                        message="Final Report",
                    )
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="run.completed",
                status=EventStatus.COMPLETED,
                message="vDentify analysis completed",
                data={"elapsed_seconds": execution.elapsed_seconds},
            )
        _write_session(args.output, run_id, "completed")
        return 0
    except KeyboardInterrupt:
        with event_scope(
            run_id=run_id,
            scope_id=build_scope_id("run"),
            group=EventGroup.SYSTEM,
            stage="run",
        ):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="run.cancelled",
                status=EventStatus.CANCELLED,
                message="Analysis cancelled",
            )
        _write_session(args.output, run_id, "cancelled")
        return 130
    except Exception as error:
        with event_scope(
            run_id=run_id,
            scope_id=build_scope_id("run"),
            group=EventGroup.SYSTEM,
            stage="run",
        ):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="run.failed",
                status=EventStatus.FAILED,
                message=str(error),
                data={"error_type": type(error).__name__},
            )
        traceback.print_exc(file=sys.stderr)
        _write_session(args.output, run_id, "failed")
        return error.exit_code if isinstance(error, ExecutionError) else 1
    finally:
        reset_event_sink()


if __name__ == "__main__":
    raise SystemExit(main())
