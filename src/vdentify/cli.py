#!/usr/bin/env python3
"""vDentify - Multi-agent binary patch analysis for vulnerability discovery.

Main entry point that orchestrates:
1. Docker preprocessing (IDA + BinExport + BinDiff + TRAP + CodeQL)
2. MCP server startup
3. CrewAI staged-agent analysis
"""

import argparse
import json
import logging
import subprocess
import time
from collections import Counter, deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict, cast

if TYPE_CHECKING:
    from vdentify.tools.mcp import MCPConnection

logging.basicConfig(
    level=logging.ERROR,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
# Keep vdentify at INFO; everything else stays at ERROR
logging.getLogger("vdentify").setLevel(logging.INFO)
logger = logging.getLogger("vdentify")


class _AnalysisInputs(TypedDict):
    diff_path: str
    vuln_export: str
    patched_export: str


@dataclass(frozen=True)
class RuntimeOptions:
    """Presentation choices for one invocation of the shared pipeline."""

    render_final_report: bool = True


@dataclass(frozen=True)
class ExecutionResult:
    """Successful shared execution result without process-exit semantics."""

    result: object | None
    elapsed_seconds: float


class ExecutionError(RuntimeError):
    """Typed execution failure carrying the CLI-compatible exit code."""

    def __init__(self, message: str, *, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


_EVIDENCE_FAILURE_REMEDIATION: dict[str, tuple[str, ...]] = {
    "pseudocode": (
        "Use a function name, function entry address, or an address of an owned instruction.",
        ("Use the before/after function identity from the candidate when the requested code is "
        "paired."),
    ),
    "type_context": (
        "Retry with an exact function name or entry address from the candidate evidence.",
        "If type recovery is unavailable, preserve that limitation instead of inventing a type.",
    ),
    "value_flow": (
        ("Treat unavailable value-flow data as an evidence limitation, not proof that no flow "
        "exists."),
        "Use get_microcode_slice to inspect local transformed operations when microcode exists.",
        "Revise or withdraw source/sink claims that require unavailable typed def-use evidence.",
    ),
    "callers": (
        "Retry with an exact function name or entry address present in the selected role.",
    ),
    "callees": (
        "Retry with an exact function name or entry address present in the selected role.",
    ),
    "call_chain": (
        "Provide an ordered chain containing at least two functions from the same role.",
        "Discover missing neighbors with get_callers or get_callees before retrying verification.",
    ),
    "assembly_diff": (
        "Use the paired before and after function identities from the deterministic candidate.",
    ),
    "microcode_slice": (
        "Retry with an exact function identity and inspect the returned analysis status.",
        "Use assembly when Hex-Rays microcode is unavailable; do not infer typed def-use edges.",
    ),
    "memory": (
        "Use a hexadecimal virtual address or an extracted symbol from the selected role.",
    ),
    "address_references": (
        "Use a hexadecimal virtual address or an extracted symbol from the selected role.",
    ),
}


def _evidence_failure_payload(kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Preserve a tool failure and add generic recovery guidance for the analyst."""
    tool_status = str(payload.get("status", "failure"))
    reason = str(
        payload.get("error")
        or payload.get("reason")
        or f"{kind} could not satisfy the evidence request",
    )
    failure_code = str(payload.get("code") or f"{kind}_{tool_status}")
    normalized = dict(payload)
    normalized.update(
        {
            "status": "failure",
            "tool_status": tool_status,
            "failure": {
                "code": failure_code,
                "reason": reason,
                "remediation": list(
                    _EVIDENCE_FAILURE_REMEDIATION.get(
                        kind,
                        ("Correct the request using identifiers present in candidate evidence.",),
                    ),
                ),
                "retryable": tool_status not in {"unavailable", "unsupported"},
            },
        },
    )
    return normalized


@contextmanager
def _runtime_scope(
    scope_id: str,
    group: str,
    message: str,
    *,
    data: dict[str, Any] | None = None,
) -> Iterator[None]:
    """Emit one optional structured scope around existing execution order."""
    from vdentify.runtime import (
        EventCategory,
        EventGroup,
        EventStatus,
        build_scope_id,
        current_event_context,
        emit_event,
        event_scope,
    )

    outer = current_event_context()
    if outer.run_id is None:
        yield
        return
    normalized_scope_id = build_scope_id(*scope_id.split(":"))
    with event_scope(
        scope_id=normalized_scope_id,
        group=EventGroup(group),
        stage=normalized_scope_id,
    ):
        emit_event(
            category=EventCategory.LIFECYCLE,
            name="scope.created",
            status=EventStatus.PENDING,
            message=message,
            data=data or {},
        )
        emit_event(
            category=EventCategory.LIFECYCLE,
            name="scope.started",
            status=EventStatus.RUNNING,
            message=message,
        )
        started = time.monotonic()
        try:
            yield
        except BaseException as error:
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="scope.failed",
                status=EventStatus.FAILED,
                message=str(error),
                data={"error_type": type(error).__name__},
            )
            raise
        else:
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="scope.completed",
                status=EventStatus.COMPLETED,
                message=f"{message} completed",
                data={"elapsed_seconds": time.monotonic() - started, **(data or {})},
            )

# ── Extracted tool modules ──────────────────────────────────────────
# Deterministic builder functions live in vdentify.tools.{diff_builder,codeql_builder}.

from vdentify.tools.codeql_builder import (
    _canonical_address,
    call_tool,
    parse_json_payload,
)
from vdentify.tools.diff_builder import (
    build_deterministic_diff_result_from_mcp,
)


def _to_mcp_path(host_path: Path, artifacts_dir: Path) -> str:
    """Translate a host artifact path to the MCP container-visible /data/output path.

    ``artifacts_dir`` is whatever directory is mounted at ``/data/output`` in the
    MCP containers. It is the preprocessing artifact root, which may differ from
    the trial output directory when artifacts are shared across runs.
    """
    resolved_host = host_path.resolve()
    resolved_artifacts = artifacts_dir.resolve()

    try:
        rel = resolved_host.relative_to(resolved_artifacts)
    except ValueError:
        return str(resolved_host)

    return str(Path("/data/output") / rel)


def _finding_identity(finding: Any) -> tuple[str, str, str]:
    return (
        _canonical_address(finding.function_address),
        finding.vulnerability_type,
        finding.cwe_id,
    )


def _resolve_investigation_labels(
    candidate: Any,
    investigation: Any,
    prior_hypotheses: "tuple[Any, ...]",
) -> None:
    """Turn the analyst's labels into the ledger identifiers they name.

    The analyst names a prior claim it continues, the claim a withdrawal targets, and
    the semantic changes a hypothesis explains, all by the labels the task enumerated
    — see :mod:`vdentify.schemas.labels`. Each is resolved against the same
    enumeration the task was built from, and the label fields are cleared, so
    everything downstream reads one identifier space.

    ``refines`` preserves a claim's identity across a refinement:
    ``assign_hypothesis_id`` derives an identity from the invariant, causal operation,
    and demonstrated effect, so refining any of that text would otherwise register a
    second competing claim while the original stayed in the ledger unrefuted.
    """
    from vdentify.schemas.labels import hypothesis_labels

    investigation.candidate_id = candidate.candidate_id
    prior_labels = hypothesis_labels(prior_hypotheses)

    for hypothesis in investigation.weakness_hypotheses:
        continued = prior_labels.get(hypothesis.refines, "")
        if continued:
            hypothesis.hypothesis_id = continued
        hypothesis.refines = ""


def _resolve_classification_labels(
    candidate: Any,
    classification: Any,
    recorded_hypotheses: list[Any],
) -> None:
    """Turn the classifier's hypothesis labels into ledger identifiers.

    An unresolvable label leaves ``hypothesis_id`` empty, which
    :meth:`~vdentify.agents.candidate_pipeline.CandidatePipeline._gate_findings`
    treats as a finding with no supporting hypothesis and drops. The task guardrail
    rejects unknown labels first, so reaching that state means the classifier could
    not comply across every retry.
    """
    from vdentify.schemas.labels import hypothesis_labels

    classification.candidate_id = candidate.candidate_id
    recorded_labels = hypothesis_labels(recorded_hypotheses)
    hypotheses_by_id = {
        hypothesis.hypothesis_id: hypothesis for hypothesis in recorded_hypotheses
    }
    for finding in classification.findings:
        finding.hypothesis_id = recorded_labels.get(finding.hypothesis_label, "")
        hypothesis = hypotheses_by_id.get(finding.hypothesis_id)
        if hypothesis is not None:
            finding.analysis_status = hypothesis.evidence_status
        finding.hypothesis_label = ""
    for adjudication in classification.cwe_adjudications:
        adjudication.hypothesis_id = recorded_labels.get(
            adjudication.hypothesis_label, "",
        )
        adjudication.hypothesis_label = ""
    classification.cwe_adjudications = [
        adjudication
        for adjudication in classification.cwe_adjudications
        if adjudication.hypothesis_id
    ]


def _unfulfilled_evidence_requests(
    requests: list[Any],
    fulfilled_evidence: list[Any],
) -> list[Any]:
    """Keep the requests whose exact evidence query has not been answered yet.

    Identity comes from ``CandidatePipeline._request_key`` so the CLI and the
    pipeline agree on what "the same request" means.
    """
    from vdentify.agents.candidate_pipeline import CandidatePipeline

    fulfilled = {
        CandidatePipeline._request_key(evidence.request)
        for evidence in fulfilled_evidence
    }
    return [
        request
        for request in requests
        if CandidatePipeline._request_key(request) not in fulfilled
    ]


def _validate_report_provenance(
    report: Any,
    assessments: list[Any],
    candidate_assessments: list[Any] | tuple[Any, ...] = (),
) -> None:
    """Ensure report findings correspond one-to-one with candidate findings.

    Entries carrying ``analysis_status="unresolved"`` are checked against the recorded
    hypotheses instead: they are rendered from a claim the run kept open rather than from
    a classified finding, so requiring a finding of their own would reject the report that
    carries them.
    """
    # Unresolved entries are rendered from every candidate the run investigated, not
    # only the reportable subset ``assessments`` carries, so they are checked against
    # that same wider set.
    unresolved_records = {
        cwe_id
        for assessment in (candidate_assessments or assessments)
        for hypothesis in assessment.weakness_hypotheses
        if hypothesis.evidence_status == "unresolved"
        for cwe_id in hypothesis.candidate_cwe_ids
    }
    unbacked = sorted(
        finding.cwe_id
        for finding in report.findings
        if finding.analysis_status == "unresolved"
        and finding.cwe_id not in unresolved_records
        and _finding_identity(finding)
        not in {
            _finding_identity(candidate_finding)
            for assessment in assessments
            for candidate_finding in assessment.findings
        }
    )
    if unbacked:
        msg = (
            "Final report carries unresolved entries with no recorded hypothesis: "
            f"{unbacked}"
        )
        raise RuntimeError(msg)
    expected = Counter(
        _finding_identity(finding)
        for assessment in assessments
        for finding in assessment.findings
    )
    actual = Counter(
        _finding_identity(finding)
        for finding in report.findings
        if finding.analysis_status != "unresolved"
        or _finding_identity(finding) in expected
    )
    if actual != expected:
        missing = sorted((expected - actual).elements())
        unexpected = sorted((actual - expected).elements())
        raise RuntimeError(
            "Final report finding set diverged from classified candidate assessments: "
            f"missing={missing}, unexpected={unexpected}",
        )


class _DeterministicReportResult:
    """Stand-in for a CrewAI crew result when no LLM stage was needed.

    Exposes the same surface the finalization steps read: the typed report in
    ``pydantic``, its serialized forms, and a zero token usage.
    """

    class _TokenUsage:
        prompt_tokens = 0
        completion_tokens = 0
        total_tokens = 0

    def __init__(self, report: Any) -> None:
        self.pydantic = report
        self.json_dict = report.model_dump(mode="json")
        self.raw = report.model_dump_json()
        self.token_usage = self._TokenUsage()


def _unresolved_report_entries(
    diff_result: Any,
    assessments: list[Any] | tuple[Any, ...],
) -> list[Any]:
    """Render each unresolved hypothesis as a report entry that says it is unresolved.

    A record the run identified but did not establish still belongs in the report: a
    reader asked to review a patch needs the weakness named, not a count of things left
    unsaid. ``analysis_status`` stays ``unresolved`` and severity stays informational, so
    the entry reads as a lead to finish rather than a demonstrated vulnerability, and the
    formatter lists it apart from supported findings.
    """
    from vdentify.schemas.models import (
        PatchDescription,
        SeverityLevel,
        VulnerabilityReportEntry,
    )
    from vdentify.tools.codeql_builder import _candidate_id

    identities: dict[str, tuple[str, str]] = {}
    for candidate in getattr(diff_result, "candidate_functions", []) or []:
        before = getattr(candidate, "primary_address", "") or ""
        after = getattr(candidate, "secondary_address", "") or ""
        identities[_candidate_id(before, after)] = (
            getattr(candidate, "primary_name", "") or getattr(candidate, "secondary_name", ""),
            before or after,
        )

    entries: list[Any] = []
    for assessment in assessments:
        name, address = identities.get(assessment.candidate_id, ("", ""))
        if not address:
            continue
        for hypothesis in assessment.weakness_hypotheses:
            if hypothesis.evidence_status != "unresolved":
                continue
            if not hypothesis.candidate_cwe_ids:
                continue
            missing = "; ".join(hypothesis.missing) or "No further evidence was named."
            entries.append(
                VulnerabilityReportEntry(
                    function_name=name or address,
                    function_address=address,
                    vulnerability_type=f"Unresolved {hypothesis.candidate_cwe_ids[0]} hypothesis",
                    cwe_id=hypothesis.candidate_cwe_ids[0],
                    root_cause=hypothesis.claim,
                    patch_description=PatchDescription(
                        what_changed="See the recorded claim for the changed operations.",
                        how_it_fixes=(
                            "Not established: the run did not confirm that the change "
                            "removes a weakness."
                        ),
                    ),
                    severity=SeverityLevel.INFO,
                    exploitability=f"Unresolved. Evidence still required: {missing}",
                    attack_vectors=["unestablished"],
                    confidence=None,
                    analysis_status="unresolved",
                )
            )
    return entries


def _build_report_without_findings(
    diff_result: Any,
    assessments: list[Any] | tuple[Any, ...] = (),
) -> Any:
    """Build a finding-free report without conflating empty output with proof."""
    from vdentify.schemas.models import (
        AnalysisDiagnostic,
        DiagnosticCategory,
        VulnerabilityReport,
    )

    candidate_count = len(getattr(diff_result, "candidate_functions", []) or [])
    summary = (getattr(diff_result, "summary", "") or "").strip()
    unresolved_count = sum(
        hypothesis.evidence_status == "unresolved"
        for assessment in assessments
        for hypothesis in assessment.weakness_hypotheses
    )
    # Name the record each unresolved claim points at. The count alone told a reader
    # that something remained without saying what, so the weakness the run did identify
    # was absent from the report even as prose.
    unresolved_summaries = [
        (
            f"{'/'.join(hypothesis.candidate_cwe_ids)}: {hypothesis.claim}"
            if hypothesis.candidate_cwe_ids
            else hypothesis.claim
        )
        for assessment in assessments
        for hypothesis in assessment.weakness_hypotheses
        if hypothesis.evidence_status == "unresolved"
    ]
    incomplete = any(
        assessment.conclusion == "unresolved" or assessment.evidence_requests
        for assessment in assessments
    )
    diagnostics: list[AnalysisDiagnostic] = []
    if unresolved_count:
        diagnostics.append(AnalysisDiagnostic(
            category=DiagnosticCategory.PIPELINE_LIMITATION,
            code="unresolved_security_hypotheses",
            message=(
                f"{unresolved_count} unresolved security hypothesis record(s) remain; "
                "the run produced no reportable finding for them."
            ),
        ))
    elif incomplete:
        diagnostics.append(AnalysisDiagnostic(
            category=DiagnosticCategory.PIPELINE_LIMITATION,
            code="analysis_incomplete_without_findings",
            message=(
                "Candidate analysis remains incomplete and produced no reportable findings."
            ),
        ))

    if unresolved_count:
        unresolved_records = sorted({
            cwe_id
            for assessment in assessments
            for hypothesis in assessment.weakness_hypotheses
            if hypothesis.evidence_status == "unresolved"
            for cwe_id in hypothesis.candidate_cwe_ids
        })
        executive_summary = (
            f"{unresolved_count} unresolved security hypothesis record(s) remain"
            + (f", pointing at {', '.join(unresolved_records)}" if unresolved_records else "")
            + ". Each names a weakness the evidence identified but did not establish, so "
            "none is reported as a confirmed finding."
        )
        risk = (
            "No aggregate risk level is assigned because unresolved security hypotheses "
            "remain without reportable findings."
        )
    elif incomplete:
        executive_summary = (
            "No reportable vulnerabilities were produced, but candidate analysis remains "
            "incomplete. Review the diagnostics before interpreting this as a clean result."
        )
        risk = "No aggregate risk level is assigned while analysis gaps remain."
    else:
        executive_summary = (
            f"Deterministic analysis of {candidate_count} candidate function(s) found no "
            "evidence-backed vulnerability."
        )
        risk = "No evidence-backed security risk was identified in the analyzed candidates."

    recommendations = ["Apply the analyzed patch to all deployed instances."]
    if diagnostics:
        recommendations.append(
            "Resolve the remaining analysis diagnostics and rerun the affected candidates."
        )
    unresolved_entries = _unresolved_report_entries(diff_result, assessments)
    return VulnerabilityReport(
        executive_summary=executive_summary,
        binary_info=(
            summary
            or f"Deterministic patch comparison over {candidate_count} candidate function(s)."
        ),
        total_findings=len(unresolved_entries),
        findings=unresolved_entries,
        overall_risk_assessment=risk,
        recommendations=recommendations,
        analysis_diagnostics=diagnostics,
        unresolved_hypotheses=unresolved_count,
        unresolved_hypothesis_summaries=unresolved_summaries,
        analysis_incomplete=bool(unresolved_count or incomplete),
    )
# Evidence fields a report finding must inherit verbatim from its source candidate.
# Patch description is the report writer's only finding-level contribution.
_PRESERVED_REPORT_FIELDS = (
    "function_name",
    "vulnerability_type",
    "cwe_id",
    "cwe_chain",
    "root_cause",
    "severity",
    "exploitability",
    "attack_vectors",
    "source_function",
    "sink_function",
    "source_instruction_address",
    "sink_instruction_address",
    "call_chain",
    "edge_evidence",
    "ordered_evidence",
    "confidence",
    "analysis_status",
    "feature_context",
    "trigger_analysis",
)


def _reconcile_report_findings(report: Any, assessments: list[Any]) -> None:
    """Pin each report finding's classified fields to its source candidate.

    Rather than trust the report writer to copy them, classified and evidence fields
    are copied from the matching candidate finding. Findings whose identity matches
    no candidate are left for :func:`_validate_report_provenance` to reject.

    When several candidate findings share one identity, each is consumed once (FIFO)
    so distinct report findings receive distinct source evidence rather than all
    collapsing onto the first candidate.
    """
    by_identity: dict[tuple, deque] = {}
    for assessment in assessments:
        for finding in assessment.findings:
            by_identity.setdefault(_finding_identity(finding), deque()).append(finding)
    for finding in report.findings:
        sources = by_identity.get(_finding_identity(finding))
        if not sources:
            continue
        source = sources.popleft()
        for field in _PRESERVED_REPORT_FIELDS:
            setattr(finding, field, getattr(source, field, None))


# Preprocessing and MCP server management are in the preprocessing module.
# Re-export for backward compatibility with call sites in this file.
from vdentify.preprocessing import run_preprocessing, start_mcp_servers


def run_analysis(
    output_dir: Path,
    count: int = 10,
    audit_all: bool = False,
    expand_depth: int | None = None,
    artifacts_dir: Path | None = None,
    model: str | None = None,
    mcp_diff_url: str | None = None,
    mcp_binql_url: str | None = None,
) -> object:
    """Run evidence-first per-candidate analysis and final reporting.

    Args:
        output_dir: Directory this run writes its audit, checkpoints, evidence
            artifacts, metrics, and report into.
        count: Number of candidate functions to analyze.
        audit_all: When True, audit ALL changed functions (overrides count).
        expand_depth: Frontier-expansion rounds after the initial pass; None uses
            the ``expand_frontier_depth`` config value (default 1). 0 disables it.
        artifacts_dir: Directory holding preprocessing artifacts. Defaults to
            ``output_dir``. Separating the two lets several runs share one
            expensive preprocessing result while keeping their own state.
        model: Overrides the model configured in ``.env`` and clears any
            per-agent model overrides, so the whole run demonstrably uses one
            model. The resolved model is recorded in the run metrics.
        mcp_diff_url: Explicit Diff MCP endpoint for this run.
        mcp_binql_url: Explicit BinQL MCP endpoint for this run.

    Returns:
        Analysis result (CrewOutput or dict).

    """
    from vdentify.agents.llm_hooks import (
        audit_scope,
        configure_audit,
        register_llm_logging_hooks,
        reset_tool_call_counter,
    )
    from vdentify.config.llm_config import (
        ToolCallProbeStatus,
        get_config,
        get_config_value,
        load_llm_config,
        override_model,
        probe_model_tool_calling,
    )
    from vdentify.tools.mcp import create_mcp_connection

    artifacts_root = artifacts_dir or output_dir

    load_llm_config()
    if model:
        override_model(model)
    resolved_model = get_config().llm.resolve_model()
    logger.info("Analysis model: %s", resolved_model)

    configure_audit(output_dir)
    register_llm_logging_hooks()
    reset_tool_call_counter()

    candidate_count: int | None = count
    if audit_all:
        candidate_count = None
        logger.info("Audit-all mode: analyzing ALL changed functions")
    elif count == 10:  # default was used
        candidate_count = int(get_config_value("candidate_function_count", count))

    seed_min_conf = float(get_config_value("deterministic_seed_min_confidence", 0.2))
    seed_min_conf = max(0.0, min(1.0, seed_min_conf))

    max_evidence_rounds = get_config_value("max_evidence_rounds", 2)
    candidate_concurrency = int(get_config_value("candidate_concurrency", 1))

    # Connect to MCP servers and run crew with tools
    with create_mcp_connection(
        diff_url=mcp_diff_url,
        binql_url=mcp_binql_url,
    ) as mcp:
        logger.info("MCP server connections:\n%s", mcp.summary())

        from vdentify.preprocessing.artifacts import PreprocessingArtifacts

        artifacts = PreprocessingArtifacts(artifacts_root)
        vuln_export = artifacts.before_binexport
        patched_export = artifacts.after_binexport
        if not mcp.diff_tools:
            msg = (
                "Diff MCP is required for deterministic BinDiff candidate selection. "
                "Start the MCP services before running analysis"
            )
            raise RuntimeError(
                msg,
            )
        if not mcp.binql_tools:
            msg = (
                "BinQL MCP is required for evidence-backed analysis. "
                "Start the MCP services before running analysis"
            )
            raise RuntimeError(
                msg,
            )
        with _runtime_scope(
            "mcp-preflight",
            "system",
            "Validating MCP capabilities",
            data={
                "diff_tool_count": len(mcp.diff_tools),
                "binql_tool_count": len(mcp.binql_tools),
                "required_tools_present": True,
            },
        ):
            _preflight_check(mcp)

        # Prefer the specific BinExport file when preprocessing produced one;
        # otherwise hand the MCP the whole role directory.
        inputs: _AnalysisInputs = {
            "diff_path": _to_mcp_path(artifacts.diff_file, artifacts_root),
            "vuln_export": _to_mcp_path(
                vuln_export if vuln_export is not None else artifacts.before_dir,
                artifacts_root,
            ),
            "patched_export": _to_mcp_path(
                patched_export if patched_export is not None else artifacts.after_dir,
                artifacts_root,
            ),
        }

        with _runtime_scope(
            "candidate-selection", "system", "Selecting deterministic candidates",
        ):
            prebuilt_diff_result = build_deterministic_diff_result_from_mcp(
                diff_tools=mcp.diff_tools,
                diff_path=inputs["diff_path"],
                vuln_export=inputs["vuln_export"],
                patched_export=inputs["patched_export"],
                count=candidate_count,
                min_confidence=float(seed_min_conf),
            )

        if prebuilt_diff_result is None:
            msg = (
                "Diff MCP returned no matched or unmatched functions. Check the "
                "BinDiff and BinExport artifacts."
            )
            raise RuntimeError(
                msg,
            )
        logger.info(
            "Deterministic DiffCheckResult built via MCP: %d candidates",
            len(prebuilt_diff_result.candidate_functions),
        )

        # The ranked candidate list and the unmatched-function list are the
        # deterministic localization output of the run. They are recorded before
        # any LLM stage so that ranking quality can be measured independently of
        # what the agents later concluded.
        diff_candidates_path = output_dir / "diff-candidates.json"
        diff_candidates_path.write_text(
            json.dumps(prebuilt_diff_result.model_dump(mode="json"), indent=2),
            encoding="utf-8",
        )

        # The evidence-first pipeline requires focused tool calls. Do not begin
        # an expensive run until this endpoint has accepted a tool definition.
        model_name = get_config().llm.resolve_model()
        tool_probe = probe_model_tool_calling(model_name)
        if tool_probe is not ToolCallProbeStatus.SUPPORTED:
            msg = (
                f"Unable to confirm tool support for model {model_name!r}; "
                "retry when the configured LLM endpoint is available"
            )
            raise RuntimeError(
                msg,
            )

        from vdentify.agents.candidate_pipeline import (
            CandidateAnalysisCall,
            CandidateInvestigationCache,
            CandidatePipeline,
        )
        from vdentify.agents.crew import (
            create_candidate_classification_crew,
            create_candidate_investigation_crew,
            create_evidence_report_crew,
        )
        from vdentify.agents.evidence_binding import (
            bind_assessment_evidence,
            bind_investigation_evidence,
        )
        from vdentify.knowledge_loader import (
            get_cwe_classification_reference,
            get_cwe_classification_scope,
            mappable_cwe_ids,
            most_specific_cwe_ids,
            shares_cwe_family,
        )
        from vdentify.runtime import (
            EventCategory,
            EventGroup,
            EventStatus,
            build_scope_id,
            current_event_context,
            emit_event,
            event_scope,
        )
        from vdentify.schemas.models import (
            CandidateAssessment,
            CandidateRunMetrics,
            TargetedEvidence,
            WeaknessHypothesis,
        )
        from vdentify.tools.codeql_builder import (
            _address_sort_key,
            _canonical_address,
            build_deterministic_evidence_bundle,
            discover_frontier_functions,
            resolve_unmatched_candidates,
        )

        compact_evidence_data: dict[str, Any] = {}
        with _runtime_scope(
            "compact-evidence",
            "system",
            "Building compact evidence",
            data=compact_evidence_data,
        ):
            evidence = build_deterministic_evidence_bundle(
                mcp.binql_tools,
                prebuilt_diff_result.candidate_functions,
                prebuilt_diff_result.unmatched_functions if audit_all else [],
            )
            compact_evidence_data.update({
                "selected_count": len(prebuilt_diff_result.candidate_functions),
                "bundle_count": len(evidence.candidates),
                "semantic_noop_count": len(evidence.semantic_noops),
                "unresolved_identity_count": len(evidence.unresolved_identities),
            })
            if current_event_context().run_id is not None:
                emit_event(
                    category=EventCategory.LIFECYCLE,
                    name="scope.progress",
                    status=EventStatus.RUNNING,
                    message="Compact evidence bundle ready",
                    data=compact_evidence_data,
                )
        logger.info(
            "Evidence frontier: %d changed candidates, %d semantic no-ops",
            len(evidence.candidates),
            len(evidence.semantic_noops),
        )
        runtime_context = current_event_context()
        evidence_artifact_path = output_dir / "evidence-bundle.json"
        evidence_artifact_path.write_text(
            json.dumps(evidence.model_dump(mode="json"), indent=2),
            encoding="utf-8",
        )
        if runtime_context.run_id is not None:
            with event_scope(
                scope_id=build_scope_id("candidate-selection"),
                group=EventGroup.SYSTEM,
                stage="candidate-selection",
            ):
                for order, candidate in enumerate(evidence.candidates, 1):
                    before = candidate.before
                    after = candidate.after
                    display_side = before if before is not None else after
                    emit_event(
                        category=EventCategory.LIFECYCLE,
                        name="candidate.registered",
                        status=EventStatus.PENDING,
                        message=(
                            display_side.function_name
                            if display_side is not None
                            else "candidate"
                        ),
                        data={
                            "candidate_id": candidate.candidate_id,
                            "function_name": (
                                display_side.function_name
                                if display_side is not None
                                else ""
                            ),
                            "before_address": before.function_address if before else "",
                            "after_address": after.function_address if after else "",
                            "similarity": candidate.similarity,
                            "confidence": candidate.confidence,
                            "origin": "initial",
                            "order": order,
                        },
                    )
                    with event_scope(
                        scope_id=build_scope_id(
                            "candidate", candidate.candidate_id, "investigation", "r1",
                        ),
                        parent_scope_id=None,
                        group=EventGroup.INITIAL,
                        candidate_id=candidate.candidate_id,
                        analysis_round=1,
                        stage="investigation",
                    ):
                        emit_event(
                            category=EventCategory.ARTIFACT,
                            name="artifact.ready",
                            status=EventStatus.COMPLETED,
                            message="Candidate evidence ready",
                            data={
                                "artifact_type": "evidence_bundle",
                                "path": "evidence-bundle.json",
                                "candidate_id": candidate.candidate_id,
                            },
                        )
        if not evidence.candidates:
            msg = (
                "All selected functions are semantic no-ops in the extracted "
                "pseudocode, graph, strings, and analysis status"
            )
            raise RuntimeError(
                msg,
            )
        from vdentify.tools.mcp import MCPWorkerPool

        worker_pool = MCPWorkerPool(
            lambda: create_mcp_connection(
                binql_url=mcp_binql_url,
                enabled_servers=("binql",),
            ),
        )

        def worker_binql_tools() -> list:
            return worker_pool.binql_tools()

        def worker_binql_tools_by_name() -> dict:
            return {tool.name: tool for tool in worker_binql_tools()}

        def _normalize_selector(value: str) -> str:
            """Reduce a model-supplied selector to one the evidence tools resolve.

            The analyst sometimes emits a combined ``name@0xADDRESS`` identity
            (both halves of the candidate scope joined), which names no function on
            either side and returns no body. The tools resolve a bare function name
            or a bare entry address, so an address half is preferred when present
            and the name half is used otherwise.
            """
            selector = value.strip()
            if "@" not in selector:
                return selector
            parts = [part.strip() for part in selector.split("@") if part.strip()]
            for part in parts:
                lowered = part.lower()
                if lowered.startswith("0x") and all(
                    character in "0123456789abcdef" for character in lowered[2:]
                ):
                    return part
            return parts[0] if parts else selector

        def execute_work_orders(work_orders):
            binql_tools_by_name = worker_binql_tools_by_name()
            results = []
            for work_order in work_orders:
                selector = _normalize_selector(work_order.function_name_or_address)
                if not selector:
                    results.append(TargetedEvidence(
                        request=work_order,
                        payload=_evidence_failure_payload(
                            work_order.kind,
                            {
                                "status": "invalid_request",
                                "code": "missing_selector",
                                "reason": (
                                    f"{work_order.kind} requires a function or address selector"
                                ),
                            },
                        ),
                    ))
                    continue
                if work_order.kind == "pseudocode":
                    raw = call_tool(
                        binql_tools_by_name["get_pseudocode"],
                        role=work_order.role,
                        function_name_or_address=selector,
                    )
                elif work_order.kind == "type_context":
                    raw = call_tool(
                        binql_tools_by_name["get_function_types"],
                        role=work_order.role,
                        function_name_or_address=selector,
                        offset=0,
                        limit=200,
                    )
                elif work_order.kind == "value_flow":
                    raw = call_tool(
                        binql_tools_by_name["check_local_microcode_def_use"],
                        role=work_order.role,
                        function_name_or_address=selector,
                        source_instruction_address=work_order.source_instruction_address,
                        sink_instruction_address=work_order.sink_instruction_address,
                    )
                elif work_order.kind == "call_arguments":
                    raw = call_tool(
                        binql_tools_by_name["list_call_arguments"],
                        role=work_order.role,
                        function_name_or_address=selector,
                        # The index only. Argument detail for every call in a
                        # function is a dump, not a map: one measured function
                        # produced 38k characters of it, retained and re-rendered
                        # every later round. The analyst narrows by callee itself,
                        # and its own call is transient.
                        # A bare order asks for the index; an order naming a callee
                        # in related_functions asks what that one call receives.
                        callee_name_contains=(
                            work_order.related_functions[0]
                            if work_order.related_functions
                            else ""
                        ),
                        include_arguments=bool(work_order.related_functions),
                        offset=0,
                        limit=60 if not work_order.related_functions else 20,
                    )
                elif work_order.kind == "def_use_summary":
                    raw = call_tool(
                        binql_tools_by_name["summarize_local_def_use_edges"],
                        role=work_order.role,
                        function_name_or_address=selector,
                    )
                elif work_order.kind == "def_use_edges":
                    raw = call_tool(
                        binql_tools_by_name["list_local_def_use_edges"],
                        role=work_order.role,
                        function_name_or_address=selector,
                        offset=0,
                        limit=200,
                    )
                elif work_order.kind == "callers":
                    raw = call_tool(
                        binql_tools_by_name["get_callers"],
                        role=work_order.role,
                        function_name_or_address=selector,
                    )
                elif work_order.kind == "callees":
                    raw = call_tool(
                        binql_tools_by_name["get_callees"],
                        role=work_order.role,
                        function_name_or_address=selector,
                    )
                elif work_order.kind == "call_chain":
                    raw = call_tool(
                        binql_tools_by_name["verify_call_chain"],
                        role=work_order.role,
                        function_names=work_order.related_functions,
                    )
                elif work_order.kind == "call_path":
                    # The order names the destination in related_functions; the
                    # candidate selector is the origin, so one entry is enough.
                    raw = call_tool(
                        binql_tools_by_name["find_call_path"],
                        role=work_order.role,
                        from_function=selector,
                        to_function=(
                            work_order.related_functions[0]
                            if work_order.related_functions
                            else ""
                        ),
                        max_depth=work_order.max_depth or 6,
                    )
                elif work_order.kind == "assembly_diff":
                    paired_selector = _normalize_selector(
                        work_order.paired_function_name_or_address,
                    )
                    if not paired_selector:
                        results.append(TargetedEvidence(
                            request=work_order,
                            payload=_evidence_failure_payload(
                                work_order.kind,
                                {
                                    "status": "invalid_request",
                                    "code": "missing_paired_selector",
                                    "reason": (
                                        "assembly_diff requires both before and after selectors"
                                    ),
                                },
                            ),
                        ))
                        continue
                    raw = call_tool(
                        binql_tools_by_name["get_assembly_diff"],
                        before_function=selector,
                        after_function=paired_selector,
                        context_lines=3,
                        hunk_limit=10,
                        hunk_offset=0,
                    )
                elif work_order.kind == "microcode_slice":
                    # Honour the region the order names. Pinning offset 0 with an empty
                    # start address returned the same first page for every order, so an
                    # analyst that asked for a later region received the slice it had
                    # already read and asked again: one measured candidate spent three
                    # rounds re-requesting a widening window and grew its prompt past
                    # 200k tokens without ever seeing the instructions it named.
                    raw = call_tool(
                        binql_tools_by_name["get_microcode_slice"],
                        role=work_order.role,
                        function_name_or_address=selector,
                        offset=0,
                        limit=work_order.length or 200,
                        start_address=_normalize_selector(
                            work_order.source_instruction_address,
                        ),
                    )
                elif work_order.kind == "memory":
                    raw = call_tool(
                        binql_tools_by_name["read_memory"],
                        role=work_order.role,
                        address=selector,
                        length=work_order.length or 64,
                    )
                else:
                    raw = call_tool(
                        binql_tools_by_name["get_address_references"],
                        role=work_order.role,
                        address=selector,
                        offset=0,
                        limit=200,
                    )
                payload = parse_json_payload(raw)
                if payload.get("status") != "success":
                    payload = _evidence_failure_payload(work_order.kind, payload)
                results.append(TargetedEvidence(
                    request=work_order,
                    payload=payload,
                ))
            return results

        initial_observer = None
        if runtime_context.run_id is not None:
            from vdentify.runtime.candidate_observer import EventCandidatePipelineObserver

            initial_observer = EventCandidatePipelineObserver(
                run_id=runtime_context.run_id,
                pipeline_group="initial",
            )

        pipeline = CandidatePipeline(
            evidence.candidates,
            output_dir / "analysis-state.json",
            max_evidence_rounds=max(1, max_evidence_rounds),
            concurrency=candidate_concurrency,
            work_order_executor=execute_work_orders,
            compatible_evidence_digests=frozenset({
                evidence.source_candidate_digest,
            }),
            observer=initial_observer,
            pipeline_group="initial",
        )
        investigation_cache = CandidateInvestigationCache(
            output_dir / "investigation-state.json",
        )

        def analyze_candidate(call: CandidateAnalysisCall):
            candidate = call.candidate
            work_orders = call.work_orders
            selected_skill_ids = tuple(
                skill.skill_id for skill in call.selected_skills
            )
            observer = initial_observer
            if call.frontier_round is not None and runtime_context.run_id is not None:
                from vdentify.runtime.candidate_observer import EventCandidatePipelineObserver

                observer = EventCandidatePipelineObserver(
                    run_id=runtime_context.run_id,
                    pipeline_group="frontier",
                    frontier_round=call.frontier_round,
                )
            investigation_scope_id = (
                observer.scope_id(candidate.candidate_id, "investigation", call.round_number)
                if observer is not None
                else None
            )

            investigation = investigation_cache.get(
                candidate,
                call.prior_hypotheses,
                selected_skill_ids,
            )
            investigation_metrics = CandidateRunMetrics()
            if investigation is None:
                crew, _task = create_candidate_investigation_crew(
                    candidate,
                    work_orders,
                    call.prior_hypotheses,
                    selected_skill_ids,
                )
                event_context = (
                    event_scope(
                        run_id=runtime_context.run_id,
                        scope_id=investigation_scope_id,
                        group=(
                            EventGroup.FRONTIER
                            if call.frontier_round is not None
                            else EventGroup.INITIAL
                        ),
                        candidate_id=candidate.candidate_id,
                        frontier_round=call.frontier_round,
                        analysis_round=call.round_number,
                        stage="investigation",
                    )
                    if investigation_scope_id is not None
                    else audit_scope()
                )
                with event_context, audit_scope(
                    stage="candidate_investigation",
                    candidate_id=candidate.candidate_id,
                ):
                    if investigation_scope_id is not None:
                        emit_event(
                            category=EventCategory.LIFECYCLE,
                            name="candidate.cache_miss",
                            status=EventStatus.RUNNING,
                            message="Investigation cache miss",
                            data={"round": call.round_number},
                        )
                    investigation_result = cast("Any", crew.kickoff())
                # A typed output whose labels all resolve is enforced by the task's
                # guardrail, which re-prompts before giving up — see
                # vdentify.agents.crew._typed_output_guardrail.
                # Already a CandidateInvestigation — output_pydantic validated it —
                # so this is a deep copy, not a re-parse: evidence binding mutates
                # the model in place and CrewAI still holds the task's own output.
                investigation = investigation_result.pydantic.model_copy(deep=True)
                _resolve_investigation_labels(
                    candidate, investigation, call.prior_hypotheses,
                )
                bind_investigation_evidence(candidate, investigation)
                investigation_cache.put(
                    candidate,
                    investigation,
                    call.prior_hypotheses,
                    selected_skill_ids,
                )
                investigation_usage = investigation_result.token_usage
                investigation_metrics = CandidateRunMetrics(
                    prompt_tokens=investigation_usage.prompt_tokens,
                    completion_tokens=investigation_usage.completion_tokens,
                    total_tokens=investigation_usage.total_tokens,
                )
            elif investigation_scope_id is not None:
                with event_scope(
                    run_id=runtime_context.run_id,
                    scope_id=investigation_scope_id,
                    group=(
                        EventGroup.FRONTIER
                        if call.frontier_round is not None
                        else EventGroup.INITIAL
                    ),
                    candidate_id=candidate.candidate_id,
                    frontier_round=call.frontier_round,
                    analysis_round=call.round_number,
                    stage="investigation",
                ):
                    emit_event(
                        category=EventCategory.LIFECYCLE,
                        name="candidate.cache_hit",
                        status=EventStatus.COMPLETED,
                        message="Investigation cache hit",
                        data={"round": call.round_number},
                    )
            investigation = investigation.model_copy(deep=True)
            bind_investigation_evidence(candidate, investigation)
            # A round that read the evidence it asked for, kept no hypothesis, and has
            # nothing further to ask has withdrawn the claim it started from. Carrying
            # the earlier round's hypothesis forward past that decision reinstates a
            # claim the analyst just abandoned, and the taxonomy stage then classifies
            # it: one measured candidate had its two helper bodies read, concluded the
            # replacement performed matching reclamation, and still reached the report
            # as a use-after-free. The final investigation state is authoritative.
            if (
                investigation.conclusion == "rejected"
                and not investigation.weakness_hypotheses
                and not investigation.evidence_requests
            ):
                return (
                    CandidateAssessment(
                        candidate_id=investigation.candidate_id,
                        analyses=[],
                        findings=[],
                        cwe_adjudications=[],
                        evidence_requests=[],
                        weakness_hypotheses=[],
                        conclusion="rejected",
                        conclusion_reason=investigation.conclusion_reason,
                        conclusion_evidence_ids=(
                            investigation.conclusion_evidence_ids
                        ),
                    ),
                    investigation_metrics,
                )
            # No hypothesis is withdrawn by an explicit refutation: the investigation
            # schema carries none, so a claim's standing is the latest round's own
            # hypothesis list plus what earlier rounds proposed.
            refuted_ids: set[str] = set()
            retained_hypotheses = {
                hypothesis.hypothesis_id: WeaknessHypothesis.model_validate(
                    hypothesis.model_dump(mode="json"),
                )
                for hypothesis in call.prior_hypotheses
                if hypothesis.action in {"propose", "support"}
                and hypothesis.hypothesis_id not in refuted_ids
            }
            retained_hypotheses.update({
                hypothesis.hypothesis_id: hypothesis.model_copy(
                    update={"action": "support"},
                )
                for hypothesis in investigation.weakness_hypotheses
                if hypothesis.hypothesis_id not in refuted_ids
            })
            investigation.weakness_hypotheses = list(retained_hypotheses.values())
            investigation.evidence_requests = _unfulfilled_evidence_requests(
                investigation.evidence_requests,
                candidate.targeted_evidence,
            )
            # Gather-then-resolve: while an actionable evidence frontier remains and
            # rounds are left, return the investigation for another evidence round
            # rather than classifying now. This drives an unresolved hypothesis
            # toward supported on the evidence it names, instead of asking taxonomy to
            # judge it on an incomplete frontier and settle for insufficient_evidence.
            # Identity and completeness stay separate: on the final round, or once the
            # frontier is exhausted, classification runs on whatever was established.
            # Reserve the final round for classification. Deferring whenever any
            # request is open spent the whole budget gathering: one measured candidate
            # ran four investigation rounds, never reached the taxonomy stage at all,
            # and produced no finding from a hypothesis it had already named. A claim
            # that is still gathering on the last round is classified on what it
            # established, with the incompleteness carried in analysis_status.
            gathering_rounds = max(1, max_evidence_rounds - 1)
            may_gather_again = call.round_number < gathering_rounds
            if investigation.evidence_requests and may_gather_again:
                return (
                    CandidateAssessment(
                        candidate_id=investigation.candidate_id,
                        analyses=[],
                        findings=[],
                        cwe_adjudications=[],
                        evidence_requests=investigation.evidence_requests,
                        weakness_hypotheses=investigation.weakness_hypotheses,
                        conclusion=investigation.conclusion,
                        conclusion_reason=investigation.conclusion_reason,
                        conclusion_evidence_ids=investigation.conclusion_evidence_ids,
                    ),
                    investigation_metrics,
                )
            # Once the frontier is exhausted (or on the final round), CWE identity and
            # evidence completeness are separate decisions: a finding-shaped hypothesis
            # is classified even while unresolved, with the incompleteness preserved in
            # analysis_status.
            # The same predicate the classification task's label set is built from, so
            # the labels it offers and the list this resolves them against agree.
            # Labels are positional: filtering one side and not the other would attach
            # a finding to a different claim than the one named.
            from vdentify.schemas.labels import finding_shape_ready

            classifiable_hypotheses = [
                hypothesis
                for hypothesis in investigation.weakness_hypotheses
                if finding_shape_ready(hypothesis)
            ]
            if not classifiable_hypotheses:
                return (
                    CandidateAssessment(
                        candidate_id=investigation.candidate_id,
                        analyses=[],
                        findings=[],
                        evidence_requests=investigation.evidence_requests,
                        weakness_hypotheses=investigation.weakness_hypotheses,
                        conclusion=investigation.conclusion,
                        conclusion_reason=investigation.conclusion_reason,
                        conclusion_evidence_ids=(
                            investigation.conclusion_evidence_ids
                        ),
                    ),
                    investigation_metrics,
                )

            # Ancestors of other proposals are pruned so the taxonomy stage is never
            # asked to separate two abstraction levels of one claim. It is told to
            # return no finding when it cannot separate candidates, so a proposal
            # naming both a record and its own ancestor reliably classified nothing.
            candidate_cwe_ids = most_specific_cwe_ids(
                cwe_id
                for hypothesis in classifiable_hypotheses
                for proposal in [hypothesis.candidate_cwe_ids]
                for cwe_id in mappable_cwe_ids(proposal)
            )
            cwe_reference = get_cwe_classification_reference(candidate_cwe_ids)
            cwe_scope = get_cwe_classification_scope(candidate_cwe_ids)
            classification_crew, _classification_task = (
                create_candidate_classification_crew(
                    candidate,
                    investigation,
                    cwe_reference,
                    call.gate_rejections,
                )
            )
            classification_scope_id = (
                observer.scope_id(candidate.candidate_id, "classification", call.round_number)
                if observer is not None
                else None
            )
            if classification_scope_id is not None:
                with event_scope(
                    run_id=runtime_context.run_id,
                    scope_id=classification_scope_id,
                    group=(
                        EventGroup.FRONTIER
                        if call.frontier_round is not None
                        else EventGroup.INITIAL
                    ),
                    candidate_id=candidate.candidate_id,
                    frontier_round=call.frontier_round,
                    analysis_round=call.round_number,
                    stage="classification",
                ):
                    emit_event(
                        category=EventCategory.LIFECYCLE,
                        name="scope.created",
                        status=EventStatus.PENDING,
                        message=f"Classification R{call.round_number}",
                    )
                    emit_event(
                        category=EventCategory.LIFECYCLE,
                        name="scope.started",
                        status=EventStatus.RUNNING,
                        message=f"Classification R{call.round_number}",
                    )
                    with audit_scope(
                        stage="candidate_classification",
                        candidate_id=candidate.candidate_id,
                    ):
                        classification_result = cast(
                            "Any",
                            classification_crew.kickoff(),
                        )
                    emit_event(
                        category=EventCategory.LIFECYCLE,
                        name="scope.completed",
                        status=EventStatus.COMPLETED,
                        message=f"Classification R{call.round_number} completed",
                    )
            else:
                with audit_scope(
                    stage="candidate_classification",
                    candidate_id=candidate.candidate_id,
                ):
                    classification_result = cast(
                        "Any",
                        classification_crew.kickoff(),
                    )
            # As with the investigation, the task's guardrail already enforces a typed
            # output whose hypothesis labels all resolve, retrying before it gives up.
            classification_usage = classification_result.token_usage
            classification = classification_result.pydantic.model_copy(deep=True)
            # The same filtered list the task enumerated. Labels are positional, so
            # numbering one side over every hypothesis and the other over the offered
            # subset would resolve a label to a different claim than the one named.
            _resolve_classification_labels(
                candidate,
                classification,
                classifiable_hypotheses,
            )
            # The task explicitly invites selecting a record the hypothesis did not
            # propose when it matches the evidence more closely, so the check is that
            # the choice stays inside the same root family rather than inside the
            # proposed record's own neighbourhood. Requiring membership in that
            # neighbourhood contradicted the instruction and made the invitation
            # unusable: a better abstraction is routinely just outside it.
            out_of_family_cwes = sorted({
                finding.cwe_id
                for finding in classification.findings
                if finding.cwe_id not in cwe_scope
                and not shares_cwe_family(finding.cwe_id, candidate_cwe_ids)
            })
            if out_of_family_cwes:
                msg = (
                    "Candidate classification used CWE records outside the retrieved "
                    f"taxonomy families: {', '.join(out_of_family_cwes)}"
                )
                raise RuntimeError(
                    msg,
                )
            # The assessment is composed here rather than returned by the classifier:
            # everything except the findings and their adjudications is an evidence
            # decision the investigation already made.
            assessment = CandidateAssessment(
                candidate_id=investigation.candidate_id,
                analyses=[],
                findings=classification.findings,
                cwe_adjudications=classification.cwe_adjudications,
                weakness_hypotheses=investigation.weakness_hypotheses,
                conclusion=investigation.conclusion,
                conclusion_reason=investigation.conclusion_reason,
                conclusion_evidence_ids=investigation.conclusion_evidence_ids,
                evidence_requests=list({
                    CandidatePipeline._request_key(request): request
                    for request in (
                        investigation.evidence_requests
                    )
                }.values()),
            )
            bind_assessment_evidence(candidate, assessment)
            return (
                assessment,
                CandidateRunMetrics(
                    prompt_tokens=(
                        investigation_metrics.prompt_tokens
                        + classification_usage.prompt_tokens
                    ),
                    completion_tokens=(
                        investigation_metrics.completion_tokens
                        + classification_usage.completion_tokens
                    ),
                    total_tokens=(
                        investigation_metrics.total_tokens
                        + classification_usage.total_tokens
                    ),
                ),
            )

        logger.info(
            "Candidate analysis worker pool: concurrency=%d",
            candidate_concurrency,
        )
        # Frontier expansion (below) reuses execute_work_orders / analyze_candidate,
        # which draw BinQL connections from worker_pool. The pool must therefore stay
        # open across the initial run AND every expansion round, and be closed exactly
        # once at the end.
        expand_rounds = (
            int(get_config_value("expand_frontier_depth", 1))
            if expand_depth is None
            else int(expand_depth)
        )
        expand_max_new = int(get_config_value("expand_max_new_functions", 15))
        all_assessments: list = []
        all_candidate_assessments: list = []
        expansion_pipelines: list = []
        expansion_diagnostics: tuple[tuple[str, str, str], ...] = ()

        try:
            # Each candidate's own artifact.ready (candidate_assessment /
            # candidate_investigation) now fires from CandidatePipeline
            # itself, per candidate, right as it finishes — see
            # EventCandidatePipelineObserver.checkpoint_ready. This used to
            # be a batch loop here that only ran after every candidate in
            # the run had finished, so the Result tab showed nothing for any
            # candidate until the slowest one in the batch was done too.
            pipeline.run(analyze_candidate)
            metrics_path = output_dir / "analysis-metrics.json"
            execution_metrics = pipeline.metrics_summary()
            # Record the model that actually served this run from the first
            # write onward, so a caller can prove the results belong to the
            # model it asked for rather than to whatever .env happened to hold.
            execution_metrics["model"] = resolved_model
            metrics_path.write_text(
                json.dumps(execution_metrics, indent=2, sort_keys=True),
                encoding="utf-8",
            )
            logger.info("Candidate execution metrics written to %s", metrics_path)
            pipeline.require_complete()
            all_assessments = list(pipeline.reportable_assessments())
            all_candidate_assessments = list(pipeline.assessments.values())

            # ── Frontier expansion ──────────────────────────────────────
            # Expand only from explicit unresolved graph obligations. Changed-region
            # coverage and local def-use evidence are exhausted before this stage.
            # Keyed by side. The two binaries link at overlapping addresses, so a
            # flat set let a before-side function suppress an unrelated
            # patched-only function that merely shares its address.
            visited_addresses: set[tuple[str, str]] = set()
            for candidate_function in prebuilt_diff_result.candidate_functions:
                visited_addresses.add(
                    ("before", _canonical_address(candidate_function.primary_address)),
                )
                visited_addresses.add(
                    ("after", _canonical_address(candidate_function.secondary_address)),
                )
            for evidence_candidate in evidence.candidates:
                for role, side in (
                    ("before", evidence_candidate.before),
                    ("after", evidence_candidate.after),
                ):
                    if side is not None and side.function_address:
                        visited_addresses.add(
                            (role, _canonical_address(side.function_address)),
                        )

            frontier_unmatched: list = []
            if expand_rounds > 0:
                from vdentify.tools.diff_builder import (
                    build_unmatched_functions_from_mcp,
                )

                # Full patched-only set (count=None) — frontier coverage must not be
                # bounded by --count the way the initial DiffCheckResult is.
                #
                # The Diff session was opened before the candidate phase, which runs
                # for as long as the evidence rounds take, so the server can retire it
                # before this query. One measured run lost every completed candidate to
                # "Session terminated" here — the analysis was done and the report was
                # never written. Reconnect once and re-issue rather than ending the run
                # on a transport state that says nothing about the analysis.
                try:
                    frontier_unmatched = build_unmatched_functions_from_mcp(
                        diff_tools=mcp.diff_tools,
                        diff_path=inputs["diff_path"],
                        vuln_export=inputs["vuln_export"],
                        patched_export=inputs["patched_export"],
                        count=None,
                    )
                except Exception as error:
                    logger.warning(
                        "Diff MCP query for frontier expansion failed (%s); "
                        "reconnecting once and retrying",
                        error,
                    )
                    mcp.close()
                    mcp.connect()
                    frontier_unmatched = build_unmatched_functions_from_mcp(
                        diff_tools=mcp.diff_tools,
                        diff_path=inputs["diff_path"],
                        vuln_export=inputs["vuln_export"],
                        patched_export=inputs["patched_export"],
                        count=None,
                    )

            for depth in range(max(0, expand_rounds)):
                seed_sources = [pipeline, *expansion_pipelines]
                seed_addresses = sorted(
                    {
                        address
                        for seed_pipeline in seed_sources
                        for address in seed_pipeline.frontier_seed_addresses()
                    },
                    key=_address_sort_key,
                )
                if not seed_addresses:
                    logger.info(
                        "Frontier expansion stopped: no unresolved graph obligation",
                    )
                    break
                # The whole round is best-effort for capability/infrastructure failures
                # (MCP, CodeQL): frontier expansion enriches the analysis but must never
                # discard the already-computed initial results. Programming errors
                # (KeyError, validation regressions, ...) are NOT caught here — they must
                # surface loudly rather than be mislabelled a pipeline limitation.
                try:
                    frontier_round = depth + 1
                    discovery_scope_id = build_scope_id(
                        "frontier", frontier_round, "discovery",
                    )
                    with _runtime_scope(
                        discovery_scope_id,
                        "frontier",
                        f"Discovering frontier round {frontier_round}",
                    ):
                        new_candidate_functions, new_unmatched = (
                            discover_frontier_functions(
                                diff_tools=mcp.diff_tools,
                                binql_tools=mcp.binql_tools,
                                diff_path=inputs["diff_path"],
                                vuln_export=inputs["vuln_export"],
                                patched_export=inputs["patched_export"],
                                min_confidence=float(seed_min_conf),
                                seed_addresses=seed_addresses,
                                unmatched_functions=frontier_unmatched,
                                visited_addresses=visited_addresses,
                                max_new=expand_max_new,
                            )
                        )
                    for candidate_function in new_candidate_functions:
                        visited_addresses.add(
                            ("before", _canonical_address(candidate_function.primary_address)),
                        )
                        visited_addresses.add(
                            ("after", _canonical_address(candidate_function.secondary_address)),
                        )
                    # Only patched-only functions reach this list.
                    for unmatched in new_unmatched:
                        visited_addresses.add(
                            ("after", _canonical_address(unmatched.address)),
                        )
                    # Matched neighbours resolve in one batch; patched-only functions are
                    # probed individually. Either source can contain a BinExport identity
                    # absent from CodeQL, which is recorded and skipped without aborting
                    # the remaining frontier.
                    matched_bundle = build_deterministic_evidence_bundle(
                        mcp.binql_tools, new_candidate_functions, [],
                    )
                    round_candidates = list(matched_bundle.candidates) + (
                        resolve_unmatched_candidates(mcp.binql_tools, new_unmatched)
                    )
                    if not round_candidates:
                        logger.info(
                            "Frontier expansion round %d found no new analyzable "
                            "functions",
                            depth + 1,
                        )
                        break
                    frontier_artifact_name = (
                        f"evidence-bundle-expand-{frontier_round}.json"
                    )
                    frontier_artifact_path = output_dir / frontier_artifact_name
                    frontier_artifact_path.write_text(
                        json.dumps(
                            {
                                "frontier_round": frontier_round,
                                "candidates": [
                                    candidate.model_dump(mode="json")
                                    for candidate in round_candidates
                                ],
                            },
                            indent=2,
                        ),
                        encoding="utf-8",
                    )
                    if runtime_context.run_id is not None:
                        with event_scope(
                            run_id=runtime_context.run_id,
                            scope_id=discovery_scope_id,
                            group=EventGroup.FRONTIER,
                            frontier_round=frontier_round,
                            stage="discovery",
                        ):
                            for order, candidate in enumerate(round_candidates, 1):
                                before = candidate.before
                                after = candidate.after
                                display_side = before if before is not None else after
                                emit_event(
                                    category=EventCategory.LIFECYCLE,
                                    name="candidate.registered",
                                    status=EventStatus.PENDING,
                                    message=(
                                        display_side.function_name
                                        if display_side is not None
                                        else "candidate"
                                    ),
                                    data={
                                        "candidate_id": candidate.candidate_id,
                                        "function_name": (
                                            display_side.function_name
                                            if display_side is not None
                                            else ""
                                        ),
                                        "before_address": (
                                            before.function_address if before else ""
                                        ),
                                        "after_address": (
                                            after.function_address if after else ""
                                        ),
                                        "similarity": candidate.similarity,
                                        "confidence": candidate.confidence,
                                        "origin": "frontier",
                                        "frontier_round": frontier_round,
                                        "order": order,
                                    },
                                )
                                with event_scope(
                                    run_id=runtime_context.run_id,
                                    scope_id=build_scope_id(
                                        "frontier",
                                        frontier_round,
                                        "candidate",
                                        candidate.candidate_id,
                                        "investigation",
                                        "r1",
                                    ),
                                    parent_scope_id=discovery_scope_id,
                                    group=EventGroup.FRONTIER,
                                    candidate_id=candidate.candidate_id,
                                    analysis_round=1,
                                    frontier_round=frontier_round,
                                    stage="investigation",
                                ):
                                    emit_event(
                                        category=EventCategory.ARTIFACT,
                                        name="artifact.ready",
                                        status=EventStatus.COMPLETED,
                                        message="Frontier candidate evidence ready",
                                        data={
                                            "artifact_type": "evidence_bundle",
                                            "path": frontier_artifact_name,
                                            "candidate_id": candidate.candidate_id,
                                        },
                                    )
                    round_pipeline = CandidatePipeline(
                        round_candidates,
                        output_dir / f"analysis-state-expand-{depth + 1}.json",
                        max_evidence_rounds=max(1, max_evidence_rounds),
                        concurrency=candidate_concurrency,
                        work_order_executor=execute_work_orders,
                        observer=(
                            EventCandidatePipelineObserver(
                                run_id=runtime_context.run_id,
                                pipeline_group="frontier",
                                frontier_round=frontier_round,
                            )
                            if runtime_context.run_id is not None
                            else None
                        ),
                        pipeline_group="frontier",
                        frontier_round=frontier_round,
                    )
                    logger.info(
                        "Frontier expansion round %d: analyzing %d functions",
                        depth + 1,
                        len(round_candidates),
                    )
                    round_pipeline.run(analyze_candidate)
                    round_pipeline.require_complete()
                    all_assessments.extend(round_pipeline.reportable_assessments())
                    all_candidate_assessments.extend(
                        round_pipeline.assessments.values(),
                    )
                    expansion_pipelines.append(round_pipeline)
                except (RuntimeError, ConnectionError, OSError, TimeoutError) as error:
                    logger.exception(
                        "Frontier expansion round %d aborted; keeping initial results",
                        depth + 1,
                    )
                    expansion_diagnostics += (
                        (
                            "pipeline_limitation",
                            "frontier_expansion_failed",
                            f"round {depth + 1}: {error}",
                        ),
                    )
                    break
        finally:
            worker_pool.close()

        if expansion_pipelines:
            execution_metrics["expansion"] = [
                round_pipeline.metrics_summary() for round_pipeline in expansion_pipelines
            ]
            metrics_path.write_text(
                json.dumps(execution_metrics, indent=2, sort_keys=True),
                encoding="utf-8",
            )

        from vdentify.agents.llm_hooks import get_tool_call_count, get_value_flow_paths

        run_value_flow_paths = (
            pipeline.value_flow_paths() | get_value_flow_paths()
        )
        for round_pipeline in expansion_pipelines:
            run_value_flow_paths = (
                run_value_flow_paths | round_pipeline.value_flow_paths()
            )

        finalization_started = time.monotonic()
        finalization_tool_calls_before = get_tool_call_count()
        candidate_finding_count = sum(
            len(assessment.findings) for assessment in all_assessments
        )
        if candidate_finding_count == 0:
            logger.info(
                "No candidate produced a classified finding; building the report "
                "deterministically and skipping the report LLM stage",
            )
            with _runtime_scope(
                "report:writer", "report", "Building finding-free report",
            ):
                result = cast(
                    "Any",
                    _DeterministicReportResult(
                        _build_report_without_findings(
                            prebuilt_diff_result,
                            all_candidate_assessments,
                        ),
                    ),
                )
        else:
            report_crew = create_evidence_report_crew(
                prebuilt_diff_result,
                all_assessments,
            )
            with (
                _runtime_scope("report:writer", "report", "Writing final report"),
                audit_scope(stage="finalization"),
            ):
                result = cast("Any", report_crew.kickoff())
            if result.pydantic is None:
                msg = "Report writer produced no typed VulnerabilityReport"
                raise RuntimeError(
                    msg,
                )
        result.pydantic.unresolved_hypotheses = sum(
            hypothesis.evidence_status == "unresolved"
            for assessment in all_candidate_assessments
            for hypothesis in assessment.weakness_hypotheses
        )
        result.pydantic.unresolved_hypothesis_summaries = [
            hypothesis.claim
            for assessment in all_candidate_assessments
            for hypothesis in assessment.weakness_hypotheses
            if hypothesis.evidence_status == "unresolved"
        ]
        result.pydantic.analysis_incomplete = bool(
            result.pydantic.unresolved_hypotheses
            or any(
                assessment.conclusion == "unresolved" or assessment.evidence_requests
                for assessment in all_candidate_assessments
            )
            or expansion_diagnostics
        )
        # Pin report findings to their source candidates, then gate the set.
        with _runtime_scope(
            "finalization:reconcile", "finalization", "Reconciling report findings",
        ):
            _reconcile_report_findings(result.pydantic, all_assessments)
        with _runtime_scope(
            "finalization:report-provenance",
            "finalization",
            "Validating report provenance",
        ):
            _validate_report_provenance(
                result.pydantic,
                all_assessments,
                all_candidate_assessments,
            )
        finalization_metrics = {
            "elapsed_seconds": time.monotonic() - finalization_started,
            "tool_calls": max(
                0, get_tool_call_count() - finalization_tool_calls_before,
            ),
            "prompt_tokens": result.token_usage.prompt_tokens,
            "completion_tokens": result.token_usage.completion_tokens,
            "total_tokens": result.token_usage.total_tokens,
        }
        execution_metrics["finalization"] = finalization_metrics
        from vdentify.agents.llm_hooks import get_llm_usage_summary

        execution_metrics["llm_usage"] = get_llm_usage_summary()
        execution_metrics["model"] = resolved_model
        metrics_path.write_text(
            json.dumps(execution_metrics, indent=2, sort_keys=True),
            encoding="utf-8",
        )

        from vdentify.agents.analysis_loop import (
            finalize_tool_provenance,
            synchronize_result,
        )
        from vdentify.agents.llm_hooks import get_tool_diagnostics

        tool_diagnostics = (
            tuple(get_tool_diagnostics())
            + pipeline.diagnostics()
            + tuple(
                diagnostic
                for round_pipeline in expansion_pipelines
                for diagnostic in round_pipeline.diagnostics()
            )
            + expansion_diagnostics
        )
        acceptance_threshold = float(get_config_value("report_quality_threshold", 0.7))
        with _runtime_scope(
            "finalization:tool-provenance",
            "finalization",
            "Enforcing tool provenance",
        ):
            finalize_tool_provenance(
                result.pydantic,
                value_flow_paths=run_value_flow_paths,
                tool_diagnostics=tool_diagnostics,
            )

        synchronize_result(result, result.pydantic)
        if runtime_context.run_id is not None:
            # A distinct scope id from "finalization:quality" above — that one
            # already ran through created/started/completed and is closed by
            # this point; reusing it here for an unrelated metrics event was
            # confusing without being wrong (metrics.updated never reads back
            # scope state).
            with event_scope(
                run_id=runtime_context.run_id,
                scope_id=build_scope_id("finalization", "metrics"),
                group=EventGroup.FINALIZATION,
                stage="metrics",
            ):
                emit_event(
                    category=EventCategory.METRIC,
                    name="metrics.updated",
                    status=EventStatus.COMPLETED,
                    message="Final analysis metrics updated",
                    data={
                        **finalization_metrics,
                        "finding_count": len(result.pydantic.findings),
                        "llm_usage": get_llm_usage_summary(),
                    },
                )

        return result


def _preflight_check(mcp: "MCPConnection") -> None:
    """Validate the evidence pipeline before starting any agent work."""
    binql_tools = mcp.binql_tools
    binql_names = {tool.name for tool in binql_tools}
    required_binql = {
        "compare_function_evidence_batch",
        "get_pseudocode",
        "get_callers",
        "get_callees",
        "get_function_types",
        "list_local_def_use_edges",
        "summarize_local_def_use_edges",
        "list_call_arguments",
        "check_local_microcode_def_use",
        "verify_call_chain",
    }
    missing_binql = required_binql - binql_names
    if missing_binql:
        missing = ", ".join(sorted(missing_binql))
        msg = f"BinQL MCP missing required tools: {missing}"
        raise RuntimeError(
            msg,
        )
    diff_names = {tool.name for tool in mcp.diff_tools}
    required_diff = {
        "get_diff_summary",
        "list_matched_functions",
        "list_unmatched_functions",
    }
    missing_diff = required_diff - diff_names
    if missing_diff:
        missing = ", ".join(sorted(missing_diff))
        msg = f"Diff MCP missing required tools: {missing}"
        raise RuntimeError(msg)

    logger.info(
        "Pre-flight OK: binql_tools=%d",
        len(binql_tools),
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the parser shared by the Rich CLI and structured backend."""
    parser = argparse.ArgumentParser(
        description="vDentify - Multi-agent binary patch analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full pipeline
  vdentify --vuln ./bins/vuln --patched ./bins/patched

  # Audit ALL changed functions (comprehensive)
  vdentify --vuln ./bins/vuln --patched ./bins/patched --audit-all

  # Skip preprocessing (use pre-computed outputs)
  vdentify --vuln ./bins/vuln --patched ./bins/patched --skip-preprocessing --output ./precomputed/

  # Analyze more functions
  vdentify --before ./bins/before --after ./bins/after --count 20
        """,
    )
    parser.add_argument(
        "--before", "--vuln", dest="before", type=Path, required=True,
        help="Path to the binary before the change",
    )
    parser.add_argument(
        "--after", "--patched", dest="after", type=Path, required=True,
        help="Path to the binary after the change",
    )
    parser.add_argument(
        "--output", type=Path, default=Path("./output"),
        help="Output directory (default: ./output)",
    )
    parser.add_argument(
        "--artifacts-dir", type=Path, default=None,
        help="Directory holding preprocessing artifacts to reuse read-only. "
             "Defaults to --output; set it to share one preprocessing result "
             "across several runs that keep separate state",
    )
    parser.add_argument(
        "--model", type=str, default=None,
        help="Override the model configured in .env and clear per-agent model "
             "overrides, so the whole run demonstrably uses one model. The "
             "resolved model is recorded in analysis-metrics.json",
    )
    parser.add_argument(
        "--count", type=int, default=10,
        help="Number of candidate functions to analyze (default: 10)",
    )
    parser.add_argument(
        "--audit-all", action="store_true",
        help="Audit ALL changed functions between binaries (overrides --count)",
    )
    parser.add_argument(
        "--expand-depth", type=int, default=None,
        help="Frontier-expansion rounds after the initial pass (default: config "
             "expand_frontier_depth, normally 1; 0 disables expansion)",
    )
    parser.add_argument(
        "--skip-preprocessing", action="store_true",
        help="Skip Docker preprocessing (use pre-computed outputs)",
    )
    parser.add_argument(
        "--preprocess-only", action="store_true",
        help="Build preprocessing artifacts and exit before MCP/LLM analysis",
    )
    parser.add_argument(
        "--docker-image", type=str, default="vdentify-preprocessor",
        help="Docker image name for preprocessing (default: vdentify-preprocessor)",
    )
    parser.add_argument(
        "--start-servers", action="store_true",
        help="Auto-start MCP servers via docker-compose before analysis",
    )
    parser.add_argument(
        "--compose-project-name",
        default=None,
        help="Compose project name used to isolate auto-started MCP services",
    )
    parser.add_argument(
        "--mcp-diff-port",
        type=int,
        default=None,
        help="Host port for the auto-started Diff MCP server",
    )
    parser.add_argument(
        "--mcp-binql-port",
        type=int,
        default=None,
        help="Host port for the auto-started BinQL MCP server",
    )
    parser.add_argument(
        "--output-json", type=Path, default=None,
        help="Path to write the final report as JSON",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Enable verbose logging",
    )
    return parser


def execute(
    args: argparse.Namespace,
    runtime: RuntimeOptions | None = None,
) -> ExecutionResult:
    """Execute preprocessing and analysis without terminating the process."""
    runtime = runtime or RuntimeOptions()

    # Apply log_level from config if available
    from vdentify.config.llm_config import get_config_value, load_llm_config
    load_llm_config()
    config_log_level = get_config_value("log_level", "INFO")
    logging.getLogger().setLevel(getattr(logging, config_log_level.upper(), logging.INFO))

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    total_start = time.time()

    # Preprocessing artifacts default to living in the output directory. When a
    # separate artifacts directory is given, preprocessing reads and writes there
    # and only the analysis state stays under --output.
    artifacts_dir = (args.artifacts_dir or args.output).resolve()
    mcp_diff_port = (
        args.mcp_diff_port if args.mcp_diff_port is not None else 8891
    )
    mcp_binql_port = (
        args.mcp_binql_port if args.mcp_binql_port is not None else 8892
    )
    mcp_diff_url = (
        f"http://127.0.0.1:{mcp_diff_port}"
        if args.mcp_diff_port is not None
        else None
    )
    mcp_binql_url = (
        f"http://127.0.0.1:{mcp_binql_port}"
        if args.mcp_binql_port is not None
        else None
    )

    # Phase 1: Docker preprocessing
    logger.info("=" * 60)
    logger.info("[Phase 1] Docker Preprocessing")
    logger.info("=" * 60)
    phase1_start = time.time()

    try:
        with _runtime_scope(
            "preprocessing",
            "preprocessing",
            "Preprocessing binaries",
            data={
                "skip_preprocessing": args.skip_preprocessing,
                "output_dir": str(args.output),
                "artifacts_dir": str(artifacts_dir),
            },
        ):
            run_preprocessing(
                args.before, args.after, artifacts_dir,
                docker_image=args.docker_image,
                skip_docker=args.skip_preprocessing,
            )
    except (OSError, ValueError, subprocess.CalledProcessError, RuntimeError) as e:
        logger.exception("Preprocessing failed")
        msg = f"Preprocessing failed: {e}"
        raise ExecutionError(msg) from e

    phase1_elapsed = time.time() - phase1_start
    logger.info("[Phase 1] Complete (%.2fs)", phase1_elapsed)
    if args.preprocess_only:
        return ExecutionResult(
            result=None,
            elapsed_seconds=time.time() - total_start,
        )

    # Phase 1.5: Start MCP servers if requested
    mcp_startup_elapsed = 0.0
    if args.start_servers:
        logger.info("=" * 60)
        logger.info("[Phase 1.5] Starting MCP Servers")
        logger.info("=" * 60)
        mcp_startup_started = time.time()
        with _runtime_scope("mcp-startup", "system", "Starting MCP servers"):
            if not start_mcp_servers(
                docker_compose_file=None,
                output_dir=artifacts_dir,
                project_name=args.compose_project_name,
                diff_port=mcp_diff_port,
                binql_port=mcp_binql_port,
            ):
                logger.error("Failed to start MCP servers. Start manually: make docker-up")
                msg = "Failed to start MCP servers. Start manually: make docker-up"
                raise ExecutionError(
                    msg,
                )
        mcp_startup_elapsed = time.time() - mcp_startup_started

    # Phase 2: Multi-agent analysis
    logger.info("=" * 60)
    logger.info("[Phase 2] Staged Agent Analysis")
    logger.info("=" * 60)
    phase2_start = time.time()

    try:
        result = run_analysis(
            args.output, count=args.count,
            audit_all=args.audit_all,
            expand_depth=args.expand_depth,
            artifacts_dir=artifacts_dir,
            model=args.model,
            mcp_diff_url=mcp_diff_url,
            mcp_binql_url=mcp_binql_url,
        )
    except KeyboardInterrupt:
        logger.info("Analysis interrupted by user")
        raise
    except Exception as e:
        # exc_info is deliberate: the traceback appears only under --verbose.
        logger.exception("Analysis failed")
        msg = f"Analysis failed: {e}"
        raise ExecutionError(msg) from e

    phase2_elapsed = time.time() - phase2_start
    logger.info("[Phase 2] Complete (%.2fs)", phase2_elapsed)

    # Output
    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info("Analysis complete in %.2fs", total_elapsed)
    logger.info("=" * 60)

    execution_metrics = None
    metrics_path = args.output / "analysis-metrics.json"
    if metrics_path.is_file():
        try:
            execution_metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
            from vdentify.agents.llm_hooks import (
                get_llm_usage_summary,
                get_tool_call_count,
            )

            execution_metrics["phases"] = {
                "preprocessing_seconds": phase1_elapsed,
                "mcp_startup_seconds": mcp_startup_elapsed,
                "analysis_seconds": phase2_elapsed,
                "total_seconds": total_elapsed,
            }
            execution_metrics["totals"] = {
                "tool_calls": get_tool_call_count(),
            }
            execution_metrics["llm_usage"] = get_llm_usage_summary()
            metrics_path.write_text(
                json.dumps(execution_metrics, indent=2, sort_keys=True),
                encoding="utf-8",
            )
        except (OSError, ValueError) as error:
            logger.warning("Could not read execution metrics from %s: %s", metrics_path, error)
    if runtime.render_final_report:
        from vdentify.report_formatter import format_report

        format_report(
            result,
            elapsed=total_elapsed,
            execution_metrics=execution_metrics,
        )

    if args.output_json:
        try:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            from vdentify.report_formatter import extract_report_data

            report_data = extract_report_data(result)
            with Path(args.output_json).open("w") as f:
                json.dump(report_data or {"result": str(result)}, f, indent=2)
            logger.info("Report saved to %s", args.output_json)
        except OSError:
            logger.exception("Failed to write report to %s", args.output_json)

    return ExecutionResult(result=result, elapsed_seconds=total_elapsed)


def main() -> None:
    """Run the traditional Rich CLI and translate failures into exit codes."""
    args = build_parser().parse_args()
    try:
        execute(args, RuntimeOptions())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except ExecutionError as error:
        # A handled, explained failure. The traceback belongs in the log only
        # when the user asked for it, which --verbose already controls.
        logger.exception("command failed")
        raise SystemExit(error.exit_code) from error


if __name__ == "__main__":
    main()
