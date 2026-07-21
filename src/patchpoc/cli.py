#!/usr/bin/env python3
"""PatchPOC - Multi-agent binary patch analysis for vulnerability discovery.

Main entry point that orchestrates:
1. Docker preprocessing (IDA + BinExport + BinDiff + TRAP + CodeQL)
2. MCP server startup
3. CrewAI multi-agent analysis
"""

import argparse
from collections import Counter
import json
import logging
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict, cast

if TYPE_CHECKING:
    from patchpoc.schemas.models import VulnerabilityReportEntry
    from patchpoc.tools.mcp import MCPConnection

logging.basicConfig(
    level=logging.ERROR,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
# Keep patchpoc at INFO; everything else stays at ERROR
logging.getLogger("patchpoc").setLevel(logging.INFO)
logger = logging.getLogger("patchpoc")


class _AnalysisInputs(TypedDict):
    diff_path: str
    vuln_export: str
    patched_export: str
    count: int | None
    cve_id: str
    cve_context: str
    audit_all: bool

# ── Extracted tool modules ──────────────────────────────────────────
# Deterministic builder functions live in patchpoc.tools.{diff_builder,codeql_builder}.
# Import public names and provide underscore-prefixed aliases for backward compat.

from patchpoc.tools.diff_builder import (  # noqa: E402
    build_deterministic_candidate_seed_from_mcp,
    build_deterministic_diff_result_from_mcp,
)
from patchpoc.tools.codeql_builder import (  # noqa: E402
    normalize_decompiled,
    call_tool,
    parse_json_payload,
    extract_decompiled_code,
    extract_names_from_table,
    extract_strings_from_table,
    query_single_function,
    query_candidate_batch,
    discover_related_functions,
    build_deterministic_codeql_context,
    resolve_feature_context,
    resolve_feature_contexts_batch,
    trace_call_chains,
    rank_chains,
    pick_best_chain,
    build_deterministic_deep_analysis,
    build_deterministic_vuln_analysis,
)

# Backward-compatible underscore-prefixed aliases
_build_deterministic_candidate_seed_from_mcp = build_deterministic_candidate_seed_from_mcp
_build_deterministic_diff_result_from_mcp = build_deterministic_diff_result_from_mcp
_normalize_decompiled = normalize_decompiled
_call_tool = call_tool
_parse_json_payload = parse_json_payload
_extract_decompiled_code = extract_decompiled_code
_extract_names_from_table = extract_names_from_table
_extract_strings_from_table = extract_strings_from_table
_query_single_function = query_single_function
_query_candidate_batch = query_candidate_batch
_discover_related_functions = discover_related_functions
_build_deterministic_codeql_context = build_deterministic_codeql_context
_resolve_feature_context = resolve_feature_context
_resolve_feature_contexts_batch = resolve_feature_contexts_batch
_trace_call_chains = trace_call_chains
_rank_chains = rank_chains
_pick_best_chain = pick_best_chain
_build_deterministic_deep_analysis = build_deterministic_deep_analysis
_build_deterministic_vuln_analysis = build_deterministic_vuln_analysis


def _to_mcp_path(host_path: Path, output_dir: Path) -> str:
    """Translate a host output path to the MCP container-visible /data/output path."""
    resolved_host = host_path.resolve()
    resolved_output = output_dir.resolve()

    try:
        rel = resolved_host.relative_to(resolved_output)
    except ValueError:
        return str(resolved_host)

    return str(Path("/data/output") / rel)


def _finding_identity(finding: Any) -> tuple[str, str, str, str, bool]:
    """Return provenance identity that classification/report stages must preserve."""
    return (
        finding.function_name,
        finding.function_address,
        finding.vulnerability_type,
        finding.cwe_id,
        finding.verified,
    )


def _evidence_request_identity(request: Any) -> tuple[str, str, str, tuple[str, ...], str, int | None]:
    """Identify one evidence request independently from its explanatory text."""
    return (
        request.kind,
        request.role,
        request.function_name_or_address,
        tuple(request.related_functions),
        request.paired_function_name_or_address,
        request.length,
    )


def _validate_report_finding_set(report: Any, assessments: list[Any]) -> None:
    """Prevent correlation/report stages from adding or dropping findings."""
    expected = Counter(
        _finding_identity(finding)
        for assessment in assessments
        for finding in assessment.findings
    )
    actual = Counter(_finding_identity(finding) for finding in report.findings)
    if actual == expected:
        return
    missing = sorted((expected - actual).elements())
    unexpected = sorted((actual - expected).elements())
    raise RuntimeError(
        "Final report finding set diverged from verified candidate assessments: "
        f"missing={missing}, unexpected={unexpected}"
    )


# Preprocessing and MCP server management are in the preprocessing module.
# Re-export for backward compatibility with call sites in this file.
from patchpoc.preprocessing import run_preprocessing, start_mcp_servers  # noqa: E402


def run_analysis(
    output_dir: Path,
    count: int = 10,
    cve_id: str | None = None,
    audit_all: bool = False,
    env_file: Path | None = None,
) -> object:
    """Run evidence-first per-candidate analysis and final correlation.

    Args:
        output_dir: Directory containing preprocessing outputs.
        count: Number of candidate functions to analyze.
        cve_id: CVE identifier for vulnerability enrichment.
        audit_all: When True, audit ALL changed functions (overrides count).

    Returns:
        Analysis result (CrewOutput or dict).
    """
    from patchpoc.config.llm_config import load_llm_config, get_config_value
    from patchpoc.agents.llm_hooks import (
        configure_audit,
        register_llm_logging_hooks,
        reset_tool_call_counter,
    )
    from patchpoc.tools.mcp import create_mcp_connection

    load_llm_config(env_file)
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

    max_refinements = get_config_value("max_refinement_iterations", 2)
    candidate_concurrency = int(get_config_value("candidate_concurrency", 1))

    # Connect to MCP servers and run crew with tools
    with create_mcp_connection() as mcp:
        logger.info("MCP server connections:\n%s", mcp.summary())

        from patchpoc.preprocessing.artifacts import PreprocessingArtifacts

        artifacts = PreprocessingArtifacts(output_dir)
        vuln_export = artifacts.before_binexport
        patched_export = artifacts.after_binexport
        if not mcp.diff_tools:
            raise RuntimeError(
                "Diff MCP is required for deterministic BinDiff candidate selection. "
                "Start the MCP services before running analysis"
            )
        if not mcp.binql_tools:
            raise RuntimeError(
                "BinQL MCP is required for evidence-backed analysis. "
                "Start the MCP services before running analysis"
            )
        _preflight_check(mcp)

        inputs: _AnalysisInputs = {
            "diff_path": _to_mcp_path(output_dir / "diff.BinDiff", output_dir),
            "vuln_export": _to_mcp_path(output_dir / "inputs" / "before", output_dir),
            "patched_export": _to_mcp_path(output_dir / "inputs" / "after", output_dir),
            "count": candidate_count,
            "cve_id": cve_id or "",
            "cve_context": "(No CVE ID provided — classify from code-level evidence only.)",
            "audit_all": audit_all,
        }

        if vuln_export is not None:
            inputs["vuln_export"] = _to_mcp_path(vuln_export, output_dir)
        if patched_export is not None:
            inputs["patched_export"] = _to_mcp_path(patched_export, output_dir)

        prebuilt_diff_result = build_deterministic_diff_result_from_mcp(
            diff_tools=mcp.diff_tools,
            diff_path=inputs["diff_path"],
            vuln_export=inputs["vuln_export"],
            patched_export=inputs["patched_export"],
            count=candidate_count,
            min_confidence=float(seed_min_conf),
        )

        if prebuilt_diff_result is None:
            raise RuntimeError(
                "Diff MCP returned no matched or unmatched functions. Check the "
                "BinDiff and BinExport artifacts."
            )
        logger.info(
            "Deterministic DiffCheckResult built via MCP: %d candidates",
            len(prebuilt_diff_result.candidate_functions),
        )

        # The evidence-first pipeline requires focused tool calls. There is one
        # execution contract; unsupported models fail before analysis starts.
        from patchpoc.config.llm_config import get_config, model_supports_tool_calling
        model_name = get_config().llm.resolve_model()
        if not model_supports_tool_calling(model_name):
            raise RuntimeError(
                f"Model {model_name!r} does not support the required evidence tools"
            )

        from patchpoc.agents.candidate_pipeline import (
            CandidateInvestigationCache,
            CandidatePipeline,
        )
        from patchpoc.agents.crew import (
            create_candidate_classification_crew,
            create_candidate_investigation_crew,
            create_evidence_report_crew,
        )
        from patchpoc.knowledge_loader import (
            get_cwe_classification_reference,
            get_cwe_classification_scope,
        )
        from patchpoc.schemas.models import (
            CandidateAssessment,
            CandidateInvestigation,
            CandidateRunMetrics,
            TargetedEvidence,
            VulnerabilityReport,
        )
        from patchpoc.tools.codeql_builder import build_deterministic_evidence_bundle

        evidence = build_deterministic_evidence_bundle(
            mcp.binql_tools,
            prebuilt_diff_result.candidate_functions,
            prebuilt_diff_result.unmatched_functions if audit_all else [],
        )
        logger.info(
            "Evidence frontier: %d changed candidates, %d semantic no-ops",
            len(evidence.candidates),
            len(evidence.semantic_noops),
        )
        if not evidence.candidates:
            raise RuntimeError(
                "All selected functions are semantic no-ops in the extracted "
                "pseudocode, graph, strings, and analysis status"
            )
        from patchpoc.tools.mcp import MCPWorkerPool

        worker_pool = MCPWorkerPool(
            lambda: create_mcp_connection(enabled_servers=("binql",))
        )

        def worker_binql_tools() -> list:
            return worker_pool.binql_tools()

        def worker_binql_tools_by_name() -> dict:
            return {tool.name: tool for tool in worker_binql_tools()}

        def execute_work_orders(work_orders):
            binql_tools_by_name = worker_binql_tools_by_name()
            results = []
            for work_order in work_orders:
                selector = work_order.function_name_or_address
                if work_order.kind == "code_slice":
                    raw = call_tool(
                        binql_tools_by_name["get_code_slice"],
                        role=work_order.role,
                        function_name_or_address=selector,
                        start_line=1,
                        line_count=200,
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
                        binql_tools_by_name["trace_value_flow"],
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
                elif work_order.kind == "assembly_diff":
                    raw = call_tool(
                        binql_tools_by_name["get_assembly_diff"],
                        before_function=selector,
                        after_function=work_order.paired_function_name_or_address,
                    )
                elif work_order.kind == "microcode_slice":
                    raw = call_tool(
                        binql_tools_by_name["get_microcode_slice"],
                        role=work_order.role,
                        function_name_or_address=selector,
                        offset=0,
                        limit=200,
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
                    raise RuntimeError(
                        payload.get("error", f"{work_order.kind} work order failed")
                    )
                results.append(TargetedEvidence(
                    request=work_order,
                    payload=payload,
                ))
            return results

        pipeline = CandidatePipeline(
            evidence.candidates,
            output_dir / "analysis-state.json",
            max_evidence_rounds=max(1, max_refinements),
            concurrency=candidate_concurrency,
            work_order_executor=execute_work_orders,
            compatible_evidence_digests=frozenset({
                evidence.source_candidate_digest
            }),
        )
        investigation_cache = CandidateInvestigationCache(
            output_dir / "investigation-state.json"
        )

        def analyze_candidate(candidate, work_orders):
            from patchpoc.agents.llm_hooks import audit_scope

            investigation = investigation_cache.get(candidate)
            investigation_metrics = CandidateRunMetrics()
            if investigation is None:
                crew, _task = create_candidate_investigation_crew(
                    candidate,
                    work_orders,
                    worker_binql_tools(),
                )
                with audit_scope(
                    stage="candidate_investigation",
                    candidate_id=candidate.candidate_id,
                ):
                    investigation_result = cast(Any, crew.kickoff(inputs={}))
                if investigation_result.pydantic is None:
                    raise RuntimeError(
                        f"Candidate {candidate.candidate_id} produced no typed "
                        "investigation"
                    )
                investigation = CandidateInvestigation.model_validate(
                    investigation_result.pydantic.model_dump()
                )
                if investigation.candidate_id != candidate.candidate_id:
                    raise RuntimeError(
                        "Candidate investigation ID does not match the scheduled "
                        "candidate"
                    )
                investigation_cache.put(candidate, investigation)
                investigation_usage = investigation_result.token_usage
                investigation_metrics = CandidateRunMetrics(
                    prompt_tokens=investigation_usage.prompt_tokens,
                    completion_tokens=investigation_usage.completion_tokens,
                    total_tokens=investigation_usage.total_tokens,
                )
            investigation = investigation.model_copy(deep=True)
            fulfilled_requests = {
                _evidence_request_identity(evidence.request)
                for evidence in candidate.targeted_evidence
            }
            investigation.evidence_requests = [
                request
                for request in investigation.evidence_requests
                if _evidence_request_identity(request) not in fulfilled_requests
            ]
            if not investigation.weakness_hypotheses:
                return (
                    CandidateAssessment(
                        candidate_id=investigation.candidate_id,
                        analyses=investigation.analyses,
                        findings=[],
                        evidence_requests=investigation.evidence_requests,
                    ),
                    investigation_metrics,
                )

            candidate_cwe_ids = [
                cwe_id
                for hypothesis in investigation.weakness_hypotheses
                for cwe_id in hypothesis.candidate_cwe_ids
            ]
            cwe_reference = get_cwe_classification_reference(candidate_cwe_ids)
            cwe_scope = get_cwe_classification_scope(candidate_cwe_ids)
            classification_crew, _classification_task = (
                create_candidate_classification_crew(
                    candidate,
                    investigation,
                    cwe_reference,
                )
            )
            with audit_scope(
                stage="candidate_classification",
                candidate_id=candidate.candidate_id,
            ):
                classification_result = cast(
                    Any,
                    classification_crew.kickoff(inputs={}),
                )
            if classification_result.pydantic is None:
                raise RuntimeError(
                    f"Candidate {candidate.candidate_id} produced no typed assessment"
                )
            classification_usage = classification_result.token_usage
            assessment = CandidateAssessment.model_validate(
                classification_result.pydantic.model_dump()
            )
            out_of_scope_cwes = sorted({
                finding.cwe_id
                for finding in assessment.findings
                if finding.cwe_id not in cwe_scope
            })
            if out_of_scope_cwes:
                raise RuntimeError(
                    "Candidate classification used CWE records outside the retrieved "
                    f"taxonomy scope: {', '.join(out_of_scope_cwes)}"
                )
            assessment.analyses = investigation.analyses
            assessment.evidence_requests = list({
                _evidence_request_identity(request): request
                for request in (
                    investigation.evidence_requests
                    + assessment.evidence_requests
                )
            }.values())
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
        from patchpoc.agents.llm_hooks import set_concurrent_agent_mode

        set_concurrent_agent_mode(candidate_concurrency > 1)
        try:
            pipeline.run(analyze_candidate)
        finally:
            set_concurrent_agent_mode(False)
            worker_pool.close()
        metrics_path = output_dir / "analysis-metrics.json"
        execution_metrics = pipeline.metrics_summary()
        metrics_path.write_text(
            json.dumps(execution_metrics, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        logger.info("Candidate execution metrics written to %s", metrics_path)
        pipeline.require_complete()
        assessments = pipeline.reportable_assessments()

        cve_context = "(No CVE ID provided.)"
        if cve_id:
            from patchpoc.tools.cve import get_cve_detail

            cve_payload = get_cve_detail(
                cve_id,
                github_token=get_config_value("github_token"),
            )
            cve_context = json.dumps(cve_payload, sort_keys=True)

        report_crew = create_evidence_report_crew(
            prebuilt_diff_result,
            assessments,
        )
        from patchpoc.agents.llm_hooks import get_tool_call_count

        finalization_started = time.monotonic()
        finalization_tool_calls_before = get_tool_call_count()
        from patchpoc.agents.llm_hooks import audit_scope

        with audit_scope(stage="finalization"):
            result = cast(Any, report_crew.kickoff(inputs={
                "cve_id": cve_id or "",
                "cve_context": cve_context,
            }))
        if result.pydantic is None:
            raise RuntimeError("Report writer produced no typed VulnerabilityReport")
        result.pydantic = VulnerabilityReport.model_validate(
            result.pydantic.model_dump()
        )
        _validate_report_finding_set(result.pydantic, assessments)
        finalization_metrics = {
            "elapsed_seconds": time.monotonic() - finalization_started,
            "tool_calls": max(
                0, get_tool_call_count() - finalization_tool_calls_before
            ),
            "prompt_tokens": result.token_usage.prompt_tokens,
            "completion_tokens": result.token_usage.completion_tokens,
            "total_tokens": result.token_usage.total_tokens,
        }
        execution_metrics["finalization"] = finalization_metrics
        from patchpoc.agents.llm_hooks import get_llm_usage_summary

        execution_metrics["llm_usage"] = get_llm_usage_summary()
        metrics_path.write_text(
            json.dumps(execution_metrics, indent=2, sort_keys=True),
            encoding="utf-8",
        )

        from patchpoc.agents.analysis_loop import finalize_result
        from patchpoc.agents.llm_hooks import (
            get_value_flow_functions,
            get_tool_diagnostics,
            get_verified_direct_edges,
        )

        finalize_result(
            result,
            result.pydantic,
            expected_cve_id=cve_id or "",
            verified_direct_edges=(
                pipeline.verified_direct_edges() | get_verified_direct_edges()
            ),
            value_flow_functions=(
                pipeline.value_flow_functions() | get_value_flow_functions()
            ),
            static_evidence_ids=frozenset(
                side.code_reference.evidence_id
                for candidate in evidence.candidates
                for side in (candidate.before, candidate.after)
                if side is not None and side.code_reference is not None
            ),
            tool_diagnostics=(
                tuple(get_tool_diagnostics()) + pipeline.diagnostics()
            ),
            acceptance_threshold=float(
                get_config_value("loop_accept_threshold", 0.7)
            ),
        )

        return result


def _preflight_check(mcp: "MCPConnection") -> None:
    """Validate the evidence pipeline before starting any agent work."""
    binql_tools = mcp.binql_tools
    binql_names = {tool.name for tool in binql_tools}
    required_binql = {
        "compare_function_evidence_batch",
        "get_code_slice",
        "get_callers",
        "get_callees",
        "get_function_types",
        "trace_value_flow",
        "verify_call_chain",
    }
    missing_binql = required_binql - binql_names
    if missing_binql:
        missing = ", ".join(sorted(missing_binql))
        raise RuntimeError(
            f"BinQL MCP missing required tools: {missing}"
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
        raise RuntimeError(f"Diff MCP missing required tools: {missing}")

    logger.info(
        "Pre-flight OK: binql_tools=%d",
        len(binql_tools),
    )


def _extract_context_gaps(result: object, already_queried: set[str]) -> list[str]:
    """Extract function names that need more context from a crew result."""
    needed: list[str] = []

    # Navigate through CrewOutput → task outputs → DeepAnalysisResult
    tasks_output = getattr(result, "tasks_output", [])
    for task_out in tasks_output:
        pydantic_out = getattr(task_out, "pydantic", None)
        if pydantic_out is None:
            continue
        # Check for DeepAnalysisResult with analyses (or legacy .changes)
        changes = getattr(pydantic_out, "analyses", None)
        if changes is None:
            changes = getattr(pydantic_out, "changes", None)
        if changes is None:
            continue
        for change in changes:
            if getattr(change, "needs_more_context", False):
                for fn in getattr(change, "additional_functions_needed", []):
                    if fn and fn not in already_queried:
                        needed.append(fn)

    # Deduplicate while preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for fn in needed:
        if fn not in seen:
            seen.add(fn)
            unique.append(fn)
    return unique


def _extract_findings(result: object) -> list[dict]:
    """Extract VulnerabilityFinding dicts from a refinement crew result."""
    findings: list[dict] = []

    # Try pydantic output first (preferred path)
    pydantic_out = getattr(result, "pydantic", None)
    if pydantic_out is not None:
        raw_findings = getattr(pydantic_out, "findings", [])
        for f in raw_findings:
            if hasattr(f, "model_dump"):
                findings.append(f.model_dump())
            elif isinstance(f, dict):
                findings.append(f)
        if findings:
            logger.info("Extracted %d findings from structured Pydantic output", len(findings))
        return findings

    # Fallback: dig through individual task outputs
    logger.debug("No top-level pydantic output — checking individual task outputs")
    tasks_output = getattr(result, "tasks_output", [])
    for task_out in tasks_output:
        pydantic_out = getattr(task_out, "pydantic", None)
        if pydantic_out is None:
            continue
        raw_findings = getattr(pydantic_out, "findings", None)
        if raw_findings:
            for f in raw_findings:
                if hasattr(f, "model_dump"):
                    findings.append(f.model_dump())
                elif isinstance(f, dict):
                    findings.append(f)

    if findings:
        logger.info(
            "Extracted %d findings from task outputs (fallback path)", len(findings),
        )
    else:
        logger.warning("No findings extracted from crew result — output may be malformed")
    return findings


def _finding_evidence_rank(finding: "VulnerabilityReportEntry") -> tuple:
    """Order refinement candidates by independently inspectable evidence."""
    verified = int(finding.verified)
    return (
        verified,
        len(finding.edge_evidence) if verified else 0,
        len(finding.verification_evidence) if verified else 0,
        len(finding.exploitation_primitive),
        len(finding.root_cause),
        finding.confidence or 0.0,
    )


def _merge_findings(
    result: Any,
    extra_findings: list[dict],
    verified_direct_edges: frozenset[
        tuple[str, str, str, str, str]
    ] = frozenset(),
) -> object:
    """Add new findings and replace duplicates only with stronger evidence."""
    from patchpoc.schemas.models import VulnerabilityReportEntry

    if not extra_findings:
        return result

    report = result.pydantic
    if report is None:
        raise RuntimeError(
            "Refinement requires a validated VulnerabilityReport output"
        )
    positions = {
        (finding.function_name, finding.vulnerability_type): index
        for index, finding in enumerate(report.findings)
    }
    added = 0
    updated = 0
    rejected = 0
    for payload in extra_findings:
        try:
            entry = VulnerabilityReportEntry.model_validate(payload)
        except ValueError as error:
            rejected += 1
            logger.warning("Rejected invalid refinement finding: %s", error)
            continue

        from patchpoc.agents.analysis_loop import _has_corroborated_verification

        if entry.verified and not _has_corroborated_verification(
            entry, verified_direct_edges
        ):
            entry.verified = False
            entry.verification_evidence = ""
        key = (entry.function_name, entry.vulnerability_type)
        position = positions.get(key)
        if position is None:
            positions[key] = len(report.findings)
            report.findings.append(entry)
            added += 1
            continue

        existing = report.findings[position]
        if _finding_evidence_rank(entry) > _finding_evidence_rank(existing):
            report.findings[position] = entry
            updated += 1
        else:
            rejected += 1

    report.total_findings = len(report.findings)
    logger.info(
        "Refinement merge complete: %d added, %d updated, %d rejected, %d total",
        added,
        updated,
        rejected,
        report.total_findings,
    )
    return result


def main():
    parser = argparse.ArgumentParser(
        description="PatchPOC - Multi-agent binary patch analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full pipeline with CVE enrichment
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --cve CVE-2024-1234

  # Analyze without CVE (all patches analyzed)
  patchpoc --vuln ./bins/vuln --patched ./bins/patched

  # Audit ALL changed functions (comprehensive)
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --audit-all

  # Skip preprocessing (use pre-computed outputs)
  patchpoc --vuln ./bins/vuln --patched ./bins/patched --cve CVE-2024-1234 --skip-preprocessing --output ./precomputed/

  # Analyze more functions
  patchpoc --before ./bins/before --after ./bins/after --count 20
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
        "--cve", type=str, default=None,
        help="CVE identifier for the vulnerability (e.g., CVE-2024-1234). "
             "If omitted, all patches are analyzed without CVE enrichment.",
    )
    parser.add_argument(
        "--output", type=Path, default=Path("./output"),
        help="Output directory (default: ./output)",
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
        "--skip-preprocessing", action="store_true",
        help="Skip Docker preprocessing (use pre-computed outputs)",
    )
    parser.add_argument(
        "--preprocess-only", action="store_true",
        help="Build preprocessing artifacts and exit before MCP/LLM analysis",
    )
    parser.add_argument(
        "--docker-image", type=str, default="patchpoc-preprocessor",
        help="Docker image name for preprocessing (default: patchpoc-preprocessor)",
    )
    parser.add_argument(
        "--start-servers", action="store_true",
        help="Auto-start MCP servers via docker-compose before analysis",
    )
    parser.add_argument(
        "--env-file", type=Path, default=Path(".env"),
        help="Path to the project .env configuration file (default: .env)",
    )
    parser.add_argument(
        "--compose-file", type=Path, default=Path("docker-compose.yml"),
        help="Path to docker-compose.yml used by --start-servers",
    )
    parser.add_argument(
        "--output-json", type=Path, default=None,
        help="Path to write the final report as JSON",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Enable verbose logging",
    )
    args = parser.parse_args()

    # Apply log_level from config if available
    from patchpoc.config.llm_config import load_llm_config, get_config_value
    load_llm_config(args.env_file)
    config_log_level = get_config_value("log_level", "INFO")
    logging.getLogger().setLevel(getattr(logging, config_log_level.upper(), logging.INFO))

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.cve:
        logger.info("Analyzing CVE: %s", args.cve)
    else:
        logger.info("No CVE specified - analyzing all patches without CVE enrichment")

    total_start = time.time()

    # Phase 1: Docker preprocessing
    logger.info("=" * 60)
    logger.info("[Phase 1] Docker Preprocessing")
    logger.info("=" * 60)
    phase1_start = time.time()

    try:
        run_preprocessing(
            args.before, args.after, args.output,
            docker_image=args.docker_image,
            skip_docker=args.skip_preprocessing,
        )
    except (OSError, ValueError, subprocess.CalledProcessError, RuntimeError) as e:
        logger.error("Preprocessing failed: %s", e)
        sys.exit(1)

    phase1_elapsed = time.time() - phase1_start
    logger.info("[Phase 1] Complete (%.2fs)", phase1_elapsed)
    if args.preprocess_only:
        return

    # Phase 1.5: Start MCP servers if requested
    if args.start_servers:
        logger.info("=" * 60)
        logger.info("[Phase 1.5] Starting MCP Servers")
        logger.info("=" * 60)
        if not start_mcp_servers(
            docker_compose_file=args.compose_file,
            output_dir=args.output.resolve(),
        ):
            logger.error("Failed to start MCP servers. Start manually: make docker-up")
            sys.exit(1)

    # Phase 2: Multi-agent analysis
    logger.info("=" * 60)
    logger.info("[Phase 2] Multi-Agent Analysis")
    logger.info("=" * 60)
    phase2_start = time.time()

    try:
        result = run_analysis(
            args.output, count=args.count, cve_id=args.cve,
            audit_all=args.audit_all,
            env_file=args.env_file,
        )
    except KeyboardInterrupt:
        logger.info("Analysis interrupted by user")
        sys.exit(130)
    except Exception as e:
        logger.error("Analysis failed: %s", e, exc_info=args.verbose)
        sys.exit(1)

    phase2_elapsed = time.time() - phase2_start
    logger.info("[Phase 2] Complete (%.2fs)", phase2_elapsed)

    # Output
    total_elapsed = time.time() - total_start
    logger.info("=" * 60)
    logger.info("Analysis complete in %.2fs", total_elapsed)
    logger.info("=" * 60)

    from patchpoc.report_formatter import format_report
    execution_metrics = None
    metrics_path = args.output / "analysis-metrics.json"
    if metrics_path.is_file():
        try:
            execution_metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            logger.warning("Could not read execution metrics from %s: %s", metrics_path, error)
    format_report(
        result,
        elapsed=total_elapsed,
        execution_metrics=execution_metrics,
    )

    if args.output_json:
        try:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            with open(args.output_json, "w") as f:
                if hasattr(result, "pydantic") and result.pydantic is not None:
                    json.dump(result.pydantic.model_dump(), f, indent=2)
                elif hasattr(result, "json_dict") and result.json_dict:
                    json.dump(result.json_dict, f, indent=2)
                elif hasattr(result, "model_dump"):
                    json.dump(result.model_dump(), f, indent=2)
                else:
                    json.dump({"result": str(result)}, f, indent=2)
            logger.info("Report saved to %s", args.output_json)
        except OSError as e:
            logger.error("Failed to write report to %s: %s", args.output_json, e)


if __name__ == "__main__":
    main()
