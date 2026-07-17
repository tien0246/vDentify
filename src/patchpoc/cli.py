#!/usr/bin/env python3
"""PatchPOC - Multi-agent binary patch analysis for vulnerability discovery.

Main entry point that orchestrates:
1. Docker preprocessing (IDA + BinExport + BinDiff + TRAP + CodeQL)
2. MCP server startup
3. CrewAI multi-agent analysis
"""

import argparse
import json
import logging
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict

if TYPE_CHECKING:
    from patchpoc.schemas.models import VulnerabilityReportEntry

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
    build_deterministic_candidate_seed,
    build_deterministic_candidate_seed_from_mcp,
    build_deterministic_diff_result_from_mcp,
    build_deterministic_diff_result_local,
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
_build_deterministic_candidate_seed = build_deterministic_candidate_seed
_build_deterministic_candidate_seed_from_mcp = build_deterministic_candidate_seed_from_mcp
_build_deterministic_diff_result_from_mcp = build_deterministic_diff_result_from_mcp
_build_deterministic_diff_result_local = build_deterministic_diff_result_local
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
    """Run CrewAI multi-agent analysis with iterative refinement.

    After the main crew run, checks if any code changes flagged
    `needs_more_context`. If so, runs a lightweight refinement crew
    to fetch and analyze those functions, merging new findings into
    the final report.

    Args:
        output_dir: Directory containing preprocessing outputs.
        count: Number of candidate functions to analyze.
        cve_id: CVE identifier for vulnerability enrichment.
        audit_all: When True, audit ALL changed functions (overrides count).

    Returns:
        Analysis result (CrewOutput or dict).
    """
    from patchpoc.config.llm_config import load_llm_config, get_config_value
    from patchpoc.agents.crew import create_refinement_crew
    from patchpoc.agents.llm_hooks import register_llm_logging_hooks
    from patchpoc.tools.mcp import create_mcp_connection

    load_llm_config(env_file)
    register_llm_logging_hooks()

    candidate_count: int | None = count
    if audit_all:
        candidate_count = None
        logger.info("Audit-all mode: analyzing ALL changed functions")
    elif count == 10:  # default was used
        candidate_count = int(get_config_value("candidate_function_count", count))

    seed_min_conf = float(get_config_value("deterministic_seed_min_confidence", 0.2))
    seed_min_conf = max(0.0, min(1.0, seed_min_conf))

    max_refinements = get_config_value("max_refinement_iterations", 2)

    # Connect to MCP servers and run crew with tools
    with create_mcp_connection() as mcp:
        logger.info("MCP server connections:\n%s", mcp.summary())

        local_diff_path = output_dir / "diff.BinDiff"
        from patchpoc.preprocessing.artifacts import PreprocessingArtifacts

        artifacts = PreprocessingArtifacts(output_dir)
        vuln_export = artifacts.before_binexport
        patched_export = artifacts.after_binexport
        local_diff_available = (
            local_diff_path.is_file()
            and vuln_export is not None
            and patched_export is not None
        )

        if not mcp.diff_tools and not local_diff_available:
            raise RuntimeError(
                "BinDiff candidate selection requires either the Diff MCP server "
                "or local diff.BinDiff and BinExport artifacts"
            )
        if not mcp.diff_tools:
            logger.warning(
                "Diff MCP server not available — using local BinDiff artifacts"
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

        # Deterministic BinDiff candidate selection (no LLM involved).
        # Try MCP first, then local BinDiff reader as fallback.
        prebuilt_diff_result = None
        try:
            prebuilt_diff_result = build_deterministic_diff_result_from_mcp(
                diff_tools=mcp.diff_tools,
                diff_path=inputs["diff_path"],
                vuln_export=inputs["vuln_export"],
                patched_export=inputs["patched_export"],
                count=candidate_count,
                min_confidence=float(seed_min_conf),
            )
            if prebuilt_diff_result:
                logger.info(
                    "Deterministic DiffCheckResult built via MCP: %d candidates",
                    len(prebuilt_diff_result.candidate_functions),
                )
        except Exception as e:
            logger.warning("MCP diff result build failed: %s", e)

        if prebuilt_diff_result is None:
            # Local fallback — read BinDiff file directly (still deterministic)
            try:
                prebuilt_diff_result = build_deterministic_diff_result_local(
                    diff_path=output_dir / "diff.BinDiff",
                    vuln_export=vuln_export or output_dir / "vuln",
                    patched_export=patched_export or output_dir / "patched",
                    count=candidate_count,
                    min_confidence=float(seed_min_conf),
                )
                if prebuilt_diff_result:
                    logger.info(
                        "Deterministic DiffCheckResult built via local fallback: %d candidates",
                        len(prebuilt_diff_result.candidate_functions),
                    )
            except Exception as e:
                logger.warning("Local diff result build also failed: %s", e)

        if prebuilt_diff_result is None:
            raise RuntimeError(
                "Failed to build deterministic BinDiff candidate list from both "
                "MCP and local sources. Check that BinDiff/BinExport files exist "
                "in the output directory and MCP servers are running."
            )

        # ── Check if model supports tool calling ────────────────────
        from patchpoc.config.llm_config import get_config, model_supports_tool_calling
        model_name = get_config().llm.resolve_model()
        can_call_tools = model_supports_tool_calling(model_name)

        if can_call_tools:
            logger.info("Model '%s' supports tool calling — agents will query on-demand", model_name)
        else:
            logger.warning(
                "Model '%s' does not support tool calling — "
                "will pre-fetch context deterministically then let agents analyze",
                model_name,
            )

        # ── Pre-fetch context if model cannot call tools ──────────────
        prebuilt_codeql_result = None
        prebuilt_deep_analysis = None
        prebuilt_vuln_analysis = None

        if not can_call_tools and mcp.binql_tools:
            try:
                prebuilt_codeql_result = build_deterministic_codeql_context(
                    binql_tools=mcp.binql_tools,
                    candidate_functions=prebuilt_diff_result.candidate_functions,
                    unmatched_functions=(
                        prebuilt_diff_result.unmatched_functions if audit_all else []
                    ),
                    cve_id=inputs.get("cve_id"),
                )
            except Exception as e:
                logger.warning("Deterministic CodeQL pre-fetch failed: %s", e)

            if prebuilt_codeql_result:
                logger.info(
                    "Pre-fetched CodeQL context for %d functions",
                    len(prebuilt_codeql_result.function_contexts),
                )
                try:
                    prebuilt_deep_analysis = build_deterministic_deep_analysis(
                        prebuilt_codeql_result,
                    )
                except Exception as e:
                    logger.warning("Deterministic deep analysis failed: %s", e)

            if prebuilt_deep_analysis and prebuilt_codeql_result:
                logger.info(
                    "Pre-built deep analysis with %d analyses",
                    len(prebuilt_deep_analysis.analyses),
                )
                try:
                    prebuilt_vuln_analysis = build_deterministic_vuln_analysis(
                        prebuilt_deep_analysis,
                        prebuilt_codeql_result,
                        cve_id=inputs.get("cve_id"),
                    )
                except Exception as e:
                    logger.warning("Deterministic vuln analysis failed: %s", e)

            if prebuilt_vuln_analysis:
                logger.info(
                    "Pre-built vuln analysis with %d findings",
                    len(prebuilt_vuln_analysis.findings),
                )

        # ── Autonomous analysis loop ────────────────────────────────
        # Replaces the previous linear flow (crew → fallback → refinement)
        # with a Sisyphus-style persistence loop that iterates until the
        # output quality meets the acceptance threshold or converges.
        from patchpoc.agents.analysis_loop import AnalysisLoop, LoopConfig

        max_loop_iterations = get_config_value("max_loop_iterations", 3)
        accept_threshold = float(get_config_value("loop_accept_threshold", 0.7))

        loop = AnalysisLoop(
            config=LoopConfig(
                max_iterations=max_loop_iterations,
                accept_threshold=accept_threshold,
            ),
            mcp=mcp,
            inputs=dict(inputs),
            prebuilt_diff_result=prebuilt_diff_result,
            can_call_tools=can_call_tools,
            has_cve=bool(cve_id),
            github_token=get_config_value("github_token"),
            initial_codeql=prebuilt_codeql_result,
            initial_deep_analysis=prebuilt_deep_analysis,
            initial_vuln_analysis=prebuilt_vuln_analysis,
        )

        logger.info(
            "Starting autonomous analysis loop (max_iter=%d, threshold=%.2f)",
            max_loop_iterations, accept_threshold,
        )

        result = loop.run()

        # ── Validate and normalize result ───────────────────────────
        from patchpoc.schemas.models import VulnerabilityReport

        pydantic_out = getattr(result, "pydantic", None)
        json_out = getattr(result, "json_dict", None)

        # Try to build VulnerabilityReport from whichever output is available
        if pydantic_out is not None and isinstance(pydantic_out, VulnerabilityReport):
            pass  # already have it
        elif json_out is not None:
            try:
                pydantic_out = VulnerabilityReport.model_validate(json_out)
                logger.info("Built VulnerabilityReport from json_dict output")
            except Exception as e:
                logger.warning("Failed to validate json_dict as VulnerabilityReport: %s", e)
                pydantic_out = None
        elif pydantic_out is not None and not isinstance(pydantic_out, VulnerabilityReport):
            # Got a Pydantic model but wrong type — try converting
            try:
                pydantic_out = VulnerabilityReport.model_validate(pydantic_out.model_dump())
            except Exception:
                logger.error(
                    "Expected VulnerabilityReport, got %s", type(pydantic_out).__name__,
                )
                pydantic_out = None

        if pydantic_out is None:
            raw_text = textwrap.shorten(getattr(result, "raw", "") or "", 500)
            # Last resort: try parsing the raw text as JSON
            try:
                import json as _json
                raw_data = _json.loads(getattr(result, "raw", "") or "{}")
                pydantic_out = VulnerabilityReport.model_validate(raw_data)
                logger.info("Built VulnerabilityReport from raw JSON output")
            except Exception:
                logger.error(
                    "Crew did not produce valid VulnerabilityReport — "
                    "Raw: %s", raw_text,
                )
                raise RuntimeError(
                    "Crew did not produce structured output. "
                    "Check LLM connectivity and model compatibility."
                )

        # Ensure result.pydantic is set for downstream consumers
        result.pydantic = pydantic_out

        # ── Iterative refinement loop (context gaps) ────────────────
        # This is separate from the autonomous loop: it targets specific
        # functions flagged as needing more context by the code analysis
        # agent, using lightweight refinement crews.
        all_extra_findings = []
        already_queried: set[str] = set()

        consecutive_failures = 0
        for iteration in range(1, max_refinements + 1):
            needed_functions = _extract_context_gaps(result, already_queried)
            if not needed_functions:
                logger.info("No context gaps found — skipping refinement")
                break

            logger.info(
                "═══ Refinement iteration %d/%d — %d functions need more context: %s",
                iteration,
                max_refinements,
                len(needed_functions),
                ", ".join(needed_functions),
            )
            already_queried.update(needed_functions)

            refinement_crew = create_refinement_crew(
                target_functions=needed_functions,
                binql_mcp_tools=mcp.binql_tools,
            )
            refinement_inputs = {
                "cve_id": cve_id or "",
                "cve_context": inputs.get("cve_context", "(No CVE ID provided.)"),
            }

            try:
                ref_result = refinement_crew.kickoff(inputs=refinement_inputs)
                consecutive_failures = 0
            except Exception as e:
                consecutive_failures += 1
                logger.warning(
                    "Refinement iteration %d failed: %s — skipping",
                    iteration, e, exc_info=True,
                )
                if consecutive_failures >= 2:
                    logger.error(
                        "Refinement failed %d consecutive times — aborting refinement loop",
                        consecutive_failures,
                    )
                    break
                continue
            new_findings = _extract_findings(ref_result)
            if new_findings:
                logger.info(
                    "Refinement iteration %d found %d new findings",
                    iteration, len(new_findings),
                )
                all_extra_findings.extend(new_findings)
            else:
                logger.info("Refinement iteration %d: no new findings", iteration)

        # Merge refinement findings into the final result
        if all_extra_findings:
            from patchpoc.agents.llm_hooks import get_verified_direct_edges

            result = _merge_findings(
                result,
                all_extra_findings,
                verified_direct_edges=get_verified_direct_edges(),
            )
            logger.info(
                "Merged %d refinement findings into final report",
                len(all_extra_findings),
            )

        # Refinement output is agent-authored too. Re-run the same final gate
        # after all merges and rewrite every representation atomically.
        from patchpoc.agents.analysis_loop import finalize_result
        from patchpoc.agents.llm_hooks import (
            get_tool_diagnostics,
            get_verified_direct_edges,
        )

        finalize_result(
            result,
            result.pydantic,
            expected_cve_id=cve_id or "",
            verified_direct_edges=get_verified_direct_edges(),
            tool_diagnostics=tuple(get_tool_diagnostics()),
            acceptance_threshold=accept_threshold,
        )

        return result


def _preflight_check(mcp: object) -> None:
    """Validate the evidence pipeline before starting any agent work."""
    # Check BinQL tools (critical — agents query CodeQL on-demand)
    binql_tools = getattr(mcp, "binql_tools", None) or []
    binql_names = {getattr(t, "name", "") for t in binql_tools}
    required_binql = {
        "compare_function_context",
        "get_function_context",
        "run_query",
    }
    missing_binql = required_binql - binql_names
    if missing_binql:
        missing = ", ".join(sorted(missing_binql))
        raise RuntimeError(
            f"BinQL MCP missing required tools: {missing}"
        )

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
        int(finding.impact_verified),
        len(finding.impact_verification_evidence),
        len(finding.root_cause),
        finding.confidence or 0.0,
    )


def _merge_findings(
    result: Any,
    extra_findings: list[dict],
    verified_direct_edges: frozenset[tuple[str, str]] = frozenset(),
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
        entry.impact_verified = False
        entry.impact_verification_evidence = ""
        entry.exploitation_primitive = ""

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
    except (subprocess.CalledProcessError, RuntimeError) as e:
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
    format_report(result, elapsed=total_elapsed)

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
