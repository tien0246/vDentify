"""CrewAI crew assembly for the PatchPOC multi-agent pipeline.

Assembles the 4 agents and 4 tasks into a sequential crew
with proper context dependencies. The diff check step is handled
deterministically (no LLM) before the crew runs. Supports iterative
refinement when code analysis identifies gaps needing more context.
"""

from __future__ import annotations

import json
import logging
import sys
import textwrap
from typing import TYPE_CHECKING, Any, Protocol, cast

if TYPE_CHECKING:
    from crewai import BaseAgent, Crew, Task

from patchpoc.agents.console import console
from patchpoc.agents.llm_hooks import _emit_tool_summary, stop_live_panel
from patchpoc.agents.codeql_query import create_codeql_query_agent
from patchpoc.agents.deep_code_analyst import create_deep_code_analyst_agent
from patchpoc.agents.vuln_analysis import (
    create_finding_correlation_agent,
    create_vuln_analysis_agent,
)
from patchpoc.agents.report_writer import create_report_writer_agent
from patchpoc.agents.tasks import (
    create_codeql_query_task,
    create_deep_analysis_task,
    create_report_writing_task,
    create_vuln_analysis_task,
)
from patchpoc.config.llm_config import get_config_value


class _SupportsFunctionCalling(Protocol):
    def supports_function_calling(self) -> bool: ...


logger = logging.getLogger(__name__)

_CODEQL_AGENT_TOOLS = {
    "get_code_slice",
    "get_callers",
    "get_callees",
}
_DEEP_ANALYSIS_TOOLS = {
    "get_address_references",
    "get_assembly_diff",
    "get_code_slice",
    "get_callers",
    "get_callees",
    "get_function_types",
    "get_microcode_slice",
    "read_memory",
    "trace_value_flow",
    "verify_call_chain",
}
_VULNERABILITY_TOOLS = {
    "get_address_references",
    "get_assembly_diff",
    "get_callers",
    "get_callees",
    "get_code_slice",
    "get_function_types",
    "get_microcode_slice",
    "read_memory",
    "trace_value_flow",
    "verify_call_chain",
}


def _select_tools(tools: list, allowed_names: set[str]) -> list:
    """Select the MCP tools relevant to one analysis stage."""
    return [tool for tool in tools if tool.name in allowed_names]


def _agent_max_iterations() -> int:
    """Return CrewAI's iteration value, treating zero as unbounded."""
    configured = get_config_value("agent_max_iterations", 0)
    return sys.maxsize if configured == 0 else configured


# ── Task completion display ─────────────────────────────────────────
_TASK_COUNTER = 0

_TASK_ICONS = {
    "codeql": "🔎",
    "code analysis": "📝",
    "vuln": "🛡️",
    "report": "📊",
}

# Short names for long task descriptions (checked in order — put specific matches first)
_TASK_SHORT_NAMES = [
    ("synthesize", "Report Writing"),
    ("report", "Report Writing"),
    ("investigate candidate", "CodeQL Query"),
    ("codeql", "CodeQL Query"),
    ("deep analysis", "Deep Analysis"),
    ("combined deep analysis", "Deep Analysis"),
    ("code analysis", "Deep Analysis"),
    ("differential analysis", "Deep Analysis"),
    ("vulnerability analysis", "Vulnerability Analysis"),
    ("vulnerability classification", "Vulnerability Analysis"),
    ("vuln", "Vulnerability Analysis"),
]

# Map JSON keys to model types for raw JSON detection
_MODEL_SIGNATURES = {
    "function_contexts": "CodeQLQueryResult",
    "candidate_functions": "DiffCheckResult",
    "overall_risk_assessment": "VulnerabilityReport",
}

_SEV_STYLES = {
    "CRITICAL": "bold bright_red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "INFO": "bright_blue",
}


def _detect_model_name(data: dict) -> str:
    """Infer the model type from JSON keys."""
    for key, name in _MODEL_SIGNATURES.items():
        if key in data:
            return name
    if "findings" in data:
        # VulnAnalysisResult has findings without overall_risk_assessment
        if any("patch_description" in f for f in data.get("findings", [])[:1]):
            return "VulnerabilityReport"
        return "VulnAnalysisResult"
    if "analyses" in data:
        # Check if it's DeepAnalysisResult (has change_description) or older format
        analyses = data.get("analyses", [])
        if analyses and "change_description" in analyses[0]:
            return "DeepAnalysisResult"
        return "DeepAnalysisResult"
    return "Unknown"


def _shorten_task_name(raw_name: str) -> str:
    """Map verbose task descriptions to short display names."""
    name_lower = raw_name.lower()
    for keyword, short in _TASK_SHORT_NAMES:
        if keyword in name_lower:
            return short
    # Fallback: take first sentence, cap at 50 chars
    first_sentence = raw_name.split(".")[0].split("\n")[0]
    if len(first_sentence) > 50:
        return first_sentence[:47] + "..."
    return first_sentence


def _extract_tool_calls(raw: str) -> list[dict] | None:
    """Parse LLM tool call objects from raw output.

    When an agent returns tool calls as its "final answer" (e.g., max iterations
    reached before executing them), the raw output contains Python repr strings
    like `[ChatCompletionMessageFunctionToolCall(...)]`. Extract the structured
    tool call info for display.
    """
    import re

    if "ToolCall" not in raw and "Function(" not in raw:
        return None

    calls = []
    # Match Function(arguments='...', name='...') or reverse order
    for m in re.finditer(
        r"Function\(arguments=(['\"])(.*?)\1,\s*name=(['\"])(\w+)\3\)"
        r"|Function\(name=(['\"])(\w+)\5,\s*arguments=(['\"])(.*?)\7\)",
        raw,
    ):
        if m.group(4):
            # arguments=..., name=... order
            name = m.group(4)
            args_str = m.group(2)
        else:
            # name=..., arguments=... order
            name = m.group(6)
            args_str = m.group(8)
        try:
            args = json.loads(args_str)
        except (json.JSONDecodeError, ValueError):
            args = {"raw": args_str}
        calls.append({"tool": name, "args": args})

    return calls if calls else None


def _format_tool_calls(calls: list[dict]) -> str:
    """Render extracted tool calls as Rich markup."""
    from rich.markup import escape

    lines = [f"[bold bright_white]Pending tool calls:[/bold bright_white] {len(calls)}"]
    for c in calls[:10]:
        tool = c.get("tool", "?")
        args = c.get("args", {})
        # Show concise args: skip verbose paths, focus on the interesting bits
        args_parts = []
        for k, v in list(args.items())[:5]:
            v_str = str(v)
            # Shorten long paths
            if "/" in v_str and len(v_str) > 30:
                v_str = "…/" + v_str.rsplit("/", 1)[-1]
            elif len(v_str) > 50:
                v_str = v_str[:47] + "..."
            args_parts.append(f"[dim]{escape(k)}=[/dim]{escape(v_str)}")
        args_str = ", ".join(args_parts)
        lines.append(f"  [bold bright_cyan]→ {escape(tool)}[/bold bright_cyan]({args_str})")
    if len(calls) > 10:
        lines.append(f"  [dim]… and {len(calls) - 10} more[/dim]")
    return "\n".join(lines)


def _task_completion_callback(output: Any) -> None:
    """Display task result summary on completion with Rich formatting."""
    global _TASK_COUNTER
    _TASK_COUNTER += 1

    # Stop the floating Live panel so completion output prints cleanly
    stop_live_panel()

    # Emit tool summary for the step that just completed
    _emit_tool_summary()

    raw_name = getattr(output, "name", None) or f"Task {_TASK_COUNTER}"
    agent_name = getattr(output, "agent", "unknown")
    getattr(output, "summary", None) or ""

    task_name = _shorten_task_name(raw_name)

    # Extract structured data: prefer pydantic, then parse raw JSON, then raw_decode
    data = None
    model_name = None
    tool_calls = None
    pydantic_out = getattr(output, "pydantic", None)
    json_dict = getattr(output, "json_dict", None)

    if pydantic_out is not None:
        data = pydantic_out.model_dump() if hasattr(pydantic_out, "model_dump") else {}
        model_name = type(pydantic_out).__name__
    elif json_dict and isinstance(json_dict, dict):
        data = json_dict
        model_name = _detect_model_name(data)
    elif getattr(output, "raw", ""):
        raw = output.raw.strip()

        # Check for tool call objects first (agent returned tool calls as output)
        tool_calls = _extract_tool_calls(raw)

        if tool_calls is None:
            # Try direct JSON parse
            if raw.startswith("{"):
                try:
                    data = json.loads(raw)
                    model_name = _detect_model_name(data)
                except (json.JSONDecodeError, ValueError):
                    pass

            # Try raw_decode (handles trailing chars, concatenated objects)
            if data is None:
                decoder = json.JSONDecoder()
                for idx, char in enumerate(raw):
                    if char != "{":
                        continue
                    try:
                        payload, _ = decoder.raw_decode(raw[idx:])
                        if isinstance(payload, dict):
                            detected = _detect_model_name(payload)
                            if detected != "Unknown":
                                data = payload
                                model_name = detected
                                break
                    except json.JSONDecodeError:
                        continue

    # Build result preview
    result_preview = ""
    if data and model_name and model_name != "Unknown":
        result_preview = _format_data_summary(data, model_name)
    elif tool_calls:
        result_preview = _format_tool_calls(tool_calls)
    elif getattr(output, "raw", ""):
        result_preview = textwrap.shorten(output.raw, width=300, placeholder="...")

    # Pick an icon based on task name — use ⚠️ if output was tool calls (abnormal)
    icon = "✅"
    if tool_calls:
        icon = "⚠️"
    else:
        task_lower = task_name.lower()
        for keyword, task_icon in _TASK_ICONS.items():
            if keyword in task_lower:
                icon = task_icon
                break

    # Compact tree-style display (no Panel borders)
    console.print()
    title_style = "bold yellow" if tool_calls else "task.done"
    console.print(
        f"  [{title_style}]{icon} {task_name}[/{title_style}]"
        f"  [task.agent]{agent_name}[/task.agent]"
    )

    if tool_calls:
        console.print(
            "     [bold yellow]⚠ Agent returned tool calls instead of a final answer "
            "(likely hit max iterations)[/bold yellow]"
        )

    if result_preview:
        for line in result_preview.split("\n"):
            console.print(f"     {line}")


def _format_pydantic_summary(model: Any) -> str:
    """Extract a concise summary from a Pydantic task output model.

    Thin wrapper around _format_data_summary for backwards compatibility.
    """
    data = model.model_dump() if hasattr(model, "model_dump") else {}
    model_name = type(model).__name__
    return _format_data_summary(data, model_name)


def _format_data_summary(data: dict, model_name: str) -> str:
    """Render structured data as a Rich-markup summary string."""
    from rich.markup import escape

    lines: list[str] = []

    if model_name == "DiffCheckResult":
        total = data.get("total_functions", "?")
        candidates = data.get("candidate_functions", [])
        lines.append(
            f"[bold bright_white]Functions:[/bold bright_white] {total} total · [bright_cyan]{len(candidates)}[/bright_cyan] candidates"
        )
        for c in candidates:
            name = c.get("primary_name", c.get("name", "?"))
            sim = c.get("similarity", "?")
            if isinstance(sim, (int, float)):
                sim_pct = f"{sim:.0%}"
                sim_style = "green" if sim >= 0.7 else "yellow" if sim >= 0.5 else "red"
                lines.append(
                    f"  [dim]•[/dim] [bright_cyan]{escape(name)}[/bright_cyan]  [{sim_style}]{sim_pct}[/{sim_style}]"
                )
            else:
                lines.append(f"  [dim]•[/dim] [bright_cyan]{escape(name)}[/bright_cyan]  {sim}")
        unmatched = data.get("unmatched_functions", [])
        if unmatched:
            lines.append(f"[bold bright_white]Unmatched:[/bold bright_white] {len(unmatched)}")
            for u in unmatched:
                lines.append(
                    f"  [dim]•[/dim] {escape(u.get('name', '?'))} [dim]({u.get('binary', '?')})[/dim]"
                )

    elif model_name == "CodeQLQueryResult":
        results = data.get("function_contexts", [])
        lines.append(
            f"[bold bright_white]Functions analyzed:[/bold bright_white] [bright_cyan]{len(results)}[/bright_cyan]"
        )
        for r in results[:5]:
            name = r.get("function_name", "?")
            lines.append(f"  [dim]•[/dim] [bright_cyan]{escape(name)}[/bright_cyan]")
        if len(results) > 5:
            lines.append(f"  [dim]… and {len(results) - 5} more[/dim]")

    elif model_name == "DeepAnalysisResult":
        analyses = data.get("analyses", [])
        total_explored = data.get("total_functions_explored", 0)
        relevant_count = sum(1 for a in analyses if a.get("is_security_relevant", False))
        lines.append(
            f"[bold bright_white]Functions analyzed:[/bold bright_white] "
            f"[bright_cyan]{len(analyses)}[/bright_cyan] · "
            f"[red]{relevant_count} security-relevant[/red] · "
            f"{total_explored} functions explored"
        )
        for a in analyses[:5]:
            name = a.get("function_name", "?")
            relevant = a.get("is_security_relevant", False)
            paths = a.get("data_flow_paths", [])
            patterns = a.get("interesting_patterns", [])
            callers_n = len(a.get("callers_explored", []))
            callees_n = len(a.get("callees_explored", []))
            path_str = f"{len(paths)} path{'s' if len(paths) != 1 else ''}"
            depth_str = f"↑{callers_n} ↓{callees_n}"
            pattern_str = (
                f" · {len(patterns)} pattern{'s' if len(patterns) != 1 else ''}" if patterns else ""
            )
            relevance_str = "  [red]⚠ security-relevant[/red]" if relevant else "  [dim]clean[/dim]"
            lines.append(
                f"  [dim]•[/dim] [bright_cyan]{escape(name)}[/bright_cyan]{relevance_str}"
                f"  [dim]{path_str} · {depth_str}{pattern_str}[/dim]"
            )
            for p in paths[:2]:
                src = p.get("source_function", "?")
                snk = p.get("sink_function", "?")
                chain = p.get("call_chain", [])
                conf = p.get("confidence", 0)
                chain_str = (
                    " → ".join(escape(c) for c in chain)
                    if chain
                    else f"{escape(src)} → … → {escape(snk)}"
                )
                lines.append(f"    [dim]{chain_str}[/dim]  [dim]conf={conf:.0%}[/dim]")
            if len(paths) > 2:
                lines.append(f"    [dim]… and {len(paths) - 2} more paths[/dim]")
        if len(analyses) > 5:
            lines.append(f"  [dim]… and {len(analyses) - 5} more[/dim]")

    elif model_name == "VulnAnalysisResult":
        findings = data.get("findings", [])
        lines.append(
            f"[bold bright_white]Findings:[/bold bright_white] [bold]{len(findings)}[/bold]"
        )
        for f in findings[:5]:
            name = f.get("function_name", "?")
            vuln_type = f.get("vulnerability_type", "?")
            sev = f.get("severity", "?")
            if isinstance(sev, dict):
                sev = sev.get("value", "?")
            sev = str(sev).replace("SeverityLevel.", "").upper()
            sev_style = _SEV_STYLES.get(sev, "white")
            cvss = f.get("cvss_estimate", "")
            cvss_str = f" [dim]CVSS {cvss:.1f}[/dim]" if isinstance(cvss, (int, float)) else ""
            verified = f.get("verified", False)
            vfy_str = " [bold green]✓[/bold green]" if verified else " [yellow]○[/yellow]"
            lines.append(
                f"  [dim]•[/dim] [bright_cyan]{escape(name)}[/bright_cyan]: {escape(vuln_type)} [{sev_style}]{sev}[/{sev_style}]{cvss_str}{vfy_str}"
            )
        if len(findings) > 5:
            lines.append(f"  [dim]… and {len(findings) - 5} more[/dim]")

    elif model_name == "VulnerabilityReport":
        # Header line: CVE + finding count
        cve = data.get("cve_id", "")
        findings = data.get("findings", [])
        total = data.get("total_findings", len(findings))
        header_parts = []
        if cve:
            header_parts.append(f"[bold bright_cyan]{escape(cve)}[/bold bright_cyan]")
        header_parts.append(f"[bold]{total}[/bold] finding{'s' if total != 1 else ''}")
        # Count severities
        sevs = []
        for f in findings:
            s = f.get("severity", "info")
            if isinstance(s, dict):
                s = s.get("value", "info")
            sevs.append(str(s).replace("SeverityLevel.", "").upper())
        crit = sevs.count("CRITICAL")
        high = sevs.count("HIGH")
        med = sevs.count("MEDIUM")
        sev_parts = []
        if crit:
            sev_parts.append(f"[bold bright_red]{crit} critical[/bold bright_red]")
        if high:
            sev_parts.append(f"[red]{high} high[/red]")
        if med:
            sev_parts.append(f"[yellow]{med} medium[/yellow]")
        if sev_parts:
            header_parts.append(" · ".join(sev_parts))
        lines.append(" · ".join(header_parts))

        # Executive summary (shortened)
        summary = data.get("executive_summary", "")
        if summary:
            lines.append("")
            lines.append(
                f"[bold bright_white]Summary:[/bold bright_white] {textwrap.shorten(escape(summary), 300)}"
            )

        # Findings table
        if findings:
            lines.append("")
            for i, f in enumerate(findings[:8], 1):
                name = f.get("function_name", "?")
                addr = f.get("function_address", "")
                vuln_type = f.get("vulnerability_type", "?")
                cwe = f.get("cwe_id", "")
                sev = f.get("severity", "?")
                if isinstance(sev, dict):
                    sev = sev.get("value", "?")
                sev = str(sev).replace("SeverityLevel.", "").upper()
                sev_style = _SEV_STYLES.get(sev, "white")
                cvss = f.get("cvss_estimate", 0)
                conf = f.get("confidence")

                cvss_str = f"{cvss:.1f}" if isinstance(cvss, (int, float)) else "?"
                conf_str = f"{conf:.0%}" if isinstance(conf, (int, float)) else "—"
                addr_str = f" [dim]{escape(addr)}[/dim]" if addr else ""

                lines.append(
                    f"  [{sev_style}]{sev:<8}[/{sev_style}] "
                    f"[bright_cyan]{escape(name)}[/bright_cyan]{addr_str}"
                )
                lines.append(
                    f"           {escape(vuln_type)} · {escape(cwe)} · "
                    f"CVSS {cvss_str} · Conf {conf_str}"
                )

                # Show verification status
                verified = f.get("verified", False)
                if verified:
                    lines.append("           [bold green]✓ verified[/bold green]")
                    prim = f.get("exploitation_primitive", "")
                    if prim:
                        lines.append(
                            f"           [dim]primitive: {textwrap.shorten(escape(prim), 120)}[/dim]"
                        )
                else:
                    lines.append("           [yellow]○ unverified[/yellow]")

                # Show call chain if present
                chain = f.get("call_chain", [])
                if chain:
                    chain_str = " → ".join(escape(c) for c in chain)
                    lines.append(f"           [dim]{chain_str}[/dim]")

            if len(findings) > 8:
                lines.append(f"  [dim]… and {len(findings) - 8} more[/dim]")

        # Risk assessment (shortened)
        risk = data.get("overall_risk_assessment", "")
        if risk:
            lines.append("")
            lines.append(
                f"[bold bright_white]Risk:[/bold bright_white] {textwrap.shorten(escape(risk), 200)}"
            )

    else:
        for k, v in list(data.items())[:8]:
            if isinstance(v, list):
                lines.append(f"[bold bright_white]{escape(k)}:[/bold bright_white] {len(v)} items")
            elif isinstance(v, str):
                lines.append(
                    f"[bold bright_white]{escape(k)}:[/bold bright_white] {textwrap.shorten(escape(v), 100)}"
                )
            else:
                lines.append(f"[bold bright_white]{escape(k)}:[/bold bright_white] {v}")

    return "\n".join(lines)


def create_crew(
    binql_mcp_tools: list | None = None,
    prebuilt_diff_result: Any | None = None,
    prebuilt_codeql_result: Any | None = None,
    prebuilt_deep_analysis: Any | None = None,
    prebuilt_vuln_analysis: Any | None = None,
    can_call_tools: bool = True,
) -> Crew:
    """Create and configure the PatchPOC analysis crew.

    The diff check step is handled deterministically before the crew runs.
    The prebuilt_diff_result is injected as context so downstream tasks
    (CodeQL query, report writer) can reference candidate functions.

    CVE intelligence is pre-fetched deterministically by the analysis loop
    and injected into task descriptions via the {cve_context} template
    variable — no CVE tools are passed to agents.

    Args:
        binql_mcp_tools: MCP tools for the CodeQL Query Agent.
        prebuilt_diff_result: Pre-built DiffCheckResult from deterministic
            BinDiff analysis. Injected as context for downstream tasks.
        prebuilt_codeql_result: Pre-built CodeQLQueryResult from deterministic
            CodeQL queries. When provided, the CodeQL Query task is bypassed.
        prebuilt_deep_analysis: Pre-built DeepAnalysisResult from deterministic
            analysis. When provided, the Deep Analysis task is bypassed.
        prebuilt_vuln_analysis: Pre-built VulnAnalysisResult from deterministic
            classification. When provided, the Vuln Analysis task is bypassed.
        can_call_tools: Whether the configured model accepts tool definitions.
            When false, all context must already be pre-fetched and agents are
            created without tools or delegation.

    Returns:
        Configured CrewAI Crew ready for kickoff.
    """
    logger.info("Creating PatchPOC analysis crew...")

    # Suppress CrewAI's built-in console output (prints full task descriptions)
    from crewai.events.utils.console_formatter import set_suppress_console_output

    set_suppress_console_output(True)

    binql_tools = list(binql_mcp_tools or []) if can_call_tools else []
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    # Load config values
    max_iter = _agent_max_iterations()
    agent_verbose = get_config_value("agent_verbose", True)
    # verbose=False prevents CrewAI from printing full task descriptions/prompts
    # Our llm_hooks and task_callback handle all user-facing output
    verbose = False

    codeql_tools = _select_tools(binql_tools, _CODEQL_AGENT_TOOLS)
    deep_tools = _select_tools(binql_tools, _DEEP_ANALYSIS_TOOLS)
    vulnerability_tools = _select_tools(binql_tools, _VULNERABILITY_TOOLS)

    # Typed task outputs are the only cross-stage context. Workspace access
    # would allow stale reports from previous runs to contaminate analysis.
    codeql_query_agent = create_codeql_query_agent(
        codeql_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )
    deep_analyst_agent = create_deep_code_analyst_agent(
        deep_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )
    vuln_analysis_agent = create_vuln_analysis_agent(
        binql_tools=vulnerability_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )
    report_writer_agent = create_report_writer_agent(
        max_iter=max_iter,
        verbose=agent_verbose,
    )

    for agent in (
        codeql_query_agent,
        deep_analyst_agent,
        vuln_analysis_agent,
        report_writer_agent,
    ):
        agent.allow_delegation = False

    # Display agent configuration
    from rich.table import Table

    agent_display = [
        ("codeql_query", codeql_query_agent),
        ("deep_analyst", deep_analyst_agent),
        ("vuln_analysis", vuln_analysis_agent),
        ("report_writer", report_writer_agent),
    ]

    agent_table = Table(
        title="[bold bright_white]🤖 Agent Configuration[/bold bright_white]",
        border_style="dim",
        show_lines=False,
        expand=True,
        title_justify="left",
        padding=(0, 1),
    )
    agent_table.add_column("Agent", style="bold bright_magenta", min_width=16)
    agent_table.add_column("Model", style="bright_cyan", min_width=20)
    agent_table.add_column("Tools", justify="center", width=6)
    agent_table.add_column("Deleg.", justify="center", width=7)
    agent_table.add_column("Max Iter", justify="center", width=9)

    for name, agent in agent_display:
        agent_tools = getattr(agent, "tools", []) or []
        tool_count = len(agent_tools)
        model_name = getattr(agent.llm, "model", "unknown")
        can_delegate = getattr(agent, "allow_delegation", False)

        tool_style = "green" if tool_count > 0 else "dim"
        deleg_style = "green" if can_delegate else "dim"
        deleg_label = "✓" if can_delegate else "—"
        agent_table.add_row(
            name,
            str(model_name),
            f"[{tool_style}]{tool_count}[/{tool_style}]",
            f"[{deleg_style}]{deleg_label}[/{deleg_style}]",
            str(agent.max_iter),
        )

        if tool_count > 0:
            # Check actual function calling support via CrewAI's LLM method
            llm = cast(_SupportsFunctionCalling, agent.llm)
            supports_fc = llm.supports_function_calling()
            if not supports_fc:
                logger.warning(
                    "Agent %s has %d tools but model '%s' may not support tool calling "
                    "— agent will rely on context injection instead",
                    name,
                    tool_count,
                    model_name,
                )

    console.print()
    console.print(agent_table)

    # Create a synthetic diff context task to hold the pre-built result.
    # This task is never executed — it only serves as a context container
    # so downstream tasks can reference the DiffCheckResult via task.output.
    diff_context_task = None
    if prebuilt_diff_result is not None:
        diff_context_task = Task(
            description="Deterministic BinDiff candidate selection (pre-computed).",
            expected_output="DiffCheckResult with candidate functions.",
            agent=codeql_query_agent,  # dummy agent, task won't execute
        )
        diff_context_task.output = TaskOutput(
            description=diff_context_task.description,
            raw=prebuilt_diff_result.model_dump_json(),
            pydantic=prebuilt_diff_result,
            agent="Deterministic BinDiff Builder (pre-LLM)",
        )
        logger.info(
            "Diff context injected: %d candidates (deterministic, no LLM)",
            len(prebuilt_diff_result.candidate_functions),
        )

    # If prebuilt CodeQL result is available, create a synthetic context task
    # and bypass the CodeQL Query agent entirely.
    codeql_context_task = None
    if prebuilt_codeql_result is not None:
        codeql_context_task = Task(
            description="Deterministic CodeQL context extraction (pre-computed).",
            expected_output="CodeQLQueryResult with function contexts.",
            agent=codeql_query_agent,  # dummy agent, task won't execute
        )
        codeql_context_task.output = TaskOutput(
            description=codeql_context_task.description,
            raw=prebuilt_codeql_result.model_dump_json(),
            pydantic=prebuilt_codeql_result,
            agent="Deterministic CodeQL Builder (pre-LLM)",
        )
        logger.info(
            "CodeQL context injected: %d functions (deterministic, no LLM)",
            len(prebuilt_codeql_result.function_contexts),
        )

    # Create tasks with context dependencies
    # If we have a prebuilt CodeQL result, the deep_analysis_task uses it
    # directly instead of the LLM-executed codeql_query_task.
    if codeql_context_task is not None:
        # CodeQL query agent is bypassed — use prebuilt result
        effective_codeql_task = codeql_context_task
    else:
        # Fall through to LLM-based CodeQL query
        codeql_query_task = create_codeql_query_task(codeql_query_agent, diff_context_task)
        effective_codeql_task = codeql_query_task

    # If prebuilt deep analysis is available, create a synthetic context task
    # and bypass the Deep Code Analyst entirely.
    deep_analysis_context_task = None
    if prebuilt_deep_analysis is not None:
        deep_analysis_context_task = Task(
            description="Deterministic deep analysis (pre-computed diffs + call chains).",
            expected_output="DeepAnalysisResult with deep analysis entries.",
            agent=deep_analyst_agent,
        )
        deep_analysis_context_task.output = TaskOutput(
            description=deep_analysis_context_task.description,
            raw=prebuilt_deep_analysis.model_dump_json(),
            pydantic=prebuilt_deep_analysis,
            agent="Deterministic Deep Analysis Builder (pre-LLM)",
        )
        logger.info(
            "Deep analysis injected: %d analyses (deterministic, no LLM)",
            len(prebuilt_deep_analysis.analyses),
        )

    if deep_analysis_context_task is not None:
        effective_deep_analysis_task = deep_analysis_context_task
    else:
        deep_analysis_task = create_deep_analysis_task(
            deep_analyst_agent,
            effective_codeql_task,
        )
        effective_deep_analysis_task = deep_analysis_task

    # If prebuilt vuln analysis is available, create a synthetic context task
    # and bypass the Vuln Analysis agent entirely.
    vuln_analysis_context_task = None
    if prebuilt_vuln_analysis is not None:
        vuln_analysis_context_task = Task(
            description="Deterministic vulnerability classification (pre-computed).",
            expected_output="VulnAnalysisResult with vulnerability findings.",
            agent=vuln_analysis_agent,
        )
        vuln_analysis_context_task.output = TaskOutput(
            description=vuln_analysis_context_task.description,
            raw=prebuilt_vuln_analysis.model_dump_json(),
            pydantic=prebuilt_vuln_analysis,
            agent="Deterministic Vuln Analysis Builder (pre-LLM)",
        )
        logger.info(
            "Vuln analysis injected: %d findings (deterministic, no LLM)",
            len(prebuilt_vuln_analysis.findings),
        )

    if vuln_analysis_context_task is not None:
        effective_vuln_analysis_task = vuln_analysis_context_task
    else:
        vuln_analysis_task = create_vuln_analysis_task(
            vuln_analysis_agent,
            effective_deep_analysis_task,
            effective_codeql_task,
        )
        effective_vuln_analysis_task = vuln_analysis_task

    report_writing_task = create_report_writing_task(
        report_writer_agent,
        effective_vuln_analysis_task,
        effective_deep_analysis_task,
        diff_context_task,
    )

    # Reset task counter for this crew run
    global _TASK_COUNTER
    _TASK_COUNTER = 0

    # All agents must be in the crew for delegation to work — even if their
    # task is bypassed by prebuilt context, downstream agents may delegate
    # work back to them.
    all_agents: list["BaseAgent"] = [
        codeql_query_agent,
        deep_analyst_agent,
        vuln_analysis_agent,
        report_writer_agent,
    ]

    tasks_list = []

    if codeql_context_task is None:
        tasks_list.append(effective_codeql_task)

    if deep_analysis_context_task is None:
        tasks_list.append(effective_deep_analysis_task)

    if vuln_analysis_context_task is None:
        tasks_list.append(effective_vuln_analysis_task)

    tasks_list.append(report_writing_task)

    crew = Crew(
        agents=all_agents,
        tasks=tasks_list,
        process=Process.sequential,
        verbose=verbose,
        task_callback=_task_completion_callback,
    )

    logger.info(
        "Crew created with %d agents (%d delegatable) and %d tasks",
        len(all_agents),
        sum(1 for a in all_agents if getattr(a, "allow_delegation", False)),
        len(tasks_list),
    )
    return crew


def create_candidate_investigation_crew(
    evidence: Any,
    work_orders: tuple[Any, ...],
    binql_mcp_tools: list,
) -> tuple["Crew", "Task"]:
    """Investigate one candidate and propose taxonomy hypotheses without findings."""
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    from patchpoc.agents.candidate_analyst import create_candidate_analyst
    from patchpoc.schemas.models import CandidateInvestigation

    tools = _select_tools(binql_mcp_tools, _DEEP_ANALYSIS_TOOLS)
    analyst = create_candidate_analyst(
        tools,
        max_iter=_agent_max_iterations(),
        verbose=get_config_value("agent_verbose", True),
    )
    evidence_task = Task(
        description="Deterministic compact evidence for one candidate.",
        expected_output="FunctionEvidencePair",
        agent=analyst,
    )
    evidence_task.output = TaskOutput(
        description=evidence_task.description,
        raw=evidence.model_dump_json(),
        pydantic=evidence,
        agent="Deterministic Evidence Builder",
    )
    work_order_json = json.dumps(
        [order.model_dump(mode="json") for order in work_orders],
        sort_keys=True,
    )
    investigation_task = Task(
        description=f"""Investigate exactly candidate {evidence.candidate_id}.

Use the supplied compact FunctionEvidencePair. Changed hunks are evidence; unchanged
or omitted code is not. Full code must be requested with get_code_slice. Use typed
and value-flow tools only for a concrete unresolved question. Use get_callers or
get_callees to discover all one-hop neighbors of a function. Expand only a relevant
neighbor in the next step; do not infer a chain from the returned adjacency alone.
Use verify_call_chain
for every chain claim. Its resolved edges may come from assembly, pseudocode, or
microcode; only verified=true with assembly_direct_xref is a direct machine-level
edge. Preserve weaker provenance instead of presenting it as direct verification.
When pseudocode contains an address-like integer, use read_memory and
get_address_references before classifying it as an invalid pointer or scalar constant.
Use get_assembly_diff only when pseudocode evidence is absent or ambiguous; assembly
is intentionally omitted from the initial evidence pack to conserve context. Prefer a
bounded get_microcode_slice for transformed control/data operations when Hex-Rays
analysis succeeded; use assembly for exact machine semantics or decompiler failures.
Call chains describe reachability, not value flow. Set source_function or sink_function
only when trace_value_flow returns structured microcode def-use evidence supporting that
role; unsupported or unavailable does not mean that no flow exists. Source and sink do
not have to be the endpoints of
the reachability chain. Sequential sibling calls from the same function are ordered
events, not caller-to-callee edges, and must not be joined into a call_chain.

Targeted work orders from the deterministic gate:
{work_order_json}

First complete the DeepAnalysisEntry without assigning a final CWE, CVSS score, or
VulnerabilityFinding. Reconstruct the changed invariant, causal operation,
demonstrated effect, external influence, constraints, and evidence gaps.

Only after that evidence analysis, add a WeaknessHypothesis for each code-supported
security hypothesis. Each hypothesis may name up to five plausible candidate CWE IDs
for later taxonomy lookup. They are retrieval keys, not final classifications. Do not
select them from syntax, API names, patch shape, product identity, or consequence alone.
If no security weakness is supported, return no hypotheses. If evidence is still
missing, add a precise EvidenceRequest instead of guessing.
Use kind=callers or kind=callees for graph discovery from one function. Use
kind=call_chain only after an ordered sequence of at least two functions is known.
""",
        expected_output=(
            "CandidateInvestigation with evidence analysis, optional weakness "
            "hypotheses, and evidence requests."
        ),
        agent=analyst,
        context=[evidence_task],
        output_pydantic=CandidateInvestigation,
    )
    crew = Crew(
        agents=[analyst],
        tasks=[investigation_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
    return crew, investigation_task


def create_candidate_classification_crew(
    evidence: Any,
    investigation: Any,
    cwe_reference: str,
) -> tuple["Crew", "Task"]:
    """Classify an investigated candidate using only scoped taxonomy context."""
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    from patchpoc.agents.candidate_analyst import create_candidate_classifier
    from patchpoc.schemas.models import CandidateAssessment

    classifier = create_candidate_classifier(
        max_iter=_agent_max_iterations(),
        verbose=get_config_value("agent_verbose", True),
    )
    evidence_task = Task(
        description="Deterministic compact evidence for the investigated candidate.",
        expected_output="FunctionEvidencePair",
        agent=classifier,
    )
    evidence_task.output = TaskOutput(
        description=evidence_task.description,
        raw=evidence.model_dump_json(),
        pydantic=evidence,
        agent="Deterministic Evidence Builder",
    )
    investigation_task = Task(
        description="Evidence-first investigation completed before CWE retrieval.",
        expected_output="CandidateInvestigation",
        agent=classifier,
    )
    investigation_task.output = TaskOutput(
        description=investigation_task.description,
        raw=investigation.model_dump_json(),
        pydantic=investigation,
        agent="Binary Patch Evidence Analyst",
    )
    classification_task = Task(
        description=f"""Classify exactly candidate {evidence.candidate_id}.

The investigation was completed before taxonomy retrieval. Preserve its analyses and
evidence requests. Compare each WeaknessHypothesis against only the relevant taxonomy
neighborhood below:

{cwe_reference}

The taxonomy reference is not vulnerability evidence. Select a final CWE only when its
definition and abstraction match the recorded invariant, causal operation, and
demonstrated effect. Do not automatically prefer a child, parent, first candidate, or
advisory label. If the supplied taxonomy records cannot support a classification,
request the missing evidence or return no finding.

Return CandidateAssessment with the exact candidate_id and the investigation analyses.
Emit a VulnerabilityFinding only for a code-supported weakness. Every finding must
include CVSS31Metrics; application code computes the score. Set verified only when the
static root cause and every claimed direct edge or value-flow step have evidence. Use
ordered_evidence for local temporal or state sequences instead of inventing a
source-to-sink chain. Preserve uncertainty and all unresolved EvidenceRequests.
""",
        expected_output="CandidateAssessment grounded in investigation and CWE reference.",
        agent=classifier,
        context=[evidence_task, investigation_task],
        output_pydantic=CandidateAssessment,
    )
    crew = Crew(
        agents=[classifier],
        tasks=[classification_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
    return crew, classification_task


def create_evidence_report_crew(
    diff_result: Any,
    assessments: list[Any],
) -> "Crew":
    """Correlate compact candidate assessments, then write the final report."""
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    from patchpoc.schemas.models import (
        CandidateAssessmentBundle,
        DeepAnalysisResult,
        VulnAnalysisResult,
    )

    correlation_agent = create_finding_correlation_agent(
        max_iter=_agent_max_iterations(),
        verbose=get_config_value("agent_verbose", True),
    )
    report_agent = create_report_writer_agent(
        max_iter=_agent_max_iterations(),
        verbose=get_config_value("agent_verbose", True),
    )
    finding_assessments = [assessment for assessment in assessments if assessment.findings]
    bundle = CandidateAssessmentBundle(assessments=finding_assessments)
    bundle_task = Task(
        description="Code-only candidate assessments produced independently.",
        expected_output="CandidateAssessmentBundle",
        agent=correlation_agent,
    )
    bundle_task.output = TaskOutput(
        description=bundle_task.description,
        raw=bundle.model_dump_json(),
        pydantic=bundle,
        agent="Candidate Pipeline",
    )
    correlation_task = Task(
        description="""Correlate the supplied code-only candidate assessments.

CVE context is optional and is introduced only in this stage:
{cve_context}

Merge findings only when their existing evidence references establish a shared
object, state, or verified transition. Do not manufacture a cross-function story
from adjacency or similar names. Preserve CVSS31Metrics so code can calculate the
score. Preserve ordered_evidence, call_chain, and edge_evidence exactly; correlation
must not replace a local temporal sequence with a source-to-sink narrative. Associate
{cve_id} only when code evidence agrees with the advisory. An empty finding list is
valid. Preserve vulnerability_type, cwe_id, root_cause, function identity, verified,
CVSS31Metrics, and all evidence exactly. Advisory disagreement belongs in correlation
text and must not rewrite the code-derived classification. Findings with
verified=false are suspected
vulnerabilities whose evidence is incomplete; retain them, but do not describe them
as confirmed or aggregate them into confirmed risk.
""",
        expected_output="A correlated VulnAnalysisResult grounded in candidate evidence.",
        agent=correlation_agent,
        context=[bundle_task],
        output_pydantic=VulnAnalysisResult,
    )
    deep_result = DeepAnalysisResult(
        analyses=[
            analysis for assessment in finding_assessments for analysis in assessment.analyses
        ],
        total_functions_explored=len(assessments),
    )
    deep_task = Task(
        description="Code-only deep analyses for report context.",
        expected_output="DeepAnalysisResult",
        agent=report_agent,
    )
    deep_task.output = TaskOutput(
        description=deep_task.description,
        raw=deep_result.model_dump_json(),
        pydantic=deep_result,
        agent="Candidate Pipeline",
    )
    diff_task = Task(
        description="Deterministic BinDiff candidate selection.",
        expected_output="DiffCheckResult",
        agent=report_agent,
    )
    diff_task.output = TaskOutput(
        description=diff_task.description,
        raw=diff_result.model_dump_json(),
        pydantic=diff_result,
        agent="Diff MCP",
    )
    report_task = create_report_writing_task(
        report_agent,
        correlation_task,
        deep_task,
        diff_task,
        include_iteration_feedback=False,
    )
    return Crew(
        agents=[correlation_agent, report_agent],
        tasks=[correlation_task, report_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )


# ── Refinement crew ─────────────────────────────────────────────────

_REFINEMENT_CODEQL_DESC = """\
Extract additional semantic context for specific functions that were flagged \
as needing more context during the previous analysis iteration.

TARGET FUNCTIONS (query these specifically):
{target_functions}

INPUT:
• BinQL input roles are exactly "before" and "after".

For EACH target function listed above:

Step 1 - Query the before-change input:
  Call get_function_context(role="before", \
function_name_or_address="<function_name>") to retrieve:
  • Decompiled C pseudo-code (vuln version)
  • Caller functions (who calls this function)
  • Callee functions (what this function calls)
  • String references

Step 2 - Query the after-change input:
  Call get_function_context(role="after", \
function_name_or_address="<function_name>") to retrieve \
  the same data from the patched version.

Step 3 - Trace call chains (1-2 levels):
  For each target function, trace callers upward and callees downward to \
  understand the data flow context that the previous analysis was missing.

Combine results into a CodeQLQueryResult with a FunctionContext per target.
"""

_REFINEMENT_ANALYSIS_DESC = """\
Perform differential analysis on the ADDITIONAL functions that were retrieved \
to fill context gaps from the previous analysis iteration.

CVE ID (if provided): {cve_id}

CVE INTELLIGENCE (pre-fetched):
{cve_context}

PREVIOUS CONTEXT:
The previous Code Analysis iteration flagged certain changes as needing more \
context about specific callees or callers. This iteration provides that context. \
Your job is to:
1. Analyze each newly-retrieved function for security-relevant changes
2. Determine if the additional context reveals new vulnerabilities
3. Re-evaluate any previously uncertain findings with the new information

Apply the same analysis procedure as the main Code Analysis task: structural \
comparison, change classification, source-sink data flow, and context gaps. \
Be thorough — these functions were specifically requested because they may \
hold the key to understanding a vulnerability.
"""

_REFINEMENT_VULN_DESC = """\
Classify any NEW security-relevant code changes found during the refinement \
iteration. These are additional functions that were analyzed because the \
previous iteration needed more context.

CVE ID (if provided): {cve_id}

CVE INTELLIGENCE (pre-fetched):
{cve_context}

Apply the SAME classification procedure as the main Vulnerability Analysis \
task: CWE assignment, root cause, source-sink chain, CVSS, exploitability, \
attack vectors, and confidence scoring.

Additionally, consider how these new findings RELATE to the findings from \
the previous iteration — they may complete a source→sink chain, reveal that \
a previously low-confidence finding is actually exploitable, or uncover \
entirely new vulnerabilities.

When a CVE ID is provided, check if any new finding better matches the CVE \
description than the previous primary finding.
"""


def create_refinement_crew(
    target_functions: list[str],
    binql_mcp_tools: list | None = None,
) -> Crew:
    """Create a lightweight crew for iterative refinement.

    Runs CodeQL Query → Code Analysis → Vuln Analysis on specific
    functions that were flagged as needing more context.

    Args:
        target_functions: Function names to query and analyze.
        binql_mcp_tools: MCP tools for CodeQL queries.

    Returns:
        Configured CrewAI Crew for the refinement iteration.
    """
    from crewai import Crew, Process, Task

    from patchpoc.schemas.models import (
        DeepAnalysisResult,
        CodeQLQueryResult,
        VulnAnalysisResult,
    )

    logger.info(
        "Creating refinement crew for %d functions: %s",
        len(target_functions),
        ", ".join(target_functions[:10]),
    )

    max_iter = get_config_value("agent_max_iterations", 15)
    agent_verbose = get_config_value("agent_verbose", True)

    binql_tools = list(binql_mcp_tools or [])
    codeql_tools = _select_tools(binql_tools, _CODEQL_AGENT_TOOLS)
    analysis_tools = _select_tools(binql_tools, _DEEP_ANALYSIS_TOOLS)
    vulnerability_tools = _select_tools(binql_tools, _VULNERABILITY_TOOLS)

    codeql_agent = create_codeql_query_agent(
        codeql_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )
    analysis_agent = create_deep_code_analyst_agent(
        binql_mcp_tools=analysis_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )
    vuln_agent = create_vuln_analysis_agent(
        binql_tools=vulnerability_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )

    target_str = "\n".join(f"  • {fn}" for fn in target_functions)

    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    codeql_task = Task(
        description=_REFINEMENT_CODEQL_DESC.replace("{target_functions}", target_str)
        + JSON_OUTPUT_CONSTRAINT,
        expected_output=("A CodeQLQueryResult with FunctionContext for each target function."),
        agent=codeql_agent,
        output_json=CodeQLQueryResult,
    )

    analysis_task = Task(
        description=_REFINEMENT_ANALYSIS_DESC + JSON_OUTPUT_CONSTRAINT,
        expected_output=(
            "A DeepAnalysisResult with DeepAnalysisEntry entries for each analyzed function."
        ),
        agent=analysis_agent,
        context=[codeql_task],
        output_json=DeepAnalysisResult,
    )

    vuln_task = Task(
        description=_REFINEMENT_VULN_DESC + JSON_OUTPUT_CONSTRAINT,
        expected_output=(
            "A VulnAnalysisResult with VulnerabilityFinding entries for new findings."
        ),
        agent=vuln_agent,
        context=[analysis_task],
        output_json=VulnAnalysisResult,
    )

    global _TASK_COUNTER
    _TASK_COUNTER = 0

    crew = Crew(
        agents=[codeql_agent, analysis_agent, vuln_agent],
        tasks=[codeql_task, analysis_task, vuln_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )

    logger.info("Refinement crew created with 3 agents and 3 tasks")
    return crew
