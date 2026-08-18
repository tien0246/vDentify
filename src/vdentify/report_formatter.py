"""Pretty-print the final VulnerabilityReport to the terminal using Rich."""

from __future__ import annotations

from typing import Any, cast

from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

# ── Colour palette ──────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "critical": "bold bright_red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "info": "bright_blue",
}

SEVERITY_ICONS = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🟢",
    "info": "🔵",
}


def _sev(raw: str | dict) -> str:
    """Normalise severity to a lowercase string."""
    if isinstance(raw, dict):
        return str(raw.get("value", "info")).lower()
    return str(raw).lower()


def _badge(severity: str) -> Text:
    style = SEVERITY_COLORS.get(severity, "white")
    icon = SEVERITY_ICONS.get(severity, "⚪")
    return Text(f" {icon} {severity.upper()} ", style=f"{style} reverse")


def _confidence_bar(value: float, width: int = 10) -> Text:
    filled = round(value * width)
    color = "green" if value >= 0.7 else "yellow" if value >= 0.5 else "red"
    bar_text = Text()
    bar_text.append("█" * filled, style=color)
    bar_text.append("░" * (width - filled), style="dim")
    bar_text.append(f" {value:.0%}", style=color)
    return bar_text


def _kv(key: str, value: str, key_width: int = 18) -> str:
    """Format a key-value line with consistent alignment."""
    return f"  [bold bright_white]{key + ':':<{key_width}}[/bold bright_white] {value}"


# ── Data extraction ─────────────────────────────────────────────────────


def extract_report_data(result: Any) -> dict:
    """Pull structured data out of whatever representation carries the report.

    A ``CrewOutput`` is CrewAI's type, so which of its representations is populated
    is not vdentify's contract to assert — hence the attribute probing, which
    AGENTS.md permits at an external boundary. Callers reach here after
    :func:`vdentify.agents.analysis_loop.synchronize_result` has written the typed
    report into all three, so in practice the first branch answers; the rest cover a
    result produced some other way.

    Shared with ``vdentify.cli``'s ``--output-json`` writer, which previously
    restated this chain and could drift from it.
    """
    if hasattr(result, "pydantic") and result.pydantic is not None:
        return _with_renderable_findings(cast("dict", result.pydantic.model_dump()))
    if hasattr(result, "json_dict") and result.json_dict:
        return _with_renderable_findings(cast("dict", result.json_dict))
    if hasattr(result, "raw") and result.raw:
        import json as _json

        try:
            return _with_renderable_findings(cast("dict", _json.loads(result.raw)))
        except (ValueError, TypeError):
            pass
    if hasattr(result, "model_dump"):
        return _with_renderable_findings(cast("dict", result.model_dump()))
    if isinstance(result, dict):
        return _with_renderable_findings(result)
    return {}


def _with_renderable_findings(data: dict) -> dict:
    """Keep only findings this module can read, and say how many it dropped.

    Every renderer below calls ``finding.get(...)``. Two of the branches above
    parse whatever the model emitted, so a findings entry is not guaranteed to be
    an object — a list there raised ``AttributeError`` and took down the display
    of an analysis that had already completed. This is the external boundary
    AGENTS.md allows shape checks at.

    A dropped entry is counted rather than ignored: the terminal display is not
    the report of record, but silently showing fewer findings than were produced
    would misrepresent the run.
    """
    findings = data.get("findings")
    if not isinstance(findings, list):
        return data
    renderable = [finding for finding in findings if isinstance(finding, dict)]
    if len(renderable) == len(findings):
        return data
    adjusted = dict(data)
    adjusted["findings"] = renderable
    adjusted["unrenderable_findings"] = len(findings) - len(renderable)
    return adjusted


# ── Section renderers ───────────────────────────────────────────────────


def _render_header(console: Console, data: dict, elapsed: float | None) -> None:
    meta_cols = []
    findings = data.get("findings", [])
    total = data.get("total_findings", len(findings))
    if total:
        supported = [f for f in findings if f.get("analysis_status") == "supported"]
        unresolved = [f for f in findings if f.get("analysis_status") != "supported"]
        meta_cols.append(
            f"[bold green]{len(supported)} supported[/bold green] · "
            f"[bold yellow]{len(unresolved)} unresolved[/bold yellow]",
        )
        if dropped := data.get("unrenderable_findings", 0):
            meta_cols.append(f"[red]{dropped} not displayable[/red]")
        sevs = [_sev(f.get("severity", "info")) for f in supported]
        crit = sevs.count("critical")
        high = sevs.count("high")
        med = sevs.count("medium")
        low = sevs.count("low") + sevs.count("info")
        parts = []
        if crit:
            parts.append(f"[bold bright_red]{crit} critical[/bold bright_red]")
        if high:
            parts.append(f"[red]{high} high[/red]")
        if med:
            parts.append(f"[yellow]{med} medium[/yellow]")
        if low:
            parts.append(f"[green]{low} low[/green]")
        if parts:
            meta_cols.append(" · ".join(parts))
    if elapsed:
        meta_cols.append(f"[dim]{elapsed:.1f}s[/dim]")

    subtitle = "  │  ".join(meta_cols) if meta_cols else ""

    console.print()
    console.print(
        Panel(
            Group(
                Text.from_markup(
                    "[bold bright_white]vDentify Analysis Report[/bold bright_white]",
                    justify="center",
                ),
                Text.from_markup(subtitle, justify="center") if subtitle else Text(""),
            ),
            border_style="bright_cyan",
            padding=(1, 4),
        ),
    )


def _render_summary(console: Console, data: dict) -> None:
    summary = data.get("executive_summary", "")
    if not summary:
        return
    console.print()
    console.print(
        Panel(
            summary,
            title="[bold]📋 Executive Summary[/bold]",
            title_align="left",
            border_style="bright_cyan",
            padding=(1, 2),
        ),
    )


def _render_binary_info(console: Console, data: dict) -> None:
    binary_info = data.get("binary_info", "")
    if not binary_info:
        return
    console.print()
    console.print(
        Panel(
            binary_info,
            title="[bold]🔍 Binary Information[/bold]",
            title_align="left",
            border_style="dim",
            padding=(0, 2),
        ),
    )


def _render_findings_table(console: Console, findings: list[dict], title: str) -> None:
    if not findings:
        return

    console.print()

    table = Table(
        title=f"[bold]{title} ({len(findings)})[/bold]",
        border_style="bright_cyan",
        show_lines=True,
        expand=True,
        title_justify="left",
        padding=(0, 1),
    )
    table.add_column("#", style="dim", width=3, justify="center")
    table.add_column("Severity", width=12, justify="center")
    table.add_column("Function", style="bright_cyan", min_width=18)
    table.add_column("Vulnerability", min_width=18)
    table.add_column("CWE", width=10, justify="center")
    table.add_column("Confidence", width=16, justify="center")

    for i, f in enumerate(findings, 1):
        sev = _sev(f.get("severity", "info"))
        badge = _badge(sev)

        conf = f.get("confidence")
        if isinstance(conf, (int, float)):
            conf_text = _confidence_bar(conf)
        else:
            conf_text = Text("—", style="dim")

        func_name = f.get("function_name", "?")
        func_addr = f.get("function_address", "")
        func_col = Text()
        func_col.append(func_name, style="bold bright_cyan")
        if func_addr:
            func_col.append(f"\n{func_addr}", style="dim")

        vuln_type = f.get("vulnerability_type", "")
        cwe = f.get("cwe_id", "")

        table.add_row(str(i), badge, func_col, vuln_type, cwe, conf_text)

    console.print(table)


_CWE_CHAIN_ROLE_LABELS = {
    "root_cause": "root cause",
    "intermediate": "intermediate",
    "impact": "impact",
}


def _cwe_chain_row(chain: Any) -> str:
    """Render the classified weakness layers as one root-cause-to-impact row.

    The headline CWE names only the layer the chain ended at, so a report showing
    it alone describes the symptom and drops the weakness that introduced it.
    Entries are read defensively for the reason given on
    :func:`_with_renderable_findings`: two extraction branches parse whatever the
    model emitted, so a link is not guaranteed to be an object.
    """
    if not isinstance(chain, list) or len(chain) < 2:
        return ""
    parts = [
        f"[bold]{escape(str(link.get('cwe_id', '')))}[/bold] "
        f"[dim]({escape(_CWE_CHAIN_ROLE_LABELS.get(str(link.get('role', '')), '?'))})[/dim]"
        for link in chain
        if isinstance(link, dict) and link.get("cwe_id")
    ]
    return "  →  ".join(parts) if len(parts) >= 2 else ""


def _render_finding_detail(console: Console, i: int, f: dict) -> None:
    sev = _sev(f.get("severity", "info"))
    color = SEVERITY_COLORS.get(sev, "white")
    icon = SEVERITY_ICONS.get(sev, "⚪")
    func = f.get("function_name", "?")
    vuln = f.get("vulnerability_type", "")
    addr = f.get("function_address", "")

    lines: list[str] = []

    # Identity row
    if addr:
        lines.append(_kv("Address", f"[bright_cyan]{escape(addr)}[/bright_cyan]"))
    cwe = f.get("cwe_id", "")
    if cwe:
        lines.append(_kv("CWE", f"[bold]{escape(cwe)}[/bold]"))
    chain_row = _cwe_chain_row(f.get("cwe_chain", []))
    if chain_row:
        lines.append(_kv("CWE Chain", chain_row))
    feature = f.get("feature_context", "")
    if feature:
        lines.append(_kv("Feature", escape(feature)))
    lines.append(_kv("Status", escape(str(f.get("analysis_status", "unresolved")))))

    # Separator
    lines.append("")

    # Root cause
    root = f.get("root_cause", "")
    if root:
        lines.append("  [bold underline]Root Cause[/bold underline]")
        for line in root.split(". "):
            stripped = line.strip().rstrip(".")
            if stripped:
                lines.append(f"    {escape(stripped)}.")

    lines.append("")

    # Data flow
    source = f.get("source_function", "")
    sink = f.get("sink_function", "")
    chain = f.get("call_chain", [])
    if chain:
        chain_parts = [f"[bright_cyan]{escape(c)}[/bright_cyan]" for c in chain]
        lines.append("  [bold underline]Call Chain[/bold underline]")
        lines.append(f"    {'  →  '.join(chain_parts)}")
    if source or sink:
        lines.append("")
        if source:
            lines.append(
                _kv(
                    "Source (input)",
                    f"[bright_green]{escape(source)}[/bright_green] [dim]← attacker data "
                    f"enters[/dim]",
                ),
            )
        if sink:
            lines.append(
                _kv(
                    "Sink (danger)",
                    f"[bright_red]{escape(sink)}[/bright_red] [dim]← vulnerable operation[/dim]",
                ),
            )

    # Exploitability
    exploit = f.get("exploitability", "")
    vectors = f.get("attack_vectors", [])
    if exploit or vectors:
        lines.append("")
        lines.append("  [bold underline]Exploitability[/bold underline]")
        if exploit:
            lines.append(f"    {escape(exploit)}")
        if vectors:
            lines.extend(f"    [dim]•[/dim] {escape(v)}" for v in vectors)

    # Patch description
    patch = f.get("patch_description") or {}
    if isinstance(patch, dict):
        what = patch.get("what_changed", "")
        how = patch.get("how_it_fixes", "")
        if what or how:
            lines.append("")
            lines.append("  [bold underline]Patch Description[/bold underline]")
            if what:
                lines.append(f"  [bold]What changed:[/bold]  {escape(what)}")
            if how:
                lines.append(f"  [bold]How it fixes:[/bold]  {escape(how)}")

    conf = f.get("confidence")
    if isinstance(conf, (int, float)):
        label = "High" if conf >= 0.7 else "Medium" if conf >= 0.5 else "Low"
        conf_color = "green" if conf >= 0.7 else "yellow" if conf >= 0.5 else "red"
        lines.append("")
        lines.append(_kv("Confidence", f"[{conf_color}]{conf:.0%} ({label})[/{conf_color}]"))

    title = f"[{color}]{icon} #{i}  {escape(func)}  —  {escape(vuln)}[/{color}]"

    console.print()
    console.print(
        Panel(
            "\n".join(lines),
            title=title,
            title_align="left",
            border_style=color,
            padding=(1, 1),
        ),
    )


def _render_risk(console: Console, data: dict) -> None:
    risk = data.get("overall_risk_assessment", "")
    if not risk:
        return
    console.print()
    console.print(
        Panel(
            risk,
            title="[bold]⚠️  Overall Risk Assessment[/bold]",
            title_align="left",
            border_style="yellow",
            padding=(1, 2),
        ),
    )


def _render_recommendations(console: Console, data: dict) -> None:
    recs = data.get("recommendations", [])
    if not recs:
        return
    lines = []
    for i, r in enumerate(recs, 1):
        lines.append(f"  [bold bright_white]{i}.[/bold bright_white] {escape(r)}")
    console.print()
    console.print(
        Panel(
            "\n".join(lines),
            title="[bold]✅ Recommendations[/bold]",
            title_align="left",
            border_style="green",
            padding=(1, 2),
        ),
    )


def _render_usage(console: Console, execution_metrics: dict | None) -> None:
    if not execution_metrics:
        return
    usage = execution_metrics.get("llm_usage")
    if type(usage) is not dict or not usage.get("calls"):
        return

    prompt_tokens = int(usage.get("prompt_tokens", 0))
    cached_tokens = int(usage.get("cached_prompt_tokens", 0))
    cache_ratio = cached_tokens / prompt_tokens if prompt_tokens else 0.0
    rows = [
        ("LLM calls", f"{int(usage.get('calls', 0)):,}"),
        ("Prompt", f"{prompt_tokens:,}"),
        ("Cached prompt", f"{cached_tokens:,} ({cache_ratio:.1%})"),
        ("Completion", f"{int(usage.get('completion_tokens', 0)):,}"),
        ("Reasoning", f"{int(usage.get('reasoning_tokens', 0)):,}"),
        ("Total", f"{int(usage.get('total_tokens', 0)):,}"),
    ]
    table = Table(show_header=False, box=None, expand=True, padding=(0, 1))
    table.add_column(style="dim")
    table.add_column(justify="right", style="bright_white")
    for label, value in rows:
        table.add_row(label, value)
    console.print()
    console.print(
        Panel(
            table,
            title="[bold]LLM Usage[/bold]",
            title_align="left",
            border_style="bright_blue",
            padding=(0, 1),
        ),
    )


def _render_footer(console: Console, elapsed: float | None) -> None:
    if elapsed:
        mins, secs = divmod(elapsed, 60)
        time_str = f"{int(mins)}m {secs:.1f}s" if mins >= 1 else f"{elapsed:.1f}s"
        console.print()
        console.print(Rule(f"[dim]completed in {time_str}[/dim]", style="dim"))
    console.print()


# ── Public API ──────────────────────────────────────────────────────────


def format_report(
    result: Any,
    elapsed: float | None = None,
    execution_metrics: dict | None = None,
) -> None:
    """Render a VulnerabilityReport (or raw crew output) to the terminal."""
    console = Console()
    data = extract_report_data(result)

    if not data:
        console.print()
        console.print(Panel(str(result), title="Analysis Result", border_style="cyan"))
        return

    findings = data.get("findings", [])
    _render_header(console, data, elapsed)
    _render_summary(console, data)
    _render_binary_info(console, data)
    if not findings:
        unresolved = data.get("unresolved_hypotheses", 0)
        incomplete = bool(data.get("analysis_incomplete", False))
        if isinstance(unresolved, int) and unresolved > 0:
            message = (
                "[bold yellow]No reportable vulnerabilities. "
                f"{unresolved} unresolved security hypothesis record(s) remain.[/bold yellow]"
            )
            border_style = "yellow"
        elif incomplete:
            message = (
                "[bold yellow]No reportable vulnerabilities. "
                "Analysis gaps remain; review diagnostics.[/bold yellow]"
            )
            border_style = "yellow"
        else:
            message = "[bold green]✅ No vulnerabilities found.[/bold green]"
            border_style = "green"
        console.print()
        console.print(
            Panel(
                message,
                border_style=border_style,
            ),
        )
        summaries = data.get("unresolved_hypothesis_summaries", [])
        if summaries:
            console.print()
            console.print("[bold yellow]Unresolved security hypotheses[/bold yellow]")
            for summary in summaries:
                console.print(f"[yellow]- {summary}[/yellow]")
    _render_findings_table(console, findings, "Vulnerabilities")
    for i, f in enumerate(findings, 1):
        _render_finding_detail(console, i, f)
    _render_risk(console, data)
    _render_recommendations(console, data)
    _render_usage(console, execution_metrics)
    _render_footer(console, elapsed)
