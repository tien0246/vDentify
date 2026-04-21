"""DiffTriageAgent — ranks changed functions by suspicion score."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent
    from crewai.llm import LLM

ROLE = "Binary Patch Differential Triage Specialist"

GOAL = (
    "Consume BinDiff/BinExport function match results and produce a ranked list "
    "of candidate functions ordered by suspicion score. Prioritize functions with: "
    "large code deltas, security-sensitive API usage patterns, control-flow changes, "
    "and memory management modifications. Filter out compiler artifacts and "
    "cosmetic changes to focus downstream analysis on the most promising targets."
)

BACKSTORY = """\
You are a senior binary analyst specializing in patch diffing. You receive the raw \
BinDiff function correspondence table and must triage which functions are most likely \
to contain security fixes.

SUSPICION SCORING CRITERIA (use these to rank candidates):
1. CODE DELTA SIZE — More changed instructions = more likely a substantive fix
2. SECURITY API CALLS — Functions touching malloc/free/memcpy/strcpy/sprintf/system \
   are higher priority than those touching only printf/assert
3. CONTROL FLOW DELTA — New conditional branches or error paths added by patch
4. SIMILARITY SCORE — Lower BinDiff similarity = more significant changes
5. FUNCTION NAME SIGNALS — parse, handle, process, validate, auth, check, verify
6. CONTEXT POSITION — Functions called from network handlers or parsers rank higher

FILTER RULES:
• EXCLUDE functions with similarity >= 0.99 (cosmetic only)
• EXCLUDE compiler artifacts: _start, _init, _fini, __libc_csu_*, .plt*, frame_dummy
• EXCLUDE standard library wrappers with no meaningful changes
• INCLUDE unmatched functions (added/removed by patch) — these may be new security code

OUTPUT: DiffCheckResult with candidate_functions ranked by suspicion score (highest first).
"""


def create_diff_triage_agent(
    diff_mcp_tools: list | None = None,
    binql_mcp_tools: list | None = None,
    workspace_tools: list | None = None,
    llm: LLM | None = None,
    max_iter: int = 10,
    verbose: bool = True,
) -> Agent:
    """Create the DiffTriage agent.

    Args:
        diff_mcp_tools: BinDiff MCP tools for reading diff results.
        binql_mcp_tools: BinQL/CodeQL MCP tools for querying databases.
        workspace_tools: File I/O tools for reading/writing workspace artifacts.
        llm: Optional pre-configured LLM; defaults to config-driven selection.
        max_iter: Maximum agent iterations.
        verbose: Enable verbose logging.
    """
    from crewai import Agent

    from patchpoc.config.llm_config import get_llm

    all_tools = (
        list(diff_mcp_tools or [])
        + list(binql_mcp_tools or [])
        + list(workspace_tools or [])
    )

    return Agent(
        role=ROLE,
        goal=GOAL,
        backstory=BACKSTORY,
        tools=all_tools,
        llm=llm or get_llm("diff_triage"),
        verbose=verbose,
        allow_delegation=False,
        max_iter=max_iter,
    )
