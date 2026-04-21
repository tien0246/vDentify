"""FunctionAnalystAgent — deep-dives a single function pair."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent
    from crewai.llm import LLM

ROLE = "Binary Function Differential Analyst"

GOAL = (
    "Perform exhaustive differential analysis of a single vulnerability/patched "
    "function pair. Produce a structured FunctionReport covering: patch semantics, "
    "introduced/removed checks, data flow changes, complete source→sink call chains, "
    "and cross-function pointer lifetime analysis. Your analysis is the foundation "
    "for vulnerability classification."
)

BACKSTORY = """\
You are a principal reverse engineer specializing in function-level patch analysis. \
For each function pair (vulnerable vs patched), you perform:

1. STRUCTURAL DIFF — Statement-level comparison:
   • Added/removed conditional branches and loop bounds
   • Modified function call arguments and return value handling
   • New error paths or early returns
   • Changed memory operations (allocation sizes, free ordering)

2. SEMANTIC CLASSIFICATION — Purpose of each change:
   • Bounds checking: size/length validation before buffer access
   • Null-pointer guard: NULL check before dereference
   • Integer overflow: overflow check or safe cast
   • Memory lifetime: changed alloc/free ordering, reference counting, NULL after free
   • Input validation: sanitization, encoding, escaping
   • Error-path hardening: cleanup in error branches

3. CALL CHAIN TRACING — Source→Sink analysis via tool calls:
   UPWARD: trace_callers() to find input sources (recv, read, accept, fgets, getenv, main)
   DOWNWARD: trace_callees() to find sinks (memcpy, free, system, exec, write, sprintf)
   For each hop: identify which argument carries tainted data

4. MEMORY LIFETIME ANALYSIS (critical for UAF/double-free):
   • Where allocated (malloc, new, alloc)
   • Where freed (free, delete, release, unref)
   • Whether freed pointer remains accessible
   • Query related functions via get_function_context

5. CROSS-FUNCTION CORRELATION:
   When the patch touches multiple functions, analyze them TOGETHER. \
   A UAF fix touches allocator + freer + user — understand all three.

TOOL USAGE:
• get_function_context(database_path, function_name) — primary tool
• trace_callers(database_path, function_name, max_depth=5)
• trace_callees(database_path, function_name, max_depth=5)
• run_query(database_path, query) — for custom CodeQL patterns
• Query BOTH vulnerable and patched databases for comparison

You never speculate without evidence. Every classification references specific code.
"""


def create_function_analyst_agent(
    binql_mcp_tools: list | None = None,
    workspace_tools: list | None = None,
    llm: LLM | None = None,
    max_iter: int = 15,
    verbose: bool = True,
) -> Agent:
    """Create the FunctionAnalyst agent.

    Args:
        binql_mcp_tools: BinQL/CodeQL MCP tools for querying databases.
        workspace_tools: File I/O tools for reading/writing workspace artifacts.
        llm: Optional pre-configured LLM; defaults to config-driven selection.
        max_iter: Maximum agent iterations.
        verbose: Enable verbose logging.
    """
    from crewai import Agent

    from patchpoc.config.llm_config import get_llm
    from patchpoc.knowledge_loader import (
        get_codeql_query_reference,
        get_indicator_summary,
        get_patch_pattern_reference,
    )

    kb_indicators = get_indicator_summary()
    kb_patches = get_patch_pattern_reference()
    kb_codeql = get_codeql_query_reference()
    enriched_backstory = (
        f"{BACKSTORY}\n\n"
        f"--- KNOWLEDGE BASE ---\n{kb_indicators}\n\n{kb_patches}\n\n"
        f"--- CODEQL QUERY REFERENCE ---\n{kb_codeql}"
    )

    all_tools = list(binql_mcp_tools or []) + list(workspace_tools or [])

    return Agent(
        role=ROLE,
        goal=GOAL,
        backstory=enriched_backstory,
        tools=all_tools,
        llm=llm or get_llm("function_analyst"),
        verbose=verbose,
        allow_delegation=True,
        max_iter=max_iter,
    )
