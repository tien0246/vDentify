"""CodeQL Query Agent - extracts semantic context from binary CodeQL databases."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, LLM

from patchpoc.config.llm_config import get_llm
ROLE = "Binary Semantic Context Extraction Specialist"

GOAL = (
    "For every BinDiff candidate, retrieve exactly one paired vulnerable/patched "
    "function context and convert it without expanding the call graph."
)

BACKSTORY = (
    "You operate the deterministic boundary between BinDiff and semantic analysis. "
    "For each supplied candidate, call compare_function_context once with the exact "
    "vulnerable and patched addresses. Preserve the returned code, names, addresses, "
    "callers, and callees verbatim. Do not investigate related functions, infer a "
    "vulnerability chain, or use adjacency as proof of data flow; downstream stages "
    "own those decisions. Empty optional fields are valid when the paired tool does "
    "not provide that evidence. If a call fails, report the concrete failure rather "
    "than substituting guessed context."
)


def create_codeql_query_agent(
    binql_mcp_tools: list | None = None,
    llm: LLM | None = None,
    max_iter: int = 15,
    verbose: bool = True,
) -> Agent:
    """Create the CodeQL Query Agent."""
    from crewai import Agent

    return Agent(
        role=ROLE,
        goal=GOAL,
        backstory=BACKSTORY,
        tools=list(binql_mcp_tools or []),
        llm=llm or get_llm("codeql_query"),
        verbose=verbose,
        allow_delegation=False,
        max_iter=max_iter,
    )
