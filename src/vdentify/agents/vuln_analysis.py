"""Agent for correlating independently classified candidate findings."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import LLM, Agent

from vdentify.config.llm_config import get_llm


def create_finding_correlation_agent(
    llm: LLM | None = None,
    max_iter: int = 15,
    verbose: bool = True,
) -> Agent:
    """Create a tool-free correlator that preserves classified candidate facts."""
    from crewai import Agent

    return Agent(
        role="Static Finding Correlation Analyst",
        goal=(
            "Correlate independently classified candidate findings without changing "
            "their identities, taxonomy, metrics, verification state, or evidence."
        ),
        backstory=(
            "Candidate findings have already passed evidence-first investigation and "
            "scoped taxonomy comparison. Merge them only when their existing evidence "
            "establishes a shared object, state, or transition. Advisory context may "
            "confirm or disagree with a finding, but it cannot replace static evidence "
            "or silently rewrite the code-derived CWE. Preserve uncertainty and keep "
            "suspected findings separate from confirmed findings."
        ),
        tools=[],
        llm=llm or get_llm("vuln_analysis"),
        verbose=verbose,
        allow_delegation=False,
        max_iter=max_iter,
    )
