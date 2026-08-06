"""Agent for correlating independently classified candidate findings."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent

from vdentify.config.llm_config import get_llm


def create_finding_correlation_agent(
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
        # The merge condition is worded as vdentify.cli._validate_report_provenance
        # enforces it, so the agent is held to the test it is actually judged by.
        backstory=(
            "Candidate findings have already passed evidence-first investigation and "
            "scoped taxonomy comparison. Merge two or more of them only when the task "
            "lists their functions in one group, which is where this run's verified "
            "direct call edges connect them. A shared object, state, or transition is "
            "not on its own a connection, and neither is a shared CWE, adjacency, or "
            "a similar name. Everything else about a finding is copied through "
            "unchanged: identity, taxonomy, metrics, verification state, evidence. "
            "Preserve uncertainty and keep suspected findings separate from confirmed "
            "findings."
        ),
        tools=[],
        llm=get_llm("vuln_analysis"),
        verbose=verbose,
        allow_delegation=False,
        max_iter=max_iter,
    )
