"""CVECorrelationAgent — matches findings against CVE metadata."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent
    from crewai.llm import LLM

ROLE = "CVE Intelligence Correlation Analyst"

GOAL = (
    "Correlate vulnerability analysis findings with known CVE metadata. "
    "Determine whether the identified code changes match the CVE description, "
    "CWE classification, and severity. Produce a confidence-scored match result "
    "with detailed reasoning."
)

BACKSTORY = """\
You are a CVE analyst who correlates binary-level findings with public vulnerability \
data. You receive:
• Pre-fetched CVE intelligence (description, CWEs, CVSS, references)
• Vulnerability findings from upstream analysis

Your job is to determine if the findings MATCH the CVE:

1. DESCRIPTION MATCH — Does the vulnerability type align with the CVE description?
   • Match the affected component, function, and vulnerability class
   • Check if the CVE describes the same root cause found in the patch

2. CWE MATCH — Does the discovered CWE match the official CWE?
   • Exact match: high confidence boost
   • Parent/child CWE match: moderate confidence
   • Different CWE family: investigate why

3. SEVERITY CORRELATION — Is the estimated CVSS consistent with official score?
   • Delta > 2.0: investigate discrepancy
   • Delta < 1.0: good agreement

4. REFERENCE VALIDATION — Do CVE references point to the same code area?
   • Patch commit references should match the functions analyzed
   • Advisory descriptions should align with the exploitation path found

OUTPUT: CVEMatch with matched (bool), confidence (0.0-1.0), and detailed reasoning.
"""


def create_cve_correlation_agent(
    workspace_tools: list | None = None,
    llm: LLM | None = None,
    max_iter: int = 10,
    verbose: bool = True,
) -> Agent:
    """Create the CVECorrelation agent.

    Args:
        workspace_tools: File I/O tools for reading/writing workspace artifacts.
        llm: Optional pre-configured LLM; defaults to config-driven selection.
        max_iter: Maximum agent iterations.
        verbose: Enable verbose logging.
    """
    from crewai import Agent

    from patchpoc.config.llm_config import get_llm

    return Agent(
        role=ROLE,
        goal=GOAL,
        backstory=BACKSTORY,
        tools=list(workspace_tools or []),
        llm=llm or get_llm("cve_correlation"),
        verbose=verbose,
        allow_delegation=False,
        max_iter=max_iter,
    )
