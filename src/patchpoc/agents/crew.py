"""CrewAI crew assembly for the PatchPOC multi-agent pipeline.

Assembles the 5 agents and 5 tasks into a sequential crew
with proper context dependencies.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Crew

from patchpoc.agents.diff_check import create_diff_check_agent
from patchpoc.agents.codeql_query import create_codeql_query_agent
from patchpoc.agents.code_analysis import create_code_analysis_agent
from patchpoc.agents.vuln_analysis import create_vuln_analysis_agent
from patchpoc.agents.report_writer import create_report_writer_agent
from patchpoc.agents.tasks import (
    create_code_analysis_task,
    create_codeql_query_task,
    create_diff_check_task,
    create_report_writing_task,
    create_vuln_analysis_task,
)
from patchpoc.config.llm_config import get_config_value

logger = logging.getLogger(__name__)


def create_crew(
    diff_mcp_tools: list | None = None,
    binql_mcp_tools: list | None = None,
    cve_tools: list | None = None,
) -> Crew:
    """Create and configure the PatchPOC analysis crew.

    Args:
        diff_mcp_tools: MCP tools for the Diff Check Agent.
        binql_mcp_tools: MCP tools for the CodeQL Query Agent.
        cve_tools: MCP tools for CVE intelligence enrichment.

    Returns:
        Configured CrewAI Crew ready for kickoff.
    """
    logger.info("Creating PatchPOC analysis crew...")

    if not cve_tools:
        logger.warning(
            "cve_tools not provided — CVE intelligence enrichment will be limited."
        )

    from crewai import Crew, Process

    # Load config values
    max_iter = get_config_value("agent_max_iterations", 15)
    verbose = get_config_value("agent_verbose", True)

    # Create agents with max_iter from config
    diff_check_agent = create_diff_check_agent(diff_mcp_tools, max_iter=max_iter)
    codeql_query_agent = create_codeql_query_agent(binql_mcp_tools, max_iter=max_iter)
    code_analysis_agent = create_code_analysis_agent(max_iter=max_iter)
    vuln_analysis_agent = create_vuln_analysis_agent(cve_tools, max_iter=max_iter)
    report_writer_agent = create_report_writer_agent(max_iter=max_iter)

    # Create tasks with context dependencies
    diff_check_task = create_diff_check_task(diff_check_agent)
    codeql_query_task = create_codeql_query_task(codeql_query_agent, diff_check_task)
    code_analysis_task = create_code_analysis_task(code_analysis_agent, codeql_query_task)
    vuln_analysis_task = create_vuln_analysis_task(vuln_analysis_agent, code_analysis_task)
    report_writing_task = create_report_writing_task(
        report_writer_agent,
        vuln_analysis_task,
        code_analysis_task,
        diff_check_task,
    )

    crew = Crew(
        agents=[
            diff_check_agent,
            codeql_query_agent,
            code_analysis_agent,
            vuln_analysis_agent,
            report_writer_agent,
        ],
        tasks=[
            diff_check_task,
            codeql_query_task,
            code_analysis_task,
            vuln_analysis_task,
            report_writing_task,
        ],
        process=Process.sequential,
        verbose=verbose,
        # Max iterations for feedback loops are handled by CrewAI defaults
        # and can be configured per-agent via max_iter parameter
    )

    logger.info("Crew created with 5 agents and 5 tasks")
    return crew
