"""CrewAI crew assembly for the PatchPOC multi-agent pipeline.

Assembles the 5 agents and 5 tasks into a sequential crew
with proper context dependencies.
"""

import logging

from crewai import Crew, Process

from agents.agents import (
    create_code_analysis_agent,
    create_codeql_query_agent,
    create_diff_check_agent,
    create_report_writer_agent,
    create_vuln_analysis_agent,
)
from agents.tasks import (
    create_code_analysis_task,
    create_codeql_query_task,
    create_diff_check_task,
    create_report_writing_task,
    create_vuln_analysis_task,
)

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
        cve_tools: MCP tools for the Vulnerability Analysis Agent.

    Returns:
        Configured CrewAI Crew ready for kickoff.
    """
    logger.info("Creating PatchPOC analysis crew...")

    # Create agents
    diff_check_agent = create_diff_check_agent(diff_mcp_tools)
    codeql_query_agent = create_codeql_query_agent(binql_mcp_tools)
    code_analysis_agent = create_code_analysis_agent()
    vuln_analysis_agent = create_vuln_analysis_agent(cve_tools)
    report_writer_agent = create_report_writer_agent()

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
        verbose=True,
        # Max iterations for feedback loops are handled by CrewAI defaults
        # and can be configured per-agent via max_iter parameter
    )

    logger.info("Crew created with 5 agents and 5 tasks")
    return crew
