"""Crew assembly for the PatchPOC analysis pipeline.

Creates a sequential crew with 4-5 agents depending on CVE mode:

Without CVE (discovery mode):
  DiffTriage → FunctionAnalyst → VulnClassifier → ExploitSynthesis

With CVE (correlation mode):
  DiffTriage → FunctionAnalyst → VulnClassifier → CVECorrelation → ExploitSynthesis
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from crewai import Crew

from patchpoc.agents.cve_correlation import create_cve_correlation_agent
from patchpoc.agents.diff_triage import create_diff_triage_agent
from patchpoc.agents.exploit_synthesis import create_exploit_synthesis_agent
from patchpoc.agents.function_analyst import create_function_analyst_agent
from patchpoc.agents.vuln_classifier import create_vuln_classifier_agent

from patchpoc.agents.tasks.cve_correlation_task import create_cve_correlation_task
from patchpoc.agents.tasks.diff_triage_task import create_diff_triage_task
from patchpoc.agents.tasks.exploit_synthesis_task import create_exploit_synthesis_task
from patchpoc.agents.tasks.function_analysis_task import create_function_analysis_task
from patchpoc.agents.tasks.vuln_classification_task import (
    create_vuln_classification_task,
)

from patchpoc.config.llm_config import get_config_value

logger = logging.getLogger(__name__)

WORKSPACE_INSTRUCTIONS = (
    "\n\nWORKSPACE (persistent file storage):\n"
    "You have access to workspace tools: workspace_write, workspace_read, workspace_list.\n"
    "Save intermediate analysis, web search results, and notes for audit trail.\n"
    "Check workspace_list('.') first to see what previous agents wrote."
)


def create_analysis_crew(
    *,
    binql_mcp_tools: list | None = None,
    diff_mcp_tools: list | None = None,
    workspace_tools: list | None = None,
    cve_mode: bool = False,
    prebuilt_diff_result: Any | None = None,
    prebuilt_codeql_result: Any | None = None,
    prebuilt_deep_analysis: Any | None = None,
    prebuilt_vuln_analysis: Any | None = None,
    task_callback: Any | None = None,
) -> "Crew":
    """Create the analysis crew with the new agent architecture.

    Args:
        binql_mcp_tools: CodeQL database query tools.
        diff_mcp_tools: BinDiff query tools.
        workspace_tools: Sandboxed file I/O tools.
        cve_mode: If True, activate CVECorrelationAgent.
        prebuilt_diff_result: Pre-computed DiffCheckResult (skip DiffTriage).
        prebuilt_codeql_result: Pre-computed CodeQLQueryResult.
        prebuilt_deep_analysis: Pre-computed DeepAnalysisResult.
        prebuilt_vuln_analysis: Pre-computed VulnAnalysisResult.
        task_callback: Optional callback for task completion.

    Returns:
        Configured CrewAI Crew.
    """
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    ws_tools = list(workspace_tools or [])
    max_iter = get_config_value("agent_max_iterations", 15)
    agent_verbose = get_config_value("agent_verbose", True)

    # --- Create agents ---
    diff_triage = create_diff_triage_agent(
        diff_mcp_tools=diff_mcp_tools,
        binql_mcp_tools=binql_mcp_tools,
        workspace_tools=ws_tools,
        max_iter=max_iter // 2,
        verbose=agent_verbose,
    )
    function_analyst = create_function_analyst_agent(
        binql_mcp_tools=binql_mcp_tools,
        workspace_tools=ws_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )
    vuln_classifier = create_vuln_classifier_agent(
        binql_tools=binql_mcp_tools,
        workspace_tools=ws_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )
    exploit_synth = create_exploit_synthesis_agent(
        binql_tools=binql_mcp_tools,
        workspace_tools=ws_tools,
        max_iter=max_iter,
        verbose=agent_verbose,
    )

    cve_agent = None
    if cve_mode:
        cve_agent = create_cve_correlation_agent(
            workspace_tools=ws_tools,
            max_iter=max_iter // 2,
            verbose=agent_verbose,
        )

    # Inject workspace instructions into agent backstories
    if ws_tools:
        agents = [diff_triage, function_analyst, vuln_classifier, exploit_synth]
        if cve_agent:
            agents.append(cve_agent)
        for agent in agents:
            agent.backstory = (agent.backstory or "") + WORKSPACE_INSTRUCTIONS

    # Collect all agents for the crew
    all_agents = [diff_triage, function_analyst, vuln_classifier, exploit_synth]
    if cve_agent:
        all_agents.append(cve_agent)

    # --- Build task chain ---
    tasks: list[Task] = []

    # Task 1: Diff Triage
    if prebuilt_diff_result is not None:
        diff_task = Task(
            description="Pre-computed diff triage.",
            expected_output="DiffCheckResult",
            agent=diff_triage,
        )
        diff_task.output = TaskOutput(
            description=diff_task.description,
            raw=prebuilt_diff_result.model_dump_json(),
            pydantic=prebuilt_diff_result,
            agent="Deterministic Diff Builder",
        )
    else:
        diff_task = create_diff_triage_task(diff_triage)
        tasks.append(diff_task)

    # Task 2: Function Analysis
    if prebuilt_deep_analysis is not None:
        analysis_task = Task(
            description="Pre-computed function analysis.",
            expected_output="DeepAnalysisResult",
            agent=function_analyst,
        )
        analysis_task.output = TaskOutput(
            description=analysis_task.description,
            raw=prebuilt_deep_analysis.model_dump_json(),
            pydantic=prebuilt_deep_analysis,
            agent="Deterministic Analysis Builder",
        )
    else:
        analysis_task = create_function_analysis_task(
            function_analyst,
            diff_task,
        )
        tasks.append(analysis_task)

    # Task 3: Vulnerability Classification
    if prebuilt_vuln_analysis is not None:
        vuln_task = Task(
            description="Pre-computed vulnerability classification.",
            expected_output="VulnAnalysisResult",
            agent=vuln_classifier,
        )
        vuln_task.output = TaskOutput(
            description=vuln_task.description,
            raw=prebuilt_vuln_analysis.model_dump_json(),
            pydantic=prebuilt_vuln_analysis,
            agent="Deterministic Vuln Builder",
        )
    else:
        vuln_task = create_vuln_classification_task(
            vuln_classifier,
            analysis_task,
        )
        tasks.append(vuln_task)

    # Task 4 (optional): CVE Correlation
    cve_task = None
    if cve_mode and cve_agent:
        cve_task = create_cve_correlation_task(
            cve_agent,
            vuln_task,
        )
        tasks.append(cve_task)

    # Task 5: Exploit Synthesis + Report
    exploit_task = create_exploit_synthesis_task(
        exploit_synth,
        vuln_task,
        analysis_task,
        diff_triage_task=diff_task,
        cve_correlation_task=cve_task,
    )
    tasks.append(exploit_task)

    crew = Crew(
        agents=all_agents,
        tasks=tasks,
        process=Process.sequential,
        verbose=False,
        task_callback=task_callback,
    )

    logger.info(
        "Analysis crew created: %d agents, %d tasks, cve_mode=%s",
        len(all_agents),
        len(tasks),
        cve_mode,
    )
    return crew
