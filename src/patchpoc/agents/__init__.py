"""CrewAI agents and tasks for PatchPOC multi-agent analysis."""

# --- Existing agents (preserved for backwards compatibility) ---
from patchpoc.agents.codeql_query import create_codeql_query_agent
from patchpoc.agents.deep_code_analyst import create_deep_code_analyst_agent
from patchpoc.agents.vuln_analysis import create_vuln_analysis_agent
from patchpoc.agents.report_writer import create_report_writer_agent
from patchpoc.agents.crew import create_crew

# --- New specialized agents (Stage 5) ---
from patchpoc.agents.diff_triage import create_diff_triage_agent
from patchpoc.agents.function_analyst import create_function_analyst_agent
from patchpoc.agents.vuln_classifier import create_vuln_classifier_agent
from patchpoc.agents.cve_correlation import create_cve_correlation_agent
from patchpoc.agents.exploit_synthesis import create_exploit_synthesis_agent

__all__ = [
    # Existing agents
    "create_codeql_query_agent",
    "create_deep_code_analyst_agent",
    "create_vuln_analysis_agent",
    "create_report_writer_agent",
    "create_crew",
    # New specialized agents
    "create_diff_triage_agent",
    "create_function_analyst_agent",
    "create_vuln_classifier_agent",
    "create_cve_correlation_agent",
    "create_exploit_synthesis_agent",
]
