"""Task definitions for the PatchPOC agent pipeline."""

from patchpoc.agents.tasks.diff_check_task import create_diff_check_task
from patchpoc.agents.tasks.codeql_query_task import create_codeql_query_task
from patchpoc.agents.tasks.code_analysis_task import create_code_analysis_task
from patchpoc.agents.tasks.vuln_analysis_task import create_vuln_analysis_task
from patchpoc.agents.tasks.report_writing_task import create_report_writing_task

__all__ = [
    "create_diff_check_task",
    "create_codeql_query_task",
    "create_code_analysis_task",
    "create_vuln_analysis_task",
    "create_report_writing_task",
]
