"""Task definitions for the PatchPOC agent pipeline."""

# --- Existing tasks (preserved for backwards compatibility) ---
from patchpoc.agents.tasks.codeql_query_task import create_codeql_query_task
from patchpoc.agents.tasks.deep_analysis_task import create_deep_analysis_task
from patchpoc.agents.tasks.vuln_analysis_task import create_vuln_analysis_task
from patchpoc.agents.tasks.report_writing_task import create_report_writing_task

# --- New specialized tasks (Stage 5) ---
from patchpoc.agents.tasks.diff_triage_task import create_diff_triage_task
from patchpoc.agents.tasks.function_analysis_task import create_function_analysis_task
from patchpoc.agents.tasks.vuln_classification_task import create_vuln_classification_task
from patchpoc.agents.tasks.cve_correlation_task import create_cve_correlation_task
from patchpoc.agents.tasks.exploit_synthesis_task import create_exploit_synthesis_task

# Shared output constraint appended to every task description that uses output_json.
# Prevents LLMs from echoing tool results, adding explanations, or concatenating
# multiple JSON objects in their Final Answer — which breaks CrewAI's JSON parser.
JSON_OUTPUT_CONSTRAINT = """

OUTPUT FORMAT — CRITICAL:
Your Final Answer MUST be a single, valid JSON object and NOTHING ELSE.
• Do NOT include any text, explanation, or commentary before or after the JSON.
• Do NOT echo tool call results, database paths, or intermediate data.
• Do NOT wrap the JSON in markdown code fences (```json ... ```).
• Do NOT concatenate multiple JSON objects — output exactly ONE object.
• The JSON must conform to the schema specified above.
Violation of these rules will cause a parsing failure.
"""

__all__ = [
    # Existing tasks
    "create_codeql_query_task",
    "create_deep_analysis_task",
    "create_vuln_analysis_task",
    "create_report_writing_task",
    # New specialized tasks
    "create_diff_triage_task",
    "create_function_analysis_task",
    "create_vuln_classification_task",
    "create_cve_correlation_task",
    "create_exploit_synthesis_task",
    # Shared constants
    "JSON_OUTPUT_CONSTRAINT",
]
