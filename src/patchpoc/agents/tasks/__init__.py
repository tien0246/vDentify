"""Task definitions for the PatchPOC agent pipeline."""

from patchpoc.agents.tasks.codeql_query_task import create_codeql_query_task
from patchpoc.agents.tasks.code_analysis_task import create_code_analysis_task
from patchpoc.agents.tasks.vuln_analysis_task import create_vuln_analysis_task
from patchpoc.agents.tasks.report_writing_task import create_report_writing_task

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
    "create_codeql_query_task",
    "create_code_analysis_task",
    "create_vuln_analysis_task",
    "create_report_writing_task",
    "JSON_OUTPUT_CONSTRAINT",
]
