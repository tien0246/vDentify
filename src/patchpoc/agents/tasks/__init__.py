"""Task definitions for the PatchPOC agent pipeline."""

from patchpoc.agents.tasks.codeql_query_task import create_codeql_query_task
from patchpoc.agents.tasks.deep_analysis_task import create_deep_analysis_task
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

ITERATION_FEEDBACK_CONTRACT = """

ITERATION FEEDBACK INPUT:
{iteration_feedback}

The value above is a JSON object with this contract:
• contract_version: integer schema version (currently 1)
• iteration: the iteration this task is about to run
• prior_quality_score: previous report score, or null on the first run
• directives: ordered verification questions left unresolved by the prior run
• previous_findings: prior finding identifiers and verification status

Use directives to prioritize evidence collection in this run. They are questions,
not evidence: do not copy them into findings or mark a claim verified unless this
run's typed context or tool results independently support it. An empty directives
list means there is no prior-iteration feedback.
"""

__all__ = [
    "create_codeql_query_task",
    "create_deep_analysis_task",
    "create_vuln_analysis_task",
    "create_report_writing_task",
    # Shared constants
    "JSON_OUTPUT_CONSTRAINT",
    "ITERATION_FEEDBACK_CONTRACT",
]
