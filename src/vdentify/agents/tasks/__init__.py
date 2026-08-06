"""Task definitions for the vDentify agent pipeline."""

from vdentify.agents.tasks.report_writing_task import create_report_writing_task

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

# ITERATION_FEEDBACK_CONTRACT was removed with the report-refinement loop it
# described. The pipeline no longer re-runs the report writer against a prior
# quality score, so nothing populated {iteration_feedback} and the only caller
# opted out of it. Per-candidate evidence rounds carry unresolved questions
# forward instead — see CandidatePipeline and EvidenceRequest.

__all__ = [
    "JSON_OUTPUT_CONSTRAINT",
    "create_report_writing_task",
]
