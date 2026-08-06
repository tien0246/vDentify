"""Task definitions for the vDentify agent pipeline."""

from vdentify.agents.tasks.report_writing_task import create_report_writing_task

# Appended to the two tasks that have no guardrail: correlation and report writing.
# Every task uses output_pydantic, so a Final Answer carrying commentary, echoed tool
# results, markdown fences, or two concatenated objects fails CrewAI's parser. The
# investigation and classification tasks re-prompt on an untyped answer through
# vdentify.agents.crew._typed_output_guardrail; these two have no such recovery, so
# they state the requirement in prose.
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
    "JSON_OUTPUT_CONSTRAINT",
    "create_report_writing_task",
]
