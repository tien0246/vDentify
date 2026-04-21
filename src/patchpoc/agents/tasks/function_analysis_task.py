"""FunctionAnalysis Task — deep-dive a single function pair."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import DeepAnalysisResult

DESCRIPTION = """\
Perform exhaustive differential analysis of candidate function pairs. For each \
function, produce a DeepAnalysisEntry covering structural diffs, semantic \
classification, call chain tracing, and memory lifetime analysis.

PRIMARY OBJECTIVE:
Analyze EVERY candidate function provided by the triage step. Produce a unified \
DeepAnalysisEntry per function that captures BOTH the code-level changes AND the \
full source→sink data flow context needed for vulnerability classification.

INPUT:
• Candidate functions from the DiffTriage Agent's output (ranked by suspicion)
• Vulnerable CodeQL database: {{vuln_db}}
• Patched CodeQL database: {{patched_db}}
• CVE ID (if provided): {{cve_id}}

CVE INTELLIGENCE (pre-fetched — do NOT call get_cve_detail yourself):
{{cve_context}}

HARD REQUIREMENTS (your output will be REJECTED if these are not met):
• You MUST produce at least 1 DeepAnalysisEntry for EVERY candidate function.
• You MUST make at least 3 tool calls PER function (vuln context + patched \
  context + at least 1 caller/callee trace).
• For security-relevant functions: query get_function_context on BOTH databases.
• Each security-relevant entry MUST have at least 1 DataFlowPath.
• An output with 0 DeepAnalysisEntry entries is NEVER acceptable.

ANALYSIS PROCEDURE:

Step 1 — STRUCTURAL COMPARISON:
  Compare vuln_decompiled_code vs patched_decompiled_code line by line.
  Identify: added/removed branches, modified call arguments, new error paths, \
  changed memory operations.

Step 2 — SEMANTIC CLASSIFICATION:
  Classify each change: bounds checking, null-pointer guard, integer overflow \
  check, memory lifetime fix, input validation, error-path hardening.

Step 3 — CALL CHAIN TRACING (Tool Calls Required):
  For each security-relevant function:
  • UPWARD: trace_callers(database_path={{vuln_db}}, function_name=<name>, max_depth=5)
  • DOWNWARD: trace_callees(database_path={{vuln_db}}, function_name=<name>, max_depth=5)
  Record all explored callers and callees in the entry.

Step 4 — MEMORY LIFETIME ANALYSIS:
  For functions touching memory lifecycle (malloc, free, realloc, delete):
  • Trace pointer origin
  • Map pointer lifetime in vuln version
  • Identify what the patch changes about pointer lifetime

Step 5 — CROSS-FUNCTION CORRELATION:
  After analyzing each function individually, correlate across functions:
  • Object lifecycle: which function allocates, frees, uses?
  • Shared state: do multiple patched functions access the same data?
  • Ordering: does the patch change operation order across functions?

Step 6 — DATA FLOW PATH CONSTRUCTION:
  For each source→sink combination, construct a DataFlowPath:
  • source_function, sink_function, call_chain, taint_description, confidence

CONSTRAINTS:
• No vulnerability scoring (no CVSS in this task — that's for the classifier).
• No fabricated control-flow or data-flow claims.
• If evidence is insufficient, set needs_more_context=True instead of guessing.

SELF-CHECK BEFORE FINISHING:
□ Did I produce at least 1 DeepAnalysisEntry for every candidate function?
□ Did I make at least 3 tool calls per function?
□ Does each security-relevant entry have at least 1 DataFlowPath?
□ Did I correlate findings across functions for multi-function vulns?
If any answer is NO, go back and investigate more before finishing.
"""

EXPECTED_OUTPUT = (
    "A schema-valid DeepAnalysisResult containing DeepAnalysisEntry items that "
    "capture both code-level differential analysis (change descriptions, security "
    "relevance, reasoning) and deep call chain research (data flow paths, explored "
    "callers/callees, interesting patterns, summaries) for each candidate function."
)


def create_function_analysis_task(
    agent: Agent,
    diff_triage_task: Task,
) -> Task:
    """Create the FunctionAnalysis task.

    Args:
        agent: The FunctionAnalyst agent.
        diff_triage_task: Upstream task with DiffCheckResult output.

    Returns:
        Task with output_json=DeepAnalysisResult.
    """
    from crewai import Task

    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[diff_triage_task],
        output_json=DeepAnalysisResult,
    )
