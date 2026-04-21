"""Deep Analysis Task — combined structural diff + call chain tracing + security classification."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import DeepAnalysisResult

DESCRIPTION = """\
Perform combined deep analysis of ALL patched functions: structural differential \
comparison of decompiled code, deep call chain tracing via tool calls, \
cross-function vulnerability correlation, trigger path analysis, and \
security classification — all in a single pass.

PRIMARY OBJECTIVE:
CRITICAL: Analyze EVERY patched function provided, not just the obvious \
security-relevant ones. Vulnerabilities like UAF/double-free span MULTIPLE \
functions — one function allocates, another frees, a third uses. ALL of \
these get patched. You must understand how they interact, not just classify \
each one in isolation.

For each function, produce a unified DeepAnalysisEntry that captures BOTH \
the code-level changes AND the full source→sink data flow context needed \
for vulnerability verification.

INPUT:
• FunctionContext entries from the CodeQL Query Agent, each containing paired \
  decompiled code, callers, callees, and string references.
• CVE ID (if provided): {cve_id}
• Vulnerable database path: {vuln_db}
• Patched database path: {patched_db}

CVE INTELLIGENCE (pre-fetched — do NOT call get_cve_detail yourself):
{cve_context}

HARD REQUIREMENTS (your output will be REJECTED if these are not met):
• You MUST produce at least 1 DeepAnalysisEntry for EVERY FunctionContext provided.
• You MUST make at least 3 tool calls PER patched function (vuln context + \
  patched context + at least 1 caller/callee trace). With 3+ functions this \
  means 12+ tool calls minimum.
• For EVERY security-relevant function: query get_function_context on BOTH the \
  vulnerable AND patched database to see the actual code diff.
• For suspected UAF/double-free: query ALL functions that touch the same object \
  (allocator, freer, user) in BOTH databases.
• For security-relevant functions, trace at least 2-3 levels of callers AND callees.
• Each security-relevant entry MUST have at least 1 DataFlowPath with source, \
  sink, call chain (≥ 2 entries), and taint_description.
• An output with 0 DeepAnalysisEntry entries is NEVER acceptable.

CONSTRAINTS:
• No vulnerability scoring here (no CVSS assignment in this task).
• No fabricated control-flow or data-flow claims — every function in a chain \
  must come from actual tool query results.
• If evidence is insufficient, set needs_more_context=True instead of guessing.

CVE-GUIDED PRIORITIZATION:
If CVE intelligence is available above, use the official CVE description to \
prioritize your analysis. Changes that match the CVE description should ALWAYS \
be marked is_security_relevant = True with high confidence.

═══════════════════════════════════════════════════════════════════════
ANALYSIS PROCEDURE
═══════════════════════════════════════════════════════════════════════

For EACH function with extracted context, perform all steps:

Step 1 — STRUCTURAL COMPARISON (Differential Analysis):
  Carefully compare vuln_decompiled_code vs patched_decompiled_code line by line.
  Identify every difference:
  • Added statements (new lines in patched, absent in vuln)
  • Removed statements (lines in vuln, absent in patched)
  • Modified statements (same location, different logic)
  • Reordered statements (same logic, different position)

  Classify each change:
  SECURITY-RELEVANT (is_security_relevant = True):
  • Bounds check added, NULL pointer guard, integer overflow check
  • Memory safety fix (malloc size, free ordering, double-free prevention)
  • Input validation, error-path hardening, permission checks
  BENIGN (is_security_relevant = False):
  • Code refactoring, optimization, logging, cosmetic changes

  Write a clear change_description and reasoning for each function.

Step 2 — DEEP CALL CHAIN TRACING (Tool Calls Required):
  For EACH security-relevant function (and at least the top 3 candidates):

  2a. TRACE UPWARD:
    Use trace_callers(database_path={vuln_db}, function_name=<name>, max_depth=5) \
    to discover the full caller graph.
    Then selectively query the most interesting callers with get_function_context:
    • Focus on network handlers, parsers, command processors
    • For each caller, determine which argument carries external data
    • Stop when you reach a known input source (recv, read, main, etc.)

  2b. TRACE DOWNWARD:
    Use trace_callees(database_path={vuln_db}, function_name=<name>, max_depth=5) \
    to discover the full callee graph.
    Then selectively query dangerous callees with get_function_context:
    • Focus on memory operations, exec, free
    • Stop when you reach a known dangerous sink

  Record all explored callers and callees in the entry.

Step 3 — INPUT CONTROLLABILITY & TYPE VERIFICATION (Critical):
  Before marking ANY function as security-relevant, verify the input is \
  actually attacker-controllable. Many "dangerous" functions are false \
  positives because the input type or value range prevents exploitation.

  3a. IDENTIFY THE VULNERABLE PARAMETER:
    In the decompiled code, identify WHICH parameter or variable is \
    involved in the dangerous operation:
    • memcpy(dst, src, len) → which of dst/src/len comes from user input?
    • free(ptr) → where was ptr allocated? Can attacker control timing?
    • system(cmd) → is cmd a user string or a hardcoded constant?

  3b. DETERMINE PARAMETER TYPE via CodeQL:
    Query get_function_context on the CALLERS to see what they pass:
    • char* / void* buffer from network → HIGH controllability
    • size_t derived from parsing → HIGH controllability
    • sizeof(struct) or compile-time constant → NOT controllable
    • enum/bool from a fixed switch → LOW controllability (limited values)

  3c. CHECK FOR SANITIZATION IN THE PATH:
    Use CodeQL to find validation/check functions between source and sink:
    • Functions matching check/valid/bound/limit/clamp/sanitiz
    • If validation exists, analyze whether it can be bypassed
    • If bounds check caps the value, the overflow may not be reachable

  3d. ASSESS VALUE RANGE:
    Can the attacker provide values that ACTUALLY trigger the bug?
    • Buffer overflow: can len exceed buffer_size, or is it capped?
    • Integer overflow: can operands be large enough to wrap?
    • UAF: can attacker control alloc→free→use ordering?
    • Command injection: does the string pass through filtering?

  If controllability is LOW or NONE, the function may still be listed but \
  confidence should be adjusted downward and reasoning must explain why.

Step 4 — SECURITY CLASSIFICATION with Code Evidence:
  For each change identified in Step 1, enrich the classification with the \
  call chain context from Step 2 and type analysis from Step 3:
  • Does the function sit on a path from an input source to a dangerous sink?
  • Does the patch break a taint path (adds validation before sink)?
  • Does the patch fix a memory lifetime issue visible across functions?
  • Is the vulnerable parameter actually controllable by an attacker?
  • Use the CVE intelligence to calibrate: if CVE says UAF, look for \
    memory lifecycle patterns first.

Step 5 — CROSS-FUNCTION VULNERABILITY CORRELATION:
  After analyzing each function individually, correlate findings across functions:

  • OBJECT LIFECYCLE: For any memory object (struct, buffer, handle):
    - Which function ALLOCATES it?
    - Which function FREES/RELEASES it?
    - Which function USES it after the free call could happen?
    - Use get_function_context on ALL three functions (alloc, free, use)

  • SHARED STATE: Do multiple patched functions access the same:
    - Global variable or struct field?
    - File descriptor, socket, or handle?
    - Reference-counted object?

  • ORDERING DEPENDENCIES: Does the patch change the order of operations
    across functions? (e.g., adds a lock in function A that prevents a
    race with function B)

  • COLLECTIVE PATCH ANALYSIS: What is the OVERALL vulnerability story
    told by ALL the patched functions together? A single function may look
    like a simple cleanup change, but combined with other changes, it reveals
    a UAF or race condition.

  For each cross-function correlation found:
    - Create a SINGLE DeepAnalysisEntry that represents the combined vulnerability
    - Set function_name to the primary vulnerable function
    - Include ALL related functions in the data_flow_paths and callers_explored
    - Set interesting_patterns to describe the cross-function pattern

Step 6 — DATA FLOW PATH CONSTRUCTION:
  For each source→sink combination discovered, construct a DataFlowPath:
  • source_function: the external input entry point
  • sink_function: the dangerous operation
  • call_chain: complete ordered path from source to sink
  • taint_description: HOW the data flows at each hop, e.g.:
    "recv() reads user_buf → parse_cmd(user_buf) extracts cmd.length \
    → process(cmd) passes cmd.length to memcpy() without bounds check"
  • confidence: 0.9+ if fully traced, 0.6-0.8 if some hops inferred

  Compare vuln vs patched paths: does the patch add validation along the path?

Step 7 — MEMORY LIFETIME ANALYSIS (cross-function UAF/double-free):
  For functions touching memory lifecycle (malloc, free, realloc, delete, etc.):
  • Trace pointer origin (allocated locally, parameter, struct field)
  • Map pointer lifetime in vuln version (where freed, still accessible?)
  • Identify what the patch changes about pointer lifetime
  • For cross-function lifetime issues, query related functions via tools

Step 8 — PATTERN RECOGNITION & SUMMARY:
  Record interesting_patterns for each function:
  • "malloc in caller A, free in callee B, pointer reused → potential UAF"
  • "sprintf(stack_buf, user_fmt, ...) → format string vulnerability"
  • "Integer multiply overflow: alloc_size = count * elem_size unchecked"

  Write a concise summary covering attack surfaces, most dangerous paths, \
  likely exploitation scenario, and what the patch fixes.

Step 9 — TRIGGER PATH ANALYSIS (for PoC/exploit):
  For each security-relevant vulnerability, determine HOW an attacker triggers it:

  • ENTRY POINT: What external interface leads to the vulnerable code?
    (HTTP endpoint, CLI command, protocol message, file format field)
    Use trace_callers from the vulnerable function back to the entry point.

  • PREREQUISITE STATE: What state must the program be in?
    (authenticated? specific session state? object allocated but not freed?)
    Look at the callers — do they check conditions before calling the vuln function?

  • TRIGGER SEQUENCE: What specific input/action sequence triggers the bug?
    (e.g., "1. Send SUBSCRIBE command to allocate object → 2. Send UNSUBSCRIBE \
    to free it → 3. Send PUBLISH which still references the freed object")

  • CONTROLLABLE INPUTS: Which bytes/fields in the input does the attacker \
    control? What constraints exist on those fields? (size limits, character \
    filters, encoding requirements)

  Record the trigger analysis in the entry's summary field.

═══════════════════════════════════════════════════════════════════════
OUTPUT FORMAT
═══════════════════════════════════════════════════════════════════════

Produce a DeepAnalysisResult containing DeepAnalysisEntry items.
Set total_functions_explored to the count of unique functions you queried.

Each DeepAnalysisEntry combines:
• change_description + is_security_relevant + reasoning (from code diff)
• data_flow_paths + callers_explored + callees_explored (from call chain tracing)
• interesting_patterns + summary (from pattern recognition)

SELF-CHECK BEFORE FINISHING:
□ Did I produce at least 1 DeepAnalysisEntry for every FunctionContext?
□ Did I make at least 3 tool calls per patched function (12+ total for 4 functions)?
□ Did I query get_function_context on BOTH vuln and patched DBs for security-relevant functions?
□ Does each security-relevant entry have at least 1 DataFlowPath?
□ Did I trace at least 2-3 levels of callers AND callees for security-relevant functions?
□ Does each entry reference specific code constructs in change_description?
□ Did I correlate findings across functions (Step 5) for multi-function vulns?
□ Did I verify input controllability (Step 3) for each security-relevant finding?
□ Did I analyze trigger paths (Step 9) for security-relevant findings?
□ For each "vulnerable" function, can I answer: what specific input bytes trigger this?
If any answer is NO, go back and investigate more before finishing.
"""

EXPECTED_OUTPUT = (
    "A schema-valid DeepAnalysisResult containing DeepAnalysisEntry items that "
    "capture both code-level differential analysis (change descriptions, security "
    "relevance, reasoning) and deep call chain research (data flow paths, explored "
    "callers/callees, interesting patterns, summaries) for each candidate function."
)


def create_deep_analysis_task(
    agent: "Agent",
    codeql_query_task: "Task",
) -> "Task":
    """Create the Deep Analysis task (merged function research + code analysis).

    Args:
        agent: Deep Code Analyst agent.
        codeql_query_task: Upstream task with CodeQLQueryResult output.

    Returns:
        Task with output_json=DeepAnalysisResult.
    """
    from crewai import Task

    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[codeql_query_task],
        output_json=DeepAnalysisResult,
    )
