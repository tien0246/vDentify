"""CodeQL Query Task - extract semantic context for candidate functions."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import CodeQLQueryResult

DESCRIPTION = """\
Investigate candidate functions from the BinDiff results to find security-relevant \
changes. Work like a vulnerability researcher: start with the most promising \
candidates, query their context, analyze the differences, and follow leads \
by querying related functions when you find something interesting.

PRIMARY OBJECTIVE:
Selectively query and investigate candidate functions to build FunctionContext \
records for the ones that matter most for security analysis.

INPUT:
• Vulnerable CodeQL database: {vuln_db}
• Patched CodeQL database: {patched_db}
• Candidate functions from the Diff Check Agent's output (with similarity scores)

HARD REQUIREMENTS (your output will be REJECTED if these are not met):
• You MUST query at least 3 candidate functions (both vuln and patched databases).
• You MUST make at least 6 tool calls (get_function_context or run_query).
• You MUST produce FunctionContext entries for every function you queried.
• You MUST NOT stop after querying just 1 function — that is insufficient.

STRATEGY — WORK LIKE A RESEARCHER:

Phase 1 - TRIAGE (pick the best candidates):
  Review the candidate function list from the Diff Check results. Prioritize:
  • Functions with LOW similarity scores (most changed = most likely patched)
  • Functions whose names suggest security-relevant operations (parse, auth, \
    crypt, alloc, free, validate, check, verify, handle, process, read, write)
  • Functions that are NOT compiler artifacts or standard library wrappers
  Select at least the top 3-5 most promising candidates.

Phase 2 - INVESTIGATE EACH SELECTED FUNCTION (repeat for every selected candidate):
  Do NOT skip this phase. For EACH selected function:

  Step 1 - Query BOTH databases (2 tool calls per function):
    Call get_function_context({vuln_db}, "<function_name>") to get vuln version.
    Call get_function_context({patched_db}, "<function_name>") to get patched version.
    You need BOTH versions — without both, downstream diff analysis is impossible.

  Step 2 - Quick diff assessment:
    Compare the vuln and patched decompiled code in your head. Does this look \
    like a security fix? Signs include:
    • Added bounds checks, NULL checks, or input validation
    • Added/changed memory management (malloc, free, realloc)
    • Added error handling or early return
    • Removed dangerous operations (strcpy → strncpy, sprintf → snprintf)
    • Added locking or synchronization

  Step 3 - Deep investigation (for security-relevant functions):
    If the change looks security-relevant, do additional queries:
    a) Trace upward: Query 1-2 callers to find input sources
    b) Trace downward: Query callees to find dangerous sinks
    c) Memory lifecycle: If you see free/alloc/use patterns, query related functions
    d) Build the call chain: source → intermediate → vuln_function → sink

  THEN MOVE TO THE NEXT CANDIDATE. Do not stop after the first function.

Phase 3 - EXPAND (follow leads):
  After investigating all selected candidates:
  • If a function's callers or callees also appear in the candidate list, \
    investigate those next
  • If a security fix spans multiple functions (e.g., UAF where alloc, free, \
    and use are in different functions), query those related functions
  • Stop expanding when you've covered the security-relevant call paths

CONSTRAINTS:
• Do not query more than 15-20 functions total — be selective, not exhaustive.
• Do not summarize or paraphrase decompiled code — preserve the full text.
• Do not invent caller/callee/source/sink links that were not observed.
• If data is missing, record partial context and note the gap.

For each investigated function, create a FunctionContext entry with:
• function_name: primary name from the vulnerable binary
• address: hex address from the vulnerable binary
• vuln_decompiled_code: full decompiled C code from vulnerable version
• patched_decompiled_code: full decompiled C code from patched version
• callers: list of calling function names
• callees: list of called function names
• string_references: string literals referenced by the function
• caller_chain: upward path from input source to this function
• callee_chain: downward path from this function to dangerous sink

SELF-CHECK BEFORE FINISHING:
Before producing your final output, verify:
□ Did I query at least 3 different candidate functions?
□ Did I query BOTH the vuln and patched database for each?
□ Do I have FunctionContext entries with both vuln AND patched decompiled code?
□ For security-relevant functions, did I query at least 1 caller or callee?
If any answer is NO, go back and query more before finishing.

DEFINITION OF DONE:
• FunctionContext entries for at least 3 investigated candidate functions.
• Each entry has BOTH vuln and patched decompiled code (not just one version).
• Security-relevant functions have caller/callee chain information.
• Output is schema-valid and ready for Code Analysis task consumption.
"""

EXPECTED_OUTPUT = (
    "A CodeQLQueryResult containing a FunctionContext entry for each candidate "
    "function. Each entry includes the function name, address, complete decompiled "
    "C pseudo-code from BOTH the vulnerable and patched versions, lists of caller "
    "and callee functions, string literal references, and call chain traces "
    "(caller_chain from input source, callee_chain to dangerous sink)."
)


def create_codeql_query_task(agent: Agent, diff_context_task: Task | None = None) -> Task:
    """Create the CodeQL Query task.

    Args:
        agent: The CodeQL Query agent.
        diff_context_task: Optional task whose output contains the DiffCheckResult
            (candidate functions). When provided, it is used as context so the
            agent knows which functions to query.
    """
    from crewai import Task
    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    context = [diff_context_task] if diff_context_task else []

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=context,
        output_json=CodeQLQueryResult,
    )
