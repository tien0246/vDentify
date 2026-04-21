"""Code Analysis Task - differential analysis of decompiled pseudo-code."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import CodeAnalysisResult

DESCRIPTION = """\
Perform detailed side-by-side differential analysis of the decompiled C \
pseudo-code for each candidate function, comparing the vulnerable version \
against the patched version.

PRIMARY OBJECTIVE:
Identify and explain code-level changes and classify each change as security- \
relevant or benign with evidence-backed reasoning. This task does NOT assign \
CWE/CVSS; it prepares high-quality inputs for vulnerability classification.

INPUT:
• FunctionContext entries from the CodeQL Query Agent, each containing paired \
  decompiled code, callers, callees, and string references.
• CVE ID (if provided): {cve_id}

HARD REQUIREMENTS (your output will be REJECTED if these are not met):
• You MUST produce at least 1 CodeChange entry for EVERY FunctionContext provided.
• You MUST examine the decompiled code diff for each function — do not skip any.
• You MUST use tools (get_function_context, web_search) at least 2 times to \
  gather additional context for the most security-relevant changes.
• An output with 0 CodeChange entries is NEVER acceptable.

CONSTRAINTS:
• No vulnerability scoring here (no CVSS assignment in this task).
• No fabricated control-flow or data-flow claims.
• If evidence is insufficient, set needs_more_context=True instead of guessing.

CVE-GUIDED PRIORITIZATION:
If a CVE ID is provided, you MUST prioritize findings that match the CVE's \
vulnerability pattern. For example, if the CVE describes a "heap buffer \
overflow in string processing", focus first on functions with buffer/string \
operations that had bounds checks added. Changes that match the CVE description \
should ALWAYS be marked is_security_relevant = True with high confidence.

ANALYSIS PROCEDURE:

For EACH function with extracted context:

Step 1 - Structural Comparison:
  Carefully compare vuln_decompiled_code vs patched_decompiled_code line by line.
  Identify every difference:
  • Added statements (new lines in patched, absent in vuln)
  • Removed statements (lines in vuln, absent in patched)
  • Modified statements (same location, different logic)
  • Reordered statements (same logic, different position)

Step 2 - Change Classification:
  For each identified difference, classify its nature:

  SECURITY-RELEVANT CHANGES (is_security_relevant = True):
  • Bounds check added: e.g., `if (len > MAX_SIZE)` before a buffer operation
  • NULL pointer guard: e.g., `if (ptr == NULL) return ERROR;`
  • Integer overflow check: e.g., `if (a + b < a)` or cast from int to size_t
  • Memory safety fix: changed malloc size calculation, added free() in error \
    path, fixed double-free by nullifying pointer after free
  • Input validation: added sanitization, encoding, length check on user input
  • Error-path hardening: added cleanup/rollback in error branches that previously \
    leaked resources or left objects in inconsistent state
  • Permission/authentication check: added authorization verification
  • Crypto fix: changed algorithm, key size, or removed hardcoded secrets

  BENIGN CHANGES (is_security_relevant = False):
  • Code refactoring: variable rename, function extraction, code movement
  • Optimization: loop unrolling, constant folding, inlining
  • Logging/debug: added or removed debug prints
  • Cosmetic: whitespace, comment changes (artifact of decompilation)
  • Compiler artifact: different register allocation, instruction scheduling

Step 3 - Contextual Assessment (Source-Sink Data Flow):
  Analyze the function's position in the data flow path:
  • SOURCE IDENTIFICATION: Using the caller_chain, determine if this function \
    processes data originating from external/untrusted input. Look for I/O \
    functions (recv, read, fread, accept, getenv) in the caller chain.
  • SINK IDENTIFICATION: Using the callee_chain, determine if data flows to \
    dangerous operations. Look for memory operations (memcpy, malloc, free), \
    command execution (system, exec), or output (write, send) in the callee chain.
  • DATA FLOW PATH: Describe how attacker-controlled data flows from the source \
    through this function to the sink. Which variables carry the tainted data? \
    What transformations occur along the path?
  • TAINT PERSISTENCE: Does the patch break the taint path (e.g., adds validation \
    that prevents tainted data from reaching the sink), or does it sanitize the \
    data at the sink (e.g., adds bounds check before memcpy)?
  • If caller_chain or callee_chain is empty/partial, note this — the function \
    may still be exploitable through indirect paths not captured in the chain.

Step 4 - MEMORY LIFETIME ANALYSIS (cross-function UAF/double-free detection):
  For EVERY function that touches memory lifecycle operations (malloc, free, \
  realloc, delete, release, unref, put, destroy, close, kfree):

  4a. POINTER ORIGIN: Identify where each pointer variable comes from:
    • Allocated locally (malloc/calloc in this function)
    • Received as parameter (allocated by caller)
    • Retrieved from struct field (e.g., obj->buffer)
    • Returned from a function call

  4b. POINTER LIFETIME IN VULN VERSION:
    • Where is the pointer freed/released? (which function, which path)
    • After the free, is the pointer still accessible? (still in scope, \
      still stored in a struct field, not set to NULL)
    • Could the pointer be used after the free? (subsequent code path \
      dereferences it, passes it to another function, or returns it)

  4c. WHAT THE PATCH CHANGES about pointer lifetime:
    • Added NULL assignment after free? → Fixes dangling pointer
    • Added reference count check before free? → Fixes premature free
    • Moved free to a different location? → Fixes ordering issue
    • Added flag/state check before use? → Prevents use of freed pointer
    • Changed allocation strategy? → Object lifetime restructured

  4d. CROSS-FUNCTION LIFETIME:
    If the pointer is freed in THIS function but allocated/used in OTHER \
    functions (visible in callers/callees), or if the patch adds a check \
    that prevents use of a potentially-freed pointer:
    • Set needs_more_context=True and list the allocation/use functions in \
      additional_functions_needed
    • Alternatively, if you have BinQL tools, query the related functions \
      directly using get_function_context or run_query

  If a function has BOTH free() and pointer-use patterns, this is a STRONG \
  indicator of a UAF fix — mark is_security_relevant = True with high \
  confidence even if the full lifetime is not visible.

Step 5 - Context Gap Identification:
  If a change's security impact depends on a callee's behavior that you cannot \
  determine from the available context:
  • Set needs_more_context = True
  • List the specific function names in additional_functions_needed
  • Explain in reasoning WHY you need that context
  IMPORTANT for UAF: If you see a free() but cannot see where the pointer is \
  used afterward, request the callers of the freeing function and the functions \
  that access the same struct/object.

Step 6 - WEB SEARCH FOR CONTEXT GROUNDING (IF TOOLS AVAILABLE):
  If you have web_search and web_fetch tools, use them for EVERY function \
  being analyzed to ground your analysis with real-world context. If these \
  tools are not available, rely on the decompiled code, call chains, and \
  string references to infer purpose. When tools ARE available:

  6a. IDENTIFY THE FUNCTION'S PURPOSE:
    Use web_search with queries like:
    • "<function_name> source code" — find the original source
    • "<function_name> documentation" — find API/library docs
    • "<binary_name> <function_name> purpose" — understand the subsystem
    If the function name contains a library prefix (e.g., "EVP_", "lua_", \
    "ngx_", "SSL_"), search for that library to understand the subsystem.

  6b. RESEARCH THE VULNERABILITY CONTEXT:
    If you identified a security-relevant change, search for:
    • "<cve_id> advisory" — find vendor security advisories (if CVE provided)
    • "<cve_id> description" — find NVD details about the vulnerability
    • "<vulnerability_type> <subsystem>" — e.g., "use-after-free parser"
    Use web_fetch to read relevant advisory and documentation pages.

  6c. MAP TO APPLICATION FEATURE:
    Use search results to determine what high-level feature the code implements \
    (e.g., "TLS handshake", "JSON parsing", "script compilation", "image decoding"). \
    This context is essential for the Vuln Analysis Agent downstream.

  Do NOT skip web search when available. Even if function names seem familiar, \
  searching confirms your assumptions and may reveal critical context you'd miss.

Step 7 - Document Each Change:
  For each CodeChange entry, provide:
  • function_name: the affected function
  • change_description: precise description of WHAT changed (reference specific \
    variables, conditions, function calls)
  • is_security_relevant: True/False classification
  • reasoning: detailed technical justification citing specific code constructs
  • needs_more_context / additional_functions_needed: if applicable

DEFINITION OF DONE:
• Every analyzed function contributes at least one CodeChange entry.
• Each entry has explicit, testable reasoning tied to observed code deltas.
• needs_more_context is used only when missing context blocks classification.
• Output is schema-valid and directly consumable by Vuln Analysis.

SELF-CHECK BEFORE FINISHING:
Before producing your final output, verify:
□ Did I produce at least 1 CodeChange for every FunctionContext I received?
□ Does each CodeChange reference specific code constructs (variable names, \
  function calls, conditions)?
□ Did I use tools to gather additional context for security-relevant changes?
□ Is my output non-empty (at least 1 CodeChange entry)?
If any answer is NO, go back and analyze more before finishing.

IMPORTANT:
• Be precise - reference specific variable names, line constructs, and operations.
• Do not speculate. If you cannot determine security relevance, mark \
  needs_more_context=True rather than guessing.
• Consider the ABSENCE of code as meaningful - a removed check could indicate \
  the patch ADDED a check that was missing before.
• Remember: you are comparing V_vuln (BEFORE fix) vs V_patched (AFTER fix). \
  The vulnerability exists in V_vuln; the fix is in V_patched.
• BE THOROUGH: Analyze EVERY function provided, not just the first few. \
  Patches often fix multiple bugs across multiple functions. A single patch \
  commit can address 2-5+ distinct security issues.
• When in doubt, lean toward marking a change as is_security_relevant = True \
  with a lower confidence — it is better to surface a potential vulnerability \
  for the Vuln Analysis Agent to evaluate than to silently discard it.
• Look for SUBTLE security patterns: error handling changes, return value \
  checks, initialization of variables, off-by-one fixes, signedness changes, \
  NULL checks — these are often overlooked but indicate real vulnerabilities.
• USE YOUR TOOLS: If you have BinQL tools (get_function_context, run_query), \
  use them PROACTIVELY to query related functions. You have full access to the \
  CodeQL database — do NOT wait for pre-fetched context. When analyzing a function:
  1. Query callers to trace where attacker data enters (source discovery)
  2. Query callees to trace where data flows to dangerous operations (sink discovery)
  3. For UAF analysis, query the functions that allocate, free, and use the same \
     pointer/object
  4. Follow the call chain selectively — only explore functions that are relevant \
     to the security analysis, not every caller/callee
  Be strategic: query 2-5 related functions that matter, not 50 unrelated ones.
• USE WEB SEARCH: For every function, use web_search to look up the function \
  name and understand what subsystem it belongs to. Use web_fetch to read \
  documentation, source code, or vendor advisories. This grounds your analysis \
  in real-world context and prevents misclassification.
• DELEGATE WHEN NEEDED: You can delegate work to coworkers. If you need more \
  decompiled code or call-chain data, delegate to 'Binary Semantic Context \
  Extraction Specialist'. Incorporate the results and continue your analysis.
"""

EXPECTED_OUTPUT = (
  "A schema-valid CodeAnalysisResult containing CodeChange entries that capture "
  "observed vulnerable-versus-patched deltas, security relevance decisions, "
  "evidence-backed reasoning, and explicit context-gap requests where required."
)


def create_code_analysis_task(agent: Agent, codeql_query_task: Task) -> Task:
    """Create the Code Analysis task."""
    from crewai import Task
    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[codeql_query_task],
        output_json=CodeAnalysisResult,
    )
