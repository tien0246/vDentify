"""Code Analysis Task — differential analysis of decompiled pseudo-code."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import CodeAnalysisResult

DESCRIPTION = """\
Perform detailed side-by-side differential analysis of the decompiled C \
pseudo-code for each candidate function, comparing the vulnerable version \
against the patched version.

INPUT:
• FunctionContext entries from the CodeQL Query Agent, each containing paired \
  decompiled code, callers, callees, and string references.

ANALYSIS PROCEDURE:

For EACH function with extracted context:

Step 1 — Structural Comparison:
  Carefully compare vuln_decompiled_code vs patched_decompiled_code line by line.
  Identify every difference:
  • Added statements (new lines in patched, absent in vuln)
  • Removed statements (lines in vuln, absent in patched)
  • Modified statements (same location, different logic)
  • Reordered statements (same logic, different position)

Step 2 — Change Classification:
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

Step 3 — Contextual Assessment:
  Consider the function's call graph context:
  • Does this function process external/untrusted input? (Check callers)
  • Does this function call memory-unsafe operations? (Check callees: memcpy, \
    strcpy, sprintf, malloc, free, realloc)
  • Do string references suggest protocol parsing, file handling, or network I/O?

Step 4 — Context Gap Identification:
  If a change's security impact depends on a callee's behavior that you cannot \
  determine from the available context:
  • Set needs_more_context = True
  • List the specific function names in additional_functions_needed
  • Explain in reasoning WHY you need that context

Step 5 — Document Each Change:
  For each CodeChange entry, provide:
  • function_name: the affected function
  • change_description: precise description of WHAT changed (reference specific \
    variables, conditions, function calls)
  • is_security_relevant: True/False classification
  • reasoning: detailed technical justification citing specific code constructs
  • needs_more_context / additional_functions_needed: if applicable

IMPORTANT:
• Be precise — reference specific variable names, line constructs, and operations.
• Do not speculate. If you cannot determine security relevance, mark \
  needs_more_context=True rather than guessing.
• Consider the ABSENCE of code as meaningful — a removed check could indicate \
  the patch ADDED a check that was missing before.
• Remember: you are comparing V_vuln (BEFORE fix) vs V_patched (AFTER fix). \
  The vulnerability exists in V_vuln; the fix is in V_patched.
"""

EXPECTED_OUTPUT = (
    "A CodeAnalysisResult containing a CodeChange entry for each identified "
    "difference. Each entry describes the specific code change, whether it is "
    "security-relevant, detailed reasoning for the classification, and any "
    "requests for additional callee context if needed."
)


def create_code_analysis_task(agent: Agent, codeql_query_task: Task) -> Task:
    """Create the Code Analysis task."""
    from crewai import Task

    return Task(
        description=DESCRIPTION,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[codeql_query_task],
        output_pydantic=CodeAnalysisResult,
    )
