"""CodeQL Query Task - extract semantic context for candidate functions."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import CodeQLQueryResult

DESCRIPTION = """\
Retrieve paired semantic context for every candidate function from the BinDiff \
results. This stage performs data collection only; vulnerability analysis and \
call-chain expansion belong to downstream tasks.

PRIMARY OBJECTIVE:
Build one FunctionContext record for every supplied candidate.

INPUT:
• Candidate functions from the Diff Check Agent's output (with similarity scores)
• Functions present on only one side from unmatched_functions
• Full-audit mode: {audit_all}

HARD REQUIREMENTS:
• Investigate every actual BinDiff candidate supplied in context. If BinDiff found
  one changed function, one candidate is the complete patch scope; do not invent
  extra candidates to satisfy a quota.
• Call compare_function_context exactly once per candidate using both BinDiff
  addresses. The tool selects the configured vulnerable and patched databases;
  do not pass database paths. Preserve its complete paired decompilation and
  direct call edges.
• When full-audit mode is true, also query every unmatched function. Pass an
  empty vulnerable selector for an added function or an empty patched selector
  for a removed function; never substitute a same-named function on the other side.
• Produce one FunctionContext for every resolved candidate and, in full-audit
  mode, every resolved unmatched function. Partial one-sided context is valid.
• Do not make any tool call other than the required paired comparison calls.

CONSTRAINTS:
• Do not summarize or paraphrase decompiled code — preserve the full text.
• Do not invent caller/callee/source/sink links that were not observed.
• Leave caller_chain, callee_chain, and string_references empty unless those exact
  fields are present in the paired tool response.
• If data is missing, record partial context rather than expanding the graph.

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
□ Did I query every candidate, including the valid case where there is only one?
□ Did I use the paired comparison result for each candidate?
□ Did I preserve one-sided context for added/removed functions in full-audit mode?
□ Did I avoid all graph-expansion and arbitrary-query calls?
If any answer is NO, go back and query more before finishing.

DEFINITION OF DONE:
• FunctionContext entries for every investigated BinDiff candidate.
• Matched entries preserve both versions; unmatched entries preserve the one
  version that exists without inventing an opposite-side match.
• Chain fields contain no inferred or adjacency-derived paths.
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
    from patchpoc.agents.tasks import (
        ITERATION_FEEDBACK_CONTRACT,
        JSON_OUTPUT_CONSTRAINT,
    )

    context = [diff_context_task] if diff_context_task else []

    return Task(
        description=DESCRIPTION + ITERATION_FEEDBACK_CONTRACT + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=context,
        output_json=CodeQLQueryResult,
    )
