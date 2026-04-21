"""DiffTriage Task — rank changed functions by suspicion score."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import DiffCheckResult

DESCRIPTION = """\
Consume BinDiff function match results and produce a ranked list of candidate \
functions ordered by suspicion score.

PRIMARY OBJECTIVE:
Triage ALL matched function pairs from BinDiff output. Filter out noise (compiler \
artifacts, cosmetic changes) and rank the remaining candidates by likelihood of \
containing a security-relevant patch.

INPUT:
• Vulnerable binary CodeQL database: {vuln_db}
• Patched binary CodeQL database: {patched_db}
• BinDiff results (function correspondence table with similarity scores)

HARD REQUIREMENTS (your output will be REJECTED if these are not met):
• You MUST process every function pair from the BinDiff results.
• You MUST produce at least 1 CandidateFunction in the output.
• You MUST filter out compiler artifacts and cosmetic-only changes.
• You MUST rank candidates by suspicion score (highest first).

TRIAGE PROCEDURE:

Step 1 — LOAD DIFF RESULTS:
  Use BinDiff tools to retrieve the function correspondence table.
  For each matched pair, record: function name, similarity score, matched status.

Step 2 — FILTER:
  EXCLUDE the following (do not include in output):
  • Functions with similarity >= 0.99 (cosmetic-only)
  • Compiler artifacts: _start, _init, _fini, __libc_csu_init, __libc_csu_fini, \
    .plt entries, frame_dummy, register_tm_clones, deregister_tm_clones
  • Standard library wrappers with no meaningful changes

Step 3 — SCORE each remaining function:
  Assign a suspicion score (0.0–1.0) based on:
  • Code delta magnitude: (1.0 - similarity_score) as base score
  • Security API boost: +0.15 if function calls malloc/free/memcpy/strcpy/sprintf/system
  • Name signal boost: +0.10 if name contains parse/handle/process/validate/auth/check/verify
  • Control flow delta: +0.10 if new branches or error paths detected
  Cap the final score at 1.0.

Step 4 — INCLUDE UNMATCHED:
  Functions present in only one binary (added or removed by patch) should be \
  included as UnmatchedFunction entries. These may represent new security code.

Step 5 — RANK AND OUTPUT:
  Sort candidate_functions by suspicion score descending.
  Write a concise summary describing the overall patch scope.

SELF-CHECK BEFORE FINISHING:
□ Did I process all function pairs from BinDiff?
□ Did I filter out compiler artifacts and cosmetic changes?
□ Did I produce at least 1 CandidateFunction?
□ Are candidates ranked by suspicion score (highest first)?
If any answer is NO, go back and fix before finishing.
"""

EXPECTED_OUTPUT = (
    "A DiffCheckResult with candidate_functions ranked by suspicion score "
    "(highest first), unmatched_functions for added/removed functions, and "
    "a concise summary of the patch scope."
)


def create_diff_triage_task(
    agent: Agent,
) -> Task:
    """Create the DiffTriage task.

    Args:
        agent: The DiffTriage agent.

    Returns:
        Task with output_json=DiffCheckResult.
    """
    from crewai import Task

    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        output_json=DiffCheckResult,
    )
