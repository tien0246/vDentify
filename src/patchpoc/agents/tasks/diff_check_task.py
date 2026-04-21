"""Diff Check Task — analyze BinDiff results to find candidate functions."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import DiffCheckResult

DESCRIPTION = """\
Analyze the BinDiff comparison results to identify functions that were \
meaningfully modified between the vulnerable and patched binaries. \
{cve_id}

INPUT ARTIFACTS:
• BinDiff results file: {diff_path}
• Vulnerable BinExport: {vuln_export}
• Patched BinExport: {patched_export}
• Maximum candidates to return: {count}

PROCEDURE:

Step 1 — Survey the patch scope:
  Call get_diff_summary({diff_path}) to obtain overall metrics: total function \
  counts, similarity, confidence, and match statistics. This tells you whether \
  the patch is narrow (1-3 functions) or broad (dozens).

Step 2 — Retrieve matched function pairs:
  Call list_matched_functions({diff_path}, {vuln_export}, {patched_export}, \
  count={count}) to get function pairs sorted by (-confidence, +similarity). \
  This ordering surfaces high-confidence matches with the most code changes first.

Step 3 — Filter and triage:
  From the matched list, select functions where:
  • confidence ≥ 0.6 (BinDiff is reasonably certain these are the same function)
  • similarity < 0.95 (non-trivial code differences exist)
  Deprioritize or exclude:
  • Compiler-generated functions: _start, __libc_csu_init, .plt stubs, \
    __do_global_dtors_aux, register_tm_clones, frame_dummy
  • Functions with very small size (< 10 instructions) unless similarity is \
    very low (< 0.5), which may indicate a complete rewrite

Step 4 — Check for unmatched functions:
  Call list_unmatched_functions({diff_path}, {vuln_export}, {patched_export}) \
  to identify functions present in only one version. New functions in the patched \
  binary may be added security logic; removed functions may indicate dead code \
  elimination after a fix.

Step 5 — Compose the result:
  Return a DiffCheckResult with:
  • total_functions: total matched function count from the summary
  • candidate_functions: top {count} prioritized CandidateFunction entries
  • summary: 2-3 sentence description of the patch scope and affected subsystems
"""

EXPECTED_OUTPUT = (
    "A DiffCheckResult containing the total matched function count, a prioritized "
    "list of up to {count} candidate function pairs (with names, addresses, "
    "similarity, and confidence scores), and a brief summary describing the "
    "overall patch scope and which subsystems were modified."
)


def create_diff_check_task(agent: Agent) -> Task:
    """Create the Diff Check task."""
    from crewai import Task

    return Task(
        description=DESCRIPTION,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        output_pydantic=DiffCheckResult,
    )
