"""CVECorrelation Task — match findings against CVE metadata."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import CVEMatch

DESCRIPTION = """\
Correlate vulnerability analysis findings with known CVE metadata. Determine \
whether the identified code changes match the CVE description, CWE classification, \
and severity.

PRIMARY OBJECTIVE:
Produce a CVEMatch result with a confidence-scored determination of whether the \
analysis findings correspond to the given CVE.

INPUT:
• VulnerabilityFinding entries from the VulnClassifier's output
• CVE identifier: {{cve_id}}

CVE INTELLIGENCE (pre-fetched — do NOT call get_cve_detail yourself):
{{cve_context}}

HARD REQUIREMENTS:
• You MUST compare each finding against the CVE description.
• You MUST check CWE alignment (exact, parent/child, or mismatch).
• You MUST assess CVSS delta between estimated and official scores.
• You MUST produce a CVEMatch with matched, confidence, and reasoning.

CORRELATION PROCEDURE:

Step 1 — DESCRIPTION MATCH:
  Compare the vulnerability type, affected component, and root cause from \
  findings against the CVE description. Score alignment:
  • Strong match: same vulnerability class + same component
  • Partial match: same vulnerability class, different component detail
  • Weak match: related but different vulnerability class

Step 2 — CWE MATCH:
  Compare discovered CWE against official CVE CWE(s):
  • Exact match: high confidence boost (+0.2)
  • Parent/child CWE: moderate boost (+0.1)
  • Different family: investigate discrepancy

Step 3 — SEVERITY CORRELATION:
  Compare estimated CVSS against official score:
  • Delta < 1.0: good agreement
  • Delta 1.0–2.0: minor discrepancy, note in reasoning
  • Delta > 2.0: significant discrepancy, investigate

Step 4 — REFERENCE VALIDATION:
  If CVE references include patch commits or advisories, check that:
  • Referenced functions match the analyzed functions
  • Advisory descriptions align with the exploitation path found

Step 5 — OUTPUT:
  Produce a CVEMatch with:
  • matched: True if the primary finding corresponds to the CVE
  • confidence: 0.0–1.0 based on Steps 1–4
  • matched_finding: function name of the best-matching finding
  • reasoning: detailed explanation of match/mismatch
  • cwe_match: whether CWEs align
  • cvss_delta: difference between estimated and official CVSS

SELF-CHECK BEFORE FINISHING:
□ Did I compare findings against the CVE description?
□ Did I check CWE alignment?
□ Did I assess CVSS delta?
□ Is the reasoning detailed enough to be defensible?
If any answer is NO, go back and improve before finishing.
"""

EXPECTED_OUTPUT = (
    "A schema-valid CVEMatch with matched (bool), confidence (0.0-1.0), "
    "matched_finding (function name), reasoning (detailed explanation), "
    "cwe_match (bool), and cvss_delta (float)."
)


def create_cve_correlation_task(
    agent: Agent,
    vuln_classification_task: Task,
) -> Task:
    """Create the CVECorrelation task.

    Args:
        agent: The CVECorrelation agent.
        vuln_classification_task: Upstream task with VulnAnalysisResult output.

    Returns:
        Task with output_json=CVEMatch.
    """
    from crewai import Task

    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[vuln_classification_task],
        output_json=CVEMatch,
    )
