"""VulnClassification Task — classify root cause with CodeQL evidence."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import VulnAnalysisResult

DESCRIPTION = """\
Classify every security-relevant code change from the FunctionAnalyst into formal \
vulnerability findings with CWE identifiers, CVSS scoring, and CodeQL-backed \
evidence verification.

PRIMARY OBJECTIVE:
Produce defensible vulnerability findings with specific CWE mapping, realistic \
CVSS estimates, and concrete exploitability narratives grounded in source→sink \
evidence. Verify each finding against the actual CodeQL database.

INPUT:
• DeepAnalysisEntry items from the FunctionAnalyst's output
• CVE identifier (if provided): {{cve_id}}

CVE INTELLIGENCE (pre-fetched — do NOT call get_cve_detail yourself):
{{cve_context}}

HARD REQUIREMENTS (your output will be REJECTED if these are not met):
• You MUST use tools (get_function_context or run_query) at least 2 times \
  before producing findings.
• You MUST produce at least 1 VulnerabilityFinding with a valid CWE ID.
• You MUST NOT classify a vulnerability without first reading the decompiled \
  code and understanding what the patch actually changed.
• Each finding MUST have verification_evidence with quoted code.

CLASSIFICATION PROCEDURE:

Step 1 — CWE ASSIGNMENT:
  Assign the MOST SPECIFIC applicable CWE ID:
  • Memory safety: CWE-121 (stack BOF), CWE-122 (heap BOF), CWE-125 (OOB read), \
    CWE-787 (OOB write), CWE-416 (UAF), CWE-415 (double free)
  • Integer: CWE-190 (overflow), CWE-191 (underflow), CWE-131 (wrong buffer size)
  • Injection: CWE-78 (command), CWE-89 (SQL), CWE-22 (path traversal)
  • Logic: CWE-476 (NULL deref), CWE-362 (race), CWE-287 (auth bypass)

Step 2 — ROOT CAUSE:
  Describe the SPECIFIC coding error referencing concrete code constructs:
  BAD: "The function has a buffer overflow"
  GOOD: "memcpy() copies user_len bytes into a 256-byte stack buffer without bounds check"

Step 3 — CVSS 3.1 SCORING:
  Compute base score using AV/AC/PR/UI/S/C/I/A metrics. Be conservative.

Step 4 — VERIFICATION (CRITICAL):
  For EACH finding:
  • Query get_function_context on the vulnerable code — QUOTE the vulnerable construct
  • Query the patched code — QUOTE the fix
  • Trace callers to verify attacker reachability
  • Set verified=True only with concrete evidence; fill verification_evidence

Step 5 — EXPLOITABILITY ASSESSMENT:
  • What primitive does the bug give? (crash, info leak, arbitrary r/w, RCE)
  • Is the path reachable from untrusted input?
  • Set exploitation_primitive to a concrete description

Step 6 — CONFIDENCE SCORING:
  • ≥ 0.8: Clear-cut, verified finding
  • 0.5–0.8: Strong evidence, some uncertainty
  • < 0.5: Weak evidence — consider dropping

SELF-CHECK BEFORE FINISHING:
□ Did I use tools at least 2 times to investigate?
□ Does each finding have a specific CWE, root_cause, and verification_evidence?
□ Is CVSS scoring conservative and defensible?
□ Did I produce at least 1 VulnerabilityFinding?
If any answer is NO, go back and investigate more before finishing.
"""

EXPECTED_OUTPUT = (
    "A schema-valid VulnAnalysisResult containing VulnerabilityFinding entries "
    "for classified security-relevant changes, each with specific CWE, root cause, "
    "severity/CVSS estimate, exploitability evidence, verification status with "
    "quoted code, and exploitation primitive."
)


def create_vuln_classification_task(
    agent: Agent,
    function_analysis_task: Task,
) -> Task:
    """Create the VulnClassification task.

    Args:
        agent: The VulnClassifier agent.
        function_analysis_task: Upstream task with DeepAnalysisResult output.

    Returns:
        Task with output_json=VulnAnalysisResult.
    """
    from crewai import Task

    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[function_analysis_task],
        output_json=VulnAnalysisResult,
    )
