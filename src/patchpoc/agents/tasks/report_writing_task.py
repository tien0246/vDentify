"""Report Writing Task — synthesize findings into a structured report."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import VulnerabilityReport

DESCRIPTION = """\
Synthesize ALL upstream analysis artifacts into a comprehensive, publication-quality \
vulnerability report conforming to the VulnerabilityReport Pydantic schema.

INPUT ARTIFACTS (from context):
• DiffCheckResult: patch scope, candidate function list, summary
• CodeAnalysisResult: detailed code changes with security relevance assessments
• VulnAnalysisResult: classified findings with CWE, CVSS, exploitability, CVE correlation
• CVE identifier (if provided): {cve_id}

REPORT STRUCTURE:

1. EXECUTIVE SUMMARY (executive_summary):
   Write 3-5 sentences covering:
   • If a CVE was provided ({cve_id}), reference it explicitly
   • How many functions were analyzed and how many security-relevant changes found
   • The most severe vulnerability type and its CVSS score
   • Overall risk level (Critical/High/Medium/Low)
   • One-sentence recommendation
   Example with CVE: "Analysis of the security patch for CVE-2024-1234 between \
   binary versions revealed 3 security-relevant code changes across 8 modified \
   functions. The most severe finding is a heap-based buffer overflow (CWE-122) \
   in parse_header() with an estimated CVSS score of 9.8 (Critical). Immediate \
   patching is recommended."
   Example without CVE: "Patch diffing analysis revealed 2 security-relevant \
   code changes. The most severe is an integer overflow (CWE-190) in \
   process_input() with CVSS 7.5 (High)."

2. BINARY INFO (binary_info):
   Describe the target binary: what software it is (if determinable from function \
   names, strings, or known patterns), architecture (ELF x86_64), and the scope \
   of the patch.

3. FINDINGS (findings):
   For EACH VulnerabilityFinding from the Vuln Analysis Agent, create a \
   VulnerabilityReportEntry with:
   • function_name: exact name from the finding
   • function_address: exact hex address from the finding
   • vulnerability_type: from the finding
   • cwe_id: from the finding
   • cve_id: from the finding — set to {cve_id} if the finding corresponds to the \
     input CVE
   • root_cause: from the finding — preserve the specific technical description
   • patch_description: Create a PatchDescription with:
     - what_changed: describe the code modification (from CodeAnalysisResult)
     - how_it_fixes: explain the security mechanism (e.g., "The added bounds \
       check prevents writes beyond the allocated buffer size")
   • severity: from the finding
   • cvss_estimate: from the finding
   • exploitability: from the finding
   • attack_vectors: from the finding

4. RISK ASSESSMENT (overall_risk_assessment):
   Provide a holistic risk evaluation:
   • Aggregate severity across all findings
   • Assess whether vulnerabilities can be chained for greater impact
   • Consider the attack surface (remote vs local, authenticated vs unauth)
   • Note any mitigating factors

5. CVE CORRELATION (cve_correlation):
   If a CVE ID was provided ({cve_id}):
   • Explain how the binary diff findings correlate with the CVE advisory
   • Do the identified vulnerability types match the official CWE classification?
   • How does your estimated CVSS score compare to the official NVD score?
   • Which specific function(s) contain the vulnerability described in the CVE?
   • Note EPSS score and exploit availability from the upstream analysis
   • Any discrepancies between the CVE description and actual code changes
   If no CVE was provided:
   • Summarize whether any matching CVEs were discovered during analysis
   • Note any exploit intelligence gathered

6. RECOMMENDATIONS (recommendations):
   Provide actionable, prioritized remediation steps:
   • Immediate: "Apply the security patch to all deployed instances"
   • Short-term: "Enable ASLR, stack canaries, and CFI if not already active"
   • Long-term: "Conduct a focused code audit of the [affected subsystem]"
   • Monitoring: "Deploy IDS rules to detect exploitation attempts"

DATA INTEGRITY RULES:
• NEVER fabricate data that wasn't provided by upstream agents
• Function names, addresses, CWE IDs, and CVSS scores MUST exactly match \
  the upstream findings
• Set cve_id on the VulnerabilityReport to "{cve_id}" if provided, else null
• If the Vuln Analysis Agent found 0 vulnerabilities, the report should reflect \
  that with total_findings=0 and an appropriate executive summary
• The total_findings count MUST equal the length of the findings list
• Cross-reference the DiffCheckResult summary to ensure the binary_info and \
  executive_summary are consistent with the actual patch scope
• The cve_correlation field should always be populated — either with CVE \
  comparison data or a note about discovered/undiscovered CVEs
"""

EXPECTED_OUTPUT = (
    "A VulnerabilityReport with: the CVE ID, an executive summary referencing "
    "the CVE, binary metadata, total finding count, a detailed "
    "VulnerabilityReportEntry for each vulnerability (with function info, CWE, "
    "CVE ID, root cause, patch description, CVSS, exploitability, and attack "
    "vectors), an overall risk assessment, CVE correlation analysis, and "
    "prioritized remediation recommendations."
)


def create_report_writing_task(
    agent: Agent,
    vuln_analysis_task: Task,
    code_analysis_task: Task,
    diff_check_task: Task,
) -> Task:
    """Create the Report Writing task."""
    from crewai import Task

    return Task(
        description=DESCRIPTION,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[vuln_analysis_task, code_analysis_task, diff_check_task],
        output_pydantic=VulnerabilityReport,
    )
