"""Report Writing Task - synthesize findings into a structured report."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import VulnerabilityReport

DESCRIPTION = """\
Synthesize ALL upstream analysis artifacts into a comprehensive, publication-quality \
vulnerability report conforming to the VulnerabilityReport Pydantic schema.

PRIMARY OBJECTIVE:
Generate a final report that is schema-correct, evidence-consistent, and actionable \
for both engineering and security stakeholders.

INPUT ARTIFACTS (from context):
• DiffCheckResult: patch scope, candidate function list, summary
• DeepAnalysisResult: detailed code changes with security relevance assessments, \
  data flow paths, call chain research, and pattern analysis
• VulnAnalysisResult: classified findings with CWE, CVSS, exploitability, CVE correlation
• CVE identifier (if provided): {cve_id}

CVE INTELLIGENCE (pre-fetched — do NOT call get_cve_detail yourself):
{cve_context}

CONSTRAINTS:
• Never invent findings, addresses, CWE IDs, CVSS metrics, scores, or attack vectors.
• Preserve cvss_metrics exactly; application code computes cvss_estimate and severity.
• Preserve upstream factual values unless explicitly absent.
• If uncertainty exists, phrase it explicitly in assessment/correlation text.
• Treat verified=true findings as confirmed vulnerabilities. Treat verified=false
  findings as suspected vulnerabilities that require more static evidence. Never
  describe or count a suspected finding as confirmed.
• Do not upgrade a crash/UAF PoC into demonstrated RCE. Without a concrete
  arbitrary-read, arbitrary-write, or control-flow primitive, describe RCE only
  as advisory-reported potential impact and record the evidence gap.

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
   names, strings, or metadata), its extracted format and architecture when \
   available, and the scope of the patch. Do not assume a format or architecture.

3. FINDINGS (findings):
   For EACH VulnerabilityFinding from the Vuln Analysis Agent, create a \
   VulnerabilityReportEntry with:
   • function_name: exact name from the finding
   • function_address: exact hex address from the finding
   • vulnerability_type: from the finding
   • cwe_id: from the finding
   • cve_id: from the finding - set to {cve_id} if the finding corresponds to the \
     input CVE
   • root_cause: from the finding - preserve the specific technical description
   • patch_description: Create a PatchDescription with:
     - what_changed: describe the code modification (from DeepAnalysisResult).
       Match to the DeepAnalysisEntry with the same function_name. If multiple
       entries affect the same function, prefer the one marked is_security_relevant=True.
     - how_it_fixes: explain the security mechanism (e.g., "The added bounds \
       check prevents writes beyond the allocated buffer size")
   • severity: from the finding
   • cvss_estimate: from the finding
   • exploitability: from the finding
   • attack_vectors: from the finding
   • source_function: from the finding — the entry point where attacker data enters
   • sink_function: from the finding — the dangerous operation triggered
   • call_chain: from the finding — ordered reachability path; do not reinterpret it
     as value flow
   • edge_evidence: from the finding — preserve every edge and transition kind
   • ordered_evidence: from the finding — preserve every static event and evidence ID
   • confidence: from the finding — a float between 0.0 and 1.0 indicating
     analysis confidence in this vulnerability (e.g. 0.8 = high). Preserve
     the value exactly as given.
   • feature_context: from the finding — short description of the application
     feature or subsystem this function belongs to (e.g. "Lua script parser",
     "TLS handshake handler"). Preserve the text exactly as given.
   • verified: from the finding — whether the vulnerability was confirmed by
     targeted CodeQL queries (true/false). Preserve exactly.
   • verification_evidence: from the finding — quoted code evidence confirming
     the vulnerability. Preserve the text exactly as given.
   • exploitation_primitive: from the finding — concrete description of the
     attack capability (what attacker controls, what gets corrupted, outcome).
     Preserve the text exactly as given.
    • trigger_analysis: from the finding — how to trigger this vulnerability
      from external input (entry point, prerequisites, input sequence).
      Preserve the text exactly as given.

4. RISK ASSESSMENT (overall_risk_assessment):
   Provide a holistic risk evaluation:
   • Aggregate confirmed severity from verified findings only
   • Discuss suspected findings separately and state their missing evidence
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
   • Set cve_correlation to null. Do not infer or invent a CVE association.

6. RECOMMENDATIONS (recommendations):
   Provide actionable, prioritized remediation steps:
   • Immediate: "Apply the security patch to all deployed instances"
   • Short-term: "Enable ASLR, stack canaries, and CFI if not already active"
   • Long-term: "Conduct a focused code audit of the [affected subsystem]"
   • Monitoring: "Deploy IDS rules to detect exploitation attempts"

DATA INTEGRITY RULES:
• NEVER fabricate data that wasn't provided by upstream agents
• Function names, addresses, CWE IDs, CVSS metrics, and scores MUST exactly match \
  the upstream findings
• Set cve_id on the VulnerabilityReport to "{cve_id}" if provided, else null
• If the Vuln Analysis Agent found 0 vulnerabilities, the report should reflect \
  that with total_findings=0 and an appropriate executive summary
• The total_findings count MUST equal the length of the findings list
• Cross-reference the DiffCheckResult summary to ensure the binary_info and \
  executive_summary are consistent with the actual patch scope
• Populate cve_correlation only when a CVE was supplied; otherwise set it to null

DEFINITION OF DONE:
• total_findings equals len(findings).
• Executive summary and overall risk reflect actual finding severities.
• Each finding has complete patch_description.what_changed and patch_description.how_it_fixes.
• Output validates cleanly against VulnerabilityReport schema.
• Preserve evidence gaps and confidence from upstream findings; do not fill missing
  fields with speculative details.
"""

EXPECTED_OUTPUT = (
    "A schema-valid VulnerabilityReport with coherent executive summary, binary "
    "context, complete finding entries, risk assessment, optional CVE correlation, "
    "and prioritized remediation recommendations, all consistent with upstream data."
)


def create_report_writing_task(
    agent: Agent,
    vuln_analysis_task: Task,
    deep_analysis_task: Task,
    diff_context_task: Task | None = None,
    *,
    include_iteration_feedback: bool = True,
) -> Task:
    """Create the Report Writing task.

    Args:
        agent: The Report Writer agent.
        vuln_analysis_task: Upstream vulnerability analysis task.
        deep_analysis_task: Upstream deep analysis task.
        diff_context_task: Optional task whose output contains the DiffCheckResult.
    """
    from crewai import Task
    from patchpoc.agents.tasks import (
        ITERATION_FEEDBACK_CONTRACT,
        JSON_OUTPUT_CONSTRAINT,
    )

    context = [vuln_analysis_task, deep_analysis_task]
    if diff_context_task:
        context.append(diff_context_task)

    iteration_contract = (
        ITERATION_FEEDBACK_CONTRACT if include_iteration_feedback else ""
    )
    return Task(
        description=DESCRIPTION + iteration_contract + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=context,
        output_pydantic=VulnerabilityReport,
    )
