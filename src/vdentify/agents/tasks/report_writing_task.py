"""Report Writing Task - synthesize findings into a structured report."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from vdentify.schemas.models import VulnerabilityReport

DESCRIPTION = """\
Synthesize ALL upstream analysis artifacts into a comprehensive, publication-quality \
vulnerability report conforming to the supplied report schema.

PRIMARY OBJECTIVE:
Generate a final report that is schema-correct, evidence-consistent, and actionable \
for both engineering and security stakeholders.

INPUT ARTIFACTS:
• VulnAnalysisResult — classified findings with CWE, CVSS, and exploitability. \
  Supplied as the upstream task's output.
• DiffCheckResult — patch scope, candidate function list, summary. Produced \
  deterministically by the BinDiff stage:
{diff_check_json}
• DeepAnalysisResult — one entry per analyzed function, each carrying \
  change_description, evidence-backed reasoning, interesting_patterns, and summary. \
  It contains no call chains, data-flow paths, or security disposition — those live \
  only on the VulnAnalysisResult findings. Produced deterministically by the \
  candidate pipeline:
{deep_analysis_json}

CONSTRAINTS:
• Never invent findings, addresses, CWE IDs, CVSS metrics, scores, or attack vectors.
• Preserve cvss_metrics exactly; application code computes cvss_estimate and severity.
• Preserve the classified values from VulnAnalysisResult. Candidate-level CWE and
  vulnerability wording may have been refined by that classification stage.
• If uncertainty exists, phrase it explicitly in assessment/correlation text.
• Treat verified=true findings as confirmed vulnerabilities. Treat verified=false
  findings as suspected vulnerabilities that require more static evidence. Never
  describe or count a suspected finding as confirmed.
• Keep observed effects separate from stronger possible outcomes. Describe an outcome
  as demonstrated only when upstream evidence establishes every required primitive;
  otherwise record the evidence gap.

REPORT STRUCTURE:

1. EXECUTIVE SUMMARY (executive_summary):
   Write 3-5 sentences covering:
   • How many functions were analyzed and how many security-relevant changes found
   • The most severe vulnerability type and its CVSS score
   • Overall risk level (Critical/High/Medium/Low)
   • One-sentence recommendation

2. BINARY INFO (binary_info):
   Describe the target binary: what software it is (if determinable from function \
   names, strings, or metadata), its extracted format and architecture when \
   available, and the scope of the patch. Do not assume a format or architecture.

3. FINDINGS (findings):
   Create one VulnerabilityReportEntry per VulnerabilityFinding, in the same order.
   Copy every field through verbatim. Do not reword, summarize, improve, extend, or
   reconcile any of them.

   Only these three are yours to get right. Every other field on a standalone finding \
is re-pinned from its source candidate after you answer, and severity and \
cvss_estimate are recomputed from cvss_metrics, so rewording them changes nothing \
except whether this entry can still be matched to its source at all:
   • function_address: exact hex address from the finding — this is the match key. \
The function's name is re-pinned from the source, so the address is what has to be \
exact; a name you retype cannot repair a wrong address and a wrong name cannot spoil \
a right one.
   • patch_description: the one field you author. Create a PatchDescription with:
     - what_changed: describe the code modification (from DeepAnalysisResult).
       Match to the DeepAnalysisEntry with the same function_name. If multiple
       entries affect the same function, use the entry whose evidence corresponds
       to the classified finding.
     - how_it_fixes: explain the evidence-backed security mechanism
   • correlated_from: copy the finding's list exactly. It is empty for a standalone
     single-function finding, which is the normal case. Never add or remove a
     component, and never invent one.

   Two cautions about fields you are copying rather than choosing, because the \
narrative sections below must not overstate them. call_chain is an ordered \
reachability path, not value flow. source_function and sink_function record where \
external influence enters and where the relevant operation occurs; a static edge is \
not proof of attacker control, so never describe either as demonstrated taint.

4. RISK ASSESSMENT (overall_risk_assessment):
   Provide a holistic risk evaluation:
   • Aggregate confirmed severity from verified findings only
   • Discuss suspected findings separately and state their missing evidence
   • Assess whether vulnerabilities can be chained for greater impact
   • Consider the attack surface (remote vs local, authenticated vs unauth)
   • Note any mitigating factors

5. RECOMMENDATIONS (recommendations):
   Provide actionable, prioritized remediation steps derived from THIS run's
   findings. Applying the analyzed patch is always the first recommendation.
   Every further step must name the finding or evidence gap that motivates it:
   • Derive hardening advice from the finding's own root_cause and
     exploitation_primitive — recommend a mitigation only when the recorded
     primitive is one it actually constrains.
   • Derive audit scope from feature_context, naming the affected subsystem.
   • For a suspected (verified=false) finding, recommend the specific evidence
     that would confirm or dismiss it.
   Do not recommend generic platform hardening, monitoring, or detection controls
   that no finding's evidence connects to. If a finding supports no
   recommendation beyond applying the patch, say nothing further about it.

DATA INTEGRITY RULES:
• NEVER fabricate data that wasn't provided by upstream agents
• Function names, addresses, verification state, CWE IDs, CVSS metrics, scores, and \
  correlated_from components MUST exactly match the VulnAnalysisResult findings
• If the Vuln Analysis Agent found 0 vulnerabilities, the report should reflect \
  that with total_findings=0 and an appropriate executive summary
• The total_findings count MUST equal the length of the findings list
• Cross-reference the DiffCheckResult summary to ensure the binary_info and \
  executive_summary are consistent with the actual patch scope

DEFINITION OF DONE:
• total_findings equals len(findings).
• Executive summary and overall risk reflect actual finding severities.
• Each finding has complete patch_description.what_changed and patch_description.how_it_fixes.
• Output validates cleanly against the supplied report schema.
• Preserve evidence gaps and confidence from upstream findings; do not fill missing
  fields with speculative details.
"""

EXPECTED_OUTPUT = (
    "A schema-valid vulnerability report with coherent executive summary, binary "
    "context, complete finding entries, risk assessment, "
    "and prioritized remediation recommendations, all consistent with upstream data."
)


def create_report_writing_task(
    agent: Agent,
    vuln_analysis_task: Task,
    deep_analysis_json: str,
    diff_check_json: str,
) -> Task:
    """Create the Report Writing task.

    Only the classified findings arrive through CrewAI's task context, because
    only they are produced by an LLM stage. The deep analyses and the BinDiff
    result are deterministic, so they are substituted into the instructions as
    values rather than wrapped in placeholder tasks carrying a hand-assigned
    ``TaskOutput``.

    Args:
        agent: The Report Writer agent.
        vuln_analysis_task: Upstream vulnerability analysis task.
        deep_analysis_json: Serialized ``DeepAnalysisResult`` for report context.
        diff_check_json: Serialized ``DiffCheckResult`` for report context.

    """
    from crewai import Task

    from vdentify.agents.tasks import JSON_OUTPUT_CONSTRAINT

    return Task(
        description=DESCRIPTION.format(
            deep_analysis_json=deep_analysis_json,
            diff_check_json=diff_check_json,
        )
        + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[vuln_analysis_task],
        output_pydantic=VulnerabilityReport,
    )
