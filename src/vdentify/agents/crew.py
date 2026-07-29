"""CrewAI crew assembly for the vDentify per-candidate analysis pipeline.

Assembles the three LLM stages of the evidence-first pipeline:

- :func:`create_candidate_investigation_crew` — one candidate → evidence analysis
  plus weakness hypotheses (no final CWE),
- :func:`create_candidate_classification_crew` — investigated candidate → findings
  classified against a scoped CWE taxonomy,
- :func:`create_evidence_report_crew` — correlate candidate assessments and write
  the final ``VulnerabilityReport``.

Candidate selection and evidence gathering are deterministic (no LLM) and happen
in ``vdentify.cli`` / ``vdentify.tools`` before these crews run.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
from collections import Counter
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from crewai import Crew, Task

from vdentify.runtime import (
    EventCategory,
    EventStatus,
    current_event_context,
    emit_event,
)
from vdentify.agents.vuln_analysis import create_finding_correlation_agent
from vdentify.agents.report_writer import create_report_writer_agent
from vdentify.agents.tasks import create_report_writing_task
from vdentify.config.llm_config import get_config_value


logger = logging.getLogger(__name__)

_DEEP_ANALYSIS_TOOLS = {
    "get_address_references",
    "get_assembly_diff",
    "get_code_slice",
    "get_callers",
    "get_callees",
    "get_function_types",
    "get_microcode_slice",
    "read_memory",
    "trace_value_flow",
    "verify_call_chain",
}


def _select_tools(tools: list, allowed_names: set[str]) -> list:
    """Select the MCP tools relevant to one analysis stage."""
    return [tool for tool in tools if tool.name in allowed_names]


def _agent_max_iterations() -> int:
    """Return CrewAI's iteration value, treating zero as unbounded."""
    configured = get_config_value("agent_max_iterations", 0)
    return sys.maxsize if configured == 0 else configured


def _agent_verbose() -> bool:
    """Disable CrewAI console rendering in the dedicated structured process."""

    if os.environ.get("VDENTIFY_STRUCTURED_RUNTIME") == "1":
        return False
    return bool(get_config_value("agent_verbose", True))


def _task_completion_callback(output: Any) -> None:
    """Emit a compact task summary without rendering intermediate output."""
    context = current_event_context()
    if not (context.run_id and context.scope_id and context.group):
        return
    pydantic_output = getattr(output, "pydantic", None)
    task_name = getattr(output, "name", None) or "Task"
    agent_name = getattr(output, "agent", "unknown")
    emit_event(
        category=EventCategory.DIAGNOSTIC,
        name="diagnostic.info",
        status=EventStatus.COMPLETED,
        message=f"Task completed: {task_name}",
        data={
            "task_name": task_name,
            "agent_role": str(agent_name),
            "output_type": (
                type(pydantic_output).__name__
                if pydantic_output is not None
                else "raw"
            ),
        },
    )


def create_candidate_investigation_crew(
    evidence: Any,
    work_orders: tuple[Any, ...],
    binql_mcp_tools: list,
    prior_hypotheses: tuple[Any, ...] = (),
) -> tuple["Crew", "Task"]:
    """Investigate one candidate and propose taxonomy hypotheses without findings."""
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    from vdentify.agents.candidate_analyst import create_candidate_analyst
    from vdentify.schemas.models import CandidateInvestigation

    tools = _select_tools(binql_mcp_tools, _DEEP_ANALYSIS_TOOLS)
    analyst = create_candidate_analyst(
        tools,
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    evidence_task = Task(
        description="Deterministic compact evidence for one candidate.",
        expected_output="FunctionEvidencePair",
        agent=analyst,
    )
    evidence_task.output = TaskOutput(
        description=evidence_task.description,
        raw=evidence.model_dump_json(),
        pydantic=evidence,
        agent="Deterministic Evidence Builder",
    )
    work_order_json = json.dumps(
        [order.model_dump(mode="json") for order in work_orders],
        sort_keys=True,
    )
    available_evidence_ids = sorted({
        side.code_reference.evidence_id
        for side in (evidence.before, evidence.after)
        if side is not None and side.code_reference is not None
    } | {
        item.evidence_id
        for item in evidence.targeted_evidence
        if item.evidence_id
    })
    change_ids = sorted(unit.change_id for unit in evidence.change_units)
    evidence_id_json = json.dumps(available_evidence_ids)
    change_id_json = json.dumps(change_ids)
    prior_hypothesis_json = json.dumps(
        [hypothesis.model_dump(mode="json") for hypothesis in prior_hypotheses],
        sort_keys=True,
    )
    investigation_task = Task(
        description=f"""Investigate exactly candidate {evidence.candidate_id}.

Use the supplied compact FunctionEvidencePair. Changed hunks are evidence; unchanged
or omitted code is not. Request only the smallest unresolved pseudocode range with
get_code_slice; do not page through an entire function when the changed hunk already
identifies the relevant region. Use typed
and value-flow tools only for a concrete unresolved question. Use get_callers or
get_callees to discover all one-hop neighbors of a function. Expand only a relevant
neighbor in the next step; do not infer a chain from the returned adjacency alone.
Use verify_call_chain
for every chain claim. Its resolved edges may come from assembly, pseudocode, or
microcode; only verified=true with assembly_direct_xref is a direct machine-level
edge. Preserve weaker provenance instead of presenting it as direct verification.
When pseudocode contains an address-like integer, use read_memory and
get_address_references before classifying it as an invalid pointer or scalar constant.
Use get_assembly_diff only when pseudocode evidence is absent or ambiguous; assembly
is intentionally omitted from the initial evidence pack to conserve context. Prefer a
bounded get_microcode_slice for transformed control/data operations when Hex-Rays
analysis succeeded; use assembly for exact machine semantics or decompiler failures.
Call chains describe reachability, not value flow. Set source_function or sink_function
only when trace_value_flow returns structured microcode def-use evidence supporting that
role; unsupported or unavailable does not mean that no flow exists. Source and sink do
not have to be the endpoints of
the reachability chain. Sequential sibling calls from the same function are ordered
events, not caller-to-callee edges, and must not be joined into a call_chain.
Targeted evidence may contain status=failure with a structured failure reason,
remediation list, and retryable flag. Follow that remediation when a corrected request
can resolve the gap. An unavailable or unsupported result is not negative evidence;
preserve the limitation and revise any claim that requires the missing evidence.

Targeted work orders from the deterministic gate:
{work_order_json}

Evidence ID allowlist for this candidate:
{evidence_id_json}

Semantic change IDs for this candidate:
{change_id_json}

`evidence_ids` must contain only IDs from the evidence allowlist above.
`change_id` identifies a semantic change unit and is never an evidence ID.
Never copy a semantic change ID into `evidence_ids`; leave an evidence request
or mark coverage unresolved when the required evidence is unavailable.

Append-only hypothesis ledger from earlier rounds:
{prior_hypothesis_json}

First complete the DeepAnalysisEntry without assigning a final CWE, CVSS score, or
VulnerabilityFinding. Reconstruct the changed invariant, causal operation,
demonstrated effect, external influence, constraints, and evidence gaps.

For every semantic change unit in the FunctionEvidencePair, return one ChangeCoverage.
Use status=non_security only after inspecting the changed operation with cited evidence.
Use status=supports when it contributes to a security hypothesis, and unresolved when
the available representation is incomplete. An omitted or failed analysis is never
negative evidence. Record operation_kind and explicitly resolve both
control_flow_effect and memory_effect before using non_security; use not_present when
that effect class does not apply.
Assess the weakness present in the before binary and how the after binary changes it.
Added validation, bounds enforcement, lifetime management, or a corrected memory
destination may be evidence of a fixed vulnerability; do not dismiss such a change as
mere hardening or correctness without proving that the before behavior preserves the
relevant security invariant.

Only after that evidence analysis, emit WeaknessHypothesis revisions. Reuse the exact
hypothesis_id from the ledger when revisiting the same causal claim. Use action=support
only with concrete evidence_ids. Use action=refute or supersede only when new cited
evidence contradicts the earlier claim; never remove a prior hypothesis by omission or
paraphrase. A new claim uses action=propose. Record the exploitation primitive and an
ordered causal_chain when supported. Each revision may name up to five plausible CWE
IDs for later taxonomy lookup; these are retrieval keys, not classifications. Set
change_ids to the exact semantic change units participating in the causal claim. Two
alternative classifications of the same causal operation belong in candidate_cwe_ids
of one hypothesis, not in separate findings.

If no security weakness is supported, mark every fully inspected change unit
non_security and return no new hypothesis. If evidence is missing, leave the unit
unresolved and add the smallest precise EvidenceRequest, including the obligation_id
when supplied by the deterministic gate.
Use kind=callers or kind=callees for graph discovery from one function. Use
kind=call_chain only after an ordered sequence of at least two functions is known.
""",
        expected_output=(
            "CandidateInvestigation with semantic change coverage, append-only "
            "hypothesis revisions, and evidence requests."
        ),
        agent=analyst,
        context=[evidence_task],
        output_pydantic=CandidateInvestigation,
    )
    crew = Crew(
        agents=[analyst],
        tasks=[investigation_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
    return crew, investigation_task


def create_candidate_classification_crew(
    evidence: Any,
    investigation: Any,
    cwe_reference: str,
) -> tuple["Crew", "Task"]:
    """Classify an investigated candidate using only scoped taxonomy context."""
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    from vdentify.agents.candidate_analyst import create_candidate_classifier
    from vdentify.schemas.models import CandidateAssessment

    classifier = create_candidate_classifier(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    classification_evidence = _classification_evidence(evidence)
    evidence_task = Task(
        description="Deterministic compact evidence for the investigated candidate.",
        expected_output="FunctionEvidencePair",
        agent=classifier,
    )
    evidence_task.output = TaskOutput(
        description=evidence_task.description,
        raw=classification_evidence.model_dump_json(),
        pydantic=classification_evidence,
        agent="Deterministic Evidence Builder",
    )
    investigation_task = Task(
        description="Evidence-first investigation completed before CWE retrieval.",
        expected_output="CandidateInvestigation",
        agent=classifier,
    )
    investigation_task.output = TaskOutput(
        description=investigation_task.description,
        raw=investigation.model_dump_json(),
        pydantic=investigation,
        agent="Binary Patch Evidence Analyst",
    )
    classification_task = Task(
        description=f"""Classify exactly candidate {evidence.candidate_id}.

The investigation was completed before taxonomy retrieval. Preserve its analyses and
evidence requests. Compare each WeaknessHypothesis against only the relevant taxonomy
neighborhood below:

{cwe_reference}

The taxonomy reference is not vulnerability evidence. Select a final CWE only when its
definition and abstraction match the recorded invariant, causal operation, and
demonstrated effect. Do not automatically prefer a child, parent, first candidate, or
advisory label. If the supplied taxonomy records cannot support a classification,
request the missing evidence or return no finding.

Return CandidateAssessment with the exact candidate_id and the investigation analyses.
Preserve weakness_hypotheses and change_coverage exactly. Emit a VulnerabilityFinding
only for an action=support hypothesis. Set finding.hypothesis_id to that hypothesis.
For every finding, emit one CweAdjudication whose selected_cwe_id is compared against
every alternative proposed by that hypothesis; list the non-selected alternatives in
rejected_cwe_ids. Anchor the choice on the strongest
evidence-backed primitive and causal chain, not the nearest local symptom or prose
description. Cite the evidence_ids used for the taxonomy decision. If the evidence
cannot distinguish the taxonomy candidates, return no finding and preserve the
evidence request or uncertainty.

Every finding must include CVSS31Metrics; application code computes the score. Set
verified only when the static root cause and every claimed direct edge or value-flow
step have evidence. Use ordered_evidence for local temporal or state sequences instead
of inventing a source-to-sink chain. Preserve all unresolved EvidenceRequests.
""",
        expected_output="CandidateAssessment grounded in investigation and CWE reference.",
        agent=classifier,
        context=[evidence_task, investigation_task],
        output_pydantic=CandidateAssessment,
    )
    crew = Crew(
        agents=[classifier],
        tasks=[classification_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
    return crew, classification_task


def _classification_evidence(evidence: Any) -> Any:
    """Replace raw value-flow tables with a content-addressed classification manifest."""
    compact_items = []
    for item in evidence.targeted_evidence:
        if item.request.kind != "value_flow":
            compact_items.append(item)
            continue
        payload = item.payload
        edge_columns = payload.get("edge_columns", [])
        provenance_counts: Counter[str] = Counter()
        if "provenance" in edge_columns:
            provenance_index = edge_columns.index("provenance")
            provenance_counts.update(
                str(edge[provenance_index])
                for edge in payload.get("edges", [])
                if len(edge) > provenance_index
            )
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        compact_items.append(
            item.model_copy(
                update={
                    "payload": {
                        "status": payload.get("status", ""),
                        "role": payload.get("role", item.request.role),
                        "function_name": payload.get("function_name", ""),
                        "function_address": payload.get("function_address", ""),
                        "offset": payload.get("offset", 0),
                        "total": payload.get("total", 0),
                        "has_more": payload.get("has_more", False),
                        "edge_count": len(payload.get("edges", [])),
                        "instruction_count": len(payload.get("instructions", [])),
                        "operand_count": len(payload.get("operands", [])),
                        "provenance_counts": dict(sorted(provenance_counts.items())),
                        "content_digest": hashlib.sha256(encoded).hexdigest(),
                    }
                }
            )
        )
    return evidence.model_copy(update={"targeted_evidence": compact_items})


def create_evidence_report_crew(
    diff_result: Any,
    assessments: list[Any],
) -> "Crew":
    """Correlate compact candidate assessments, then write the final report."""
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    from vdentify.schemas.models import (
        CandidateAssessmentBundle,
        DeepAnalysisResult,
        VulnAnalysisResult,
    )

    correlation_agent = create_finding_correlation_agent(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    report_agent = create_report_writer_agent(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    finding_assessments = [assessment for assessment in assessments if assessment.findings]
    bundle = CandidateAssessmentBundle(assessments=finding_assessments)
    bundle_task = Task(
        description="Code-only candidate assessments produced independently.",
        expected_output="CandidateAssessmentBundle",
        agent=correlation_agent,
    )
    bundle_task.output = TaskOutput(
        description=bundle_task.description,
        raw=bundle.model_dump_json(),
        pydantic=bundle,
        agent="Candidate Pipeline",
    )
    correlation_task = Task(
        description="""Correlate the supplied code-only candidate assessments.

Every candidate finding must appear in your output exactly once, in one of two forms:

1. STANDALONE — copied through unchanged. Preserve vulnerability_type, cwe_id,
   root_cause, function identity, verified, CVSS31Metrics, ordered_evidence,
   call_chain, and edge_evidence exactly. Leave correlated_from empty. This is the
   default; most findings stay standalone.

2. CORRELATED — a single cross-function finding that subsumes two or more candidate
   findings whose evidence establishes ONE shared vulnerability spanning functions
   (for example a source in one function reaching a sink in another). To emit one:
   set correlated_from to the list of subsumed candidate findings, each identified by
   its exact function_name, function_address, vulnerability_type, cwe_id, and verified
   state, and DO NOT also emit those candidates standalone. Rules that a correlated
   finding MUST satisfy or it will be rejected:
     - at least two components, each matching a real candidate finding exactly
       (function name, address, vulnerability_type, cwe_id, and verified);
     - its own cwe_id AND vulnerability_type must each be one carried by a subsumed
       component (do not invent a new classification);
     - the component functions must be connected by verified direct call edges in the
       supplied evidence. Local value-flow evidence does not establish a cross-function
       link and will not satisfy this requirement.
   Its own function identity should name the function where the effect occurs.

Do not manufacture a cross-function story from adjacency, similar names, or a shared
CWE alone — merge only on connected verified call-edge evidence. A merge whose
component functions are not connected by verified direct call edges will be rejected.
Preserve CVSS31Metrics so code can calculate the score; correlation must not
replace a local temporal sequence with a source-to-sink narrative. An empty finding
list is valid. Findings with verified=false are suspected vulnerabilities whose evidence
is incomplete; retain them, but do not describe them as confirmed or aggregate them into
confirmed risk.
""",
        expected_output="A correlated VulnAnalysisResult grounded in candidate evidence.",
        agent=correlation_agent,
        context=[bundle_task],
        output_pydantic=VulnAnalysisResult,
    )
    deep_result = DeepAnalysisResult(
        analyses=[
            analysis for assessment in finding_assessments for analysis in assessment.analyses
        ],
        total_functions_explored=len(assessments),
    )
    deep_task = Task(
        description="Code-only deep analyses for report context.",
        expected_output="DeepAnalysisResult",
        agent=report_agent,
    )
    deep_task.output = TaskOutput(
        description=deep_task.description,
        raw=deep_result.model_dump_json(),
        pydantic=deep_result,
        agent="Candidate Pipeline",
    )
    diff_task = Task(
        description="Deterministic BinDiff candidate selection.",
        expected_output="DiffCheckResult",
        agent=report_agent,
    )
    diff_task.output = TaskOutput(
        description=diff_task.description,
        raw=diff_result.model_dump_json(),
        pydantic=diff_result,
        agent="Diff MCP",
    )
    report_task = create_report_writing_task(
        report_agent,
        correlation_task,
        deep_task,
        diff_task,
        include_iteration_feedback=False,
    )
    return Crew(
        agents=[correlation_agent, report_agent],
        tasks=[correlation_task, report_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
