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
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from crewai import Crew, Task

from vdentify.runtime import (
    EventCategory,
    EventStatus,
    current_event_context,
    emit_event,
)
from vdentify.agents.candidate_analyst import FUNCTION_BODY_EVIDENCE_RULE
from vdentify.agents.evidence_binding import model_context_without_evidence_ids
from vdentify.agents.vuln_analysis import create_finding_correlation_agent
from vdentify.agents.report_writer import create_report_writer_agent
from vdentify.agents.tasks import create_report_writing_task
from vdentify.config.llm_config import get_config_value


logger = logging.getLogger(__name__)

DEEP_ANALYSIS_TOOLS = {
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


INVESTIGATION_TASK_TEMPLATE = """\
Investigate exactly candidate {candidate_id}.

This candidate is one function pair and nothing else:
{scope_block}
Set function_name and function_address on every record you emit to one of those
identities, copied verbatim. Never combine the two sides into a single label, and never
emit a record for a caller, callee, or neighbouring function — name those in the
reasoning text instead.

Deterministic compact evidence for this candidate, as a FunctionEvidencePair:
{evidence_json}

Determine whether the supplied FunctionEvidencePair changes a security-relevant
invariant. Changed hunks are evidence; omitted code is unknown. Focus on the concrete
operation, object, value, state, ordering, before behavior, after behavior, and
demonstrated effect. Do not classify the CWE in this stage, and do not assume that the
candidate contains a weakness.

When ``structured_diff_hunks`` are present, start with them. They are deterministic
CTree statement and condition roots, with the generating instruction address on each
line. They identify the local operations that actually changed; use their paired raw
pseudocode hunk only to resolve syntax the projection does not retain. Do not inspect a
callee's complete body merely because it appears in a changed statement. Request a
callee only for a specific missing semantic fact, such as the extent it accesses or the
meaning of a returned value.

Patch direction is before to after. Determine from evidence whether the change fixes a
weakness, changes behavior without security impact, or remains semantically ambiguous.
Treat added, removed, and reordered operations as observations whose semantics must be
established. Do not assume that an after-only operation is remediation, that the before
side violates an invariant, or that the root cause is an unconstrained operand.

Use broad invariant families only to generate alternatives to test:
  - bounds or capacity: a length, index, or remaining-space value is constrained before
    a read or write;
  - object lifetime and reclamation: an object remains valid across an operation that
    can release, reuse, or reclaim it, including ownership, reachability, or release
    ordering relative to its last use;
  - initialization, clearing, or reset of a reused buffer or field;
  - type or tag agreement between the producer of a value and its consumers;
  - arithmetic domain: overflow, truncation, sign, or a zero divisor;
  - authorization or a state precondition guarding the operation.

For each plausible family, identify the relevant object, value, state, ordering, or
operation and test the semantic relationships required by that hypothesis. When a
computed value is claimed to affect another operation, follow that exact value to the
operation and establish how it is consumed. When an ordering or state transition is
claimed, establish the ordered events and the identity that connects them. Do not infer
semantics from the shape of an added guard, ownership operation, bookkeeping operation,
allocator, callback, or cleanup alone.

State the extent of the object the operation accesses: what allocation, buffer, or field
it belongs to, and how large that object is where the evidence shows it. An operation
that writes past the object it was given is a different weakness from one that computes
the wrong value, and only the extent separates them.

Evidence carries this, not inference. A call edge or a def-use edge is provenance for the
step, not proof of attacker control or runtime impact, and a consumer no evidence names
is not a consumer. Where the chain runs out, record what is missing in uncertainty and
report the step you did reach. A missing required semantic edge leaves the hypothesis
unresolved and must not be promoted to an observed event or a supported conclusion.

Several invariant families can fit the same instruction shape. Choose between them from
the changed behavior and the demonstrated effect on the relevant side, not from a
familiar code pattern or function name. Test each candidate family against the relevant
operands, control-flow branch, object extent, and any later operation that consumes the
value.
Retain an unresolved hypothesis only when evidence supports at least one concrete
operation and one candidate invariant relationship. Pattern similarity alone is
insufficient. Mark the missing evidence in uncertainty rather than treating absence of
a result as a refutation. Unresolved is not refuted.

Use tools only to answer a named evidence gap. get_code_slice returns the complete
pseudocode body. Use type and microcode evidence for ambiguous memory, lifetime,
ownership, or value semantics.
Use assembly only when pseudocode is absent or ambiguous. Call adjacency proves
reachability, not value flow; use trace_value_flow only after selecting exact local
source and sink instruction addresses from microcode or assembly. An unavailable tool
result is not negative evidence.

{function_body_evidence_rule}

Targeted work orders from the deterministic gate:
{work_order_json}

Hypothesis history from earlier rounds, including terminal refutations:
{prior_hypothesis_json}

An entry whose action is refute is terminal history. Do not retain or reintroduce that
hypothesis_id. A materially different causal claim requires a new hypothesis identity.

First complete the DeepAnalysisEntry without assigning a final CWE, CVSS score, or
VulnerabilityFinding. Emit one WeaknessHypothesis per plausible causal primitive.

Cite the evidence each hypothesis actually rests on in its evidence_refs, naming the
side and function of every tool or code record you relied on. The changed function
bodies are attributed automatically, so list only the additional records. A hypothesis
that cites another hypothesis' evidence claims support it does not have. Never create
or copy an opaque evidence identifier; the pipeline resolves your citations.

Carry an earlier hypothesis forward under its original hypothesis_id, and update that
same hypothesis_id when refining the same causal claim. When this round's evidence
contradicts an earlier hypothesis, withdraw it: add a hypothesis_refutations entry
naming its hypothesis_id and the record that disproves it, and omit it from
weakness_hypotheses. Withdrawing drops every finding classified from it, so refute only
on contradicting evidence — an absent exploit, a missing tool result, or a merely
weaker-looking claim is not a contradiction. A hypothesis cannot be both refuted and
retained in the same round.

Alternative CWE IDs belong to one hypothesis and are retrieval keys only.

Set conclusion=supported only when at least one hypothesis has its causal primitive and
every required semantic edge established. A hypothesis with a missing causal edge
requires conclusion=unresolved and the smallest targeted evidence request that could
resolve it. Set conclusion=rejected only when cited contradictory evidence establishes
semantic equivalence, a non-security behavioral change, or that the candidate safety
invariant holds. Absence of a demonstrated exploit is not a negative proof.
"""
"""Static investigation instructions.

Held as a module-level template, not an inline f-string, so
``candidate_analysis_contract_digest`` can fingerprint the exact wording a cached
investigation was produced under.
"""


CLASSIFICATION_TASK_TEMPLATE = """\
Classify exactly candidate {candidate_id}.

Deterministic compact evidence for this candidate, as a FunctionEvidencePair:
{evidence_json}

The completed investigation, as a CandidateInvestigation:
{investigation_json}

The investigation was completed before taxonomy retrieval. Its analyses, hypotheses,
and conclusion are already recorded and are not yours to restate or revise. A retained
hypothesis is not automatically a vulnerability: classify it only when its causal
primitive and required semantic edges are established. Compare each eligible
WeaknessHypothesis against only the relevant taxonomy neighborhood below:

{cwe_reference}

The taxonomy reference is not vulnerability evidence. Select a final CWE only when its
definition and abstraction match the recorded invariant, causal operation, and
demonstrated effect. Do not automatically prefer a child, parent, first candidate, or
advisory label. A record from the reference that is not one of the hypothesis' own
candidate_cwe_ids is a legitimate choice when it matches the evidence more closely.
If the supplied taxonomy records cannot support a classification, request the missing
evidence or return no finding.

Do not select a record whose abstraction is Pillar: a Pillar groups weaknesses and is not
a reportable classification. Classification maps the recorded hypothesis to taxonomy; it
does not reopen a semantic question the investigation already resolved. Select a record
only when every semantic condition in its supplied taxonomy definition is supported by
the recorded hypothesis. Do not substitute a different semantic theory merely because a
stronger terminal event is absent: retain the recorded uncertainty and verification state.

For a supported finding, describe the weakness on the side identified by the
investigation rather than assuming that every before-side candidate is vulnerable.
This candidate covers one function pair and nothing else:
{scope_block}
Copy the identity for the side described by the investigation verbatim into each
finding's function_name and function_address, and never combine the two sides into one
label.

Return CandidateClassification with the exact candidate_id. When evidence spans value
production and consumption, compare the taxonomy semantics at each established point.
Select the abstraction that matches the recorded root cause and operation without
assuming that the producer or consumer takes precedence. Order points along one causal
chain only when the investigation establishes the connecting semantic or value-flow
edges; otherwise preserve the ambiguity. A static call or value-flow edge is provenance
for a step, not proof of taint, exploitability, or runtime impact, so do not extend the
chain to an outcome the evidence does not establish.

Emit a VulnerabilityFinding only when the investigation establishes a causal weakness
and a supplied taxonomy record matches it. Set finding.hypothesis_id to the supporting
hypothesis. For every finding, emit one CweAdjudication whose selected_cwe_id is compared
against every alternative proposed by that hypothesis; list every non-selected
alternative in rejected_cwe_ids. Provenance is attached by the deterministic pipeline;
do not create or copy opaque evidence identifiers. Return no finding whenever the causal
proof or taxonomy match is insufficient, and request the specific evidence needed when
that gap can be resolved.

Every finding must include CVSS31Metrics; application code computes the score. Set
verified only when the static root cause and every claimed direct edge or value-flow
step have evidence. Use ordered_evidence for local temporal or state sequences instead
of inventing a source-to-sink chain.
"""
"""Static classification instructions.

Held as a module-level template for the same reason as
:data:`INVESTIGATION_TASK_TEMPLATE`: the deterministic evidence, the completed
investigation, and the scoped taxonomy reference are values substituted into one
fixed wording, rather than a prompt assembled inline per candidate.
"""


def _select_tools(tools: list, allowed_names: set[str]) -> list:
    """Select the MCP tools relevant to one analysis stage."""
    return [tool for tool in tools if tool.name in allowed_names]


def candidate_scope_block(evidence: Any) -> str:
    lines = [
        f"  {side.role or role}.function_name: {side.function_name}\n"
        f"  {side.role or role}.function_address: {side.function_address}"
        for role, side in (("before", evidence.before), ("after", evidence.after))
        if side is not None and side.function_name and side.function_address
    ]
    return "\n".join(lines) if lines else "  (no resolved function identity)"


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


def _candidate_scoped_guardrail(candidate_id: str, artifact: str):
    """Reject an answer that is untyped or scoped to a different candidate.

    Both conditions used to raise from ``vdentify.cli`` after ``kickoff``, which
    ended the entire run: one mis-copied ``candidate_id`` discarded every other
    candidate's completed work. As a guardrail, CrewAI re-prompts with the reason
    instead — up to ``Task.guardrail_max_retries`` — and only raises when the
    model cannot comply, so a recoverable formatting slip stays recoverable.

    The returned function carries no return annotation on purpose. This module
    uses PEP 563 string annotations, and ``Task``'s validator compares the raw
    annotation object against ``tuple[bool, Any]``; a string never matches, so
    annotating the guardrail makes ``Task`` construction fail.
    """

    def guardrail(output: Any):
        typed = output.pydantic
        if typed is None:
            return False, (
                f"Return exactly one JSON object matching the {artifact} schema for "
                f"candidate {candidate_id}. The previous answer could not be parsed "
                "into it."
            )
        if typed.candidate_id != candidate_id:
            return False, (
                f"Set candidate_id to exactly {candidate_id!r}. The previous answer "
                f"reported {typed.candidate_id!r}, which is a different candidate; "
                "analyse only the one this task names."
            )
        return True, output

    return guardrail


def create_candidate_investigation_crew(
    evidence: Any,
    work_orders: tuple[Any, ...],
    binql_mcp_tools: list,
    prior_hypotheses: tuple[Any, ...] = (),
) -> tuple["Crew", "Task"]:
    """Investigate one candidate and propose taxonomy hypotheses without findings."""
    from crewai import Crew, Process, Task

    from vdentify.agents.candidate_analyst import create_candidate_analyst
    from vdentify.schemas.models import CandidateInvestigation

    tools = _select_tools(binql_mcp_tools, DEEP_ANALYSIS_TOOLS)
    analyst = create_candidate_analyst(
        tools,
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    work_order_json = json.dumps(
        [order.model_dump(mode="json") for order in work_orders],
        sort_keys=True,
    )
    prior_hypothesis_json = json.dumps(
        [
            {
                "hypothesis_id": hypothesis.hypothesis_id,
                "action": hypothesis.action,
                "invariant": hypothesis.invariant,
                "causal_operation": hypothesis.causal_operation,
                "exploitation_primitive": hypothesis.exploitation_primitive,
                "demonstrated_effect": hypothesis.demonstrated_effect,
                "causal_chain": hypothesis.causal_chain,
                "candidate_cwe_ids": hypothesis.candidate_cwe_ids,
                "evidence_refs": [
                    reference.model_dump(mode="json")
                    for reference in hypothesis.evidence_refs
                ],
                "uncertainty": hypothesis.uncertainty,
            }
            for hypothesis in prior_hypotheses
        ],
        sort_keys=True,
    )
    investigation_task = Task(
        description=INVESTIGATION_TASK_TEMPLATE.format(
            candidate_id=evidence.candidate_id,
            scope_block=candidate_scope_block(evidence),
            evidence_json=json.dumps(
                model_context_without_evidence_ids(evidence), sort_keys=True
            ),
            function_body_evidence_rule=FUNCTION_BODY_EVIDENCE_RULE,
            work_order_json=work_order_json,
            prior_hypothesis_json=prior_hypothesis_json,
        ),
        expected_output=(
            "CandidateInvestigation with analyses, retained causal hypotheses, "
            "targeted evidence requests, and one evidence-backed conclusion."
        ),
        agent=analyst,
        output_pydantic=CandidateInvestigation,
        guardrail=_candidate_scoped_guardrail(
            evidence.candidate_id, "CandidateInvestigation"
        ),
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

    from vdentify.agents.candidate_analyst import create_candidate_classifier
    from vdentify.schemas.models import CandidateClassification

    classifier = create_candidate_classifier(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    classification_task = Task(
        description=CLASSIFICATION_TASK_TEMPLATE.format(
            candidate_id=evidence.candidate_id,
            cwe_reference=cwe_reference,
            scope_block=candidate_scope_block(evidence),
            evidence_json=json.dumps(
                model_context_without_evidence_ids(_classification_evidence(evidence)),
                sort_keys=True,
            ),
            investigation_json=json.dumps(
                model_context_without_evidence_ids(investigation), sort_keys=True
            ),
        ),
        expected_output=(
            "CandidateClassification grounded in the investigation and CWE reference."
        ),
        agent=classifier,
        output_pydantic=CandidateClassification,
        guardrail=_candidate_scoped_guardrail(
            evidence.candidate_id, "CandidateClassification"
        ),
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
    """Give the CWE classifier a compact, content-addressed tool-evidence manifest.

    Investigation receives raw tool output because it resolves semantic questions.
    Classification receives that investigation plus this manifest, so replaying full
    pseudocode, microcode, or assembly cannot crowd out the causal conclusion it is
    meant to classify. The digest keeps every omitted result auditable.
    """
    return evidence.model_copy(
        update={
            "targeted_evidence": [
                item.model_copy(
                    update={
                        "payload": _classification_evidence_manifest(
                            item.request.model_dump(mode="json"), item.payload
                        )
                    }
                )
                for item in evidence.targeted_evidence
            ]
        }
    )


def _classification_evidence_manifest(request: dict[str, Any], payload: dict) -> dict:
    """Summarize one targeted result without replaying its rendered representation."""
    encoded = json.dumps(
        payload,
        default=str,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    manifest: dict[str, Any] = {
        "kind": request.get("kind", ""),
        "request": request,
        "status": payload.get("status", ""),
        "role": payload.get("role", request.get("role", "")),
        "function_name": payload.get("function_name", ""),
        "function_address": payload.get("function_address", ""),
        "content_digest": hashlib.sha256(encoded).hexdigest(),
    }
    for field in (
        "reason",
        "remediation",
        "scope",
        "source_instruction_address",
        "sink_instruction_address",
        "start_address",
        "offset",
        "total",
        "total_lines",
        "start_line",
        "end_line",
        "has_more",
        "edge_count",
    ):
        if field in payload:
            manifest[field] = payload[field]

    record_counts = {
        field: len(value)
        for field, value in payload.items()
        if field in {"edges", "instructions", "lines", "types", "references"}
        and isinstance(value, list)
    }
    if record_counts:
        manifest["record_counts"] = record_counts

    microcode = payload.get("microcode")
    if isinstance(microcode, dict):
        manifest["microcode"] = {
            field: microcode[field]
            for field in (
                "status",
                "error_kind",
                "message",
                "digest",
                "maturity",
                "block_count",
                "instruction_count",
                "detail",
            )
            if field in microcode
        }

    if request.get("kind") == "value_flow":
        manifest["edges"] = [
            _classification_value_flow_edge(edge)
            for edge in payload.get("edges", [])
            if isinstance(edge, dict)
        ]
    return manifest


def _classification_value_flow_edge(edge: dict) -> dict:
    """Retain the typed relation, not rendered operand or instruction text."""
    def endpoint(value: object) -> dict:
        if not isinstance(value, dict):
            return {}
        return {
            field: value[field]
            for field in (
                "instruction_address",
                "block",
                "instruction_index",
                "opcode",
                "operand_index",
                "operand_role",
                "operand_type",
                "operand_size",
            )
            if field in value
        }

    return {
        field: edge[field]
        for field in ("edge_index", "storage_kind", "storage_key", "provenance")
        if field in edge
    } | {"source": endpoint(edge.get("source")), "sink": endpoint(edge.get("sink"))}


def create_evidence_report_crew(
    diff_result: Any,
    assessments: list[Any],
    *,
    correlate: bool = True,
) -> "Crew":
    """Correlate compact candidate assessments, then write the final report.

    Set ``correlate=False`` when the caller has proven no cross-function merge
    could survive the report-provenance gate — see
    :func:`vdentify.cli._correlation_can_change_findings`. The correlation task
    then receives a deterministically built pass-through of the candidate
    findings instead of an LLM call, which is exactly what the correlator would
    have produced.
    """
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
    bundle = CandidateAssessmentBundle(assessments=assessments)
    bundle_json = json.dumps(
        model_context_without_evidence_ids(bundle), sort_keys=True
    )
    correlation_task = Task(
        description=f"""Correlate the supplied code-only candidate assessments.

The code-only candidate assessments, as a CandidateAssessmentBundle produced
independently per candidate:
{bundle_json}

Every candidate finding must appear in your output exactly once, in one of two forms:

An assessment with an empty findings list is context for overall coverage only. It must
remain without a finding; correlation cannot create a finding from it.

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
list is valid. Preserve an existing finding with verified=false as an unverified finding,
but do not infer from that flag alone that an unresolved assessment is a vulnerability,
describe it as confirmed, or aggregate it into confirmed risk.
""",
        expected_output="A correlated VulnAnalysisResult grounded in candidate evidence.",
        agent=correlation_agent,
        output_pydantic=VulnAnalysisResult,
    )
    if not correlate:
        pass_through = VulnAnalysisResult(
            findings=[
                finding
                for assessment in finding_assessments
                for finding in assessment.findings
            ]
        )
        pass_through_context = model_context_without_evidence_ids(pass_through)
        correlation_task.output = TaskOutput(
            description=correlation_task.description,
            raw=json.dumps(pass_through_context, sort_keys=True),
            json_dict=pass_through_context,
            pydantic=pass_through,
            agent="Deterministic Correlation Pass-Through",
        )
    deep_result = DeepAnalysisResult(
        analyses=[
            analysis for assessment in assessments for analysis in assessment.analyses
        ],
        total_functions_explored=len(assessments),
    )
    report_task = create_report_writing_task(
        report_agent,
        correlation_task,
        deep_analysis_json=json.dumps(
            model_context_without_evidence_ids(deep_result), sort_keys=True
        ),
        diff_check_json=diff_result.model_dump_json(),
    )
    return Crew(
        agents=(
            [correlation_agent, report_agent] if correlate else [report_agent]
        ),
        tasks=[correlation_task, report_task] if correlate else [report_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
