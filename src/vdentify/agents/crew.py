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

Reconstruct the changed security invariant from the supplied FunctionEvidencePair.
Changed hunks are evidence; omitted code is unknown. Focus on the concrete operation,
object, lifetime or bounds invariant, before behavior, after behavior, and demonstrated
effect. Do not classify the CWE in this stage.

Patch direction: the before side is the vulnerable build, the after side is the fixed
build. Every hypothesis must state a weakness that exists in the before side. Code that
appears only in the after side is the remediation — evidence of the invariant the fix
restores, never a defect of its own. For each added, removed, or reordered operation,
first name the invariant it enforces, then state how the before side violates that
invariant by not performing it. An added guard, ordering, or bookkeeping step whose own
operands are constrained by construction is not a weakness in the after side.

Name the restored invariant's family before proposing a hypothesis, and say which
operand the before side leaves unconstrained:
  - bounds or capacity: a length, index, or remaining-space value is constrained before
    a read or write;
  - object lifetime and reclamation: an object stays valid across an operation that can
    release, reuse, or reclaim memory — publishing it into the structure an allocator,
    collector, or runtime consults to decide liveness, taking or dropping a reference or
    ownership count, or moving a release relative to its last use;
  - initialization, clearing, or reset of a reused buffer or field;
  - type or tag agreement between the producer of a value and its consumers;
  - arithmetic domain: overflow, truncation, sign, or a zero divisor;
  - authorization or a state precondition guarding the operation.

A family names what the before side fails to constrain; naming it is where the analysis
starts, not where it ends. When the unconstrained operand is a computed value — a length,
index, cursor, count, size, or tag — the reading is incomplete until the value reaches the
operation that consumes it, because a wrong number is only a defect through what is done
with it. Follow it to that operation and say what it does there.

State the extent of the object the operation accesses: what allocation, buffer, or field
it belongs to, and how large that object is where the evidence shows it. An operation
that writes past the object it was given is a different weakness from one that computes
the wrong value, and only the extent separates them.

Evidence carries this, not inference. A call edge or a def-use edge is provenance for the
step, not proof of attacker control or runtime impact, and a consumer no evidence names
is not a consumer. Where the chain runs out, record what is missing in uncertainty and
report the step you did reach — an unresolved end is not a refuted one.

One instruction sequence can fit more than one family. Reserving a slot with a capacity
check and publishing a value into a structure another component scans compile to the
same shape: a bounds test, a store, a cursor move. When two families fit, decide from
what the diff changed, not from what the instructions resemble. Ask three questions.
Does the after side add a path that rejects an input or grows storage where the before
side has none — if the capacity test and its failure or growth path are present on both
sides, capacity is not what changed. Does this function or any callee read the stored
value back — storage whose contents are never read is not a buffer, and an entry written
and then removed unread exists only to be observed by something else. Does the entry
record the value's type or tag — capacity arithmetic does not need to know what occupies
a slot, and a component that scans does. Two answers pointing away from capacity mean
the restored invariant is lifetime, and the slot count or cursor move is the mechanism
publication happens to use rather than the invariant itself.

Read a paired publish/unpublish bracket as lifetime protection. When the after side
registers a freshly produced object into a structure reached from a parameter or global,
runs a region of calls, then unregisters it, the invariant is that the object must stay
valid across that region; the before side omits the bracket, so state that outlives the
object keeps referencing it while the bracketed callees may release it. Establish what
inside the bracket can release the object by inspecting the bracketed callees' bodies,
then report the later use of the released object as the effect. Check the reverse
direction too: an after-only release, clear, or counter decrement means the before side
leaked or double-owned the object instead.

Refuting a reclamation hypothesis takes evidence about the mechanism that reclaims the
object, not evidence about the allocator. A managed runtime reclaims from a separate
collector that an allocation-time check invokes, so no release appears in the
allocation function, in an interning or lookup routine, or in a container's resize
path even when a collector exists — finding none there refutes nothing. Locate the
allocation-time check and the routine it calls before concluding that nothing reclaims
the object, and when neither can be located leave the hypothesis standing with the gap
recorded in uncertainty: unresolved is not refuted. A structure that several callers
publish typed entries into and pop after use is a root set such a collector scans;
that it also serves as a value, operand, or argument stack does not make it something
else.

Use tools only to answer a named evidence gap. get_code_slice returns the complete
pseudocode body. Use type and microcode evidence for ambiguous memory, lifetime,
ownership, or value semantics.
Use assembly only when pseudocode is absent or ambiguous. Call adjacency proves
reachability, not value flow; verify ordered chains and use trace_value_flow for
source/sink claims. An unavailable tool result is not negative evidence.

{function_body_evidence_rule}

Targeted work orders from the deterministic gate:
{work_order_json}

Hypotheses retained from earlier rounds:
{prior_hypothesis_json}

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

Set conclusion=supported when at least one evidence-backed hypothesis remains. Set
conclusion=unresolved and request the smallest missing evidence when the semantics are
ambiguous. Set conclusion=rejected only when cited evidence establishes semantic
equivalence or shows that a concrete safety invariant holds in the before binary.
Absence of a demonstrated exploit is not a negative proof.
"""
"""Static investigation instructions.

Held as a module-level template, not an inline f-string, so
``candidate_analysis_contract_digest`` can fingerprint the exact wording a cached
investigation was produced under.
"""


def _select_tools(tools: list, allowed_names: set[str]) -> list:
    """Select the MCP tools relevant to one analysis stage."""
    return [tool for tool in tools if tool.name in allowed_names]


def candidate_scope_block(evidence: Any) -> str:
    lines = [
        f"  {side.role or role}: {side.function_name}@{side.function_address}"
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

    tools = _select_tools(binql_mcp_tools, DEEP_ANALYSIS_TOOLS)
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
    evidence_context = model_context_without_evidence_ids(evidence)
    evidence_task.output = TaskOutput(
        description=evidence_task.description,
        raw=json.dumps(evidence_context, sort_keys=True),
        json_dict=evidence_context,
        agent="Deterministic Evidence Builder",
    )
    work_order_json = json.dumps(
        [order.model_dump(mode="json") for order in work_orders],
        sort_keys=True,
    )
    prior_hypothesis_json = json.dumps(
        [
            {
                "hypothesis_id": hypothesis.hypothesis_id,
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
            if hypothesis.action in {"propose", "support"}
        ],
        sort_keys=True,
    )
    investigation_task = Task(
        description=INVESTIGATION_TASK_TEMPLATE.format(
            candidate_id=evidence.candidate_id,
            scope_block=candidate_scope_block(evidence),
            function_body_evidence_rule=FUNCTION_BODY_EVIDENCE_RULE,
            work_order_json=work_order_json,
            prior_hypothesis_json=prior_hypothesis_json,
        ),
        expected_output=(
            "CandidateInvestigation with analyses, retained causal hypotheses, "
            "targeted evidence requests, and one evidence-backed conclusion."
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
    from vdentify.schemas.models import CandidateClassification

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
    classification_context = model_context_without_evidence_ids(
        classification_evidence
    )
    evidence_task.output = TaskOutput(
        description=evidence_task.description,
        raw=json.dumps(classification_context, sort_keys=True),
        json_dict=classification_context,
        agent="Deterministic Evidence Builder",
    )
    investigation_task = Task(
        description="Evidence-first investigation completed before CWE retrieval.",
        expected_output="CandidateInvestigation",
        agent=classifier,
    )
    investigation_context = model_context_without_evidence_ids(investigation)
    investigation_task.output = TaskOutput(
        description=investigation_task.description,
        raw=json.dumps(investigation_context, sort_keys=True),
        json_dict=investigation_context,
        agent="Binary Patch Evidence Analyst",
    )
    classification_task = Task(
        description=f"""Classify exactly candidate {evidence.candidate_id}.

The investigation was completed before taxonomy retrieval. Its analyses, hypotheses,
and conclusion are already recorded and are not yours to restate or revise. Compare
each WeaknessHypothesis against only the relevant taxonomy neighborhood below:

{cwe_reference}

The taxonomy reference is not vulnerability evidence. Select a final CWE only when its
definition and abstraction match the recorded invariant, causal operation, and
demonstrated effect. Do not automatically prefer a child, parent, first candidate, or
advisory label. A record from the reference that is not one of the hypothesis' own
candidate_cwe_ids is a legitimate choice when it matches the evidence more closely.
If the supplied taxonomy records cannot support a classification, request the missing
evidence or return no finding.

Every finding describes the vulnerable before build, so name the weakness the before
side carries rather than the operation the after side adds. This candidate covers one
function pair and nothing else:
{candidate_scope_block(evidence)}
Copy one of those identities verbatim into each finding's function_name and
function_address, preferring the before identity, and never combine the two sides into
one label.

Return CandidateClassification with the exact candidate_id. Classify each hypothesis at
the end of the causal chain its evidence reaches. A chain that runs from a defective
value to the operation that consumes it names two weaknesses, and they are not competing
alternatives: the earlier one explains how the later one becomes reachable. Select the
record for the operation, which is where the invariant is actually broken, and list the
earlier one in rejected_cwe_ids so the adjudication shows the chain was considered.
A static call or value-flow edge is provenance for a step, not proof of taint,
exploitability, or runtime impact, so the chain ends at the last operation the evidence
reaches — not at the worst outcome that operation could have.

Emit a VulnerabilityFinding for any evidence-backed hypothesis, including one discovered
in the current investigation. Set finding.hypothesis_id to it. For every finding, emit
one CweAdjudication whose selected_cwe_id is compared against every alternative proposed
by that hypothesis; list every non-selected alternative in rejected_cwe_ids. Provenance
is attached by the deterministic pipeline; do not create or copy opaque evidence
identifiers. Return no finding only when two candidates describe the same point in the
chain and the evidence cannot separate them; record the missing evidence that would.
Candidates at different points are ordered by the chain, not undecidable.

Every finding must include CVSS31Metrics; application code computes the score. Set
verified only when the static root cause and every claimed direct edge or value-flow
step have evidence. Use ordered_evidence for local temporal or state sequences instead
of inventing a source-to-sink chain.
""",
        expected_output=(
            "CandidateClassification grounded in the investigation and CWE reference."
        ),
        agent=classifier,
        context=[evidence_task, investigation_task],
        output_pydantic=CandidateClassification,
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
    bundle = CandidateAssessmentBundle(assessments=finding_assessments)
    bundle_task = Task(
        description="Code-only candidate assessments produced independently.",
        expected_output="CandidateAssessmentBundle",
        agent=correlation_agent,
    )
    bundle_context = model_context_without_evidence_ids(bundle)
    bundle_task.output = TaskOutput(
        description=bundle_task.description,
        raw=json.dumps(bundle_context, sort_keys=True),
        json_dict=bundle_context,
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
            analysis for assessment in finding_assessments for analysis in assessment.analyses
        ],
        total_functions_explored=len(assessments),
    )
    deep_task = Task(
        description="Code-only deep analyses for report context.",
        expected_output="DeepAnalysisResult",
        agent=report_agent,
    )
    deep_context = model_context_without_evidence_ids(deep_result)
    deep_task.output = TaskOutput(
        description=deep_task.description,
        raw=json.dumps(deep_context, sort_keys=True),
        json_dict=deep_context,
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
