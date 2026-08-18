"""CrewAI crew assembly for the vDentify per-candidate analysis pipeline.

Assembles the three LLM stages of the evidence-first pipeline:

- :func:`create_candidate_investigation_crew` — one candidate → evidence analysis
  plus weakness hypotheses (no final CWE),
- :func:`create_candidate_classification_crew` — investigated candidate → findings
  classified against a scoped CWE taxonomy,
- :func:`create_evidence_report_crew` — write the final ``VulnerabilityReport``
  from classified candidate findings.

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

from vdentify.agents.evidence_binding import model_context_without_identifiers
from vdentify.agents.report_writer import create_report_writer_agent
from vdentify.agents.tasks import create_report_writing_task
from vdentify.config.llm_config import get_config_value
from vdentify.runtime import (
    EventCategory,
    EventStatus,
    current_event_context,
    emit_event,
)
from vdentify.schemas.labels import change_labels as change_label_map
from vdentify.schemas.labels import (
    finding_shape_ready,
    format_label_set,
    hypothesis_labels,
    label_of,
    unknown_labels,
)

logger = logging.getLogger(__name__)

DEEP_ANALYSIS_TOOLS = {
    "get_address_references",
    "get_assembly_diff",
    "get_pseudocode",
    "get_callers",
    "get_callees",
    "get_function_types",
    "get_microcode_slice",
    "list_local_def_use_edges",
    "summarize_local_def_use_edges",
    "list_call_arguments",
    "read_memory",
    "check_local_microcode_def_use",
    "verify_call_chain",
    "find_call_path",
}


INVESTIGATION_TASK_TEMPLATE = """\
Investigate exactly one candidate function pair.

Scope:
{scope_block}
Use only these function identities for emitted records. Callers, callees, and helpers
may support reasoning but are not additional candidate records.

Deterministic candidate evidence:
{evidence_json}

Start from structured_diff_hunks when present. They identify changed CTree operations;
omitted code remains unknown. Read additional representations only to close a named
semantic gap, following each tool's own description and bounds.

Patch direction is before to after, but neither side is presumed vulnerable, fixed, or
security-relevant. An operation present only on one side establishes behavior only for
that side. An after-only storage or capacity operation cannot by itself prove a
before-side weakness; keep patch mechanics separate until the before-side violated
operation and effect are established.

The selected procedures are competing investigation lenses, not conclusions or a menu
from which to choose the first plausible one:
{selected_skill_line}
Evaluate every pre-activated procedure whose required objects and operations occur in
the changed region. Compare their distinguishing semantic obligations when syntax fits
more than one. A storage structure may be capacity-managed while serving another
semantic role; a capacity check alone does not make bounds management the invariant.

Reason from these core principles:
- Establish the relevant object or value identity, operation, ordering, side, and
  demonstrated effect. Follow the exact value to the operation claimed to consume it.
- Evidence for a call edge, local def-use edge, or control-flow path proves only that
  relation. It does not prove aliasing, attacker control, runtime execution, or impact.
- Do not infer semantics from names, familiar patch shapes, constants, or operation
  categories. Tool unavailability and bounded negative results are not negative proof.
- Identify object extent only for hypotheses whose semantics depend on an extent.
- Keep rival unresolved explanations until evidence distinguishes them. Supported
  hypotheses outrank unresolved rivals; refutation requires contradictory evidence.
- A concrete operation plus a plausible invariant relationship may remain unresolved.
  Preserve established steps and state each missing semantic edge explicitly.

Work orders already executed for this round:
{work_order_json}
Use their results to answer the stated questions or preserve the remaining gap.

Standing non-refuted hypotheses from earlier rounds:
{prior_hypothesis_json}
Re-derive each claim from current evidence. Continue the same causal claim with refines;
emit a new hypothesis only for a materially different claim. Withdraw a prior claim
only through hypothesis_refutations backed by contradictory evidence.

Return CandidateInvestigation according to its schema. In particular:
- Account for every pre-activated procedure through procedure_ids on a hypothesis or a
  procedure_refutations entry. A refutation is only the contradictory_evidence kind:
  name in contradicts_fact the fact the cited records positively establish against the
  procedure. A procedure whose required representation is merely not established yet is
  not refuted: keep it on an unresolved hypothesis with frontier_requests, or record it
  as evidence_kind absence_of_evidence, which the pipeline keeps open and never treats
  as a dismissal.
- Every unresolved hypothesis must provide executable frontier_requests for its own
  missing edges. A supported hypothesis must have every required semantic edge closed.
- Cite only evidence each hypothesis actually uses. The pipeline resolves natural-key
  citations and rejects fabricated identifiers.
- Associate hypotheses with the semantic changes they explain:
  {change_label_line}
  Rival unresolved hypotheses may share a change; distinct established layers of one
  causal chain belong in one hypothesis.
- candidate_cwe_ids are retrieval hypotheses, not final classifications. Do not assign
  a final CWE or severity in this stage.

Candidate conclusion is the aggregate of hypothesis evidence states: any supported
hypothesis makes it supported; otherwise retained hypotheses, requests, or an open
absence-of-evidence procedure make it unresolved; only positively refuted procedures
with no hypothesis and no request make it rejected. Rejection requires cited evidence
that establishes semantic equivalence, a non-security change, or that the claimed
invariant is upheld.
"""
"""Static investigation instructions.

Held as a module-level template, not an inline f-string, so
``candidate_analysis_contract_digest`` can fingerprint the exact wording a cached
investigation was produced under.
"""


CLASSIFICATION_TASK_TEMPLATE = """\
Classify exactly one investigated candidate.

Deterministic candidate evidence:
{evidence_json}

Completed investigation with hypothesis labels:
{investigation_json}

Scoped taxonomy reference:
{cwe_reference}

The taxonomy reference is context, not vulnerability evidence. For each retained
hypothesis, select the supplied reportable record whose definition and abstraction best
match its invariant, causal operation, demonstrated effect, and established conditions.
Do not prefer a child, parent, first candidate, or familiar operation shape without the
condition that distinguishes it.

CWE identity and evidence completeness are separate decisions. Select a CWE when the
retained hypothesis establishes a distinctive weakness mechanism sufficient to identify
that CWE, even if an execution witness needed to fully support the vulnerability remains
unresolved. The pipeline preserves that incompleteness in analysis_status. Use
decision=insufficient_evidence when the missing condition prevents distinguishing whether
that weakness exists at all, rather than merely preventing full execution proof. Use
decision=taxonomy_gap only when the established weakness semantics do not match any
supplied reportable CWE. Never use an empty string as selected_cwe_id.

When one established causal chain contains distinct weakness layers, record them in
cwe_chain from root cause toward the selected final layer. Roles are semantic positions,
not mandatory slots. Emit only demonstrated layers, never put a retained chain layer in
rejected_cwe_ids, and select the most downstream demonstrated reportable layer. Leave
cwe_chain empty for a single-layer weakness.

Do not select a Pillar or a record marked unsuitable for weakness mapping. A record not
listed in candidate_cwe_ids remains eligible when it lies in the supplied scope and
matches the established semantics more closely. If no supplied record matches, emit a
taxonomy_gap adjudication and no finding; do not reopen investigation.

One-sided operation evidence remains one-sided. Do not use an after-only operation to
classify a before-side weakness without an established before-side violated operation
and effect. This candidate's valid identities are:
{scope_block}
Copy the identity for the side the hypothesis describes.

Return CandidateClassification according to its schema. Emit exactly one CweAdjudication
for each retained hypothesis, with decision selected, insufficient_evidence, or
taxonomy_gap. A selected decision requires a CWE-NNN and one finding with the same
hypothesis label. A non-selected decision requires selected_cwe_id=null, an empty
cwe_chain, and no finding. Compare all proposed alternatives not retained in cwe_chain:
{hypothesis_label_line}
The pipeline attaches evidence provenance and analysis_status. Assign severity only
from demonstrated impact and recorded uncertainty; do not infer deployment conditions,
attacker control, or stronger runtime outcomes.

{gate_rejection_line}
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
                type(pydantic_output).__name__ if pydantic_output is not None else "raw"
            ),
        },
    )


STRUCTURING_INSTRUCTION = (
    "You transcribe one finished analysis into a single JSON object matching the "
    "supplied schema. The analysis is final. Copy every claim, conclusion, "
    "hypothesis, refutation, and evidence request it already states, and add, drop, "
    "weaken, or reverse none of them. You have no tools and no access to the "
    "binary, so a field the analysis does not answer takes the schema's empty "
    "value rather than a judgement of your own."
)


def _structure_raw_answer(raw: str, model: type[Any], agent: Any) -> Any | None:
    """Transcribe a finished prose answer into the typed artifact, without tools.

    A guardrail rejection does not reformat an answer: CrewAI re-runs the whole task
    on the same tool-capable agent, with the full evidence prompt and the failed
    answer appended. The retry therefore investigates again and may decide
    differently. One measured candidate concluded ``supported`` with a complete
    causal chain and a named dereference site, emitted it as Markdown instead of
    JSON, and the retry spent twenty further tool calls to conclude ``rejected`` —
    a formatting failure silently inverting an evidence decision.

    Structuring the answer here keeps the decision the evidence already produced.
    The call carries no tools, so it cannot acquire evidence and cannot reach a
    conclusion of its own. Re-prompting remains the fallback for an answer no
    transcription can rescue.
    """
    if not raw.strip():
        return None
    try:
        result = agent.llm.call(
            [
                {"role": "system", "content": STRUCTURING_INSTRUCTION},
                {"role": "user", "content": raw},
            ],
            response_model=model,
        )
    except Exception as error:
        # Any transport, status, or validation failure leaves the caller exactly
        # where it would have been without this attempt — re-prompting — so the
        # class of failure changes nothing here and none of them may end the run.
        logger.warning(
            "Could not structure a %s answer without re-prompting: %s",
            model.__name__,
            error,
        )
        return None
    # CrewAI's LLM boundary returns the validated model when the endpoint accepted a
    # response schema and a JSON string when it only accepted an object mode, so both
    # arms are the documented contract rather than a defensive chain.
    if isinstance(result, model):
        return result
    if isinstance(result, str):
        return _parse_typed_output(result, model)
    return None


def _typed_output_guardrail(
    artifact: str,
    *label_checks,
    model: type[Any] | None = None,
    agent: Any = None,
):
    """Reject an answer that is untyped or names a label the prompt did not offer.

    CrewAI does not populate ``TaskOutput.pydantic`` before invoking a configured
    guardrail, so this boundary validates raw output itself when a model is supplied.

    CrewAI re-prompts with the rejection reason, up to
    ``Task.guardrail_max_retries``, and only raises when the model cannot comply. A
    label is checkable against a closed set the moment the answer parses; downstream
    an unresolved reference costs either a whole round or a silently dropped finding,
    neither recoverable once the round's tokens are spent.

    When ``agent`` is supplied, an answer that carries no JSON at all is transcribed
    by :func:`_structure_raw_answer` before the re-prompt is considered, because that
    re-prompt re-decides the candidate rather than reformatting it.

    Each ``label_checks`` entry is a callable taking the typed output and returning
    a rejection message, or ``""`` when it is satisfied.

    The returned function carries no return annotation on purpose. This module
    uses PEP 563 string annotations, and ``Task``'s validator compares the raw
    annotation object against ``tuple[bool, Any]``; a string never matches, so
    annotating the guardrail makes ``Task`` construction fail.
    """

    def guardrail(output: Any):
        typed = output.pydantic
        if typed is None and model is not None:
            raw = getattr(output, "raw", None)
            if isinstance(raw, str):
                typed = _parse_typed_output(raw, model)
                if typed is None and agent is not None:
                    typed = _structure_raw_answer(raw, model, agent)
                if typed is not None:
                    output.pydantic = typed
        if typed is None:
            return False, (
                f"Return exactly one JSON object matching the {artifact} schema. "
                "The previous answer could not be parsed into it."
            )
        for check in label_checks:
            message = check(typed)
            if message:
                return False, message
        return True, output

    return guardrail


def _parse_typed_output(raw: str, model: type[Any]) -> Any | None:
    """Return the first complete JSON object that validates as ``model``.

    Tool-capable models sometimes wrap their final object in a short explanation or
    a Markdown fence. Re-prompting cannot improve an answer whose typed payload is
    already present, so inspect complete JSON values locally and accept only one that
    satisfies the full Pydantic contract.
    """
    try:
        return model.model_validate_json(raw)
    except (TypeError, ValueError):
        pass

    decoder = json.JSONDecoder()
    for index, character in enumerate(raw):
        if character != "{":
            continue
        try:
            payload, _end = decoder.raw_decode(raw[index:])
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        try:
            return model.model_validate(payload)
        except (TypeError, ValueError):
            continue
    return None


def _investigation_label_check(
    hypothesis_labels: dict[str, str],
    change_labels: dict[str, str],
    refuted_labels: dict[str, str] | None = None,
    selected_skill_ids: tuple[str, ...] = (),
):
    """Check every hypothesis label and semantic change label the analyst named."""

    def check(typed: Any) -> str:
        selected = set(selected_skill_ids)
        claimed_procedures = {
            procedure_id
            for hypothesis in typed.weakness_hypotheses
            for procedure_id in getattr(hypothesis, "procedure_ids", ())
        }
        procedure_refutations = {
            refutation.procedure_id
            for refutation in getattr(typed, "procedure_refutations", ())
        }
        unknown_procedures = sorted(
            (claimed_procedures | procedure_refutations) - selected,
        )
        if unknown_procedures:
            return (
                "These procedure IDs were not pre-activated for this candidate: "
                + ", ".join(unknown_procedures)
            )
        uncovered = sorted(selected - claimed_procedures - procedure_refutations)
        if uncovered:
            return (
                "Every pre-activated procedure must be evaluated by a hypothesis or "
                "an evidence-backed procedure_refutations entry. Missing: "
                + ", ".join(uncovered)
            )
        # Reintroducing a refuted claim is a round-level failure downstream, and the
        # round is where the budget is: the check that catches it runs after the
        # round is spent, so on the last round the candidate ends in agent_error and
        # a valid assessment built over every earlier round is discarded. Two of ten
        # measured attempts were lost that way, each having already paid for five
        # rounds. Caught here it costs one retry that names the claim instead.
        if refuted_labels:
            reintroduced = sorted(
                label
                for label, digest in refuted_labels.items()
                if any(
                    getattr(hypothesis, "hypothesis_id", "") == digest
                    for hypothesis in typed.weakness_hypotheses
                )
            )
            if reintroduced:
                return (
                    f"These hypotheses were refuted in an earlier round and cannot "
                    f"be proposed again with the same identity: "
                    f"{', '.join(reintroduced)}. A claim the evidence has moved on "
                    "from is either left refuted or restated as a different claim — "
                    "change the invariant, causal operation, or demonstrated effect "
                    "so it is a new record, and set refines to the label it revises."
                )

        named_hypotheses = [
            hypothesis.refines for hypothesis in typed.weakness_hypotheses if hypothesis.refines
        ] + [refutation.hypothesis_label for refutation in typed.hypothesis_refutations]
        unknown = unknown_labels(hypothesis_labels, named_hypotheses)
        if unknown:
            return (
                f"These hypothesis labels do not exist: {', '.join(unknown)}. The "
                f"hypothesis history offers exactly: "
                f"{format_label_set(hypothesis_labels)}. Leave refines empty for a "
                "claim you are proposing for the first time."
            )
        unknown = unknown_labels(
            change_labels,
            [
                label
                for hypothesis in typed.weakness_hypotheses
                for label in hypothesis.change_labels
            ],
        )
        if unknown:
            return (
                f"These semantic change labels do not exist: {', '.join(unknown)}. "
                f"The candidate's change_units offer exactly: "
                f"{format_label_set(change_labels)}."
            )
        if change_labels:
            unnamed = [
                hypothesis.invariant
                for hypothesis in typed.weakness_hypotheses
                if not hypothesis.change_labels
            ]
            if unnamed:
                return (
                    "Every hypothesis must name the semantic changes it explains in "
                    f"change_labels, chosen from {format_label_set(change_labels)}. "
                    f"{len(unnamed)} hypothesis(es) named none, starting with: "
                    f"{unnamed[0][:120]}"
                )
        unanswered = [
            hypothesis.causal_chain[-1]
            for hypothesis in typed.weakness_hypotheses
            if getattr(hypothesis, "evidence_status", "unresolved") == "supported"
            and getattr(hypothesis, "causal_chain", None)
            and not getattr(hypothesis, "chain_terminal_cwe_id", "")
        ]
        if unanswered:
            return (
                "Every supported hypothesis whose causal_chain has steps must set "
                "chain_terminal_cwe_id to the CWE whose weakness semantics its LAST "
                f"step establishes. {len(unanswered)} did not, starting with the step: "
                f"{unanswered[0][:160]} — name the established weakness, not merely "
                "the operation opcode."
            )
        frontierless = [
            hypothesis.invariant
            for hypothesis in typed.weakness_hypotheses
            if getattr(hypothesis, "evidence_status", "unresolved") == "unresolved"
            and not getattr(hypothesis, "frontier_requests", ())
        ]
        if frontierless:
            return (
                "Every unresolved hypothesis must provide frontier_requests for its "
                "missing semantic edges. The first frontierless hypothesis begins: "
                f"{frontierless[0][:160]}"
            )
        return ""

    return check


def _classification_label_check(
    hypothesis_labels: dict[str, str],
    classifiable_labels: dict[str, tuple[str, ...]] | None = None,
):
    """Check that every finding and adjudication names a recorded hypothesis."""

    def check(typed: Any) -> str:
        unknown = unknown_labels(
            hypothesis_labels,
            [finding.hypothesis_label for finding in typed.findings]
            + [adjudication.hypothesis_label for adjudication in typed.cwe_adjudications],
        )
        if unknown:
            return (
                f"These hypothesis labels do not exist: {', '.join(unknown)}. The "
                f"investigation recorded exactly: "
                f"{format_label_set(hypothesis_labels)}."
            )
        # An adjudication is checked here for the same reason a finding is: the
        # response schema requires the field but accepts the empty string, because
        # that is the value the pipeline writes back once it has resolved the label.
        # Nothing the classifier produces may arrive already in that state.
        if classifiable_labels:
            adjudication_labels = [
                adjudication.hypothesis_label
                for adjudication in typed.cwe_adjudications
            ]
            duplicates = sorted(
                label for label in set(adjudication_labels) if adjudication_labels.count(label) > 1
            )
            if duplicates:
                return "Each hypothesis requires exactly one adjudication; repeated: " + ", ".join(
                    duplicates
                )
            silent = sorted(
                f"{label} (proposed {', '.join(records)})"
                for label, records in classifiable_labels.items()
                if label not in adjudication_labels
            )
            if silent:
                return (
                    "These hypotheses were retained for taxonomy consideration but "
                    f"have no adjudication: {'; '.join(silent)}. Emit exactly one "
                    "selected, insufficient_evidence, or taxonomy_gap decision for each."
                )

        unlabelled = [
            finding.cwe_id for finding in typed.findings if not finding.hypothesis_label
        ] + [
            adjudication.selected_cwe_id or adjudication.decision
            for adjudication in typed.cwe_adjudications
            if not adjudication.hypothesis_label
        ]
        if unlabelled:
            return (
                "Every finding and adjudication must name the hypothesis it "
                f"classifies in hypothesis_label, chosen from "
                f"{format_label_set(hypothesis_labels)}. Records without one: "
                f"{', '.join(unlabelled)}"
            )
        # The deterministic gate already discards a Pillar, so accepting one here
        # spends a whole evidence round to reach the same rejection. One measured
        # candidate lost two of five rounds that way, each to a Pillar the supplied
        # reference never listed. Rejecting it in the guardrail costs one call on
        # the same stage instead, with the record it named stated back to it.
        from vdentify.knowledge_loader import (
            is_discouraged_taxonomy_mapping,
            is_taxonomy_pillar,
        )

        pillars = sorted(
            {finding.cwe_id for finding in typed.findings if is_taxonomy_pillar(finding.cwe_id)}
        )
        if pillars:
            return (
                f"These records are Pillar abstractions: {', '.join(pillars)}. A "
                "Pillar groups weaknesses and is never a reportable classification, "
                "so a finding naming one is discarded. Select the record in the "
                "supplied reference whose invariant and causal operation the "
                "recorded hypothesis establishes, or emit no finding for that "
                "hypothesis and say which recorded fact no listed record matches."
            )

        unmappable = sorted(
            {
                finding.cwe_id
                for finding in typed.findings
                if is_discouraged_taxonomy_mapping(finding.cwe_id)
            }
        )
        if unmappable:
            return (
                f"MITRE marks these records as not to be used when mapping a real "
                f"weakness: {', '.join(unmappable)}. The catalog publishes that "
                "judgement per record, and it is separate from abstraction, so a "
                "Class can still be usable while these are not. Name the record the "
                "evidence supports instead, or state in the finding's uncertainty "
                "why no mappable record matches the recorded semantics."
            )
        return ""

    return check


def create_candidate_investigation_crew(
    evidence: Any,
    work_orders: tuple[Any, ...],
    binql_mcp_tools: list,
    prior_hypotheses: tuple[Any, ...] = (),
    selected_skill_ids: tuple[str, ...] = (),
) -> tuple[Crew, Task]:
    """Investigate one candidate and propose taxonomy hypotheses without findings."""
    from crewai import Crew, Process, Task

    from vdentify.agents.candidate_analyst import create_candidate_analyst
    from vdentify.schemas.models import CandidateInvestigation

    tools = _select_tools(binql_mcp_tools, DEEP_ANALYSIS_TOOLS)
    analyst = create_candidate_analyst(
        tools,
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
        selected_skill_ids=selected_skill_ids,
    )
    work_order_json = json.dumps(
        [order.model_dump(mode="json") for order in work_orders],
        sort_keys=True,
    )
    prior_labels = hypothesis_labels(prior_hypotheses)
    # The ledger is append-only, so a claim's standing is its latest revision.
    latest_action = {hypothesis.hypothesis_id: hypothesis.action for hypothesis in prior_hypotheses}
    refuted_labels = {
        label: digest
        for label, digest in prior_labels.items()
        if latest_action.get(digest) == "refute"
    }
    change_labels = change_label_map(evidence.change_units)
    prior_hypothesis_json = json.dumps(
        [
            {
                "label": label_of(prior_labels, hypothesis.hypothesis_id),
                "action": hypothesis.action,
                "invariant": hypothesis.invariant,
                "causal_operation": hypothesis.causal_operation,
                "exploitation_primitive": hypothesis.exploitation_primitive,
                "demonstrated_effect": hypothesis.demonstrated_effect,
                "causal_chain": hypothesis.causal_chain,
                # Shown beside the chain because the round is required to answer
                # it. Omitting it left every prior claim looking like one that
                # never had to, and the model reproduced that shape.
                "chain_terminal_cwe_id": hypothesis.chain_terminal_cwe_id,
                "evidence_status": hypothesis.evidence_status,
                "frontier_requests": [
                    request.model_dump(mode="json")
                    for request in hypothesis.frontier_requests
                ],
                "procedure_ids": hypothesis.procedure_ids,
                "candidate_cwe_ids": hypothesis.candidate_cwe_ids,
                "evidence_refs": [
                    reference.model_dump(mode="json") for reference in hypothesis.evidence_refs
                ],
                "uncertainty": hypothesis.uncertainty,
            }
            for hypothesis in prior_hypotheses
        ],
        sort_keys=True,
    )
    investigation_task = Task(
        description=INVESTIGATION_TASK_TEMPLATE.format(
            scope_block=candidate_scope_block(evidence),
            evidence_json=json.dumps(
                _labelled_evidence_context(evidence, change_labels),
                sort_keys=True,
            ),
            work_order_json=work_order_json,
            prior_hypothesis_json=prior_hypothesis_json,
            change_label_line=(
                f"The available semantic change labels are exactly: "
                f"{format_label_set(change_labels)}."
                if change_labels
                else "This candidate carries no semantic change units."
            ),
            selected_skill_line=(
                "These candidate-local procedures are pre-activated: "
                f"{', '.join(selected_skill_ids)}. They are already fully loaded "
                "into your context, so do not call load_skill for them; load_skill "
                "only serves unselected metadata-level procedures. Evaluate every "
                "selected procedure whose required objects and operations are present "
                "in the changed region. When several fit the same syntax, compare "
                "their distinguishing semantic obligations before retaining a "
                "hypothesis. A storage structure may be capacity-managed while "
                "serving another semantic role; a capacity check alone does not make "
                "bounds management the security invariant. The rest of the catalog "
                "remains available at metadata level if later evidence identifies a "
                "different family."
                if selected_skill_ids
                else (
                    "No procedure satisfied its deterministic activation predicate. "
                    "Use the generic evidence contract; the catalog remains available "
                    "at metadata level if later evidence identifies a specific family."
                )
            ),
        ),
        expected_output=(
            "CandidateInvestigation with analyses, zero or more causal hypotheses, "
            "procedure coverage, targeted evidence requests, and one evidence-backed "
            "conclusion."
        ),
        agent=analyst,
        output_pydantic=CandidateInvestigation,
        guardrail=_typed_output_guardrail(
            "CandidateInvestigation",
            _investigation_label_check(
                prior_labels,
                change_labels,
                refuted_labels,
                selected_skill_ids,
            ),
            model=CandidateInvestigation,
            agent=analyst,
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
    gate_rejections: tuple[str, ...] = (),
) -> tuple[Crew, Task]:
    """Classify an investigated candidate using only scoped taxonomy context.

    ``gate_rejections`` states why the deterministic finding gate dropped the
    previous round's classification of this candidate. It is a verdict on the
    model's own last answer, not a hint about the right one, and without it the
    retry receives the inputs that produced the rejected answer and reproduces it.
    """
    from crewai import Crew, Process, Task

    from vdentify.agents.candidate_analyst import create_candidate_classifier
    from vdentify.schemas.models import CandidateClassification

    classifier = create_candidate_classifier(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    recorded_labels = hypothesis_labels(
        [
            hypothesis
            for hypothesis in investigation.weakness_hypotheses
            if finding_shape_ready(hypothesis)
        ]
    )
    change_labels = change_label_map(evidence.change_units)
    # What each retained hypothesis proposed, keyed by the label the task enumerates,
    # so the guardrail can tell a hypothesis nothing answered from one the classifier
    # deliberately declined.
    classifiable_records = {
        label: tuple(hypothesis.candidate_cwe_ids)
        for hypothesis in investigation.weakness_hypotheses
        if finding_shape_ready(hypothesis)
        for label, digest in recorded_labels.items()
        if digest == hypothesis.hypothesis_id
    }
    classification_task = Task(
        description=CLASSIFICATION_TASK_TEMPLATE.format(
            cwe_reference=cwe_reference,
            scope_block=candidate_scope_block(evidence),
            evidence_json=json.dumps(
                _labelled_evidence_context(
                    _classification_evidence(evidence),
                    change_labels,
                ),
                sort_keys=True,
            ),
            investigation_json=json.dumps(
                _labelled_investigation_context(investigation, recorded_labels),
                sort_keys=True,
            ),
            hypothesis_label_line=format_label_set(recorded_labels),
            gate_rejection_line=(
                "A previous round already classified this candidate and the "
                "deterministic finding gate dropped every finding it produced, for "
                "these reasons: "
                + "; ".join(gate_rejections)
                + ". Each reason names a property of that answer, not of the "
                "evidence. Emitting an answer with the same property spends this "
                "round on the same rejection. Return no finding rather than repeat "
                "it, and say in the reasoning which recorded fact the rejected "
                "answer lacked."
                if gate_rejections
                else "No previous classification of this candidate was rejected."
            ),
        ),
        expected_output=(
            "CandidateClassification grounded in the investigation and CWE reference."
        ),
        agent=classifier,
        output_pydantic=CandidateClassification,
        guardrail=_typed_output_guardrail(
            "CandidateClassification",
            _classification_label_check(recorded_labels, classifiable_records),
            model=CandidateClassification,
            agent=classifier,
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


def _labelled_evidence_context(
    evidence: Any,
    change_labels: dict[str, str],
) -> dict[str, Any]:
    """Serialize candidate evidence with change units named by label, not by digest.

    The analyst names a change unit by its label, so the label is the only handle the
    serialized evidence needs to carry. ``change_id`` and ``fingerprint`` are both
    full sha256 digests and are dropped.
    """
    context = model_context_without_identifiers(evidence)
    labels_by_change_id = {change_id: label for label, change_id in change_labels.items()}
    for unit in context.get("change_units", []):
        unit["label"] = labels_by_change_id.get(unit.pop("change_id", ""), "")
        unit.pop("fingerprint", None)
    for hunk in context.get("structured_diff_hunks", []):
        hunk.pop("selection_signals", None)
        hunk.pop("semantic_fingerprint", None)
    return context


def _labelled_investigation_context(
    investigation: Any,
    hypothesis_labels: dict[str, str],
) -> dict[str, Any]:
    """Serialize a completed investigation with its hypotheses named by label."""
    context = model_context_without_identifiers(investigation)
    for entry, hypothesis in zip(
        context.get("weakness_hypotheses", []),
        investigation.weakness_hypotheses,
        strict=True,
    ):
        entry["label"] = label_of(hypothesis_labels, hypothesis.hypothesis_id)
    return context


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
                            item.request.model_dump(mode="json"),
                            item.payload,
                        ),
                    },
                )
                for item in evidence.targeted_evidence
            ],
        },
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
) -> Crew:
    """Write the final report from independently classified candidate findings."""
    from crewai import Crew, Process

    from vdentify.schemas.models import (
        DeepAnalysisResult,
        VulnAnalysisResult,
    )

    report_agent = create_report_writer_agent(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    vuln_result = VulnAnalysisResult(
        findings=[
            finding
            for assessment in assessments
            for finding in assessment.findings
        ],
    )
    vuln_analysis_json = json.dumps(
        model_context_without_identifiers(vuln_result),
        sort_keys=True,
    )
    deep_result = DeepAnalysisResult(
        analyses=[analysis for assessment in assessments for analysis in assessment.analyses],
        total_functions_explored=len(assessments),
    )
    report_task = create_report_writing_task(
        report_agent,
        vuln_analysis_json=vuln_analysis_json,
        deep_analysis_json=json.dumps(
            model_context_without_identifiers(deep_result),
            sort_keys=True,
        ),
        diff_check_json=diff_result.model_dump_json(),
    )
    return Crew(
        agents=[report_agent],
        tasks=[report_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
