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

from vdentify.agents.evidence_binding import model_context_without_identifiers
from vdentify.agents.report_writer import create_report_writer_agent
from vdentify.agents.tasks import create_report_writing_task
from vdentify.agents.vuln_analysis import create_finding_correlation_agent
from vdentify.config.llm_config import get_config_value
from vdentify.runtime import (
    EventCategory,
    EventStatus,
    current_event_context,
    emit_event,
)
from vdentify.schemas.labels import change_labels as change_label_map
from vdentify.schemas.labels import (
    classifiable,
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
    "read_memory",
    "check_local_microcode_def_use",
    "verify_call_chain",
}


INVESTIGATION_TASK_TEMPLATE = """\
Investigate exactly the one candidate described here.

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

When structured_diff_hunks are present, start with them. They are deterministic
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

Use broad invariant families only to generate alternatives to test. The analysis procedures
offered to you are that list: each one names the family it covers and the shape of change
that puts it in play. Read their names and descriptions to enumerate the alternatives worth
testing, and load a procedure before asserting that its family's hypothesis is established.
No family is more likely than another because its procedure is easier to reach for, and a
change may fit none of them.

For each plausible family, identify the relevant object, value, state, ordering, or
operation and test the semantic relationships required by that hypothesis. When a
computed value is claimed to affect another operation, follow that exact value to the
operation and establish how it is consumed. When an ordering or state transition is
claimed, establish the ordered events and the identity that connects them. Do not infer
semantics from operation names, categories, syntactic shapes, or familiar patch
patterns. Establish every claimed semantic relationship from the available
representation.

When a hypothesis depends on an object's extent, identify the allocation, buffer, field,
or region involved and establish its size where evidence permits. Do not require an
extent claim for hypotheses whose semantics do not depend on memory boundaries.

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

Use tools only to answer a named evidence gap. get_pseudocode returns the complete
pseudocode body. Use type and microcode evidence when pseudocode does not establish the
required object, memory, state, ownership, or value semantics.
Use assembly only when pseudocode is absent or ambiguous. Call adjacency proves
reachability, not value flow. The def-use tools establish one local relation each:
list_local_def_use_edges shows which instruction pairs a storage location connects
inside one block, and check_local_microcode_def_use confirms one such pair. Neither
joins edges across blocks, resolves a memory alias, or relates an argument to a callee
parameter, so a claim spanning those has to be established another way. An unavailable
tool result is not negative evidence.

Targeted work orders from the deterministic gate:
{work_order_json}

Hypothesis history from earlier rounds, including terminal refutations. Each entry
carries the label you use to refer to that claim:
{prior_hypothesis_json}

An entry whose action is refute is terminal history. Do not retain or reintroduce that
claim. A materially different causal claim is a new hypothesis, not a refinement.

First complete the DeepAnalysisEntry without assigning a final CWE, CVSS score, or
VulnerabilityFinding. Emit zero or more WeaknessHypothesis records. Emit none when no
causal security weakness satisfies the evidence threshold. When hypotheses are emitted,
use one record per distinct causal primitive.

A hypothesis is read as established only while it carries exploitation_primitive — the
concrete capability the evidence shows the operation grants — and causal_chain as two or
more ordered steps from the invariant violation to the demonstrated effect. Both stay
empty on a hypothesis you are still testing, and a round holding only such hypotheses is
recorded as unresolved. Write the steps you established; do not extend the chain to an
effect the evidence does not reach.

Cite the evidence each hypothesis actually rests on in its evidence_refs, naming the
side and function of every tool or code record you relied on. The changed function
bodies are attributed automatically, so list only the additional records. A hypothesis
that cites another hypothesis' evidence claims support it does not have. Never create
or copy an opaque evidence identifier; the pipeline resolves your citations.

Name the semantic changes each hypothesis explains in its change_labels, using the
labels from the candidate's change_units. Name only the changes whose operation the
claim actually accounts for. Two hypotheses that name the same change are competing
readings of one edit and only the better-supported one is kept, so a claim about a
different edit must name that edit instead.
{change_label_line}

To continue a claim from the history — including when you refine its wording — set
refines to that claim's label. Leave refines empty for a claim you propose here for
the first time. When this round's evidence contradicts an earlier claim, withdraw it:
add a hypothesis_refutations entry naming its label and the record that disproves it,
and omit it from weakness_hypotheses. Withdrawing drops every finding classified from
it, so refute only on contradicting evidence — an absent exploit, a missing tool
result, or a merely weaker-looking claim is not a contradiction. A claim cannot be both
refuted and continued in the same round.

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
Classify exactly the one candidate described here.

Deterministic compact evidence for this candidate, as a FunctionEvidencePair:
{evidence_json}

The completed investigation, as a CandidateInvestigation. Each recorded hypothesis
carries the label you use to refer to it:
{investigation_json}

The investigation was completed before taxonomy retrieval. Its analyses, hypotheses,
and conclusion are already recorded and are not yours to restate or revise. Whether a
hypothesis' causal primitive is established was decided there, by the stage holding the
procedures and the tools to decide it. You do not re-decide it, and you do not withhold
a classification because you would have asked for more evidence than that stage
accepted. Your question is which taxonomy record the recorded invariant, causal
operation, and demonstrated effect match. Compare each retained WeaknessHypothesis
against only the relevant taxonomy neighborhood below:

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

When evidence spans value
production and consumption, compare the taxonomy semantics at each established point.
Select the abstraction that matches the recorded root cause and operation without
assuming that the producer or consumer takes precedence. Order points along one causal
chain only when the investigation establishes the connecting semantic or value-flow
edges; otherwise preserve the ambiguity. A static call or value-flow edge is provenance
for a step, not proof of taint, exploitability, or runtime impact, so do not extend the
chain to an outcome the evidence does not establish.

Emit one VulnerabilityFinding for each retained hypothesis a supplied taxonomy record
matches. Set the finding's hypothesis_label to the label of the hypothesis that supports
it. For every finding, emit one CweAdjudication
carrying that same label, whose selected_cwe_id is compared against every alternative
proposed by that hypothesis; list every non-selected alternative in rejected_cwe_ids.
The valid labels are exactly: {hypothesis_label_line}
Provenance is attached by the deterministic pipeline; do not create or copy opaque
evidence identifiers.

Return no finding for a retained hypothesis only when no supplied taxonomy record
matches its recorded semantics — a taxonomy gap, not an evidence gap. Request evidence
only for a gap a listed tool can close; a request no tool can answer returns nothing and
spends the round, so state the limitation in the finding's uncertainty instead and
classify what the recorded semantics do support.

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


def _typed_output_guardrail(
    artifact: str,
    *label_checks,
    model: type[Any] | None = None,
):
    """Reject an answer that is untyped or names a label the prompt did not offer.

    CrewAI does not populate ``TaskOutput.pydantic`` before invoking a configured
    guardrail, so this boundary validates raw output itself when a model is supplied.

    CrewAI re-prompts with the rejection reason, up to
    ``Task.guardrail_max_retries``, and only raises when the model cannot comply. A
    label is checkable against a closed set the moment the answer parses; downstream
    an unresolved reference costs either a whole round or a silently dropped finding,
    neither recoverable once the round's tokens are spent.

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
):
    """Check every hypothesis label and semantic change label the analyst named."""

    def check(typed: Any) -> str:
        named_hypotheses = [
            hypothesis.refines
            for hypothesis in typed.weakness_hypotheses
            if hypothesis.refines
        ] + [
            refutation.hypothesis_label
            for refutation in typed.hypothesis_refutations
        ]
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
        return ""

    return check


def _classification_label_check(hypothesis_labels: dict[str, str]):
    """Check that every finding and adjudication names a recorded hypothesis."""

    def check(typed: Any) -> str:
        unknown = unknown_labels(
            hypothesis_labels,
            [finding.hypothesis_label for finding in typed.findings]
            + [
                adjudication.hypothesis_label
                for adjudication in typed.cwe_adjudications
            ],
        )
        if unknown:
            return (
                f"These hypothesis labels do not exist: {', '.join(unknown)}. The "
                f"investigation recorded exactly: "
                f"{format_label_set(hypothesis_labels)}."
            )
        unlabelled = [
            finding.cwe_id
            for finding in typed.findings
            if not finding.hypothesis_label
        ]
        if unlabelled:
            return (
                "Every finding must name the hypothesis it classifies in "
                f"hypothesis_label, chosen from "
                f"{format_label_set(hypothesis_labels)}. Findings without one: "
                f"{', '.join(unlabelled)}"
            )
        return ""

    return check


_RUN_TOOL_CACHE: Any = None


def run_tool_cache() -> Any:
    """Return the one tool-result cache shared by every candidate round in this run.

    The BinQL database is built before analysis starts and never written afterwards, so
    a tool answer is good for the whole run. Scoping the cache to the run rather than to
    a crew is what lets round two, and the next candidate, reuse round one's reads.
    """
    global _RUN_TOOL_CACHE
    if _RUN_TOOL_CACHE is None:
        from crewai.agents.cache.cache_handler import CacheHandler

        _RUN_TOOL_CACHE = CacheHandler()
    return _RUN_TOOL_CACHE


def _share_run_tool_cache(crew: Crew) -> None:
    """Point one crew and its agents at the run's cache instead of the crew's own.

    A crew builds a handler and hands it to its agents while validating itself, and it
    copies each agent on the way, so neither the instance passed in nor the handler
    given to it survives as the one in use. Replacing both afterwards is what makes the
    cache outlive the round, since ``Crew`` takes no handler argument.
    """
    cache = run_tool_cache()
    crew._cache_handler = cache
    for agent in crew.agents:
        agent.set_cache_handler(cache)


def create_candidate_investigation_crew(
    evidence: Any,
    work_orders: tuple[Any, ...],
    binql_mcp_tools: list,
    prior_hypotheses: tuple[Any, ...] = (),
) -> tuple[Crew, Task]:
    """Investigate one candidate and propose taxonomy hypotheses without findings.

    This is the only crew holding MCP tools, so it is the only one caching affects.
    Every BinQL tool is a read over one immutable CodeQL database built during
    preprocessing, so identical arguments have an identical answer for the life of the
    run and re-answering one costs a CodeQL evaluation. The handler comes from
    :func:`run_tool_cache` rather than from the crew, because one crew is built per
    candidate round and a crew's own handler cannot outlive it.
    """
    from crewai import Crew, Process, Task

    from vdentify.agents.candidate_analyst import create_candidate_analyst
    from vdentify.schemas.models import CandidateInvestigation

    tools = _select_tools(binql_mcp_tools, DEEP_ANALYSIS_TOOLS)
    analyst = create_candidate_analyst(
        tools,
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
        cache_handler=run_tool_cache(),
    )
    work_order_json = json.dumps(
        [order.model_dump(mode="json") for order in work_orders],
        sort_keys=True,
    )
    prior_labels = hypothesis_labels(prior_hypotheses)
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
            scope_block=candidate_scope_block(evidence),
            evidence_json=json.dumps(
                _labelled_evidence_context(evidence, change_labels), sort_keys=True
            ),
            work_order_json=work_order_json,
            prior_hypothesis_json=prior_hypothesis_json,
            change_label_line=(
                f"The available semantic change labels are exactly: "
                f"{format_label_set(change_labels)}."
                if change_labels
                else "This candidate carries no semantic change units."
            ),
        ),
        expected_output=(
            "CandidateInvestigation with analyses, zero or more causal hypotheses, "
            "targeted evidence requests, and one evidence-backed conclusion."
        ),
        agent=analyst,
        output_pydantic=CandidateInvestigation,
        guardrail=_typed_output_guardrail(
            "CandidateInvestigation",
            _investigation_label_check(prior_labels, change_labels),
            model=CandidateInvestigation,
        ),
    )
    crew = Crew(
        agents=[analyst],
        tasks=[investigation_task],
        process=Process.sequential,
        verbose=False,
        cache=True,
        task_callback=_task_completion_callback,
    )
    _share_run_tool_cache(crew)
    return crew, investigation_task


def create_candidate_classification_crew(
    evidence: Any,
    investigation: Any,
    cwe_reference: str,
) -> tuple[Crew, Task]:
    """Classify an investigated candidate using only scoped taxonomy context."""
    from crewai import Crew, Process, Task

    from vdentify.agents.candidate_analyst import create_candidate_classifier
    from vdentify.schemas.models import CandidateClassification

    classifier = create_candidate_classifier(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    recorded_labels = hypothesis_labels([
        hypothesis
        for hypothesis in investigation.weakness_hypotheses
        if classifiable(hypothesis)
    ])
    change_labels = change_label_map(evidence.change_units)
    classification_task = Task(
        description=CLASSIFICATION_TASK_TEMPLATE.format(
            cwe_reference=cwe_reference,
            scope_block=candidate_scope_block(evidence),
            evidence_json=json.dumps(
                _labelled_evidence_context(
                    _classification_evidence(evidence), change_labels
                ),
                sort_keys=True,
            ),
            investigation_json=json.dumps(
                _labelled_investigation_context(investigation, recorded_labels),
                sort_keys=True,
            ),
            hypothesis_label_line=format_label_set(recorded_labels),
        ),
        expected_output=(
            "CandidateClassification grounded in the investigation and CWE reference."
        ),
        agent=classifier,
        output_pydantic=CandidateClassification,
        guardrail=_typed_output_guardrail(
            "CandidateClassification",
            _classification_label_check(recorded_labels),
            model=CandidateClassification,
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
    labels_by_change_id = {
        change_id: label for label, change_id in change_labels.items()
    }
    for unit in context.get("change_units", []):
        unit["label"] = labels_by_change_id.get(unit.pop("change_id", ""), "")
        unit.pop("fingerprint", None)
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


def _mergeable_group_block(groups: list[list[tuple[str, str]]]) -> str:
    """Render the function groups a correlated finding may be drawn from.

    The gate accepts a merge only among functions this run's verified direct call
    edges connect, and that edge set is pipeline state that never reaches a prompt.
    Naming the groups is what makes the rule checkable by the correlator instead of
    only by the gate — see :func:`vdentify.cli._mergeable_finding_groups`.
    """
    if not groups:
        return "  (none — every finding must stay standalone)"
    return "\n".join(
        f"  group {index}: "
        + ", ".join(f"{name} at {address}" for name, address in group)
        for index, group in enumerate(groups, start=1)
    )


def create_evidence_report_crew(
    diff_result: Any,
    assessments: list[Any],
    *,
    correlate: bool = True,
    mergeable_groups: list[list[tuple[str, str]]] | None = None,
) -> Crew:
    """Correlate compact candidate assessments, then write the final report.

    Set ``correlate=False`` when the caller has proven no cross-function merge
    could survive the report-provenance gate — see
    :func:`vdentify.cli._correlation_can_change_findings`. The correlation task
    then receives a deterministically built pass-through of the candidate
    findings instead of an LLM call, which is exactly what the correlator would
    have produced.

    ``mergeable_groups`` are the function groups the gate would accept a merge
    among, from :func:`vdentify.cli._mergeable_finding_groups`. They are stated in
    the task because the verified call edges the rule turns on are pipeline state
    the correlator is never shown.
    """
    from crewai import Crew, Process, Task
    from crewai.tasks.task_output import TaskOutput

    from vdentify.agents.tasks import JSON_OUTPUT_CONSTRAINT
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
    bundle = CandidateAssessmentBundle(assessments=assessments)
    bundle_json = json.dumps(
        model_context_without_identifiers(bundle), sort_keys=True
    )
    group_block = _mergeable_group_block(mergeable_groups or [])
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
     - every component function must come from ONE group below. Connectivity was
       established by this run's verified direct call edges, which are not part of the
       assessments you were given, so these groups are the whole of what can merge.
   Its own function identity should name the function where the effect occurs.

Function groups a correlated finding may be drawn from:
{group_block}

A group of one function means several candidate findings share that function; a group of
several means verified direct call edges connect them. Two functions in different groups
have no verified connection, so merging them will be rejected however well their
descriptions fit together. Do not manufacture a cross-function story from adjacency,
similar names, or a shared CWE. Local value-flow evidence is per-function and does not
establish a cross-function link.

Preserve CVSS31Metrics so code can calculate the score; correlation must not
replace a local temporal sequence with a source-to-sink narrative. An empty finding
list is valid. Preserve an existing finding with verified=false as an unverified finding,
but do not infer from that flag alone that an unresolved assessment is a vulnerability,
describe it as confirmed, or aggregate it into confirmed risk.
"""
        + JSON_OUTPUT_CONSTRAINT,
        expected_output="A correlated VulnAnalysisResult grounded in candidate evidence.",
        agent=correlation_agent,
        output_pydantic=VulnAnalysisResult,
    )
    if not correlate:
        pass_through = VulnAnalysisResult(
            findings=[
                finding
                for assessment in assessments
                for finding in assessment.findings
            ]
        )
        pass_through_context = model_context_without_identifiers(pass_through)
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
            model_context_without_identifiers(deep_result), sort_keys=True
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
