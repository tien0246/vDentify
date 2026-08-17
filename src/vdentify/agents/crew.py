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
    "summarize_local_def_use_edges",
    "list_call_arguments",
    "read_memory",
    "check_local_microcode_def_use",
    "verify_call_chain",
    "find_call_path",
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
line. They identify the local operations that actually changed. Their operand spelling
is normalized across the pair, so a local named differently on each side is the same
local; call get_pseudocode only to resolve syntax the projection does not retain, and
read the retrieved body for meaning rather than for its variable names. Do not inspect a
callee's complete body merely because it appears in a changed statement. Request a
callee only for a specific missing semantic fact, such as the extent it accesses or the
meaning of a returned value.

Patch direction is before to after. Determine from evidence whether the change fixes a
weakness, changes behavior without security impact, or remains semantically ambiguous.
Treat added, removed, and reordered operations as observations whose semantics must be
established. Do not assume that an after-only operation is remediation, that the before
side violates an invariant, or that the root cause is an unconstrained operand.

Use broad invariant families only to generate alternatives to test. The analysis procedures
are selected before this task from deterministic structural evidence. Unselected procedures
are unavailable and must not be reconstructed from familiarity. Selection says only that a
procedure may be relevant; it is not evidence that its invariant is violated.
{selected_skill_line}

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
reachability, not value flow. When a hypothesis turns on whether some operation can run
during another — whether a state change, a release, a reclamation, or a callback is
reachable from the changed function — decide it with find_call_path rather than
assuming it either way; get_callees answers one hop and verify_call_chain only checks a
chain you already guessed. A path it does not find is bounded by resolved edges and by
max_depth, so record that as an open question, not as an established negative. The
def-use tools establish one local relation each:
summarize_local_def_use_edges names every storage location a function's relation
covers, which is how to choose one instead of paging an arbitrary slice of thousands
of edges; list_local_def_use_edges then shows which instruction pairs one storage
location connects inside a block, and check_local_microcode_def_use confirms one such
pair. None of them joins edges across blocks or resolves a memory alias. list_call_arguments lists every call a
function makes and, for those the decompiler lowered with a typed signature, what each
one passes by position and which local definitions reach it; the argument position
there is the parameter position in the callee. A work order supplies the index alone, with argument_detail
"not_requested"; call it yourself with callee_name_contains set to the callee the
claim depends on to see what that call receives. Read its argument_detail field
first:
an ordinary call to a library or local function is reported as "absent" with no
arguments, which means the representation lacks them, never that the call passes
nothing. An argument with no reaching definition listed is one defined outside the
block, not one that is unconstrained. Where arguments are absent, what a call receives
has to be established from the body or the microcode instead. An unavailable tool result is not negative evidence.

Targeted work orders the deterministic gate placed to produce this round's
targeted_evidence. Each reason states the question its result was fetched to answer;
answer it or record why the result cannot:
{work_order_json}

Hypothesis history from earlier rounds, including terminal refutations. Each entry
carries the label you use to refer to that claim:
{prior_hypothesis_json}

An entry whose action is refute is terminal history. Do not retain or reintroduce that
claim. A materially different causal claim is a new hypothesis, not a refinement.

First complete the DeepAnalysisEntry without assigning a final CWE, CVSS score, or
VulnerabilityFinding. Emit zero or more WeaknessHypothesis records, using one record per
distinct causal primitive. Retain a hypothesis as unresolved when evidence establishes a
concrete operation and a candidate invariant relationship but stops short of a required
causal edge. In that record, keep only the steps reached, name the missing edge in
uncertainty, and request the smallest evidence item that could resolve it. Emit no
hypothesis only when the evidence establishes neither a causal weakness nor that minimum
operation-and-invariant relationship.

A hypothesis is read as established only while it carries exploitation_primitive and a
causal_chain of two or more ordered steps, so a round holding only hypotheses without
them is recorded as unresolved. Write the steps the evidence does establish. A step it
stops short of does not empty the chain: name that step in uncertainty and keep the ones
you reached, because a claim whose last step is unproven is still a claim, reported with
its verification state and its gap. Leave both empty only for a hypothesis you are
proposing to test rather than putting forward.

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

When the established causal chain contains semantically distinct weakness layers,
preserve them in one hypothesis rather than splitting them into competing hypotheses
for the same change. Two hypotheses naming one semantic change are rival readings of
that edit and only the better-supported survives, so a chain emitted as several
hypotheses arrives downstream as a single layer.

In candidate_cwe_ids, include a plausible record for each demonstrated layer:
the earliest invariant violation or invalid state, a distinct intermediate mechanism
when one exists, and the operation the terminal demonstrated step performs. An input
validation failure that produces an incorrect buffer-size calculation and then an
out-of-bounds write keeps candidates for all three; do not collapse it to the earliest
cause alone or the terminal effect alone. This does not mean every chain step needs a
record: add one only when that step carries distinct weakness semantics.

Set conclusion=supported only when at least one hypothesis has its causal primitive and
every required semantic edge established. A hypothesis with a missing causal edge
requires conclusion=unresolved and the smallest targeted evidence request that could
resolve it. Set conclusion=rejected only when cited contradictory evidence establishes
semantic equivalence, a non-security behavioral change, or that the before side upholds
the invariant.

The invariant is assessed on the before side, because that is the side a change can
already have fixed. Your question is whether the before side violates it, not whether the
after side introduces one. An after side that upholds the invariant is the shape both a
fix and an unrelated rewrite leave behind, so it settles nothing on its own: it neither
establishes a before-side weakness nor refutes one, and a change that narrows the
accepted input set is not thereby a change with nothing to report. Absence of a
demonstrated exploit is not a negative proof.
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
advisory label. Where two supplied records differ only by a condition the hypothesis
establishes — the storage an object lives in, the direction of an access, the kind of
value — select the record that condition matches, and do not descend to one whose extra
condition the hypothesis leaves unestablished. Stopping at the more general record
because the hypothesis proposed it reports less than the investigation established.

One hypothesis may carry several independently meaningful weakness layers along one
established causal chain. Classify those layers separately in cwe_chain: root_cause for
the earliest demonstrated weakness that creates the invalid state, intermediate for a
distinct demonstrated weakness that propagates or transforms that state, and impact for
the most downstream demonstrated weakness the chain performs. Name the causal_chain step
indexes each link classifies. Emit a link only for a layer the investigation
demonstrated and whose semantics a supplied record names on its own; a hypothesis with
one demonstrated layer carries no chain, and no layer is invented to fill a role.

selected_cwe_id is the most downstream demonstrated weakness — the impact link — not the
root cause. Where the terminal operation has a supplied specialization whose required
condition the hypothesis establishes, such as the storage the object lives in, select
that specialization and make it the impact link. Where the chain's terminal step is not
demonstrated, select the deepest layer the evidence does demonstrate and end the chain
there: an established buffer-size miscalculation whose resulting access is unproven is
classified as the miscalculation, not as the access.

Prefer a record whose mapping the supplied taxonomy allows over a discouraged or
prohibited one for the same layer. A discouraged record may still describe the
ancestry, but it is not a reportable link.

Some records name a mechanism leading to a consequence rather than a weakness of their
own. Such a record describes how a weakness arises, and cwe_chain already expresses that
route: record the two layers separately in cwe_chain and select the impact, rather than
selecting the one composite record that spans both. Select such a composite record only
when no supplied records name its layers separately.

Do not place a root_cause or intermediate record in rejected_cwe_ids merely because the
impact record was selected. A record is rejected only when it is an alternative
interpretation of the same causal layer that the evidence does not support.

A record from the reference that is not one of the hypothesis' own candidate_cwe_ids is a
legitimate choice when it matches the evidence more closely.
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
proposed by that hypothesis; list in rejected_cwe_ids every proposed record that is
neither the selection nor a layer kept in cwe_chain.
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
):
    """Check every hypothesis label and semantic change label the analyst named."""

    def check(typed: Any) -> str:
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
            if getattr(hypothesis, "causal_chain", None)
            and not getattr(hypothesis, "chain_terminal_cwe_id", "")
        ]
        if unanswered:
            return (
                "Every hypothesis whose causal_chain has steps must set "
                "chain_terminal_cwe_id to the CWE for the operation its LAST step "
                f"performs. {len(unanswered)} did not, starting with the step: "
                f"{unanswered[0][:160]} — name the record for that operation "
                "itself, not for the change that led to it."
            )
        return ""

    return check


def _classification_label_check(
    hypothesis_labels: dict[str, str],
    supported_labels: dict[str, tuple[str, ...]] | None = None,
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
        # A retained hypothesis owes a finding or an explicit taxonomy gap; the task
        # says so, and nothing checked the direction. One measured candidate carried a
        # supported hypothesis proposing CWE-787 and CWE-119, emitted no finding for
        # it, and reported only the parser record from a sibling hypothesis — while
        # both proposed records were in the supplied reference, so "no record matches"
        # was not available as the reason.
        if supported_labels:
            answered = {finding.hypothesis_label for finding in typed.findings} | {
                adjudication.hypothesis_label for adjudication in typed.cwe_adjudications
            }
            silent = sorted(
                f"{label} (proposed {', '.join(records)})"
                for label, records in supported_labels.items()
                if label not in answered and records
            )
            if silent:
                return (
                    "These hypotheses are retained and supported but no finding or "
                    f"adjudication answers them: {'; '.join(silent)}. Emit one for "
                    "each, or state in an answering finding's uncertainty why no "
                    "supplied record matches the recorded semantics — an evidence "
                    "gap is not that reason, and the records named are in the "
                    "supplied reference."
                )

        unlabelled = [
            finding.cwe_id for finding in typed.findings if not finding.hypothesis_label
        ] + [
            adjudication.selected_cwe_id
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
                "Deterministic structural evidence supports these candidate-local "
                f"analysis procedures: {', '.join(selected_skill_ids)}. Load one "
                "through the skill loader before supporting a hypothesis in the "
                "family it covers. The rest of the catalog stays loadable: this "
                "names where the structure points, not the only procedure that "
                "may apply."
                if selected_skill_ids
                else (
                    "No procedure satisfied its deterministic activation predicate, "
                    "so structural evidence points nowhere in particular. The "
                    "catalog is still offered by name and description; load one "
                    "through the skill loader if the evidence puts this candidate "
                    "in the family it covers."
                )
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
            _investigation_label_check(
                prior_labels,
                change_labels,
                refuted_labels,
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
        [hypothesis for hypothesis in investigation.weakness_hypotheses if classifiable(hypothesis)]
    )
    change_labels = change_label_map(evidence.change_units)
    # What each retained hypothesis proposed, keyed by the label the task enumerates,
    # so the guardrail can tell a hypothesis nothing answered from one the classifier
    # deliberately declined.
    supported_records = {
        label: tuple(hypothesis.candidate_cwe_ids)
        for hypothesis in investigation.weakness_hypotheses
        if classifiable(hypothesis)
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
            _classification_label_check(recorded_labels, supported_records),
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
        f"  group {index}: " + ", ".join(f"{name} at {address}" for name, address in group)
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
        model_context_without_identifiers(bundle),
        sort_keys=True,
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
            findings=[finding for assessment in assessments for finding in assessment.findings],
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
        analyses=[analysis for assessment in assessments for analysis in assessment.analyses],
        total_functions_explored=len(assessments),
    )
    report_task = create_report_writing_task(
        report_agent,
        correlation_task,
        deep_analysis_json=json.dumps(
            model_context_without_identifiers(deep_result),
            sort_keys=True,
        ),
        diff_check_json=diff_result.model_dump_json(),
    )
    return Crew(
        agents=([correlation_agent, report_agent] if correlate else [report_agent]),
        tasks=[correlation_task, report_task] if correlate else [report_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
