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
import re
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
from vdentify.schemas.labels import (
    finding_shape_ready,
    format_label_set,
    hypothesis_labels,
    label_of,
    unknown_labels,
)

logger = logging.getLogger(__name__)


INVESTIGATION_TASK_TEMPLATE = """\
Investigate exactly one candidate function pair.

Scope:
{scope_block}
Use only these function identities for emitted records. Callers, callees, and helpers
may support reasoning but are not additional candidate records.

Deterministic candidate evidence:
{evidence_json}

Start from pseudocode_diff_hunks when present. They are the changed pseudocode lines;
omitted code remains unknown. When a named semantic gap needs another representation to
close it, call the narrowest tool that would close that gap and read the result before
concluding. Your iteration budget is shared between reading evidence and producing the
answer, so a query whose answer no claim you hold would use spends the round without
advancing it. Do not enumerate the call graph, and do not re-ask a tool for a subject it
already answered for.
Normalized diff text uses canonical before-side names. Before an after-side tool call,
translate a canonical helper through after_function_aliases when that mapping is present;
the raw after-side name is the selector the tool accepts.

Patch direction is before to after, but neither side is presumed vulnerable, fixed, or
security-relevant. An operation present only on one side establishes behavior only for
that side. An after-only storage or capacity operation cannot by itself prove a
before-side weakness; keep patch mechanics separate until the before-side violated
operation and effect are established.

Repository-owned analysis procedures, by activation description:
{procedure_catalog}

Naming a procedure in a hypothesis' procedure_ids is exploratory, not an assertion that
its weakness exists. When observed operations raise a procedure's question, call
load_analysis_procedure with its exact ID and apply the returned obligations before
concluding. Name the fewest procedures the changed operations actually require. One is
the normal answer. Name a second only when one changed operation genuinely carries two
readings whose obligations differ, and never to hedge between families the same evidence
would separate: a procedure verifies a claim you already hold; it does not generate one.

Before settling on a family, consider the whole lifetime of the changed value or object
across the hunk: where it is produced, what quantity is derived from it, which operations
consume that quantity, where it is stored, what execution it spans, and where that storage
is removed or restored.

Carry the smallest set of hypotheses the changed operations themselves motivate. One is
the normal answer. Open a second only when the same changed operation genuinely carries
two distinct security readings that its procedures' obligations would separate — a
quantity that both decides which inputs are accepted and sizes a later access, a
structure that is both capacity-managed and lifetime-managed. A procedure is a checklist
for investigating a hypothesis you already have reason to hold, not a reason to open one:
naming a family whose question the observations do not raise spends the round's evidence
on a branch that was never going anywhere.

A claim states one weakness, not a menu. Where the same operations could realise either
of two specialisations of one weakness — an access described as reading past an extent or
as writing past it, a resource released twice or used after release — do not carry both in
one claim: the procedure requires stating which, and the two are separate findings with
separate records. Decide from the evidence the procedure points at, say which in the
claim, and carry a second hypothesis when the evidence establishes both. A claim that
names both leaves the next stage unable to identify the weakness at all, so the run
reports nothing for work it had already done.

Reason from these core principles:
- Establish the relevant object or value identity, operation, ordering, side, and
  demonstrated effect. Follow the exact value to the operation claimed to consume it.
- Evidence for a call edge, local def-use edge, or control-flow path proves only that
  relation. It does not prove aliasing, attacker control, runtime execution, or impact.
- Do not infer semantics from names, familiar patch shapes, constants, or operation
  categories. Tool unavailability and bounded negative results are not negative proof.
- A symbol the binary imports from a shared library is not such a name. Stripping
  removes local symbols; an import stays because the dynamic linker resolves it, so a
  call rendered against an imported symbol is evidence that the call reaches that
  library function, and its published contract is what that call does. A decompiler's
  own label for a local function proves nothing about it and still has to be read. Say
  which of the two a claim rests on.
- Identify object extent only for hypotheses whose semantics depend on an extent.
- Keep rival unresolved explanations until evidence distinguishes them. Supported
  hypotheses outrank unresolved rivals; refutation requires contradictory evidence.
- A concrete operation plus a plausible invariant relationship may remain unresolved.
  Preserve established steps and state each missing semantic edge explicitly.
- These principles bound what evidence proves; they do not add obligations to a loaded
  procedure. Where a procedure states how one of its own obligations is discharged, that
  statement governs, including when it says an obligation may be discharged on a weaker
  form of the evidence or that a named gap belongs in uncertainty rather than gating the
  claim. Do not hold a hypothesis unresolved for a condition its procedure explicitly
  excludes from its obligations: whether an external input can reach a value, and which
  caller supplies an object, are exploitability questions recorded in uncertainty and
  analysis status unless the procedure makes them an obligation.

Before finalizing an unresolved hypothesis, inspect every item you would place in
missing. If an available tool can answer it for the current candidate or a directly
named helper, call that tool and read its result before finalizing. In particular, do
not state that a helper's body is missing while get_pseudocode can read that helper.
When get_pseudocode returns has_more=true for a body the claim depends on, read
next_start_line before following indirect callees or finalizing. Read directly named
producers, span operations, and later consumers before exploring their callees.
Use unresolved with a remaining gap only when the relevant tool returned unavailable or
bounded-negative evidence, the required fact is dynamic or outside available static
analysis, or the agent iteration budget is exhausted.

Return CandidateInvestigation according to its schema. In particular:
- Record any analysis procedure a hypothesis evaluates through its procedure_ids.
- Set identity_established for every hypothesis. It answers one question: are the
  changed operations, and the object or value they act on, established well enough for
  its procedures to name a weakness family? Gaps about what happens at run time — an
  extent known only relatively, an unproven reachable input, an access not shown to
  execute — belong in missing and leave it true.
- Every unresolved hypothesis must provide missing edges. A supported hypothesis must have every required semantic edge closed.
- A hypothesis that assigns a function a purpose, allocation behavior, or write contract
  requires body evidence for that function, obtained in this round or supplied above.
- Cite only evidence each hypothesis actually uses. The pipeline resolves natural-key
  citations and rejects fabricated identifiers.
- Associate hypotheses with the semantic changes they explain.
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

Proof obligations of the procedures those hypotheses evaluated:
{procedure_obligations}

A procedure states which of its obligations may be discharged on a weaker form of the
evidence and which gaps it records rather than gates on. Read a retained hypothesis
against its own procedure: a condition that procedure does not require, or explicitly
assigns to uncertainty, is not a missing identity condition and does not make the
weakness indistinguishable.

Scoped taxonomy reference:
{cwe_reference}

The taxonomy reference is context, not vulnerability evidence. For each retained
hypothesis, select the supplied reportable record whose definition and abstraction best
match its claim.
Do not prefer a child, parent, first candidate, or familiar operation shape without the
condition that distinguishes it.

CWE identity and evidence completeness are separate decisions, and they belong to
separate stages. Whether the evidence establishes the weakness was settled by the
investigation, which held the evidence and the tools. Every hypothesis listed above
already passed that gate: it carries cited evidence, proposed records, and
identity_established. You have no tools and no access to the binary, so you cannot
gather what would close an evidence gap and you do not re-decide that one exists. Your
decision is the taxonomy question alone.

That leaves two answers. Select a CWE when the retained hypothesis establishes a
distinctive weakness mechanism sufficient to identify that CWE, even if an execution
witness needed to fully support the vulnerability remains unresolved; the pipeline
preserves that incompleteness in analysis_status. Use decision=taxonomy_gap only when the
established weakness semantics match no supplied reportable record. Never use an empty
string as selected_cwe_id.

Select even while an execution witness remains open. A condition about what happens at
run time around operations the investigation already identified — that an object's extent
is actually exceeded, that reclamation actually occurs during a span, that a later
operation actually consumes the value, that an attacker-reachable input actually drives
it — is an execution witness, not a reason the weakness cannot be named. A retained
hypothesis whose remaining gaps are execution witnesses names its weakness distinctly:
choose selected and let the pipeline record the incompleteness in analysis_status,
because a finding carrying its unresolved state is what the report is built to hold,
while a dismissal discards the mechanism the investigation did establish. Restating such
a gap — "the extent is not established", "reclamation is not shown to occur" — is not
grounds for declining, and neither is relabelling it as a missing identity condition.

That applies to taxonomy_gap as well. A supplied record's definition describes a
weakness, not a proof obligation: a record about referencing memory after it is
released, or about an access leaving an object's extent, describes that mechanism, and
it is not disqualified because the release, the access, or the input driving it was not
demonstrated. taxonomy_gap is for established semantics no supplied record covers at
all — a mechanism outside the reference — never for one whose witness is open.

It applies to abstraction too, which is the same choice made quietly. Abstraction is
decided by the established mechanism, never by how much of it was witnessed. Selecting
the parent of a proposed record because the narrower one "would require" a release, an
access, or a reachable input that was not demonstrated reports less than the
investigation established, and the incompleteness had a field of its own. Keep the
broader record only when a condition its specialization's definition requires is
genuinely absent from the evidence rather than merely undemonstrated, and say which.

A record naming the faulty quantity or the operation's mechanism — an incorrect length,
a wrong index computation, a missing check — sits upstream of the record naming the access
that leaves the object and what that access does there. Where the hypothesis states the
access and its direction, the access record is the selected layer and the mechanism record
belongs in cwe_chain as its root cause; selecting the mechanism instead reports the step
and drops the weakness the step causes. Tell the two apart by what the record's own
definition is about: a record about a quantity being wrong, unchecked, or inconsistent is
a mechanism record, while a record about where an access lands with respect to an object
and what it does there is an access record. Where the supplied reference contains an
access record for the direction the claim states, that record is the selection and the
mechanism record is a cwe_chain layer; a selected mechanism record with an empty
cwe_chain is the one combination to avoid. Read the claim for the direction it states: a
length or offset that is not bounded by the extent of the object being stored into
identifies a write past that object, and one not bounded by the extent being read from
identifies a read past it.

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
for each retained hypothesis, with decision selected or taxonomy_gap. A selected decision
requires a CWE-NNN and one finding with the same hypothesis label. A taxonomy_gap
decision requires selected_cwe_id=null, an empty cwe_chain, and no finding.
decision=insufficient_evidence is refused for every hypothesis listed here, because that
is the evidence judgement the investigation already made.
Compare all proposed alternatives not retained in cwe_chain:
{hypothesis_label_line}
The pipeline attaches evidence provenance and analysis_status. Assign severity only
from demonstrated impact and recorded uncertainty; do not infer deployment conditions,
attacker control, or stronger runtime outcomes.

"""
"""Static classification instructions.

Held as a module-level template for the same reason as
:data:`INVESTIGATION_TASK_TEMPLATE`: the deterministic evidence, the completed
investigation, and the scoped taxonomy reference are values substituted into one
fixed wording, rather than a prompt assembled inline per candidate.
"""


def _procedure_catalog_block() -> str:
    """List every procedure an analyst may name, by activation description only.

    Supplying all fifteen bodies at once would be 44 KB of instructions. The analyst
    receives these activation descriptions and loads a relevant body through the
    bounded procedure tool in the same session.
    """
    from vdentify.agents.analysis_skill_selection import analysis_skill_catalog

    return "\n".join(
        f"- {identifier}: {skill.description}"
        for identifier, skill in sorted(analysis_skill_catalog().items())
    )


def _procedure_obligations_block(hypotheses: tuple[Any, ...]) -> str:
    """Supply the classifier with obligations the investigation applied.

    A procedure is what decides whether a claim is supported, so the round that carries
    a claim needs its obligations in full. Bounding this to the procedures already named
    keeps the prompt to what the run is actually working on.
    """
    from vdentify.agents.analysis_skill_selection import analysis_skill_catalog

    catalog = analysis_skill_catalog()
    named: list[str] = []
    for hypothesis in hypotheses:
        for procedure_id in hypothesis.procedure_ids:
            if procedure_id in catalog and procedure_id not in named:
                named.append(procedure_id)
    if not named:
        return (
            "The investigation named no analysis procedure, so no procedure-specific "
            "proof obligations apply."
        )
    return "\n\n".join(
        f"Proof obligations for {identifier}:\n{catalog[identifier].body}"
        for identifier in named[:_MAX_SUPPLIED_PROCEDURES]
    )


#: Procedure bodies the classifier may receive. Two rival families is the most any
#: measured candidate pursued; more crowds out the evidence.
_MAX_SUPPLIED_PROCEDURES = 3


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


def _structured_finalization_tool(model: type[Any]) -> Any:
    """Return the typed output channel some native providers call invoke_function.

    DeepSeek thinking models can submit the complete task result as a native tool call
    instead of raw JSON. Without a matching tool CrewAI reports ``Tool not found`` and
    spends another full-context turn asking for the same object. Marking this channel
    ``result_as_answer`` terminates the agent on the first schema-valid submission.
    """
    from crewai.tools import BaseTool
    from pydantic import Field

    class StructuredFinalizationTool(BaseTool):
        output_model: type[Any] = Field(exclude=True)

        def _run(self, **kwargs: Any) -> str:
            return str(self.output_model.model_validate(kwargs).model_dump_json())

    unresolved_rule = (
        " Before submitting an unresolved hypothesis, use available tools to answer "
        "every missing item about the current candidate or a directly named helper. "
        "Leave a gap only after unavailable or bounded-negative evidence, for a "
        "dynamic fact, or when the iteration budget is exhausted."
        if model.__name__ == "CandidateInvestigation"
        else ""
    )
    return StructuredFinalizationTool(
        name="invoke_function",
        description=(
            f"Submit the final {model.__name__} object and end this task. Use this "
            f"once after evidence gathering is complete.{unresolved_rule}"
        ),
        args_schema=model,
        result_as_answer=True,
        max_usage_count=1,
        output_model=model,
    )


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


def _investigation_output_check():
    """Check repository procedure IDs and unresolved hypothesis shape."""

    def check(typed: Any) -> str:
        from vdentify.agents.analysis_skill_selection import analysis_skill_catalog

        catalog = set(analysis_skill_catalog())
        claimed_procedures = {
            procedure_id
            for hypothesis in typed.weakness_hypotheses
            for procedure_id in hypothesis.procedure_ids
        }
        unknown_procedures = sorted(claimed_procedures - catalog)
        if unknown_procedures:
            return (
                "These procedure IDs are not repository-owned analysis procedures: "
                + ", ".join(unknown_procedures)
            )

        for hypothesis in typed.weakness_hypotheses:
            for missing in hypothesis.missing:
                selectors = re.findall(
                    r"\bsub_[0-9a-f]+\b",
                    missing,
                    flags=re.IGNORECASE,
                )
                asks_for_body = re.search(
                    r"\b(?:body|pseudocode|decompil(?:e|ed|ation))\b",
                    missing,
                    flags=re.IGNORECASE,
                )
                settled_unavailable = re.search(
                    r"\b(?:unavailable|unsupported|failed|failure|bounded-negative)\b",
                    missing,
                    flags=re.IGNORECASE,
                )
                if selectors and asks_for_body and not settled_unavailable:
                    return (
                        "An unresolved missing item directly requests body evidence for "
                        f"{', '.join(dict.fromkeys(selectors))}. Call get_pseudocode for "
                        "those helpers and read every returned page before finalizing. "
                        "Keep the gap only if the tool reports unavailable or failure."
                    )

        frontierless = [
            hypothesis.claim
            for hypothesis in typed.weakness_hypotheses
            if getattr(hypothesis, "evidence_status", "unresolved") == "unresolved"
            and not getattr(hypothesis, "missing", ())
        ]
        if frontierless:
            return (
                "Every unresolved hypothesis must provide missing evidence edges. "
                "The first frontierless hypothesis begins: "
                f"{frontierless[0][:160]}"
            )
        return ""

    return check


def _is_strict_descendant(candidate_cwe: str, incumbent_cwe: str | None) -> bool:
    """Whether one record sits strictly below another in the taxonomy.

    The same rule the classification stage is given, and the same one
    ``CandidatePipeline._is_more_specific_cwe`` applies to competing findings:
    abstraction orders a record only against its own ancestors and descendants, so two
    records on different chains are not ordered by it at all.
    """
    from vdentify.knowledge_loader import most_specific_cwe_ids

    if not candidate_cwe or not incumbent_cwe or candidate_cwe == incumbent_cwe:
        return False
    return most_specific_cwe_ids([candidate_cwe, incumbent_cwe]) == [candidate_cwe]


def _classification_label_check(
    hypothesis_labels: dict[str, str],
    classifiable_labels: dict[str, tuple[str, ...]] | None = None,
):
    """Check that every finding and adjudication names a recorded hypothesis.

    One check below is stated back rather than refused, so it remembers which labels it
    has already stated it for. ``taxonomy_gap`` is a real answer about the supplied
    reference, and refusing it outright would turn a legitimate one into an exhausted
    retry and a failed candidate. Restating the rule costs one call; a stage that
    answers the same way again has answered, and the diagnostic records it.
    """
    restated_taxonomy_gaps: set[str] = set()
    restated_generalizations: set[str] = set()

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
                    "selected or taxonomy_gap decision for each."
                )
            # Whether the evidence establishes the weakness is settled before this
            # stage runs. Only a hypothesis the investigation marked identity-
            # established, with cited evidence and proposed records, is offered here at
            # all, and this stage has no tools and no access to the binary: it cannot
            # gather what would close an evidence gap, so it is not the stage that
            # decides one exists.
            #
            # It decided anyway. Two measured candidates recorded an established
            # mechanism -- a changed copy-capacity comparison, a missing reachability
            # record -- proposed the matching records, and were declined on rationales
            # naming only what happens at run time: the destination extent "not
            # established", reclamation "not shown to occur during the span". Both runs
            # reported nothing for work they had already done. Supplying the procedure
            # obligations as prose did not change it, and neither did asking the
            # decision to name which identity element it found missing: the retry
            # named one and repeated the same extent rationale underneath it.
            #
            # So the decision itself is refused. What remains is the choice this stage
            # is equipped to make: a supplied record matches the established semantics,
            # or none does. A finding whose runtime witness is still open travels with
            # analysis_status set from its hypothesis, which is what the report is built
            # to carry.
            declined = sorted(
                adjudication.hypothesis_label
                for adjudication in typed.cwe_adjudications
                if adjudication.hypothesis_label in classifiable_labels
                and adjudication.decision == "insufficient_evidence"
            )
            if declined:
                return (
                    f"These decisions answered a retained hypothesis with "
                    f"insufficient_evidence: {', '.join(declined)}. That decision is "
                    "not available here. Every hypothesis offered above was already "
                    "found identity-established by the investigation, which held the "
                    "evidence and the tools; this stage has neither, so it does not "
                    "re-decide whether the weakness exists. A gap about what happens "
                    "at run time — an extent actually exceeded, reclamation actually "
                    "occurring during a span, a value actually consumed later, an "
                    "input actually reaching it — is an execution witness, and a "
                    "hypothesis whose remaining gaps are execution witnesses names "
                    "its weakness distinctly. Decide each again on the taxonomy "
                    "question only: emit decision=selected with the supplied record "
                    "whose definition the established mechanism matches, and let the "
                    "pipeline record the remaining incompleteness in analysis_status; "
                    "or emit decision=taxonomy_gap and say which established semantics "
                    "no supplied record covers."
                )
            # The same refusal came back wearing the other non-selected decision. With
            # insufficient_evidence unavailable, one measured candidate answered
            # taxonomy_gap and gave the same reason underneath it: "CWE-416 requires
            # demonstrated reuse or reference after memory has been freed", therefore
            # "neither supplied record matches". That reads a record's definition as a
            # proof obligation. A CWE record describes a weakness; whether it executes
            # is the witness, and the witness travels in analysis_status.
            #
            # This one is stated back, not refused. The established semantics really can
            # match no supplied record, and that answer has to stay reachable, so a
            # repeated one is accepted and reported as the taxonomy decision it is.
            unstated_gaps = sorted(
                adjudication.hypothesis_label
                for adjudication in typed.cwe_adjudications
                if adjudication.hypothesis_label in classifiable_labels
                and adjudication.decision == "taxonomy_gap"
                and adjudication.hypothesis_label not in restated_taxonomy_gaps
            )
            if unstated_gaps:
                restated_taxonomy_gaps.update(unstated_gaps)
                return (
                    f"These decisions answered a retained hypothesis with taxonomy_gap: "
                    f"{', '.join(unstated_gaps)}. Read the supplied records once more "
                    "before repeating it. A record's definition describes a weakness, "
                    "not a proof obligation: a record about referencing memory after it "
                    "is released, or about an access leaving an object's extent, "
                    "describes that mechanism, and it is not disqualified because the "
                    "release, the access, or the reachable input driving it was not "
                    "demonstrated. Such a gap is an execution witness, which this "
                    "pipeline records in analysis_status rather than in the taxonomy "
                    "decision. taxonomy_gap is for established semantics no supplied "
                    "record covers at all — a mechanism outside the reference, not one "
                    "whose witness is open. If a supplied record does describe the "
                    "established mechanism, emit decision=selected with it. If none "
                    "does, answer taxonomy_gap again and name the established semantics "
                    "that no supplied record covers."
                )
            # And a third time, now as an abstraction-level choice. One measured
            # candidate selected CWE-825 over the proposed CWE-416 and said why:
            # "CWE-825 is the broader supplied match because actual freeing, reuse, and
            # a post-release dereference are not established". CWE-825 is CWE-416's
            # parent, so the open witness moved the answer up the taxonomy instead of
            # into analysis_status. Declining, gapping, and generalizing are three ways
            # to spend the same reason, and the report loses the established
            # specialization to the last one as surely as to the first.
            #
            # Stated back once, not refused: an ancestor is the right answer when a
            # condition the descendant's own definition requires is genuinely absent
            # rather than merely undemonstrated, and only the stage reading the records
            # can tell those apart.
            generalized = sorted(
                {
                    adjudication.hypothesis_label
                    for adjudication in typed.cwe_adjudications
                    if adjudication.hypothesis_label in classifiable_labels
                    and adjudication.decision == "selected"
                    and adjudication.hypothesis_label not in restated_generalizations
                    and any(
                        _is_strict_descendant(proposal, adjudication.selected_cwe_id)
                        for proposal in classifiable_labels[adjudication.hypothesis_label]
                    )
                },
            )
            if generalized:
                descendants = sorted(
                    {
                        proposal
                        for adjudication in typed.cwe_adjudications
                        if adjudication.hypothesis_label in generalized
                        for proposal in classifiable_labels[adjudication.hypothesis_label]
                        if _is_strict_descendant(proposal, adjudication.selected_cwe_id)
                    },
                )
                restated_generalizations.update(generalized)
                return (
                    f"These decisions chose an ancestor of a record the "
                    f"investigation proposed: {', '.join(generalized)}. The proposed "
                    f"specialization is in the supplied reference: "
                    f"{', '.join(descendants)}. Abstraction is decided by the "
                    "established mechanism, never by how much of it was witnessed. That "
                    "a release, an access, or the input driving it was not demonstrated "
                    "is an execution witness, and this pipeline records that in "
                    "analysis_status; moving up the taxonomy instead reports less than "
                    "the investigation established. Choose the specialization when its "
                    "own definition describes the established mechanism. Keep the "
                    "broader record only when a condition that definition requires is "
                    "genuinely unavailable in the evidence rather than merely "
                    "undemonstrated, and say which condition that is."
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
    tools: list | None = None,
) -> tuple[Crew, Task]:
    """Investigate one candidate and propose taxonomy hypotheses without findings."""
    from crewai import Crew, Process, Task

    from vdentify.agents.candidate_analyst import analyst_tools, create_candidate_analyst
    from vdentify.schemas.models import CandidateInvestigation

    analyst = create_candidate_analyst(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
        tools=[
            *analyst_tools(tools or []),
            _structured_finalization_tool(CandidateInvestigation),
        ],
    )
    investigation_task = Task(
        description=INVESTIGATION_TASK_TEMPLATE.format(
            scope_block=candidate_scope_block(evidence),
            evidence_json=json.dumps(
                _labelled_evidence_context(
                    evidence,
                ),
                sort_keys=True,
            ),
            procedure_catalog=_procedure_catalog_block(),
        ),
        expected_output=(
            "CandidateInvestigation with zero or more causal hypotheses, procedure "
            "coverage, and one evidence-backed conclusion."
        ),
        agent=analyst,
        output_pydantic=CandidateInvestigation,
        guardrail=_typed_output_guardrail(
            "CandidateInvestigation",
            _investigation_output_check(),
            model=CandidateInvestigation,
            agent=analyst,
        ),
        guardrail_max_retries=1,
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
) -> tuple[Crew, Task]:
    """Classify an investigated candidate using only scoped taxonomy context.

    The classifier runs once after the native-tool investigation session.
    """
    from crewai import Crew, Process, Task

    from vdentify.agents.candidate_analyst import create_candidate_classifier
    from vdentify.schemas.models import CandidateClassification

    classifier = create_candidate_classifier(
        max_iter=_agent_max_iterations(),
        verbose=_agent_verbose(),
    )
    classifier.tools = [_structured_finalization_tool(CandidateClassification)]
    recorded_labels = hypothesis_labels(
        [
            hypothesis
            for hypothesis in investigation.weakness_hypotheses
            if finding_shape_ready(hypothesis)
        ]
    )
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
                ),
                sort_keys=True,
            ),
            investigation_json=json.dumps(
                _labelled_investigation_context(investigation, recorded_labels),
                sort_keys=True,
            ),
            # The classifier used to decide identity without the contract the
            # investigation reasoned under. Six measured adjudications in one run read
            # "does not establish the destination extent" as making the weakness
            # indistinguishable, while the procedure the hypothesis named permits that
            # obligation to be discharged on a relative extent and assigns input
            # reachability to uncertainty.
            procedure_obligations=_procedure_obligations_block(
                tuple(investigation.weakness_hypotheses),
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
            _classification_label_check(recorded_labels, classifiable_records),
            model=CandidateClassification,
            agent=classifier,
        ),
        # Two of this stage's rules can each cost a restatement, and they compose: a
        # decision refused as insufficient_evidence can come back as a taxonomy_gap that
        # is itself stated back once. One retry exhausted the budget on the first of
        # them and raised on the second, turning a contract correction into a failed
        # candidate.
        guardrail_max_retries=2,
    )
    crew = Crew(
        agents=[classifier],
        tasks=[classification_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
    return crew, classification_task


#: A hunk line that only declares a local. Hex-Rays renumbers locals whenever the
#: compiler adds a temporary, so an unchanged function body still yields a declaration
#: block that differs on every line. One measured candidate spent its entire hunk
#: budget on that block, reached no changed statement, and the round concluded the
#: change was a rename. Declared types remain available through type_context evidence.
_DECLARATION_LINE = re.compile(
    r"^(?:before|after|both):\s+[A-Za-z_][A-Za-z0-9_ ]*[ *]+\**[A-Za-z_][A-Za-z0-9_]*"
    r"(?:\[[0-9]*\])?;",
)


def _significant_hunk_lines(lines: list[str]) -> list[str]:
    """Drop bare local declarations from one hunk's lines.

    The test is the line's own syntactic form, not the identity of anything it names:
    a statement that only introduces a local carries no operation to reason about, and
    the declared types remain available through type_context evidence.
    """
    return [line for line in lines if not _DECLARATION_LINE.match(line)]


def _collapse_repeated_payloads(items: list[dict[str, Any]]) -> None:
    """Render one payload once, and point later identical answers at it.

    Two calls that differ only in an argument the queried tool does not read return the
    same answer, and every one of them was rendered in full into every later round. One
    measured candidate carried forty-two evidence records holding fourteen distinct
    payloads, replaying roughly half a million characters of duplicate text. Each
    repeat keeps its own record, so the call still reads as answered, but its payload
    becomes a reference to the first record carrying that content.
    """
    first_by_digest: dict[str, int] = {}
    for position, item in enumerate(items, start=1):
        payload = item.get("payload")
        if not isinstance(payload, dict) or not payload:
            continue
        digest = hashlib.sha256(
            json.dumps(payload, default=str, sort_keys=True).encode("utf-8"),
        ).hexdigest()
        seen = first_by_digest.get(digest)
        if seen is None:
            first_by_digest[digest] = position
            continue
        item["payload"] = {
            "status": payload.get("status", ""),
            "same_answer_as_record": seen,
            "note": (
                "This call returned the same answer as the record above; the tool "
                "does not distinguish them."
            ),
        }


def _labelled_evidence_context(
    evidence: Any,
) -> dict[str, Any]:
    """Serialize the deterministic candidate seed for the investigation prompt."""
    context = model_context_without_identifiers(evidence)
    _collapse_repeated_payloads(context.get("targeted_evidence", []))
    for hunk in context.get("pseudocode_diff_hunks", []):
        lines = hunk.get("lines")
        if isinstance(lines, list):
            hunk["lines"] = _significant_hunk_lines(lines)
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
                            item.tool_name,
                            item.arguments,
                            item.payload,
                        ),
                    },
                )
                for item in evidence.targeted_evidence
            ],
        },
    )


def _classification_evidence_manifest(
    tool_name: str,
    arguments: dict[str, Any],
    payload: dict,
) -> dict:
    """Summarize one tool result without replaying its rendered representation."""
    encoded = json.dumps(
        payload,
        default=str,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    manifest: dict[str, Any] = {
        "tool_name": tool_name,
        "arguments": arguments,
        "status": payload.get("status", ""),
        "role": payload.get("role", arguments.get("role", "")),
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

    if tool_name == "check_local_microcode_def_use":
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

    from vdentify.schemas.models import VulnAnalysisResult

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
    report_task = create_report_writing_task(
        report_agent,
        vuln_analysis_json=vuln_analysis_json,
        diff_check_json=diff_result.model_dump_json(),
    )
    return Crew(
        agents=[report_agent],
        tasks=[report_task],
        process=Process.sequential,
        verbose=False,
        task_callback=_task_completion_callback,
    )
