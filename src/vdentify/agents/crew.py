"""CrewAI crew assembly for the vDentify per-candidate analysis pipeline.

Assembles the three LLM stages of the evidence-first pipeline:

- :func:`create_candidate_investigation_crew` — one candidate → evidence analysis
  plus weakness hypotheses (no final CWE),
- :func:`create_candidate_classification_crew` — investigated candidate → findings
  classified against a scoped CWE taxonomy,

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
- Do not present names, familiar patch shapes, constants, or operation categories as
  observed facts. You may still use them as weak signals in an abductive hypothesis:
  say that the signal raises a likely weakness, state what evidence supports the
  inference, and put the unproved step in uncertainty or missing. Tool unavailability
  and bounded negative results are not negative proof.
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
  Preserve established steps and state each missing semantic edge explicitly, while
  retaining the best candidate CWE records so the taxonomy stage can classify the
  likely mechanism. A taxonomic hypothesis is useful even when the vulnerability is
  not confirmed.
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
Use unresolved with a remaining gap when the relevant tool returned unavailable or
bounded-negative evidence, the required fact is dynamic or outside available static
analysis, or the agent iteration budget is exhausted. Do not discard a plausible
hypothesis merely because a static representation cannot prove the final runtime
witness; mark the witness as uncertainty and keep the taxonomic hypothesis.

{reviewer_direction}Return CandidateInvestigation according to its schema. In particular:
- Record any analysis procedure a hypothesis evaluates through its procedure_ids.
- Set identity_established for every hypothesis. It answers one question: are the
  changed operations, and the object or value they act on, established well enough for
  its procedures to name a weakness family? Gaps about what happens at run time — an
  extent known only relatively, an unproven reachable input, an access not shown to
  execute — belong in uncertainty and leave it true.
- Set weakness_side to the side the weakness belongs to. The run asks which weakness
  the change removed, so one the other side introduces, or one both sides share, is
  recorded as after or both.
- Every unresolved hypothesis must provide missing edges. A supported hypothesis must have every required semantic edge closed. An unresolved hypothesis may still carry a best-effort CWE shortlist and a concrete claim; that shortlist is an inference, not a confirmed finding.
- A hypothesis that assigns a function a purpose, allocation behavior, or write contract
  requires body evidence for that function, obtained in this round or supplied above.
- Cite only evidence each hypothesis actually uses. The pipeline resolves natural-key
  citations and rejects fabricated identifiers.
- Associate hypotheses with the semantic changes they explain.
  Rival unresolved hypotheses may share a change; distinct established layers of one
  causal chain belong in one hypothesis.
- candidate_cwe_ids are retrieval hypotheses, not final classifications. Do not assign
  a final CWE in this stage.

The difference is the subject: state what an operation one side performs and the
other lacks acts on. Refuting one reading accounts for it, not for the
difference; an operation whose purpose is unsettled leaves the candidate unresolved,
not refuted.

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


REVIEWER_DIRECTION_BLOCK = """\
A reviewer read your previous conclusion for this candidate and left this direction:
{note}

It says where to look. It is not evidence, it establishes nothing, and it lowers no bar:
treat it as one more question to settle from the binary, and spend this round's queries
on closing it. If the evidence still does not settle it, say so and leave the hypothesis
unresolved. Agreeing with the reviewer without the evidence that supports it is the one
outcome that makes this round worse than the last.

"""
"""Human direction carried into a re-investigation of one candidate.

Part of the task wording, so ``candidate_analysis_contract_digest`` covers the
framing, and the note itself is part of the investigation cache key: an
investigation produced under one reviewer's direction is not a cache hit for a
different direction, or for none.
"""


REVIEWER_CLASSIFICATION_BLOCK = """\
A reviewer read the previous classification of this candidate and left this direction:
{note}

It names no answer you must reach and it is not evidence. Decide identity from the
completed investigation below; where the direction asks you to reconcile a label with
what the investigation established, state which label that evidence supports and why.

"""
"""Human direction carried into the classification of a re-investigated candidate.

The reviewer judges the findings, and the findings' identity is decided here, not in
the investigation, so a direction that reached only the investigation could never
touch what the reviewer read. It is prepended rather than templated: rendered empty
without a note, it leaves every undirected classification, and the contract digest
that keys their checkpoints, exactly as before.
"""


def reviewer_classification_block(note: str) -> str:
    """Render the reviewer's direction for classification, or nothing without one."""
    stripped = note.strip()
    if not stripped:
        return ""
    return REVIEWER_CLASSIFICATION_BLOCK.format(note=stripped)


def reviewer_direction_block(note: str) -> str:
    """Render the reviewer's direction, or nothing when there is none."""
    stripped = note.strip()
    if not stripped:
        return ""
    return REVIEWER_DIRECTION_BLOCK.format(note=stripped)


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
separate stages. The investigation owns the evidence ledger, but its unresolved status
does not make its taxonomic proposal useless. Treat the hypothesis, its observed steps,
and its stated inferences as the input to a calibrated taxonomy decision. You have no
tools and no access to the binary, so you cannot close a gap yourself; preserve that gap
in the finding's analysis_status rather than refusing to name the most likely CWE.

That leaves two answers. Select the best matching CWE when the retained hypothesis or
its calibrated inference distinguishes a weakness mechanism, even if a semantic or
execution witness remains unresolved; the pipeline preserves that incompleteness in
analysis_status. Use decision=taxonomy_gap only when the established and inferred
semantics do not match any supplied reportable record. Never use an empty string as
selected_cwe_id.

Select even while an execution witness remains open. A condition about what happens at
run time around operations the investigation already identified — that an object's extent
is actually exceeded, that reclamation actually occurs during a span, that a later
operation actually consumes the value, that an attacker-reachable input actually drives
it — is an execution witness, not a reason the weakness cannot be named. A retained
hypothesis whose remaining gaps are execution or static witnesses names its weakness distinctly:
choose selected and let the pipeline record the incompleteness in analysis_status,
because a finding carrying its unresolved state is what the report is built to hold,
while a dismissal discards the mechanism or likely mechanism the investigation did
establish. Restating such a gap — "the extent is not established", "reclamation is not shown to occur" — is not
grounds for declining, and neither is relabelling it as a missing identity condition.

That applies to taxonomy_gap as well. A supplied record's definition describes a
weakness, not a proof obligation: a record about referencing memory after it is
released, or about an access leaving an object's extent, describes that mechanism, and
it is not disqualified because the release, the access, or the input driving it was not
demonstrated. taxonomy_gap is for established semantics no supplied record covers at
all — a mechanism outside the reference — never for one whose witness is open.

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

Account for every record the hypothesis listed in candidate_cwe_ids. Each one is either
the selection, a retained cwe_chain layer, or an entry in rejected_cwe_ids; a proposed
record left out of all three is not a decision about it, and an adjudication that leaves
one out is refused.

Do not select a Pillar or a record marked unsuitable for weakness mapping. A record not
listed in candidate_cwe_ids remains eligible when it lies in the supplied scope and
matches the established semantics more closely. If no supplied record matches, emit a
taxonomy_gap adjudication and no finding; do not reopen investigation.

One-sided operation evidence remains one-sided. Do not use an after-only operation to
classify a before-side weakness without an established before-side violated operation
and effect. Each pseudocode payload states its own role, so read that field rather than
inferring the sides from which listing looks guarded or corrected: a claim about one
side rests on that side's recorded events. This candidate's valid identities are:
{scope_block}
Copy the identity for the side the hypothesis describes.

Return CandidateClassification according to its schema. Emit exactly one CweAdjudication
for each retained hypothesis, with decision selected or taxonomy_gap -- the schema offers
no third answer, because the evidence judgement is not made here. A selected decision
requires a CWE-NNN and one finding with the same hypothesis label. A taxonomy_gap decision
requires selected_cwe_id=null, an empty cwe_chain, and no finding.
Compare all proposed alternatives not retained in cwe_chain:
{hypothesis_label_line}
The pipeline attaches evidence provenance and analysis_status. Describe impact only
from demonstrated effect and recorded uncertainty; do not infer deployment conditions,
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
    configured = get_config_value("agent_max_iterations")
    return sys.maxsize if configured == 0 else configured


def _agent_verbose() -> bool:
    """Disable CrewAI console rendering in the dedicated structured process."""
    if os.environ.get("VDENTIFY_STRUCTURED_RUNTIME") == "1":
        return False
    return bool(get_config_value("agent_verbose"))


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


def _candidate_own_selectors(evidence: Any) -> frozenset[str]:
    """Return the decompiler names and addresses of the function under analysis.

    Both sides, lowercased, so a selector found in prose can be compared against them.
    """
    own: set[str] = set()
    for side in (getattr(evidence, "before", None), getattr(evidence, "after", None)):
        if side is None:
            continue
        for value in (
            getattr(side, "function_name", ""),
            getattr(side, "function_address", ""),
        ):
            if value:
                own.add(value.lower())
    return frozenset(own)


def _investigation_output_check(own_selectors: frozenset[str] = frozenset()):
    """Check repository procedure IDs and unresolved hypothesis shape.

    ``own_selectors`` names the function this session is already about, on both sides.
    A missing item that names it is a settled negative about a body the session was
    handed, not a request for one, and the body-evidence rule below must not read it as
    a request. One measured candidate recorded that allocation provenance was "not
    established by the available sub_5F70 body", was told to call get_pseudocode for
    sub_5F70, had already read both sides of it twice, restated the same gap in the
    same words, and lost the candidate on the exhausted retry. The provenance-aware
    equivalent downstream, ``CandidatePipeline._unread_function_obligations``, has
    always excluded the candidate's own sides for this reason; the rule here only ever
    had a regex, so it could not tell a request from a result.

    A helper the session never read is still caught, but only once. The same run
    elsewhere named two helpers it had not fetched, read both on the retry, and then
    named a third: the rule reported each round, the single retry was spent, and the
    candidate was lost with a complete investigation in hand. Each nudge is a new
    round, so a rule that fires on every round can never be satisfied by an analyst
    that keeps finding further helpers -- which is the analyst working correctly. One
    statement conveys the rule; after that the gap is a proof obligation, and
    ``CandidatePipeline._unread_function_obligations`` records it there without failing
    the candidate.
    """
    nudged_unread_helpers = False

    def check(typed: Any) -> str:
        nonlocal nudged_unread_helpers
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
                selectors = [
                    selector
                    for selector in re.findall(
                        r"\bsub_[0-9a-f]+\b",
                        missing,
                        flags=re.IGNORECASE,
                    )
                    if selector.lower() not in own_selectors
                ]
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
                if (
                    selectors
                    and asks_for_body
                    and not settled_unavailable
                    and not nudged_unread_helpers
                ):
                    nudged_unread_helpers = True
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
                "Every unresolved hypothesis must name the unmet obligation in "
                "missing. A hypothesis whose only open point is an execution witness "
                "is supported, with that point in uncertainty. "
                "The first frontierless hypothesis begins: "
                f"{frontierless[0][:160]}"
            )
        return ""

    return check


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

    Every rule an answer breaks is reported together. A rejection re-runs the whole
    task, so reporting one rule at a time charged a full round per broken rule, and
    ``Task.guardrail_max_retries`` bounds the rounds rather than the rules: an answer
    breaking two rules could exhaust the budget and fail the candidate while each rule
    had spoken only once. Rules that a broken label makes meaningless are still
    answered alone, because reporting them against labels that do not exist would
    describe a different answer than the one that arrived.
    """
    restated_taxonomy_gaps: set[str] = set()

    def check(typed: Any) -> str:
        violations: list[str] = []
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
                violations.append(
                    "Each hypothesis requires exactly one adjudication; repeated: "
                    + ", ".join(duplicates),
                )
            silent = sorted(
                f"{label} (proposed {', '.join(records)})"
                for label, records in classifiable_labels.items()
                if label not in adjudication_labels
            )
            if silent:
                violations.append(
                    "These hypotheses were retained for taxonomy consideration but "
                    f"have no adjudication: {'; '.join(silent)}. Emit exactly one "
                    "selected or taxonomy_gap decision for each."
                )
            # taxonomy_gap is the only non-selected answer the schema offers, and the
            # declining reason moved into it. One measured candidate answered
            # taxonomy_gap and gave the evidence reason underneath: "CWE-416 requires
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
                violations.append(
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
        unlabelled = [
            finding.cwe_id for finding in typed.findings if not finding.hypothesis_label
        ] + [
            adjudication.selected_cwe_id or adjudication.decision
            for adjudication in typed.cwe_adjudications
            if not adjudication.hypothesis_label
        ]
        if unlabelled:
            violations.append(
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
            violations.append(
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
            violations.append(
                f"MITRE marks these records as not to be used when mapping a real "
                f"weakness: {', '.join(unmappable)}. The catalog publishes that "
                "judgement per record, and it is separate from abstraction, so a "
                "Class can still be usable while these are not. Name the record the "
                "evidence supports instead, or state in the finding's uncertainty "
                "why no mappable record matches the recorded semantics."
            )

        # The deterministic validator requires every proposed record a selected
        # adjudication did not take to appear in rejected_cwe_ids, and failing it
        # fails the whole candidate with no second call. The run that produced this
        # check selected a record the hypothesis never proposed, rejected ten others,
        # omitted the two it did propose, and lost a complete finding to the omission
        # alone. Neither the task text nor this guardrail mentioned the field, so the
        # stage was never asked for the comparison and never got a chance to add it.
        # Checking it here spends one call on the same stage instead of the candidate,
        # and the validator downstream stays as the backstop.
        for adjudication in typed.cwe_adjudications:
            proposed = (classifiable_labels or {}).get(adjudication.hypothesis_label)
            if not proposed or adjudication.decision != "selected":
                continue
            owed = {
                cwe_id
                for cwe_id in proposed
                if not is_taxonomy_pillar(cwe_id)
                and not is_discouraged_taxonomy_mapping(cwe_id)
            } - {adjudication.selected_cwe_id}
            owed -= {link.cwe_id for link in adjudication.cwe_chain}
            uncompared = sorted(owed - set(adjudication.rejected_cwe_ids))
            if uncompared:
                violations.append(
                    f"The adjudication for {adjudication.hypothesis_label} selected "
                    f"{adjudication.selected_cwe_id} but never compared the records the "
                    f"investigation proposed: {', '.join(uncompared)}. Each proposed "
                    "record is either the selection, a retained cwe_chain layer, or a "
                    "rejection, and one left out of all three is not a decision. Read "
                    "each omitted record against the recorded claim before listing it: "
                    "where the reference holds a record naming the direction the claim "
                    "states, that record is the selection and a record naming only the "
                    "wrong quantity is a cwe_chain layer beneath it, so a length or "
                    "offset unbounded by the extent of the object being stored into "
                    "identifies a write past that object and one unbounded by the "
                    "extent being read from identifies a read past it. Then either "
                    "select the record that names the established direction, or put "
                    "each remaining omitted record in rejected_cwe_ids and say in the "
                    "rationale which recorded fact it contradicts."
                )
        if not violations:
            return ""
        if len(violations) == 1:
            return violations[0]
        # Numbered, so the stage can see that more than one thing is wrong and answer
        # all of it in the one round this costs.
        return "This answer breaks more than one rule. Fix all of them:\n\n" + "\n\n".join(
            f"{index}. {violation}" for index, violation in enumerate(violations, 1)
        )

    return check


def create_candidate_investigation_crew(
    evidence: Any,
    tools: list | None = None,
    reviewer_note: str = "",
) -> tuple[Crew, Task]:
    """Investigate one candidate and propose taxonomy hypotheses without findings.

    ``reviewer_note`` carries a human's direction from an earlier review of this
    candidate. It is phrased to the analyst as a question to settle, never as a
    fact, so a re-investigation can still end unresolved.
    """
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
            reviewer_direction=reviewer_direction_block(reviewer_note),
        ),
        expected_output=(
            "CandidateInvestigation with zero or more causal hypotheses, procedure "
            "coverage, and one evidence-backed conclusion."
        ),
        agent=analyst,
        output_pydantic=CandidateInvestigation,
        guardrail=_typed_output_guardrail(
            "CandidateInvestigation",
            _investigation_output_check(_candidate_own_selectors(evidence)),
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
    reviewer_note: str = "",
) -> tuple[Crew, Task]:
    """Classify an investigated candidate using only scoped taxonomy context.

    The classifier runs once after the native-tool investigation session.
    ``reviewer_note`` is the same direction the re-investigation received.
    """
    from crewai import Crew, Process, Task

    from vdentify.agents.candidate_analyst import create_candidate_classifier
    from vdentify.schemas.models import CandidateClassification

    # No tools at all, not even the typed finalization channel. That channel exists
    # for an agent that is already tool-calling, where a provider may submit the task
    # result as a native call and CrewAI would otherwise answer "Tool not found" and
    # spend a turn asking again. This stage has nothing to call, so advertising one
    # tool creates the tool-calling surface the channel was compensating for. The
    # report writer has run this way from the start: the typed answer arrives through
    # the task's output_pydantic, and the guardrail below transcribes or re-prompts an
    # answer that does not parse.
    #
    # It also removes a discrepancy a reader would have to be talked out of. The
    # separation this stage rests on is that it cannot acquire evidence, and "no tools"
    # states that without a footnote explaining that the one tool is not an evidence
    # tool.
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
        description=reviewer_classification_block(reviewer_note)
        + CLASSIFICATION_TASK_TEMPLATE.format(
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
        # One of this guardrail's rules needs a round of its own: a taxonomy_gap on a
        # retained hypothesis is stated back once and accepted when repeated. A single
        # retry cannot hold both that exchange and a correction for anything else, so
        # any answer needing two corrections died instead. Two measured candidates
        # named a record MITRE discourages, were told so, correctly answered
        # taxonomy_gap, and were failed for it with no attempt left to repeat in.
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
