"""Per-candidate evidence analysis and targeted refinement orchestration."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, cast

from pydantic import ValidationError

from vdentify.agents.evidence_binding import (
    available_evidence_ids,
    bind_assessment_evidence,
)
from vdentify.schemas.models import (
    CAUSAL_CHAIN_MIN_STEPS,
    AnalysisSkillProvenance,
    CandidateAssessment,
    CandidateInvestigation,
    CandidateRunMetrics,
    CandidateState,
    CandidateWorkState,
    CweAdjudication,
    EvidenceRequest,
    FunctionEvidencePair,
    FunctionSideEvidence,
    HypothesisRevision,
    TargetedEvidence,
    VulnerabilityFinding,
    WeaknessHypothesis,
)
from vdentify.tools.codeql_builder import _canonical_address

_RequestKey = tuple[str, str, str, tuple[str, ...], str, str, str, int | None, int | None]

_IDENTITY_LABEL_SEPARATOR = re.compile(r"\s*[/|]\s*")
_IDENTITY_ROLE_ANNOTATION = re.compile(r"\((?:before|after)\)", re.IGNORECASE)
_IDENTITY_HEX_ADDRESS = re.compile(r"0x[0-9a-fA-F]+")


def _identity_name_tokens(value: str) -> set[str]:
    """Split a composite function label into the individual names it mentions.

    Only reached after an exact identity comparison already failed, so a real name
    that itself contains a separator is never split apart.
    """
    stripped = _IDENTITY_ROLE_ANNOTATION.sub(" ", value)
    return {token.strip() for token in _IDENTITY_LABEL_SEPARATOR.split(stripped) if token.strip()}


def _identity_address_tokens(value: str) -> set[str]:
    """Return every canonical hex address a composite address label mentions."""
    return {_canonical_address(match) for match in _IDENTITY_HEX_ADDRESS.findall(value)}


def _tool_reported_status(payload: Mapping[str, Any]) -> str:
    """Return the status the tool itself gave, before the failure wrapper.

    Every payload that is not a success is rewritten before this stage sees it:
    the tool's own status moves to ``tool_status`` and ``status`` becomes
    ``"failure"``, carrying the code, reason, and remediation the analyst is
    expected to act on. Reading ``status`` alone therefore cannot tell a tool
    that could not run from one that ran and reported what it found — and the
    def-use query reporting no same-block edge for a pair is the second: an
    answer about the pair, not a failure to produce one.
    """
    wrapped = payload.get("tool_status")
    if isinstance(wrapped, str) and wrapped:
        return wrapped
    reported = payload.get("status")
    return reported if isinstance(reported, str) else ""


# A finding's prose asserts addresses as fact. Four or more hex digits keeps small
# structure offsets and field indices out of the scan; those are not addresses and
# comparing them against evidence would only produce noise.
_PROSE_ADDRESS = re.compile(r"0[xX][0-9a-fA-F]{4,}")
_PROSE_FUNCTION = re.compile(r"\bsub_[0-9A-Fa-f]{4,}\b")
# Candidate tokens for the symbol-name pass. A token only becomes a selector when
# the candidate's own evidence already names it, so this pattern is deliberately
# permissive: it proposes, the evidence decides.
_PROSE_IDENTIFIER = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")

# Instruction rows in a retained tool payload. The payload is a raw MCP result, so
# its shape is an external boundary rather than a typed model; the reader below
# walks it defensively and ignores anything that is not an instruction listing.
_INSTRUCTION_LIST_KEYS = ("instructions", "microcode", "rows")
_CONTROL_TRANSFER_OPCODES = frozenset(
    {"CALL", "CALLI", "JCND", "JMP", "JUMP", "B", "BL", "BR", "BLR", "GOTO", "ICALL"},
)


# A tool that reports evidence as unavailable or unsupported is stating the record
# cannot be produced, not that this attempt missed it.
_UNOBTAINABLE_TOOL_STATUS = frozenset({"unavailable", "unsupported"})


def _evidence_unobtainable(payload: dict[str, Any]) -> bool:
    """Whether a work-order result says the evidence cannot be produced at all.

    ``cli._evidence_failure_payload`` normalizes every tool failure to
    ``status="failure"`` and moves the tool's own verdict to ``tool_status``, deriving
    ``failure.retryable`` from it. A reader that inspects only ``status`` therefore
    never sees permanent unavailability, re-issues the same request every round, and
    gets back a byte-identical payload whose content-addressed evidence id is already
    held -- which the no-new-evidence guard reads as a stalled candidate and fails.

    Both shapes are accepted: a payload that never passed through that normalizer
    keeps its raw status. ``payload`` is an untyped MCP result, so the mapping check on
    ``failure`` is the external boundary where a shape test is unavoidable.
    """
    if payload.get("status") in _UNOBTAINABLE_TOOL_STATUS:
        return True
    if payload.get("tool_status") in _UNOBTAINABLE_TOOL_STATUS:
        return True
    failure = payload.get("failure")
    return isinstance(failure, dict) and failure.get("retryable") is False


def _evidence_attempt_settled(payload: dict[str, Any]) -> bool:
    """Whether a work-order result closes its exact request instead of inviting a retry.

    ``not_found`` is a conclusive result for one selected relation, such as a direct
    same-block def-use pair. It does not prove that a broader relation is absent, so it
    must not be treated as supporting evidence or as a pipeline-wide unavailability.
    Repeating the same exact query, however, cannot add evidence and must not consume
    another candidate round.
    """
    return (
        payload.get("status") == "success"
        or payload.get("status") == "not_found"
        or payload.get("tool_status") == "not_found"
        or _evidence_unobtainable(payload)
    )


_DIFF_LINE_ADDRESS = re.compile(r"^(both|before|after):\s*(0x[0-9A-Fa-f]+)")


def _changed_instruction_addresses(state: CandidateWorkState) -> set[str]:
    """Return the instruction addresses a retained assembly diff marks as changed.

    A diff line carries its side and its address, and a line present on one side only
    is an instruction the patch added or removed. Those addresses are where the
    weakness lives, so they are the only generic way to tell a call that matters from
    one that does not without naming callees.
    """
    changed: set[str] = set()
    for evidence in state.targeted_evidence:
        if evidence.request.kind != "assembly_diff":
            continue
        payload = evidence.payload
        if not isinstance(payload, dict):
            continue
        for hunk in payload.get("hunks") or []:
            if not isinstance(hunk, dict):
                continue
            for line in hunk.get("lines") or []:
                if not isinstance(line, str):
                    continue
                match = _DIFF_LINE_ADDRESS.match(line.strip())
                if match is not None and match.group(1) != "both":
                    changed.add(match.group(2).lower().lstrip("0x").lstrip("0") or "0")
    return changed


def _call_index_targets(payload: object) -> list[tuple[str, str]]:
    """Return each callee a retained call index names, with its call address.

    The index is an untyped tool payload, so the target is read out of each call's
    text the way ``_caller_edges`` reads a caller out of an edge listing. A bare
    ``call $".memcpy"`` and a lowered ``call !intrinsic <...>`` both name their target
    in the same position, and an indirect call names none, which is why a missing
    target is skipped rather than guessed.
    """
    if not isinstance(payload, dict):
        return []
    sites = payload.get("call_sites")
    if not isinstance(sites, list):
        return []
    targets: list[tuple[str, str]] = []
    for site in sites:
        if not isinstance(site, dict):
            continue
        text = site.get("call")
        if not isinstance(text, str):
            continue
        match = re.search(r'[$!]"?([A-Za-z_.][\w.]*)"?', text)
        if match is None:
            continue
        target = match.group(1).strip(".")
        address = site.get("call_address")
        if target and target not in {name for name, _ in targets}:
            targets.append((target, address if isinstance(address, str) else ""))
    return targets


def _failed_selector_roles(state: CandidateWorkState) -> dict[str, set[str]]:
    """Map each selector to the sides where a request for it already failed.

    A selector that names no function on a side is settled: asking again on that
    side returns the same answer and spends a round. One measured candidate ordered
    a body, a call path, a call index and a def-use map for one after-side name
    against the before side, all four failed identically, and the claim then
    recorded the function it never read as the gap keeping it unresolved.
    """
    failures: dict[str, set[str]] = {}
    for evidence in state.targeted_evidence:
        payload = evidence.payload
        if not isinstance(payload, dict):
            continue
        # Only the answer that actually means "this side has no such function"
        # settles a selector. Any non-success status used to count, so a
        # value_flow query answering that one instruction pair has no direct
        # same-block edge — which says nothing about whether the function exists
        # — marked the name dead, and every other order for it was then
        # redirected to the opposite side or dropped. A transient failure did the
        # same, turning one bad reply into a permanently unreadable function.
        if not _names_no_function(payload):
            continue
        selector = evidence.request.function_name_or_address.lower()
        failures.setdefault(selector, set()).add(evidence.request.role)
    return failures


#: Statuses that mean the tool answered the question it was asked. A body it
#: could not generate and a pair it found no edge for are both answers: asking
#: again returns the same one. Anything else is a request that produced no
#: answer, and treating those as answers is what let a transient failure count
#: as evidence read.
_ANSWERED_TOOL_STATUSES = frozenset(
    {
        "success",
        "not_found",
        "unavailable",
        "unsupported",
    }
)


def _evidence_answered(evidence: TargetedEvidence, *kinds: str) -> bool:
    """Whether this record is an answer of one of the requested kinds.

    Every planner below decides what still has to be asked for by looking at the
    kind of order that was issued, and none of them looked at what came back. A
    pseudocode request that failed therefore counted as a body that had been
    read, a failed caller listing as a caller graph that had been enumerated, and
    a failed call-argument request as a call that had been examined — so the
    order was never reissued and a rejection could rest on evidence that never
    materialised.
    """
    if evidence.request.kind not in kinds:
        return False
    payload = evidence.payload
    if not isinstance(payload, dict):
        return False
    return _tool_reported_status(payload) in _ANSWERED_TOOL_STATUSES


def _primary_side(
    candidate: FunctionEvidencePair,
) -> tuple[Literal["before", "after"], str]:
    """Return the role and selector of the side this candidate can be read on.

    Most candidates are a matched pair and the before side is the one a claim is
    made about. A patched-only candidate has no before side at all, so orders
    naming it address a binary that holds no such function.
    """
    sides: tuple[tuple[Literal["before", "after"], FunctionSideEvidence | None], ...] = (
        ("before", candidate.before),
        ("after", candidate.after),
    )
    for role, side in sides:
        if side is not None and side.function_address:
            return role, side.function_address
    return "before", ""


def _names_no_function(payload: Mapping[str, Any]) -> bool:
    """Whether a payload reports that the selector resolves to no function.

    The server states this with one error code. It survives the CLI's failure
    wrapper, which copies the tool's own fields and adds its own beside them.
    """
    if payload.get("error_code") == "function_selector_not_found":
        return True
    failure = payload.get("failure")
    return isinstance(failure, Mapping) and failure.get("code") == "function_selector_not_found"


def _prune_dead_selectors(
    requests: list[EvidenceRequest],
    state: CandidateWorkState,
) -> list[EvidenceRequest]:
    """Drop orders whose selector already failed, redirecting to the untried side.

    A selector that failed on one side is retried on the other, because a name the
    patch introduced exists only after and a name it removed only before. One that
    has failed on both names nothing this run can read, so it is dropped rather than
    reordered every round for the rest of the candidate.
    """
    failures = _failed_selector_roles(state)
    if not failures:
        return requests
    kept: list[EvidenceRequest] = []
    for request in requests:
        failed = failures.get(request.function_name_or_address.lower())
        if not failed:
            kept.append(request)
            continue
        if len(failed) >= 2 or request.role not in failed:
            if request.role in failed:
                continue
            kept.append(request)
            continue
        other = "after" if request.role == "before" else "before"
        kept.append(request.model_copy(update={"role": other}))
    return kept


def _names_taxonomy_pillar(cwe_id: str) -> bool:
    """Whether a CWE is a Pillar, which organizes the catalog rather than naming a flaw.

    Pillars are the most abstract nodes in MITRE's hierarchy and exist to group Classes.
    A finding that names one states only that some resource-lifetime or access rule was
    broken -- strictly less than the evidence-derived hypothesis already said, since the
    hypothesis proposed a specific record. Class is deliberately left alone: evidence
    genuinely cannot always narrow past a Class, and refusing those would trade a real
    finding for none.
    """
    from vdentify.knowledge_loader import is_taxonomy_pillar

    return is_taxonomy_pillar(cwe_id)


def _names_discouraged_mapping(cwe_id: str) -> bool:
    """Whether MITRE states this record must not be used to classify a weakness.

    Every record carries a mapping usage, and Discouraged or Prohibited means the
    record exists to organize the catalog or is too broad to act on. This is a
    different judgement from abstraction and is published separately: CWE-119 is a
    Class -- which the Pillar rule deliberately allows, because evidence cannot
    always narrow past a Class -- and MITRE still marks it Discouraged. Measured
    runs settled on exactly those records, reporting CWE-20 and CWE-119 for changes
    whose evidence supported a mappable descendant.
    """
    from vdentify.knowledge_loader import is_discouraged_taxonomy_mapping

    return is_discouraged_taxonomy_mapping(cwe_id)


def _prose_addresses(text: str) -> frozenset[int]:
    """Return every address the supplied prose states as a numeric fact."""
    return frozenset(int(match, 16) for match in _PROSE_ADDRESS.findall(text))


UNREAD_FUNCTION_ORDER_LIMIT = 3
"""Body requests derived per round for functions a claim names but never read."""

UNRESOLVED_CALLEE_DEPTH_LIMIT = 2
"""Maximum resolved-callee rings explored for one unresolved hypothesis frontier."""


def _prose_function_selectors(
    text: str,
    known_names: Collection[str] = (),
) -> list[str]:
    """Return the function names the prose states as selectors.

    A decompiler-generated name is a selector a tool accepts verbatim, and an
    arbitrary noun phrase is not, so matching the generated form alone can never
    turn description into a request for something that cannot be looked up.

    That form is not the only real one. A stripped binary yields ``sub_1234``,
    but an imported or symbol-bearing function is named, and matching only the
    generated shape skipped every one of them: a claim resting on ``memcpy``
    named a function the planner could not see, so its body was never requested.
    Symbol names cannot be recognised from the sentence — ``memcpy`` is a
    function and ``write`` is an ordinary verb, and nothing in the prose
    separates them. ``known_names`` does: a token the candidate's own evidence
    already names is a function this binary has, whatever the sentence says
    around it.
    """
    seen: list[str] = []
    for match in _PROSE_FUNCTION.findall(text):
        if match not in seen:
            seen.append(match)
    if known_names:
        known = {name for name in known_names if name}
        for token in _PROSE_IDENTIFIER.findall(text):
            if token in known and token not in seen:
                seen.append(token)
    return seen


def _candidate_known_functions(candidate: FunctionEvidencePair) -> frozenset[str]:
    """Function names this candidate's own deterministic evidence mentions."""
    names: set[str] = set()
    for side in (candidate.before, candidate.after):
        if side is None:
            continue
        names.update(side.callers)
        names.update(side.callees)
    names.update(candidate.added_callees)
    names.update(candidate.removed_callees)
    return frozenset(names)


def _caller_edges(payload: object) -> list[tuple[str, str]]:
    """Read (name, address) pairs from a retained caller listing.

    ``TargetedEvidence.payload`` is an untyped MCP result, so this is the external
    boundary where a shape check is unavoidable. Only edges carrying a caller name
    or address are returned; anything else is skipped rather than guessed at.
    """
    if not isinstance(payload, dict):
        return []
    edges = payload.get("edges")
    if not isinstance(edges, list):
        return []
    pairs: list[tuple[str, str]] = []
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        name = str(edge.get("caller") or "")
        address = str(edge.get("caller_address") or "")
        if name or address:
            pairs.append((name, address))
    return pairs


def _instruction_rows(payload: object) -> list[dict[str, Any]]:
    """Collect instruction listings from one retained tool payload.

    ``TargetedEvidence.payload`` is an untyped MCP result, so this is the external
    boundary where shape checks are unavoidable. Only mappings that carry both an
    instruction address and its rendered text are treated as instruction rows; every
    other structure is skipped rather than guessed at.
    """
    rows: list[dict[str, Any]] = []
    pending: list[object] = [payload]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            for key in _INSTRUCTION_LIST_KEYS:
                listing = current.get(key)
                if isinstance(listing, list):
                    rows.extend(
                        row
                        for row in listing
                        if isinstance(row, dict) and "address" in row and "text" in row
                    )
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return rows


def _control_transfer_addresses(rows: list[dict[str, Any]]) -> frozenset[int]:
    """Return addresses that appear only as the destination of a control transfer.

    A decompiler lowers one call instruction into a constant materialization plus a
    transfer, and both carry the same instruction address. So every literal written
    at an instruction address whose group also holds a call or branch is a jump
    destination, not a data operand -- treating it as an argument attributes a
    function's own entry address to a value the code never passes.
    """
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(str(row.get("address", "")), []).append(row)
    targets: set[int] = set()
    for group in grouped.values():
        opcodes = {str(row.get("opcode", "")).upper() for row in group}
        if not opcodes & _CONTROL_TRANSFER_OPCODES:
            continue
        for row in group:
            targets |= _prose_addresses(str(row.get("text", "")))
    return frozenset(targets)


@dataclass(frozen=True)
class CandidateAnalysisCall:
    """One deterministic analyzer invocation and its pipeline coordinates."""

    candidate: FunctionEvidencePair
    work_orders: tuple[EvidenceRequest, ...]
    round_number: int
    pipeline_group: str
    frontier_round: int | None
    selected_skills: tuple[AnalysisSkillProvenance, ...] = ()
    gate_rejections: tuple[str, ...] = ()
    """Why the finding gate dropped the previous round's findings, if it did.

    A dropped finding costs a round, and the retry used to be handed the same
    inputs: one measured candidate produced a byte-identical classification prompt
    in rounds one and three and the same rejected answer both times. The gate's
    verdict is a fact about the model's own last output, so stating it is what
    makes the retry a correction rather than another draw.
    """
    prior_hypotheses: tuple[HypothesisRevision, ...] = ()


CandidateAnalyzer = Callable[
    [CandidateAnalysisCall],
    tuple[CandidateAssessment, CandidateRunMetrics],
]
WorkOrderExecutor = Callable[
    [tuple[EvidenceRequest, ...]],
    list[TargetedEvidence],
]

logger = logging.getLogger(__name__)
CandidateDisposition = Literal[
    "security_relevant",
    "non_security",
    "unresolved",
]


def _initial_evidence_ids(candidate: FunctionEvidencePair) -> list[str]:
    return sorted(
        {
            side.code_reference.evidence_id
            for side in (candidate.before, candidate.after)
            if side is not None and side.code_reference is not None
        }
    )


class CandidatePipelineObserver(Protocol):
    """Observe pipeline state without coupling scheduling to a frontend."""

    def candidate_started(
        self,
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        round_number: int,
    ) -> None: ...

    def work_orders_started(
        self,
        candidate: FunctionEvidencePair,
        requests: tuple[EvidenceRequest, ...],
        round_number: int,
    ) -> None: ...

    def work_orders_completed(
        self,
        candidate: FunctionEvidencePair,
        results: list[TargetedEvidence],
        round_number: int,
    ) -> None: ...

    def work_orders_failed(
        self,
        candidate: FunctionEvidencePair,
        error: Exception,
        round_number: int,
    ) -> None: ...

    def analysis_started(self, candidate: FunctionEvidencePair, round_number: int) -> None: ...

    def analysis_completed(
        self,
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        round_number: int,
    ) -> None: ...

    def candidate_state_changed(
        self,
        candidate: FunctionEvidencePair,
        old_state: CandidateState,
        new_state: CandidateState,
    ) -> None: ...

    def candidate_failed(
        self,
        candidate: FunctionEvidencePair,
        category: str,
        reason: str,
    ) -> None: ...

    def checkpoint_ready(
        self,
        candidate: FunctionEvidencePair,
        round_number: int,
        assessment_path: str,
    ) -> None: ...


class NullCandidatePipelineObserver:
    """Default observer used by the CLI and tests that do not need events."""

    def candidate_started(
        self,
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        round_number: int,
    ) -> None:
        pass

    def work_orders_started(
        self,
        candidate: FunctionEvidencePair,
        requests: tuple[EvidenceRequest, ...],
        round_number: int,
    ) -> None:
        pass

    def work_orders_completed(
        self,
        candidate: FunctionEvidencePair,
        results: list[TargetedEvidence],
        round_number: int,
    ) -> None:
        pass

    def work_orders_failed(
        self,
        candidate: FunctionEvidencePair,
        error: Exception,
        round_number: int,
    ) -> None:
        pass

    def analysis_started(self, candidate: FunctionEvidencePair, round_number: int) -> None:
        pass

    def analysis_completed(
        self,
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        round_number: int,
    ) -> None:
        pass

    def candidate_state_changed(
        self,
        candidate: FunctionEvidencePair,
        old_state: CandidateState,
        new_state: CandidateState,
    ) -> None:
        pass

    def candidate_failed(
        self,
        candidate: FunctionEvidencePair,
        category: str,
        reason: str,
    ) -> None:
        pass

    def checkpoint_ready(
        self,
        candidate: FunctionEvidencePair,
        round_number: int,
        assessment_path: str,
    ) -> None:
        pass


#: States whose meaning is a conclusion about the candidate. Each one is only
#: coherent alongside the assessment that states it, so a checkpoint offering one
#: without a usable assessment is not resumable.
_CONCLUDED_STATES = frozenset(
    {
        CandidateState.VERIFIED,
        CandidateState.SUPPORTED,
        CandidateState.REJECTED,
    }
)


CANDIDATE_CONTRACT_VERSION = 1
"""Manual escape hatch for a semantic change the digest below cannot observe.

Bump this when a cached investigation must be discarded for a reason that is not a
change to the investigation schema, prompt, or tool set — for example a change in
how the deterministic evidence bundle is built.
"""


def candidate_analysis_contract_digest(
    selected_skill_ids: Iterable[str] = (),
) -> str:
    """Fingerprint what a cached investigation actually depends on.

    A cached ``CandidateInvestigation`` is only invalid when something the analyst
    was asked or given has changed: the output schema it had to satisfy, the
    instructions it was written under, or the tools it could call.

    Hashing whole source files instead — ``cli.py``, ``crew.py``, ``models.py``,
    the BinQL server, and the CWE catalog — meant editing an argparse help string
    or vendoring a catalog update discarded every investigation in the cache. The
    catalog in particular has no bearing here: the investigation completes before
    taxonomy retrieval and never consults it.
    """
    from vdentify.agents.analysis_skill_selection import selector_contract
    from vdentify.agents.candidate_analyst import (
        analysis_skill_contract,
        candidate_analyst_prompt_contract,
    )
    from vdentify.agents.crew import (
        DEEP_ANALYSIS_TOOLS,
        INVESTIGATION_TASK_TEMPLATE,
    )

    contract = {
        "version": CANDIDATE_CONTRACT_VERSION,
        # The schema the model must satisfy, including every nested definition.
        "investigation_schema": CandidateInvestigation.model_json_schema(),
        # The instructions it is written under. ``agent_prompt`` carries
        # FUNCTION_BODY_EVIDENCE_RULE, which is appended to the analyst's backstory.
        "task_template": INVESTIGATION_TASK_TEMPLATE,
        "agent_prompt": candidate_analyst_prompt_contract(),
        # Selection policy affects every candidate, and so does skill content: the
        # analyst is offered the whole catalog at metadata level and can load any
        # of it, so "unselected" does not mean "unseen". Hashing only the selection
        # left an edit to a procedure the analyst had actually loaded reusing the
        # investigation made before the edit. ``selected_skill_ids`` still enters
        # the digest, because which procedures the prompt points at is itself part
        # of what the analyst was asked.
        "skill_selector": selector_contract(),
        "selected_skills": sorted(set(selected_skill_ids)),
        "analysis_skills": analysis_skill_contract(),
        # The evidence it can acquire for itself.
        "tools": sorted(DEEP_ANALYSIS_TOOLS),
    }
    return hashlib.sha256(
        json.dumps(contract, sort_keys=True, separators=(",", ":")).encode("utf-8"),
    ).hexdigest()


class CandidateInvestigationCache:
    """Persist investigations by their complete deterministic evidence snapshot."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.contract_digest = candidate_analysis_contract_digest()
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, object]] = {}
        self._load()

    @staticmethod
    def _key(
        candidate: FunctionEvidencePair,
        prior_hypotheses: tuple[HypothesisRevision, ...] = (),
        selected_skill_ids: Iterable[str] = (),
    ) -> str:
        payload = {
            "contract_digest": candidate_analysis_contract_digest(selected_skill_ids),
            "candidate": candidate.model_dump(mode="json"),
            "prior_hypotheses": [
                hypothesis.model_dump(mode="json") for hypothesis in prior_hypotheses
            ],
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        ).hexdigest()

    def get(
        self,
        candidate: FunctionEvidencePair,
        prior_hypotheses: tuple[HypothesisRevision, ...] = (),
        selected_skill_ids: Iterable[str] = (),
    ) -> CandidateInvestigation | None:
        with self._lock:
            payload = self._entries.get(
                self._key(candidate, prior_hypotheses, selected_skill_ids),
            )
            if payload is None:
                return None
            investigation = CandidateInvestigation.model_validate(payload)
            if investigation.candidate_id != candidate.candidate_id:
                return None
            return investigation

    def put(
        self,
        candidate: FunctionEvidencePair,
        investigation: CandidateInvestigation,
        prior_hypotheses: tuple[HypothesisRevision, ...] = (),
        selected_skill_ids: Iterable[str] = (),
    ) -> None:
        if investigation.candidate_id != candidate.candidate_id:
            msg = "Investigation ID does not match candidate ID"
            raise ValueError(msg)
        with self._lock:
            self._entries[self._key(candidate, prior_hypotheses, selected_skill_ids)] = (
                investigation.model_dump(mode="json")
            )
            self._write_unlocked()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            if payload.get("contract_digest") != self.contract_digest:
                logger.info("Ignoring stale investigation cache: %s", self.path)
                return
            entries = payload.get("entries", {})
            if isinstance(entries, dict):
                self._entries = entries
        except (OSError, ValueError):
            logger.warning("Ignoring unreadable investigation cache: %s", self.path)

    def _write_unlocked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(
                {
                    "contract_digest": self.contract_digest,
                    "entries": self._entries,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        temporary.replace(self.path)


class CandidatePipeline:
    """Advance a deterministic candidate frontier with isolated LLM contexts."""

    def __init__(
        self,
        candidates: list[FunctionEvidencePair],
        checkpoint_path: Path,
        max_evidence_rounds: int = 2,
        concurrency: int = 1,
        work_order_executor: WorkOrderExecutor | None = None,
        compatible_evidence_digests: frozenset[str] = frozenset(),
        observer: CandidatePipelineObserver | None = None,
        pipeline_group: str = "initial",
        frontier_round: int | None = None,
    ) -> None:
        if max_evidence_rounds < 1:
            msg = "max_evidence_rounds must be positive"
            raise ValueError(msg)
        if concurrency < 1:
            msg = "concurrency must be positive"
            raise ValueError(msg)
        self.candidates = candidates
        self.checkpoint_path = checkpoint_path
        self.max_evidence_rounds = max_evidence_rounds
        self.concurrency = concurrency
        self.work_order_executor = work_order_executor
        self.compatible_evidence_digests = compatible_evidence_digests
        self.observer = observer or NullCandidatePipelineObserver()
        self.pipeline_group = pipeline_group
        self.frontier_round = frontier_round
        self.contract_digest = candidate_analysis_contract_digest()
        self.evidence_digest = hashlib.sha256(
            json.dumps(
                [candidate.model_dump(mode="json") for candidate in candidates],
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8"),
        ).hexdigest()
        self.states = {
            candidate.candidate_id: CandidateWorkState(
                candidate_id=candidate.candidate_id,
                state=CandidateState.CONTEXT_READY,
                evidence_ids=_initial_evidence_ids(candidate),
            )
            for candidate in candidates
        }
        self.assessments: dict[str, CandidateAssessment] = {}
        self._state_lock = threading.RLock()
        self.wall_elapsed_seconds = 0.0
        self._restore_checkpoint()

    def _set_state(
        self,
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        new_state: CandidateState,
    ) -> None:
        old_state = state.state
        state.state = new_state
        if old_state is not new_state:
            self.observer.candidate_state_changed(candidate, old_state, new_state)

    def _fail_candidate(
        self,
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        state_value: CandidateState,
        category: Literal["agent_error", "pipeline_limitation"],
        reason: str,
    ) -> None:
        state.failure_category = category
        state.failure_reason = reason[:1000]
        self._set_state(candidate, state, state_value)
        self.observer.candidate_failed(candidate, category, state.failure_reason)

    def _retain_accepted_assessment(
        self,
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
    ) -> None:
        """Close a candidate whose last round produced unusable output.

        Rounds refine one candidate, so an output error in a later round does not
        retract the assessment an earlier round already passed through every gate.
        Dropping it let one mislabelled record erase evidence-backed findings, so an
        accepted assessment keeps the terminal state its own gates earn — the same
        rule the no-pending-requests path applies — while ``failure_category``
        stays ``agent_error`` so the failed round is still reported as a diagnostic.
        A candidate with nothing accepted is a plain agent-output failure.

        The caller has already recorded ``failure_category`` and ``failure_reason``.
        """
        accepted = self.assessments.get(candidate.candidate_id)
        if accepted is None:
            self._set_state(candidate, state, CandidateState.AGENT_ERROR)
        elif accepted.findings and self._supported_gate_satisfied(accepted, state):
            self._set_state(candidate, state, CandidateState.SUPPORTED)
        else:
            self._set_state(candidate, state, CandidateState.INSUFFICIENT)
        self.observer.candidate_failed(
            candidate,
            "agent_error",
            state.failure_reason,
        )

    def run(self, analyzer: CandidateAnalyzer) -> list[CandidateAssessment]:
        """Analyze each candidate and persist progress after every transition."""
        wall_started = time.monotonic()
        scheduled = [
            candidate
            for candidate in self.candidates
            if self.states[candidate.candidate_id].state
            not in {
                CandidateState.VERIFIED,
                CandidateState.SUPPORTED,
                CandidateState.REJECTED,
                CandidateState.INSUFFICIENT,
            }
        ]
        try:
            if self.concurrency == 1:
                for candidate in scheduled:
                    self._run_candidate_guarded(candidate, analyzer)
            elif scheduled:
                with ThreadPoolExecutor(
                    max_workers=min(self.concurrency, len(scheduled)),
                    thread_name_prefix="vdentify-candidate",
                ) as executor:
                    futures = {
                        executor.submit(
                            self._run_candidate_guarded,
                            candidate,
                            analyzer,
                        ): candidate
                        for candidate in scheduled
                    }
                    for future in as_completed(futures):
                        future.result()
        finally:
            self.wall_elapsed_seconds = time.monotonic() - wall_started
        return [
            self.assessments[candidate.candidate_id]
            for candidate in self.candidates
            if candidate.candidate_id in self.assessments
        ]

    def _run_candidate_guarded(
        self,
        candidate: FunctionEvidencePair,
        analyzer: CandidateAnalyzer,
    ) -> None:
        """Run one candidate, closing it if an exception escapes its handlers.

        The two scheduling paths used to disagree. Running serially, an escaped
        exception ended the whole run; running concurrently, the future's result
        was caught and every exception -- a bad analyzer reply and a null
        dereference alike -- became that candidate's ``agent_error``. The same
        defect therefore produced a raised traceback or a quietly downgraded
        candidate depending only on a concurrency setting.

        Both paths now come here. What reaches this point is not an agent output
        error: the analyzer's own failures and the evidence executor's are
        handled at their own boundaries inside. It is the pipeline failing, so it
        is recorded as one, and the traceback is logged rather than reduced to a
        message -- a programming bug that leaves no trace is the one that never
        gets fixed.
        """
        try:
            self._run_candidate(candidate, analyzer)
        except Exception as error:
            logger.exception(
                "Candidate %s failed inside the pipeline",
                candidate.candidate_id,
            )
            with self._state_lock:
                state = self.states[candidate.candidate_id]
                self._fail_candidate(
                    candidate,
                    state,
                    CandidateState.INSUFFICIENT,
                    "pipeline_limitation",
                    f"{type(error).__name__}: {error}",
                )
                self._checkpoint_unlocked()

    def _run_candidate(
        self,
        candidate: FunctionEvidencePair,
        analyzer: CandidateAnalyzer,
    ) -> None:
        """Advance one candidate; one worker owns the candidate for this run."""
        with self._state_lock:
            state = self.states[candidate.candidate_id]
            if state.state is CandidateState.AGENT_ERROR:
                self._set_state(candidate, state, CandidateState.CONTEXT_READY)
                state.failure_category = ""
                state.failure_reason = ""
            candidate.targeted_evidence = list(state.targeted_evidence)
            requests = tuple(self._dedupe_requests(state.evidence_requests, candidate))
            state.evidence_requests = list(requests)
            self._checkpoint_unlocked()
        # The orders whose results this round is being shown. Orders are executed
        # before the analyst is called and the pending tuple is emptied there, so
        # passing that tuple stated "no work orders" in every prompt of every run:
        # the analyst received each payload without the question it answers, and a
        # precisely worded order reason never reached the stage that had to act on
        # it. Reasons are deterministic text this pipeline wrote, not a hint.
        executed_orders: tuple[EvidenceRequest, ...] = ()
        for round_index in range(self.max_evidence_rounds):
            round_number = round_index + 1
            self.observer.candidate_started(candidate, state, round_number)
            if requests:
                if self.work_order_executor is None:
                    with self._state_lock:
                        self._fail_candidate(
                            candidate,
                            state,
                            CandidateState.INSUFFICIENT,
                            "pipeline_limitation",
                            "No targeted work-order executor is configured",
                        )
                        self._checkpoint_unlocked()
                    break
                work_started = time.monotonic()
                self.observer.work_orders_started(candidate, requests, round_number)
                try:
                    targeted_evidence = self.work_order_executor(requests)
                except Exception as error:
                    self.observer.work_orders_failed(candidate, error, round_number)
                    with self._state_lock:
                        self._fail_candidate(
                            candidate,
                            state,
                            CandidateState.INSUFFICIENT,
                            "pipeline_limitation",
                            f"{type(error).__name__}: {error}",
                        )
                        state.metrics.elapsed_seconds += time.monotonic() - work_started
                        self._checkpoint_unlocked()
                    break
                else:
                    self.observer.work_orders_completed(
                        candidate,
                        targeted_evidence,
                        round_number,
                    )
                    with self._state_lock:
                        new_evidence = [
                            evidence
                            for evidence in targeted_evidence
                            if evidence.evidence_id not in state.evidence_ids
                        ]
                        state.metrics.elapsed_seconds += time.monotonic() - work_started
                        state.metrics.tool_calls += len(targeted_evidence)
                        if not new_evidence:
                            self._fail_candidate(
                                candidate,
                                state,
                                CandidateState.INSUFFICIENT,
                                "pipeline_limitation",
                                "Targeted work orders returned no new evidence",
                            )
                            state.evidence_requests = []
                            self._checkpoint_unlocked()
                            break
                        candidate.targeted_evidence.extend(new_evidence)
                        state.targeted_evidence.extend(new_evidence)
                        state.evidence_ids = sorted(
                            set(state.evidence_ids)
                            | {evidence.evidence_id for evidence in new_evidence},
                        )
                        self._record_targeted_provenance(state, new_evidence)
                        state.completed_work_orders.extend(
                            f"{evidence.request.kind}:{evidence.request.role}:"
                            f"{evidence.request.function_name_or_address}"
                            for evidence in new_evidence
                            if evidence.payload.get("status") == "success"
                        )
                        state.metrics.evidence_records = len(state.evidence_ids)
                        # Reconcile what came back against what was asked for.
                        # Nothing did, so a batch that lost one order still
                        # cleared every pending request and still told the
                        # analyst all of them had run — and a negative
                        # assessment could then rest on evidence that was never
                        # delivered. An order with no result stays pending and is
                        # reissued; only the answered ones are reported as
                        # executed.
                        answered = {
                            self._request_key(evidence.request) for evidence in targeted_evidence
                        }
                        executed_orders = tuple(
                            request
                            for request in requests
                            if self._request_key(request) in answered
                        )
                        unanswered = [
                            request
                            for request in requests
                            if self._request_key(request) not in answered
                        ]
                        if unanswered:
                            logger.warning(
                                "Candidate %s: %d of %d work orders returned no "
                                "result and stay pending: %s",
                                candidate.candidate_id,
                                len(unanswered),
                                len(requests),
                                ", ".join(
                                    f"{request.kind}:{request.role}:"
                                    f"{request.function_name_or_address}"
                                    for request in unanswered
                                ),
                            )
                        requested = {self._request_key(request) for request in requests}
                        unrequested = sorted(
                            f"{evidence.request.kind}:{evidence.request.role}:"
                            f"{evidence.request.function_name_or_address}"
                            for evidence in targeted_evidence
                            if self._request_key(evidence.request) not in requested
                        )
                        if unrequested:
                            logger.warning(
                                "Candidate %s: work order results arrived for "
                                "orders that were not issued: %s",
                                candidate.candidate_id,
                                ", ".join(unrequested),
                            )
                        state.evidence_requests = unanswered
                        requests = ()
                        self._checkpoint_unlocked()
                if state.state is CandidateState.INSUFFICIENT:
                    break
            with self._state_lock:
                from vdentify.agents.analysis_skill_selection import (
                    select_analysis_skill_ids,
                    selected_skill_provenance,
                )

                selection_orders = (
                    tuple(evidence.request for evidence in candidate.targeted_evidence) + requests
                )
                selected_skill_ids = select_analysis_skill_ids(
                    candidate,
                    selection_orders,
                )
                selected_skills = selected_skill_provenance(selected_skill_ids)
                recorded_skills = {
                    skill.skill_id: skill for skill in state.selected_analysis_skills
                }
                recorded_skills.update({skill.skill_id: skill for skill in selected_skills})
                state.selected_analysis_skills = [
                    recorded_skills[skill_id] for skill_id in sorted(recorded_skills)
                ]
                self._set_state(candidate, state, CandidateState.INVESTIGATING)
                self._checkpoint_unlocked()
            from vdentify.agents.llm_hooks import capture_tool_trace

            started = time.monotonic()
            assessment = None
            token_metrics = None
            self.observer.analysis_started(candidate, round_number)
            with capture_tool_trace() as trace:
                try:
                    assessment, token_metrics = analyzer(
                        CandidateAnalysisCall(
                            candidate=candidate,
                            work_orders=executed_orders,
                            round_number=round_number,
                            pipeline_group=self.pipeline_group,
                            frontier_round=self.frontier_round,
                            selected_skills=selected_skills,
                            gate_rejections=tuple(state.gate_rejections),
                            prior_hypotheses=self._priors_for_round(
                                state,
                            ),
                        ),
                    )
                except Exception as error:
                    with self._state_lock:
                        state.metrics.rounds += 1
                        state.metrics.elapsed_seconds += time.monotonic() - started
                        state.metrics.tool_calls += trace.tool_calls
                        self._capture_hook_provenance(state, trace)
                        state.failure_category = "agent_error"
                        state.failure_reason = (f"{type(error).__name__}: {error}")[:1000]
                        if round_index + 1 < self.max_evidence_rounds:
                            self._set_state(candidate, state, CandidateState.CONTEXT_READY)
                            self.observer.candidate_failed(
                                candidate,
                                "agent_error",
                                state.failure_reason,
                            )
                            self._checkpoint_unlocked()
                            continue
                        self._retain_accepted_assessment(candidate, state)
                        self._checkpoint_unlocked()
                    break
            if assessment is not None:
                self.observer.analysis_completed(candidate, assessment, round_number)
            with self._state_lock:
                state.metrics.rounds += 1
                state.metrics.elapsed_seconds += time.monotonic() - started
                state.metrics.tool_calls += trace.tool_calls
                self._capture_hook_provenance(state, trace)
                if assessment is None or token_metrics is None:
                    state.failure_category = "agent_error"
                    state.failure_reason = (
                        state.failure_reason
                        or "Analyzer returned no typed assessment for this round"
                    )
                    self._retain_accepted_assessment(candidate, state)
                    break
                state.metrics.prompt_tokens += token_metrics.prompt_tokens
                state.metrics.completion_tokens += token_metrics.completion_tokens
                state.metrics.total_tokens += token_metrics.total_tokens
                if assessment.candidate_id != candidate.candidate_id:
                    state.failure_category = "agent_error"
                    state.failure_reason = (
                        "Candidate assessment ID does not match the scheduled candidate"
                    )
                    self._retain_accepted_assessment(candidate, state)
                    self._checkpoint_unlocked()
                    break
                bind_assessment_evidence(
                    candidate,
                    assessment,
                    set(state.evidence_ids),
                )
                output_error = self._assessment_scope_error(
                    candidate,
                    assessment,
                ) or self._invalid_static_evidence_reference(candidate, assessment)
                if not output_error:
                    output_error = self._merge_round_artifacts(
                        candidate,
                        state,
                        assessment,
                    )
                if output_error:
                    state.failure_category = "agent_error"
                    state.failure_reason = output_error
                    if round_index + 1 < self.max_evidence_rounds:
                        self._set_state(
                            candidate,
                            state,
                            CandidateState.CONTEXT_READY,
                        )
                        self.observer.candidate_failed(
                            candidate,
                            "agent_error",
                            output_error,
                        )
                        self._checkpoint_unlocked()
                        continue
                    self._retain_accepted_assessment(candidate, state)
                    self._checkpoint_unlocked()
                    break
                state.failure_category = ""
                state.failure_reason = ""
                previous = self.assessments.get(candidate.candidate_id)
                assessment = self._merge_assessments(previous, assessment, state)
                # Drop findings their own hypothesis and adjudication do not support
                # before any disposition is read off the list, so an unsupported
                # finding cannot carry a candidate to a terminal state and cannot
                # suppress a sibling that the evidence does support.
                kept, unsupported = self._gate_findings(assessment, state)
                had_findings = bool(assessment.findings)
                # The gate's verdict is a fact about this round's own output, so it
                # is carried forward whether or not anything survived. Clearing it
                # on a clean round keeps a stale complaint out of a later prompt.
                state.gate_rejections = list(unsupported)
                if unsupported:
                    assessment = assessment.model_copy(update={"findings": kept})
                    state.failure_category = "agent_error"
                    state.failure_reason = (
                        "Dropped unsupported finding(s): " + "; ".join(unsupported)
                    )[:1000]
                    self.observer.candidate_failed(
                        candidate,
                        "agent_error",
                        state.failure_reason,
                    )
                self.assessments[candidate.candidate_id] = assessment
                if had_findings and not kept:
                    # Every finding was an agent output error. That is not evidence the
                    # change is benign, so this must not reach the no-findings
                    # disposition below, which can conclude "rejected".
                    if round_index + 1 < self.max_evidence_rounds:
                        # Retrying on the same inputs is another draw, not a
                        # correction: one measured candidate rebuilt a
                        # byte-identical classification prompt in rounds one and
                        # three and was dropped for the same reason both times.
                        # The round is spent either way, so it carries whatever
                        # deterministic evidence the claim still owes.
                        retry_orders = self._dedupe_requests(
                            self._unread_function_orders(candidate, assessment, state)
                            + self._derive_work_orders(candidate, assessment),
                            candidate,
                        )
                        if retry_orders:
                            state.evidence_requests = retry_orders
                            requests = tuple(retry_orders)
                        self._set_state(
                            candidate,
                            state,
                            CandidateState.CONTEXT_READY,
                        )
                        self._checkpoint_unlocked()
                        continue
                    self._retain_accepted_assessment(candidate, state)
                    self._checkpoint_unlocked()
                    break

                if not assessment.findings:
                    # A round that classified nothing still made claims, and those
                    # claims owe the same body and reachability evidence a round with
                    # a finding owes. Deriving these only on the finding path left the
                    # obligations unenforced on exactly the rounds that were furthest
                    # from a conclusion: one measured candidate read a non-adjacent
                    # runtime helper's body and then spent three findingless rounds
                    # never asking whether that helper runs inside the changed span.
                    managed_orders = self._managed_reachability_orders(
                        candidate,
                        assessment,
                        state,
                    )
                    callee_frontier = self._unresolved_callee_frontier_orders(
                        candidate,
                        assessment,
                        state,
                    )
                    managed_frontier = bool(managed_orders or callee_frontier) and any(
                        skill.skill_id == "managed-reachability-root"
                        for skill in state.selected_analysis_skills
                    )
                    pending = self._dedupe_requests(
                        (managed_orders + callee_frontier if managed_frontier else [])
                        + list(assessment.evidence_requests)
                        + self._unread_function_orders(candidate, assessment, state)
                        + ([] if managed_frontier else managed_orders + callee_frontier)
                        + (
                            []
                            if managed_frontier
                            else self._reachability_orders(
                                candidate,
                                assessment,
                                state,
                            )
                        )
                        + self._unsettled_extent_orders(candidate, assessment, state)
                        + (
                            []
                            if callee_frontier
                            else self._unexamined_call_orders(candidate, assessment, state)
                        ),
                        candidate,
                    )
                    pending = _prune_dead_selectors(pending, state)
                    if pending:
                        state.evidence_requests = pending
                        requests = tuple(pending)
                        self._checkpoint_unlocked()
                        continue
                    state.evidence_requests = []
                    disposition = self._candidate_disposition(assessment)
                    if disposition == "non_security":
                        negative_review = self._dedupe_requests(
                            self._derive_negative_review_work_orders(
                                candidate,
                                state,
                            )
                            + self._unresolved_callee_frontier_orders(
                                candidate,
                                assessment,
                                state,
                            ),
                            candidate,
                        )
                        if negative_review:
                            state.evidence_requests = negative_review
                            requests = tuple(negative_review)
                            state.negative_review_rounds += 1
                            self._checkpoint_unlocked()
                            continue
                        if self._negative_review_is_blocked(candidate):
                            self._fail_candidate(
                                candidate,
                                state,
                                CandidateState.INSUFFICIENT,
                                "pipeline_limitation",
                                (
                                    "Required semantic evidence is unavailable; "
                                    "negative assessment cannot be proven"
                                ),
                            )
                            self._checkpoint_unlocked()
                            break
                        self._set_state(candidate, state, CandidateState.REJECTED)
                    elif disposition == "security_relevant":
                        # The investigation supports a hypothesis and the taxonomy stage
                        # classified nothing from it. That is an agent-output shortfall,
                        # not a limit of the pipeline, so it costs a round like any other
                        # and the stage is asked again while rounds remain. Failing here
                        # immediately abandoned candidates with rounds still unused, and
                        # the same hypothesis did classify on a later attempt.
                        if round_index + 1 < self.max_evidence_rounds:
                            state.failure_category = "agent_error"
                            state.failure_reason = (
                                "Supported hypotheses produced no classified finding"
                            )
                            self._set_state(
                                candidate,
                                state,
                                CandidateState.CONTEXT_READY,
                            )
                            self.observer.candidate_failed(
                                candidate,
                                "agent_error",
                                state.failure_reason,
                            )
                            self._checkpoint_unlocked()
                            continue
                        self._fail_candidate(
                            candidate,
                            state,
                            CandidateState.INSUFFICIENT,
                            "pipeline_limitation",
                            ("Security-relevant semantic changes produced no classified finding"),
                        )
                    else:
                        self._fail_candidate(
                            candidate,
                            state,
                            CandidateState.INSUFFICIENT,
                            "pipeline_limitation",
                            "Changed-region proof obligations remain unresolved",
                        )
                    self._checkpoint_unlocked()
                    break
                provenance_requests = self._derive_provenance_work_orders(
                    assessment,
                    state,
                )
                if (
                    self._supported_gate_satisfied(assessment, state)
                    and not assessment.evidence_requests
                    and not provenance_requests
                ):
                    # A pair the def-use query answered "no direct same-block
                    # edge" for produces no further order, because reissuing it
                    # returns the same answer. That silence used to satisfy the
                    # gate: the claim was neither proven nor still being asked
                    # about, so the finding reached VERIFIED on an answer that
                    # went against it. The tool established only that no direct
                    # same-block edge exists — not that no longer or cross-block
                    # flow does — so the claim survives as supported rather than
                    # verified, and the gap stays visible in the finding.
                    reversal = (
                        state.negative_review_rounds > 0
                        or any(
                            hypothesis.evidence_status == "unresolved"
                            for hypothesis in assessment.weakness_hypotheses
                        )
                        or bool(self._refuted_flow_findings(assessment, state))
                        or bool(self._unprovable_transitions(assessment))
                    )
                    self._set_state(
                        candidate,
                        state,
                        (CandidateState.SUPPORTED if reversal else CandidateState.VERIFIED),
                    )
                    state.evidence_requests = []
                    self._checkpoint_unlocked()
                    break

                # The body-evidence rule is an obligation on the claim, so it holds
                # whatever else the round asked for. It used to sit in the fallback
                # below, which made it conditional on the investigator asking for
                # nothing: a round that named an unread function in its uncertainty
                # and also emitted one request of its own kept the request and
                # silently dropped the obligation, and the function it assigned
                # behaviour to stayed unread for the rest of the run.
                managed_orders = self._managed_reachability_orders(
                    candidate,
                    assessment,
                    state,
                )
                callee_frontier = self._unresolved_callee_frontier_orders(
                    candidate,
                    assessment,
                    state,
                )
                managed_frontier = bool(managed_orders or callee_frontier) and any(
                    skill.skill_id == "managed-reachability-root"
                    for skill in state.selected_analysis_skills
                )
                pending = self._dedupe_requests(
                    (managed_orders + callee_frontier if managed_frontier else [])
                    + list(assessment.evidence_requests)
                    + provenance_requests
                    + self._unread_function_orders(candidate, assessment, state)
                    + ([] if managed_frontier else managed_orders + callee_frontier)
                    + (
                        []
                        if managed_frontier
                        else self._reachability_orders(
                            candidate,
                            assessment,
                            state,
                        )
                    )
                    + self._unsettled_caller_orders(candidate, assessment, state)
                    + self._unsettled_extent_orders(candidate, assessment, state)
                    + (
                        []
                        if callee_frontier
                        else self._unexamined_call_orders(candidate, assessment, state)
                    ),
                    candidate,
                )
                pending = _prune_dead_selectors(pending, state)
                if not pending:
                    pending = self._dedupe_requests(
                        self._derive_work_orders(candidate, assessment),
                        candidate,
                    )
                state.evidence_requests = pending
                if not pending:
                    if self._supported_gate_satisfied(assessment, state):
                        self._set_state(candidate, state, CandidateState.SUPPORTED)
                        state.failure_category = ""
                        state.failure_reason = ""
                    else:
                        self._fail_candidate(
                            candidate,
                            state,
                            CandidateState.INSUFFICIENT,
                            "pipeline_limitation",
                            "No targeted evidence request can close the proof obligations",
                        )
                    self._checkpoint_unlocked()
                    break
                requests = tuple(pending)
                self._checkpoint_unlocked()
        else:
            # Running out of rounds says refinement stopped, not that the findings are
            # unsupported. This branch used to fail the candidate unconditionally, so a
            # round that classified a finding and asked one more question lost the
            # finding entirely: the request kept the loop going, the rounds ran out, and
            # an assessment that had passed every gate was reported as insufficient.
            # Apply the same terminal decision the in-loop exit applies.
            with self._state_lock:
                assessment = self.assessments.get(candidate.candidate_id)
                if assessment is not None and self._supported_gate_satisfied(
                    assessment,
                    state,
                ):
                    self._set_state(candidate, state, CandidateState.SUPPORTED)
                    state.failure_category = "pipeline_limitation"
                    state.failure_reason = (
                        "Evidence budget exhausted with unresolved proof obligations"
                    )
                else:
                    self._fail_candidate(
                        candidate,
                        state,
                        CandidateState.INSUFFICIENT,
                        "pipeline_limitation",
                        "Evidence rounds exhausted without verification",
                    )
                self._checkpoint_unlocked()
        # Every exit above already checkpointed to disk before reaching here,
        # so this always fires after the candidate's own files are written —
        # notifying per-candidate as each one finishes, rather than the
        # caller batching this after every candidate in the run completes.
        if state.state in {
            CandidateState.VERIFIED,
            CandidateState.SUPPORTED,
            CandidateState.REJECTED,
            CandidateState.INSUFFICIENT,
            CandidateState.AGENT_ERROR,
        }:
            self.observer.checkpoint_ready(
                candidate,
                max(1, state.metrics.rounds),
                self.checkpoint_path.name,
            )

    def diagnostics(self) -> tuple[tuple[str, str, str], ...]:
        """Return deterministic diagnostics for candidate execution failures."""
        agent_errors = tuple(
            (
                "agent_error",
                "candidate_output_error",
                f"Candidate {state.candidate_id}: {state.failure_reason}",
            )
            for state in self.states.values()
            if state.failure_category == "agent_error"
        )
        limitations = tuple(
            (
                "pipeline_limitation",
                (
                    "evidence_budget_exhausted"
                    if state.failure_reason.startswith("Evidence budget exhausted")
                    else "candidate_evidence_insufficient"
                ),
                f"Candidate {state.candidate_id}: {state.failure_reason}",
            )
            for state in self.states.values()
            if state.failure_category == "pipeline_limitation"
        )
        return agent_errors + limitations + self._unclassified_diagnostics()

    def _unclassified_diagnostics(self) -> tuple[tuple[str, str, str], ...]:
        """Report a hypothesis the investigation supported that classification dropped.

        The terminal state alone cannot say this. A candidate here fails the supported
        gate and so reports generic insufficiency, which does not distinguish an
        investigation that established nothing from one that established a weakness
        classification then declined to name.

        Outstanding evidence requests separate the two causes. Requests left behind are
        a capability gap: the round ended with the classifier still waiting on evidence,
        and whether any tool could have served it is a property of the pipeline. No
        requests means the classifier declined without asking, which its task forbids.
        """
        diagnostics = []
        for candidate in self.candidates:
            assessment = self.assessments.get(candidate.candidate_id)
            if assessment is None:
                continue
            if assessment.findings or not assessment.weakness_hypotheses:
                continue
            if assessment.conclusion != "supported":
                continue
            pending = len(assessment.evidence_requests)
            if pending:
                diagnostics.append(
                    (
                        "pipeline_limitation",
                        "hypothesis_unclassified_pending_evidence",
                        (
                            f"Candidate {candidate.candidate_id}: classification returned "
                            f"no finding for {len(assessment.weakness_hypotheses)} retained "
                            f"hypothesis record(s) while {pending} evidence request(s) "
                            "were still outstanding."
                        ),
                    )
                )
            else:
                diagnostics.append(
                    (
                        "agent_error",
                        "hypothesis_unclassified_without_reason",
                        (
                            f"Candidate {candidate.candidate_id}: classification returned "
                            f"no finding for {len(assessment.weakness_hypotheses)} retained "
                            "hypothesis record(s) and requested no further evidence."
                        ),
                    )
                )
        return tuple(diagnostics)

    def reportable_assessments(self) -> list[CandidateAssessment]:
        """Return terminal assessments that may contribute to the final report.

        Supported assessments contribute classified findings. Insufficient evidence
        and agent-output failures remain diagnostics and never become vulnerability
        findings.
        """
        reportable = []
        for candidate in self.candidates:
            state = self.states[candidate.candidate_id]
            assessment = self.assessments.get(candidate.candidate_id)
            if assessment is None or state.state not in {
                CandidateState.VERIFIED,
                CandidateState.SUPPORTED,
                CandidateState.REJECTED,
            }:
                continue
            reportable.append(assessment)
        return reportable

    @staticmethod
    def _merge_round_artifacts(
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        assessment: CandidateAssessment,
    ) -> str:
        """Reduce one round into append-only evidence and hypothesis state."""
        available_evidence = set(state.evidence_ids)
        unknown_conclusion_evidence = sorted(
            set(assessment.conclusion_evidence_ids) - available_evidence,
        )
        if unknown_conclusion_evidence:
            return "Candidate conclusion references unknown evidence IDs: " + ", ".join(
                unknown_conclusion_evidence
            )
        serialized_revisions = {
            json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            for revision in state.hypothesis_ledger
        }
        # Nothing below is written into the ledger until the whole round has
        # validated. Appending as each revision passed left a rejected round
        # half-recorded: the caller was told the round failed and retried it,
        # against a ledger already carrying part of the answer it was retrying.
        pending_revisions: list[HypothesisRevision] = []

        selected_procedures = {
            skill.skill_id for skill in state.selected_analysis_skills
        }
        claimed_procedures = {
            procedure_id
            for hypothesis in assessment.weakness_hypotheses
            for procedure_id in hypothesis.procedure_ids
        }
        refuted_procedures = {
            refutation.procedure_id
            for refutation in assessment.procedure_refutations
        }
        unknown_procedures = sorted(
            (claimed_procedures | refuted_procedures) - selected_procedures,
        )
        if unknown_procedures:
            return "Round references unselected analysis procedures: " + ", ".join(
                unknown_procedures,
            )
        uncovered_procedures = sorted(
            selected_procedures - claimed_procedures - refuted_procedures,
        )
        if uncovered_procedures:
            return "Round did not evaluate selected analysis procedures: " + ", ".join(
                uncovered_procedures,
            )
        for procedure_refutation in assessment.procedure_refutations:
            unknown_evidence = sorted(
                set(procedure_refutation.evidence_ids) - available_evidence,
            )
            if unknown_evidence:
                return (
                    f"Procedure refutation {procedure_refutation.procedure_id} references "
                    f"unknown evidence IDs: {', '.join(unknown_evidence)}"
                )
            if not procedure_refutation.evidence_ids:
                return (
                    f"Procedure refutation {procedure_refutation.procedure_id} "
                    "cites no evidence"
                )

        # Withdrawals are recorded before this round's retained hypotheses so a
        # refutation can only target a claim that already exists in the ledger.
        # The revision copies the ledger entry verbatim and only flips the
        # action, so the refutation always lands on the intended hypothesis_id.
        for refutation in assessment.hypothesis_refutations:
            withdrawn = next(
                (
                    revision
                    for revision in reversed(state.hypothesis_ledger)
                    if revision.hypothesis_id == refutation.hypothesis_id
                ),
                None,
            )
            if withdrawn is None:
                return f"Refutation targets unknown hypothesis {refutation.hypothesis_id}"
            revision = withdrawn.model_copy(
                update={"action": "refute", "uncertainty": refutation.reason},
            )
            encoded = json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            if encoded not in serialized_revisions:
                pending_revisions.append(revision)
                serialized_revisions.add(encoded)

        # Read from the ledger plus this round's withdrawals, which are not in it
        # yet. A refutation raised in this round still has to block a
        # reintroduction in the same round.
        refuted_hypotheses = {
            hypothesis_id
            for hypothesis_id, revision in CandidatePipeline._latest_hypothesis_actions(
                state,
            ).items()
            if revision.action == "refute"
        }
        refuted_hypotheses.update(
            revision.hypothesis_id for revision in pending_revisions if revision.action == "refute"
        )
        round_hypothesis_ids: set[str] = set()
        for hypothesis in assessment.weakness_hypotheses:
            revision = HypothesisRevision.model_validate(
                hypothesis.model_dump(mode="json"),
            )
            if revision.hypothesis_id in refuted_hypotheses:
                return (
                    f"Hypothesis {revision.hypothesis_id} was refuted and cannot "
                    "be reintroduced with the same identity"
                )
            if revision.hypothesis_id in round_hypothesis_ids:
                return f"Round contains multiple revisions for hypothesis {revision.hypothesis_id}"
            round_hypothesis_ids.add(revision.hypothesis_id)
            unknown_evidence = sorted(
                set(revision.evidence_ids) - available_evidence,
            )
            if unknown_evidence:
                return (
                    f"Hypothesis {revision.hypothesis_id} references unknown evidence "
                    f"IDs: {', '.join(unknown_evidence)}"
                )
            known_changes = {unit.change_id for unit in candidate.change_units}
            unknown_changes = sorted(set(revision.change_ids) - known_changes)
            if unknown_changes:
                return (
                    f"Hypothesis {revision.hypothesis_id} references unknown semantic "
                    f"changes: {', '.join(unknown_changes)}"
                )
            if (
                candidate.change_units
                and revision.action in {"propose", "support"}
                and not revision.change_ids
            ):
                return f"Hypothesis {revision.hypothesis_id} does not identify its semantic changes"
            if revision.action == "support" and not revision.evidence_ids:
                return f"Supported hypothesis {revision.hypothesis_id} has no evidence IDs"
            encoded = json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            if encoded not in serialized_revisions:
                pending_revisions.append(revision)
                serialized_revisions.add(encoded)

        adjudications = {
            adjudication.hypothesis_id: adjudication
            for adjudication in assessment.cwe_adjudications
        }
        if len(adjudications) != len(assessment.cwe_adjudications):
            return "Round contains multiple CWE adjudications for one hypothesis"
        hypotheses = {
            hypothesis.hypothesis_id: hypothesis for hypothesis in assessment.weakness_hypotheses
        }
        if hypotheses:
            for finding in assessment.findings:
                if not finding.hypothesis_id:
                    return "Classified finding does not identify its causal hypothesis"
                finding_hypothesis = hypotheses.get(finding.hypothesis_id)
                if finding_hypothesis is None:
                    return f"Finding references unknown hypothesis {finding.hypothesis_id}"
                adjudication = adjudications.get(finding.hypothesis_id)
                if adjudication is None:
                    return f"Finding for hypothesis {finding.hypothesis_id} has no CWE adjudication"
                if adjudication.selected_cwe_id != finding.cwe_id:
                    return (
                        f"Finding CWE {finding.cwe_id} disagrees with adjudication "
                        f"{adjudication.selected_cwe_id}"
                    )
                finding.analysis_status = finding_hypothesis.evidence_status
                terminal = finding_hypothesis.chain_terminal_cwe_id
                if (
                    finding_hypothesis.evidence_status == "supported"
                    and terminal
                    and adjudication.selected_cwe_id != terminal
                    and not CandidatePipeline._is_more_specific_cwe(
                        adjudication.selected_cwe_id,
                        terminal,
                    )
                ):
                    return (
                        f"Supported hypothesis terminal is {terminal}, but classification "
                        f"selected {adjudication.selected_cwe_id}"
                    )
                chain_cwe_ids = {link.cwe_id for link in adjudication.cwe_chain}
                expected_rejections = (
                    set(finding_hypothesis.candidate_cwe_ids)
                    - {adjudication.selected_cwe_id}
                    - chain_cwe_ids
                )
                missing_rejections = sorted(
                    expected_rejections - set(adjudication.rejected_cwe_ids),
                )
                if missing_rejections:
                    return (
                        f"CWE adjudication for {finding.hypothesis_id} did not compare "
                        f"alternatives: {', '.join(missing_rejections)}"
                    )
                # The selected CWE is NOT required to be one of the hypothesis
                # seeds. Seeds are retrieval keys: the taxonomy reference handed
                # to the classifier spans each seed's ancestors, children, and
                # same-parent alternatives (CweTaxonomy.classification_scope), so
                # a better-matching relative is a legitimate outcome. The scope
                # gate in vdentify.cli is what bounds the choice; requiring exact
                # seed membership here contradicted it and rejected valid work.
                unknown_evidence = sorted(
                    set(adjudication.evidence_ids) - available_evidence,
                )
                if unknown_evidence:
                    return (
                        f"CWE adjudication references unknown evidence IDs: "
                        f"{', '.join(unknown_evidence)}"
                    )
        # Every check has passed, so the round is accepted as a whole.
        state.hypothesis_ledger.extend(pending_revisions)
        state.metrics.evidence_records = len(state.evidence_ids)
        state.metrics.hypothesis_revisions = len(state.hypothesis_ledger)
        return ""

    @staticmethod
    def _latest_hypothesis_actions(
        state: CandidateWorkState,
    ) -> dict[str, HypothesisRevision]:
        """Return the standing revision for every hypothesis in the ledger.

        The ledger is append-only and ordered, so the last revision for an ID decides
        the action in force. ``_merge_round_artifacts`` appends a ``refute`` revision
        for each withdrawal, which is how a wrong early conclusion stops propagating
        into later rounds.

        A field the newest revision leaves empty is an omission, not a retraction, so
        the standing revision keeps what an earlier one established. A round restating
        a claim more briefly would otherwise erase the primitive and causal chain the
        finding gate requires, and the gate would then discard a finding built from a
        claim the run did establish. A non-empty field always wins, however short: that
        is the round deliberately restating the claim.
        """
        latest: dict[str, HypothesisRevision] = {}
        for revision in state.hypothesis_ledger:
            standing = latest.get(revision.hypothesis_id)
            if standing is None:
                latest[revision.hypothesis_id] = revision
                continue
            retained = {
                field: getattr(standing, field)
                for field in (
                    "exploitation_primitive",
                    "causal_chain",
                    "evidence_ids",
                    "uncertainty",
                )
                if not getattr(revision, field) and getattr(standing, field)
            }
            latest[revision.hypothesis_id] = (
                revision.model_copy(update=retained) if retained else revision
            )
        return latest

    @staticmethod
    def _finding_key(finding: VulnerabilityFinding) -> tuple[str, ...]:
        if finding.hypothesis_id:
            return ("hypothesis", finding.hypothesis_id)
        return (
            "identity",
            finding.function_name,
            _canonical_address(finding.function_address),
            finding.vulnerability_type,
            finding.cwe_id,
        )

    @staticmethod
    def _finding_sink_key(finding: VulnerabilityFinding) -> tuple[str, ...] | None:
        """Return the report identity for findings at one concrete sink.

        Distinct hypotheses remain separate ledger entries, but two classifications
        of the same function, CWE, and instruction describe one reportable weakness.
        Findings without an instruction anchor are left separate because prose alone
        is not a deterministic semantic identity.
        """
        if not finding.sink_instruction_address:
            return None
        return (
            finding.function_name,
            _canonical_address(finding.function_address),
            finding.cwe_id,
            _canonical_address(finding.sink_instruction_address),
        )

    @staticmethod
    def _finding_rank(
        finding: VulnerabilityFinding,
        chain_terminal_cwe_id: str = "",
    ) -> tuple[int, int, int, int, int, float]:
        """Order competing readings of one change by how well each is established.

        Locality used to lead this tuple, which made it lexicographically decisive:
        a claim anchored to one function's instructions outranked every claim whose
        effect is only observable after the call returns, no matter how much better
        established the second one was. That is a preference between *kinds of
        weakness*, not between strengths of evidence — where a weakness manifests
        says nothing about whether the run established it — and it falls entirely on
        one side, because a use-after-free, a double-free seen by the caller, and any
        post-return consequence are cross-function by nature while their local rivals
        are not. One measured candidate produced both readings of one change and the
        locally anchored one took it.

        The evidence terms lead instead: whether it named an exploitation primitive
        and how much evidence it carries.
        Locality stays as a tie-breaker ahead of self-reported confidence, since an
        objective structural property settles a tie better than the model's own
        number.

        ``chain_terminal_cwe_id`` is another such property and sits just above
        confidence: a reading that classifies the operation its own chain ends at is
        anchored to a step already written down. One archived candidate tied every
        objective term at zero against a rival on an unrelated chain, so 0.70 against
        0.68 decided which operation the report described. Against an ancestor or
        descendant this only changes arrival order; specificity still decides.
        """
        local_instruction_anchor = len(finding.call_chain) <= 1 and bool(
            finding.source_instruction_address or finding.sink_instruction_address,
        )
        terminal = chain_terminal_cwe_id.strip()
        return (
            int(finding.analysis_status == "supported"),
            int(bool(finding.exploitation_primitive)),
            len(finding.ordered_evidence) + len(finding.edge_evidence),
            int(local_instruction_anchor),
            int(bool(terminal) and finding.cwe_id == terminal),
            finding.confidence,
        )

    @staticmethod
    def _merge_assessments(
        previous: CandidateAssessment | None,
        current: CandidateAssessment,
        state: CandidateWorkState,
    ) -> CandidateAssessment:
        """Merge compatible round results without silently reclassifying a hypothesis.

        A hypothesis is an evidence claim with a stable identity. Once a finding for
        that claim has passed the deterministic gate, later evidence may enrich the
        same classification, but a taxonomy-only redraw must not replace it with a
        different CWE. Changing a classification requires the investigator to refute
        the original hypothesis and emit a distinct replacement. Otherwise an
        independent refinement round can turn one established weakness into a nearby
        taxonomy record without any evidence contradicting the first reading.
        """
        latest_actions = CandidatePipeline._latest_hypothesis_actions(state)
        refuted = {
            hypothesis_id
            for hypothesis_id, revision in latest_actions.items()
            if revision.action == "refute"
        }
        findings: dict[
            tuple[str, ...],
            tuple[VulnerabilityFinding, CweAdjudication | None, WeaknessHypothesis | None],
        ] = {}
        assessments = (current,) if previous is None else (previous, current)
        for assessment in assessments:
            adjudications = {
                adjudication.hypothesis_id: adjudication
                for adjudication in assessment.cwe_adjudications
            }
            hypotheses = {
                hypothesis.hypothesis_id: hypothesis
                for hypothesis in assessment.weakness_hypotheses
            }
            for finding in assessment.findings:
                if finding.hypothesis_id in refuted:
                    continue
                key = CandidatePipeline._finding_key(finding)
                selected = findings.get(key)
                finding_hypothesis = hypotheses.get(finding.hypothesis_id)
                if finding_hypothesis is not None:
                    finding.analysis_status = finding_hypothesis.evidence_status
                if selected is None:
                    findings[key] = (
                        finding,
                        adjudications.get(finding.hypothesis_id),
                        finding_hypothesis,
                    )
                    continue
                selected_finding, _selected_adjudication, selected_hypothesis = selected
                if finding.cwe_id != selected_finding.cwe_id:
                    old_status = (
                        selected_hypothesis.evidence_status
                        if selected_hypothesis is not None
                        else "unresolved"
                    )
                    new_status = (
                        finding_hypothesis.evidence_status
                        if finding_hypothesis is not None
                        else "unresolved"
                    )
                    newly_cited = bool(
                        finding_hypothesis is not None
                        and selected_hypothesis is not None
                        and set(finding_hypothesis.evidence_ids)
                        - set(selected_hypothesis.evidence_ids)
                    )
                    promotes_status = old_status == "unresolved" and new_status == "supported"
                    specializes_with_evidence = (
                        old_status == new_status == "supported"
                        and newly_cited
                        and CandidatePipeline._is_more_specific_cwe(
                            finding.cwe_id,
                            selected_finding.cwe_id,
                        )
                    )
                    if not (promotes_status or specializes_with_evidence):
                        continue
                status_improved = bool(
                    finding_hypothesis is not None
                    and selected_hypothesis is not None
                    and selected_hypothesis.evidence_status == "unresolved"
                    and finding_hypothesis.evidence_status == "supported"
                )
                if status_improved or (
                    finding.cwe_id != selected_finding.cwe_id
                    or CandidatePipeline._finding_rank(finding)
                    > CandidatePipeline._finding_rank(selected_finding)
                ):
                    findings[key] = (
                        finding,
                        adjudications.get(finding.hypothesis_id),
                        finding_hypothesis,
                    )

        reportable: list[
            tuple[VulnerabilityFinding, CweAdjudication | None, WeaknessHypothesis | None]
        ] = []
        sink_positions: dict[tuple[str, ...], int] = {}
        for finding, adjudication, hypothesis in findings.values():
            sink_key = CandidatePipeline._finding_sink_key(finding)
            if sink_key is None or sink_key not in sink_positions:
                if sink_key is not None:
                    sink_positions[sink_key] = len(reportable)
                reportable.append((finding, adjudication, hypothesis))
                continue
            position = sink_positions[sink_key]
            sink_selected, _selected_adjudication, _selected_hypothesis = reportable[position]
            if CandidatePipeline._finding_rank(finding) > CandidatePipeline._finding_rank(
                sink_selected,
            ):
                reportable[position] = (finding, adjudication, hypothesis)

        merged_findings = [finding for finding, _adjudication, _hypothesis in reportable]
        merged_adjudications = [
            adjudication
            for _finding, adjudication, _hypothesis in reportable
            if adjudication is not None
        ]

        return CandidateAssessment(
            candidate_id=current.candidate_id,
            analyses=(current.analyses or (previous.analyses if previous is not None else [])),
            findings=merged_findings,
            evidence_requests=current.evidence_requests,
            weakness_hypotheses=current.weakness_hypotheses,
            hypothesis_refutations=current.hypothesis_refutations,
            procedure_refutations=current.procedure_refutations,
            conclusion=current.conclusion,
            conclusion_reason=current.conclusion_reason,
            conclusion_evidence_ids=current.conclusion_evidence_ids,
            cwe_adjudications=merged_adjudications,
        )

    @staticmethod
    def _candidate_disposition(
        assessment: CandidateAssessment,
    ) -> CandidateDisposition:
        if assessment.findings or assessment.weakness_hypotheses:
            return "security_relevant"
        if assessment.evidence_requests or assessment.conclusion == "unresolved":
            return "unresolved"
        if assessment.conclusion == "supported":
            return "security_relevant"
        if assessment.conclusion == "rejected":
            return "non_security"
        return "unresolved"

    @staticmethod
    def _supported_gate_satisfied(
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> bool:
        if not assessment.weakness_hypotheses:
            return False
        if not assessment.findings:
            # Comparing survivors against submissions passes vacuously when nothing was
            # submitted, so a candidate whose classification returned no finding used to
            # reach a terminal supported state with its failure reason cleared. It then
            # contributed no finding and no diagnostic, and the report said only that
            # nothing was established — for a run that had established a hypothesis and
            # failed to name it.
            return False
        kept, _ = CandidatePipeline._gate_findings(assessment, state)
        return len(kept) == len(assessment.findings)

    @staticmethod
    def _retained_address_index(state: CandidateWorkState) -> frozenset[int]:
        """Index the addresses only ever reached as a control-transfer destination.

        Read off the retained payloads, so a finding is checked against the
        evidence the run kept rather than against the tool transcript the model
        saw and then paraphrased.

        Per-role address sets were built here too, for a check that asked whether
        an address appears on both sides. That is a fact about the evidence and
        not about what a finding claims, so nothing reads them now.
        """
        transfer_targets: set[int] = set()
        for evidence in state.targeted_evidence:
            rows = _instruction_rows(evidence.payload)
            transfer_targets |= _control_transfer_addresses(rows)
        return frozenset(transfer_targets)

    @staticmethod
    def _refuted_address_claim(
        finding: VulnerabilityFinding,
        transfer_targets: frozenset[int],
    ) -> str:
        """Return why the retained evidence refutes this finding's address claims.

        Two claims are checkable without reading the model's reasoning. An address the
        finding presents as the before side's distinguishing value cannot also sit
        unchanged in the after side's evidence, because then it distinguishes nothing
        and cannot carry a before-side-only defect. And an address that the evidence
        only ever shows as a call or branch destination is a transfer target, so
        describing it as a value the code passes or dereferences misreads the listing.

        Only the first is checked. Both once were, and the second could not be:
        it fired whenever an address the finding mentions also appears in both
        sides' evidence, which is a fact about the evidence and not about what
        the finding said. Scanning prose recovers that an address appears, never
        what the sentence claims about it, so "the guarded write remains at
        0x1100 on both sides of the patch" -- which asserts the opposite of a
        side-specific claim -- was dropped for making one. Whether a finding
        presents an address as distinguishing the before side is not decidable
        here, so it is no longer guessed at.

        The transfer-target check survives because the evidence settles it
        positively: an address the listing only ever reaches as a call or branch
        destination is not a value, whatever sentence mentions it.

        Empty when nothing is refuted, including when the prose states no address
        at all -- a finding that argues from structure rather than from constants
        is outside what this check can speak to.
        """
        claimed = _prose_addresses(
            f"{finding.root_cause} {finding.exploitability} {finding.exploitation_primitive} "
            f"{finding.trigger_analysis}",
        )
        for address in sorted(claimed & transfer_targets):
            return (
                f"cites {address:#x} as a data operand, but the retained evidence "
                f"shows it only as a control-transfer destination"
            )
        return ""

    @staticmethod
    def _gate_findings(
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> tuple[list[VulnerabilityFinding], tuple[str, ...]]:
        """Split findings into those their own evidence supports and those it does not.

        A finding qualifies when the retained evidence does not refute the addresses it
        states as fact, the latest round still supports its hypothesis, that hypothesis
        cites evidence and names an exploitation primitive with a causal chain, and the
        finding carries exactly the CWE its adjudication selected. One semantic change
        may back only one finding, so a finding claiming an already-claimed change is
        dropped rather than counted as a second vulnerability — competing
        interpretations of a single changed hunk are not two bugs.

        The address check runs first because it is the only criterion that can contradict
        a finding the model considered supported: the others ask whether a claim was
        argued properly, while this one asks whether the evidence says what the claim says.

        Every criterion is a property of one finding, so the result selects rather
        than vetoes. A single finding that contradicts its own adjudication used to
        sink every sibling in the assessment with it: the candidate fell to
        ``insufficient``, and a well-supported finding never reached the report even
        though nothing was wrong with its own evidence.
        """
        latest = CandidatePipeline._latest_hypothesis_actions(state)
        adjudications = {
            adjudication.hypothesis_id: adjudication
            for adjudication in assessment.cwe_adjudications
        }

        def _label(finding: VulnerabilityFinding) -> str:
            return (
                f"{finding.function_name} {finding.cwe_id} "
                f"(hypothesis {finding.hypothesis_id or 'unset'})"
            )

        # Pass 1 — criteria that depend only on the finding and its own hypothesis.
        transfer_targets = CandidatePipeline._retained_address_index(state)
        eligible: list[tuple[int, VulnerabilityFinding, HypothesisRevision]] = []
        dropped: list[str] = []
        for index, finding in enumerate(assessment.findings):
            revision = latest.get(finding.hypothesis_id)
            adjudication = adjudications.get(finding.hypothesis_id)
            if revision is not None:
                finding.analysis_status = revision.evidence_status
            refuted = CandidatePipeline._refuted_address_claim(
                finding,
                transfer_targets,
            )
            if refuted:
                dropped.append(f"{_label(finding)}: {refuted}")
            elif _names_taxonomy_pillar(finding.cwe_id):
                dropped.append(
                    f"{_label(finding)}: names a Pillar abstraction, which groups the "
                    f"taxonomy rather than describing a weakness",
                )
            elif _names_discouraged_mapping(finding.cwe_id):
                dropped.append(
                    f"{_label(finding)}: MITRE marks this record as not to be used "
                    f"for mapping a weakness, so a specific record the evidence "
                    f"supports has to be named instead",
                )
            elif revision is None or revision.action != "support":
                dropped.append(f"{_label(finding)}: no hypothesis the latest round supports")
            elif not revision.evidence_ids:
                dropped.append(f"{_label(finding)}: supporting hypothesis cites no evidence")
            elif adjudication is None:
                dropped.append(f"{_label(finding)}: hypothesis carries no CWE adjudication")
            elif adjudication.selected_cwe_id != finding.cwe_id:
                dropped.append(
                    f"{_label(finding)}: adjudication selected {adjudication.selected_cwe_id}",
                )
            elif (
                not revision.exploitation_primitive
                or len(revision.causal_chain) < CAUSAL_CHAIN_MIN_STEPS
            ):
                dropped.append(
                    f"{_label(finding)}: hypothesis names no exploitation primitive and chain",
                )
            else:
                eligible.append((index, finding, revision))

        # Pass 2 — supported interpretations outrank unresolved ones. Rival unresolved
        # interpretations of one changed hunk remain visible until evidence distinguishes
        # them; pruning one merely because it was emitted second spends later rounds on
        # the first syntactic fit. Resolving supported rivals by _finding_rank rather
        # than by position keeps this from turning on the order the model happened to
        # emit; the original index only breaks exact ties, so the result is stable.
        #
        # Two readings of one change that stand in an ancestor relationship are not
        # competing at all: the ancestor states less about the same weakness, so
        # keeping it discards a distinction the run established. Rank alone cannot
        # see that. One measured candidate classified the same change as CWE-825 in
        # an early round and as CWE-416 — its descendant — in the last round, after
        # acquiring six evidence records the early round never had. Every ranking
        # term but self-reported confidence tied, the earlier round had declared a
        # higher number, and the gate discarded the more specific reading.
        # A change can back more than one surviving finding: two readings that
        # stand in a chain relation, or two that name different access sites,
        # both stay. Recording one owner per change could not express that, and
        # the coexisting finding was never recorded as an owner at all, so a
        # third finding claiming the same change was compared against the first
        # incumbent alone and the second was invisible to it.
        claimed_changes: dict[str, set[int]] = {}
        survivors: dict[int, VulnerabilityFinding] = {}
        for index, finding, revision in sorted(
            eligible,
            key=lambda item: (
                CandidatePipeline._finding_rank(
                    item[1],
                    item[2].chain_terminal_cwe_id,
                ),
                -item[0],
            ),
            reverse=True,
        ):
            incumbents = {
                owner
                for change_id in revision.change_ids
                for owner in claimed_changes.get(change_id, ())
            }

            # Rival readings explain one operation; two findings naming different
            # access instructions describe two operations, and one change can
            # introduce both. Reading past an extent and writing past the same extent
            # are different weaknesses with different records, as are releasing a
            # resource again and using one already released — collapsing them reports
            # whichever the causal chain reached first and leaves the other
            # unclassified. Three measured candidates lost the operation their patch
            # guarded exactly that way. The address is the test, not the record: it
            # comes from the evidence rather than from a judgement about which
            # weakness sounds more severe.
            def access_sites(item: VulnerabilityFinding) -> set[str]:
                return {
                    address
                    for address in (
                        item.source_instruction_address,
                        item.sink_instruction_address,
                    )
                    if address
                }

            def names_distinct_access(
                one: VulnerabilityFinding,
                other: VulnerabilityFinding,
            ) -> bool:
                here = access_sites(one)
                there = access_sites(other)
                return bool(here) and bool(there) and here.isdisjoint(there)

            if (
                incumbents
                and finding.analysis_status == "unresolved"
                and all(
                    survivors[incumbent].analysis_status == "unresolved"
                    for incumbent in incumbents
                )
            ):
                survivors[index] = finding
                for change_id in revision.change_ids:
                    claimed_changes.setdefault(change_id, set()).add(index)
                continue
            if incumbents and finding.analysis_status == "unresolved":
                dropped.append(
                    f"{_label(finding)}: its semantic change already backs a "
                    "supported finding",
                )
                continue

            if incumbents and all(
                CandidatePipeline._is_chain_linked_cwe(
                    finding.cwe_id,
                    survivors[incumbent].cwe_id,
                )
                or names_distinct_access(finding, survivors[incumbent])
                for incumbent in incumbents
            ):
                survivors[index] = finding
                for change_id in revision.change_ids:
                    claimed_changes.setdefault(change_id, set()).add(index)
                continue
            if incumbents and not all(
                CandidatePipeline._is_more_specific_cwe(
                    finding.cwe_id,
                    survivors[incumbent].cwe_id,
                )
                for incumbent in incumbents
            ):
                dropped.append(
                    f"{_label(finding)}: its semantic change already backs a "
                    f"better-supported finding",
                )
                continue
            for incumbent in incumbents:
                dropped.append(
                    f"{_label(survivors.pop(incumbent))}: its semantic change backs a "
                    f"more specific reading the evidence establishes",
                )
                for change_id, owners in list(claimed_changes.items()):
                    owners.discard(incumbent)
                    if not owners:
                        del claimed_changes[change_id]
            survivors[index] = finding
            for change_id in revision.change_ids:
                claimed_changes.setdefault(change_id, set()).add(index)

        kept = [finding for index, finding, _ in eligible if index in survivors]
        return kept, tuple(dropped)

    @staticmethod
    def _is_more_specific_cwe(candidate_cwe: str, incumbent_cwe: str) -> bool:
        """Whether one record is a strict descendant of another in the taxonomy.

        The same rule the classification stage is given: abstraction orders a record
        only against its own ancestors and descendants, and two records on different
        chains are not ordered by it at all.
        """
        from vdentify.knowledge_loader import most_specific_cwe_ids

        if not candidate_cwe or not incumbent_cwe or candidate_cwe == incumbent_cwe:
            return False
        return most_specific_cwe_ids([candidate_cwe, incumbent_cwe]) == [candidate_cwe]

    @staticmethod
    def _is_chain_linked_cwe(candidate_cwe: str, incumbent_cwe: str) -> bool:
        """Whether MITRE records one of these weaknesses as leading to the other.

        Two readings of one change compete only when they are rival explanations of
        it. A chain is not that: MITRE publishes ``CanPrecede`` precisely because the
        mechanism and the consequence it leads to are both real and both reportable,
        so a change that introduces the first and enables the second supports two
        findings rather than one.

        Distinguishing the two cases needs published data, not a judgement about
        which record sounds broader. One measured candidate classified a length
        inconsistency as CWE-130 and, in another round, the buffer access it leads to
        as CWE-805 — a pair MITRE lists as a chain — and the gate discarded the
        second as a competing interpretation, then restated that rejection to the
        model, which stopped proposing it. Records with no chain relation, such as
        CWE-415 and CWE-416 under their shared parent, stay rivals and still compete.

        Only the edge MITRE states between these two records counts, not
        :meth:`~vdentify.cwe_taxonomy.CweTaxonomy.consequences`, which also spans a
        successor's specializations. That breadth is right where it is used — the
        classifier should see the whole subtree a record can lead to — and wrong
        here: it makes any weakness reachable from a Class-level record like CWE-20,
        whose stated successors cover most of the memory subtree, so two rival
        readings of one change would both survive by naming the vague parent.
        """
        from vdentify.cwe_taxonomy import get_cwe_taxonomy

        if not candidate_cwe or not incumbent_cwe or candidate_cwe == incumbent_cwe:
            return False
        taxonomy = get_cwe_taxonomy()

        def precedes(first: str, second: str) -> bool:
            record = taxonomy.record(first)
            return record is not None and second in record.can_precede

        return precedes(candidate_cwe, incumbent_cwe) or precedes(
            incumbent_cwe,
            candidate_cwe,
        )

    def require_complete(self) -> None:
        """Reject finalization while a candidate was never scheduled to an outcome.

        ``INSUFFICIENT`` and ``AGENT_ERROR`` are *outcomes*: the candidate ran, and
        its evidence gap or malformed output is already excluded from
        :meth:`reportable_assessments` and already published by :meth:`diagnostics`.
        Treating them as an incomplete run aborted the whole analysis over one
        candidate — discarding every other candidate's accepted assessment and the
        report that names the gap. Only ``PENDING``, ``CONTEXT_READY``, and
        ``INVESTIGATING`` mean the scheduler itself did not finish, which is an
        invariant violation rather than an analysis result.
        """
        unscheduled = [
            state
            for state in self.states.values()
            if state.state
            in {
                CandidateState.PENDING,
                CandidateState.CONTEXT_READY,
                CandidateState.INVESTIGATING,
            }
        ]
        if not unscheduled:
            return
        details = "; ".join(
            f"{state.candidate_id}={state.state.value}: {state.failure_reason}"
            for state in unscheduled
        )
        msg = (
            f"Candidate analysis is incomplete; refusing to produce a clean final report. {details}"
        )
        raise RuntimeError(
            msg,
        )

    @staticmethod
    def _capture_hook_provenance(
        state: CandidateWorkState,
        trace,
    ) -> None:
        """Persist tool provenance even when structured output conversion fails."""
        state.verified_direct_edges = sorted(
            set(state.verified_direct_edges) | trace.verified_direct_edges,
        )
        state.value_flow_paths = sorted(
            set(state.value_flow_paths) | trace.value_flow_paths,
        )

    @staticmethod
    def _invalid_static_evidence_reference(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
    ) -> str:
        available = set(available_evidence_ids(candidate))
        for finding in assessment.findings:
            if finding.call_chain:
                continue
            referenced = {step.evidence_id for step in finding.ordered_evidence}
            unknown = sorted(referenced - available)
            if unknown:
                return "ordered_evidence references unknown evidence IDs: " + ", ".join(
                    unknown,
                )
        return ""

    @staticmethod
    def _assessment_scope_error(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
    ) -> str:
        """Reject output that is not owned by the scheduled function pair.

        The gate compares *which* functions an item names, not how it spells them.
        A pair whose sides were renamed or relocated has two legitimate identities,
        and an agent that labels such an item ``"before_name / after_name"`` at
        ``"before_addr (before) / after_addr (after)"`` has still analyzed exactly
        the scheduled pair — only its label is composite. Requiring one
        ``(name, address)`` tuple to match exactly turned that formatting choice
        into a terminal candidate failure. An item therefore passes when its
        identity matches a side exactly, and otherwise when every name and every
        address its label mentions belongs to the pair. Naming any other function —
        a caller, callee, or the neighbouring candidate — is still rejected as an
        agent output error.
        """
        scoped_names = {
            side.function_name
            for side in (candidate.before, candidate.after)
            if side is not None and side.function_name
        }
        scoped_addresses = {
            _canonical_address(side.function_address)
            for side in (candidate.before, candidate.after)
            if side is not None and side.function_address
        }
        scoped_identities = {
            (side.function_name, _canonical_address(side.function_address))
            for side in (candidate.before, candidate.after)
            if side is not None and side.function_name and side.function_address
        }
        if not scoped_names or not scoped_addresses:
            return ""

        scoped_items = [
            ("analysis", item.function_name, item.function_address) for item in assessment.analyses
        ] + [("finding", item.function_name, item.function_address) for item in assessment.findings]
        for item_kind, function_name, function_address in scoped_items:
            if (
                function_name,
                _canonical_address(function_address),
            ) in scoped_identities:
                continue
            names = _identity_name_tokens(function_name)
            addresses = _identity_address_tokens(function_address)
            # A composite label mentions both sides at once, so it names more
            # than one identity and no single tuple can match it. A label that
            # resolves to exactly one name and one address is not composite, and
            # it has already failed the tuple check above: the two sets were
            # tested independently, so the before side's name paired with the
            # after side's address satisfied both and named a function that does
            # not exist.
            if len(names) <= 1 and len(addresses) <= 1:
                return (
                    f"Candidate {candidate.candidate_id} returned {item_kind} for "
                    f"out-of-scope function {function_name}@{function_address}"
                )
            if names and names <= scoped_names and addresses and addresses <= scoped_addresses:
                continue
            return (
                f"Candidate {candidate.candidate_id} returned {item_kind} for "
                f"out-of-scope function {function_name}@{function_address}"
            )
        return ""

    @staticmethod
    def _record_targeted_provenance(
        state: CandidateWorkState,
        evidence_items: list[TargetedEvidence],
    ) -> None:
        for evidence in evidence_items:
            payload = evidence.payload
            if evidence.request.kind == "call_chain":
                for edge in payload.get("edges", []):
                    if not edge.get("verified"):
                        continue
                    state.verified_direct_edges.append(
                        (
                            evidence.request.role,
                            edge["caller"],
                            edge["caller_address"],
                            edge["callee"],
                            edge["callee_address"],
                        ),
                    )
            if (
                evidence.request.kind == "value_flow"
                and payload.get("status") == "success"
                and payload.get("scope") == "same_block_direct_def_use"
                and payload.get("edges")
                and isinstance(payload.get("function_name"), str)
                and isinstance(payload.get("function_address"), str)
                and isinstance(payload.get("source_instruction_address"), str)
                and isinstance(payload.get("sink_instruction_address"), str)
            ):
                state.value_flow_paths.append(
                    (
                        evidence.request.role,
                        payload["function_name"],
                        payload["function_address"],
                        payload["source_instruction_address"],
                        payload["sink_instruction_address"],
                    ),
                )
            # A pair the query reports no same-block edge for is answered, not
            # unanswered. The query runs over a fixed database, so the second ask
            # returns what the first did, and only the round is spent. Measured
            # across every saved run the query answered this way 352 times against
            # 79 successes, and the order was reissued each round for each one.
            if (
                evidence.request.kind == "value_flow"
                and _tool_reported_status(payload) == "not_found"
                and isinstance(payload.get("function_address"), str)
                and isinstance(payload.get("source_instruction_address"), str)
                and isinstance(payload.get("sink_instruction_address"), str)
            ):
                absence = (
                    evidence.request.role,
                    _canonical_address(payload["function_address"]),
                    _canonical_address(payload["source_instruction_address"]),
                    _canonical_address(payload["sink_instruction_address"]),
                )
                if absence not in state.value_flow_absences:
                    state.value_flow_absences.append(absence)

    def verified_direct_edges(self) -> frozenset[tuple[str, str, str, str, str]]:
        """Return persisted direct-edge provenance across all candidates."""
        return frozenset(
            edge for state in self.states.values() for edge in state.verified_direct_edges
        )

    def value_flow_paths(self) -> frozenset[tuple[str, str, str, str, str]]:
        """Return persisted exact value-flow provenance across all candidates."""
        return frozenset(
            evidence for state in self.states.values() for evidence in state.value_flow_paths
        )

    def frontier_seed_addresses(self) -> tuple[str, ...]:
        """Return before-side functions with an explicit unresolved graph obligation."""
        graph_kinds = {"callers", "callees", "call_chain"}
        seeds: set[str] = set()
        candidates_by_id = {candidate.candidate_id: candidate for candidate in self.candidates}
        for candidate_id, state in self.states.items():
            requires_graph = any(request.kind in graph_kinds for request in state.evidence_requests)
            candidate = candidates_by_id[candidate_id]
            if (
                requires_graph
                and candidate.before is not None
                and candidate.before.function_address
            ):
                seeds.add(candidate.before.function_address)
        return tuple(sorted(seeds, key=lambda value: int(value, 16)))

    def metrics_summary(self) -> dict[str, object]:
        """Return stable per-candidate and aggregate execution measurements."""
        per_candidate = {
            candidate_id: {
                "state": state.state.value,
                "selected_analysis_skills": [
                    skill.model_dump(mode="json") for skill in state.selected_analysis_skills
                ],
                **state.metrics.model_dump(mode="json"),
            }
            for candidate_id, state in sorted(self.states.items())
        }
        aggregate = {
            "candidates": len(per_candidate),
            "wall_elapsed_seconds": self.wall_elapsed_seconds,
            "rounds": sum(state.metrics.rounds for state in self.states.values()),
            "elapsed_seconds": sum(state.metrics.elapsed_seconds for state in self.states.values()),
            "tool_calls": sum(state.metrics.tool_calls for state in self.states.values()),
            "prompt_tokens": sum(state.metrics.prompt_tokens for state in self.states.values()),
            "completion_tokens": sum(
                state.metrics.completion_tokens for state in self.states.values()
            ),
            "total_tokens": sum(state.metrics.total_tokens for state in self.states.values()),
            "evidence_records": sum(
                state.metrics.evidence_records for state in self.states.values()
            ),
            "hypothesis_revisions": sum(
                state.metrics.hypothesis_revisions for state in self.states.values()
            ),
        }
        return {"aggregate": aggregate, "candidates": per_candidate}

    def _restore_checkpoint(self) -> None:
        """Restore matching candidate state without importing stale candidates.

        Every way a checkpoint can be unusable is handled the same way: the entry
        is dropped and the candidate is analysed again. That includes an entry the
        current schema no longer accepts, which is what a checkpoint written before
        a field gained a constraint looks like. Letting that one case escape as a
        ``ValidationError`` ended the whole run at startup over a cache the run
        never needed, so a resumed analysis was strictly worse than no resume at
        all.
        """
        if not self.checkpoint_path.is_file():
            return
        try:
            payload = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            logger.warning("Ignoring unreadable candidate checkpoint: %s", self.checkpoint_path)
            return
        if payload.get("contract_digest") != self.contract_digest:
            logger.info("Ignoring stale candidate checkpoint: %s", self.checkpoint_path)
            return
        saved_digest = payload.get("evidence_digest")
        if (
            saved_digest != self.evidence_digest
            and saved_digest not in self.compatible_evidence_digests
        ):
            logger.info(
                "Ignoring candidate checkpoint for different evidence: %s",
                self.checkpoint_path,
            )
            return
        saved_states = payload.get("states", {})
        saved_assessments = payload.get("assessments", {})
        candidates_by_id = {candidate.candidate_id: candidate for candidate in self.candidates}
        for candidate_id in self.states:
            saved_state = saved_states.get(candidate_id)
            if saved_state is not None:
                try:
                    restored_state = CandidateWorkState.model_validate(saved_state)
                except ValidationError as error:
                    logger.warning(
                        "Ignoring unreadable checkpoint state for %s: %s",
                        candidate_id,
                        error,
                    )
                    continue
                from vdentify.agents.analysis_skill_selection import (
                    selected_skill_provenance,
                )

                skill_ids = [skill.skill_id for skill in restored_state.selected_analysis_skills]
                if tuple(restored_state.selected_analysis_skills) != (
                    selected_skill_provenance(skill_ids)
                ):
                    logger.info(
                        "Ignoring candidate checkpoint with changed selected skill: %s",
                        candidate_id,
                    )
                    continue
                if restored_state.candidate_id != candidate_id:
                    logger.warning(
                        "Ignoring checkpoint state filed under %s but naming %s",
                        candidate_id,
                        restored_state.candidate_id,
                    )
                    continue

                # State and assessment are restored together or not at all. They
                # were written in that order with a `continue` between them, so a
                # checkpoint whose assessment was missing, unreadable, or out of
                # scope still restored the state — and a candidate could come
                # back already REJECTED with nothing to report, skipped by the
                # scheduler, absent from the results, and still counted complete.
                restored_assessment: CandidateAssessment | None = None
                saved_assessment = saved_assessments.get(candidate_id)
                if saved_assessment is not None:
                    try:
                        restored_assessment = CandidateAssessment.model_validate(
                            saved_assessment,
                        )
                    except ValidationError as error:
                        logger.warning(
                            "Ignoring unreadable checkpoint assessment for %s: %s",
                            candidate_id,
                            error,
                        )
                        continue
                    if restored_assessment.candidate_id != candidate_id:
                        logger.warning(
                            "Ignoring checkpoint assessment filed under %s but naming %s",
                            candidate_id,
                            restored_assessment.candidate_id,
                        )
                        continue
                    scope_error = self._assessment_scope_error(
                        candidates_by_id[candidate_id],
                        restored_assessment,
                    )
                    if scope_error:
                        # The state is still restored, but only as a candidate
                        # that has to be analysed again -- never as a terminal
                        # one whose conclusion was just discarded.
                        restored_state.state = CandidateState.CONTEXT_READY
                        restored_state.failure_category = "agent_error"
                        restored_state.failure_reason = scope_error
                        restored_assessment = None
                        logger.warning(
                            "Discarding invalid checkpoint assessment: %s",
                            scope_error,
                        )

                if restored_state.state in _CONCLUDED_STATES and restored_assessment is None:
                    logger.warning(
                        "Ignoring checkpoint for %s: state %s carries no usable assessment",
                        candidate_id,
                        restored_state.state.value,
                    )
                    continue

                self.states[candidate_id] = restored_state
                if restored_assessment is not None:
                    self.assessments[candidate_id] = restored_assessment

    @staticmethod
    def _unprovable_transitions(assessment: CandidateAssessment) -> list[str]:
        """Chain transitions no static query in this pipeline can establish.

        Only ``direct`` transitions produced a proof obligation, and only direct
        ones can: ``verify_call_chain`` resolves recorded call edges, and a
        callback, an interpreter dispatch, or an inferred step is by definition
        not one. The other kinds therefore passed unexamined — a chain reaching
        its sink through a callback was treated as established while the step that
        got it there rested on the model's reading alone.

        They are not errors, and the finding is not discarded. What they are is
        unresolved, so the candidate remains supported and the gap stays visible.
        """
        return [
            f"{edge.caller} -> {edge.callee} ({edge.kind})"
            for finding in assessment.findings
            for edge in finding.edge_evidence
            if edge.kind != "direct"
        ]

    @staticmethod
    def _unmatched_direct_edges(
        finding: VulnerabilityFinding,
        state: CandidateWorkState,
    ) -> set[tuple[str, str]]:
        """Direct transitions the recorded provenance does not already establish.

        Provenance records each edge with both endpoints' addresses, and the
        comparison discarded them, keeping only the two names. Two functions
        sharing a name at different addresses were therefore one edge: a claim
        about ``dup@0x2000`` was satisfied by provenance recorded for
        ``dup@0x3000``, and the finding passed on an edge the tools had not observed.

        A claim carrying addresses must agree with them. A claim without them is
        accepted only when the names resolve to exactly one recorded edge —
        where several match, the claim does not say which, and an ambiguous
        identity is not an established one.
        """
        observed = [
            (caller, caller_address, callee, callee_address)
            for role, caller, caller_address, callee, callee_address in (
                state.verified_direct_edges
            )
            if role == "before"
        ]
        unmatched: set[tuple[str, str]] = set()
        for edge in finding.edge_evidence:
            if edge.kind != "direct":
                continue
            matches = [
                recorded
                for recorded in observed
                if recorded[0] == edge.caller and recorded[2] == edge.callee
            ]
            if edge.caller_address:
                matches = [
                    recorded
                    for recorded in matches
                    if _canonical_address(recorded[1]) == _canonical_address(edge.caller_address)
                ]
            if edge.callee_address:
                matches = [
                    recorded
                    for recorded in matches
                    if _canonical_address(recorded[3]) == _canonical_address(edge.callee_address)
                ]
            if len(matches) != 1:
                unmatched.add((edge.caller, edge.callee))
        return unmatched

    @staticmethod
    def _refuted_flow_findings(
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[str]:
        """Findings whose named instruction pair the query answered against.

        The answer is a real one and settles the order, but it settles it in the
        claim's disfavour: the pair has no direct same-block edge. It remains
        silent about longer or cross-block flow, so it neither proves nor
        disproves the finding.
        """
        observed = set(state.value_flow_paths)
        settled = set(state.value_flow_absences)
        refuted: list[str] = []
        for finding in assessment.findings:
            if not (finding.source_function or finding.sink_function):
                continue
            source = finding.source_instruction_address or ""
            sink = finding.sink_instruction_address or ""
            if not source or not sink:
                continue
            if (
                "before",
                finding.function_name,
                finding.function_address,
                source,
                sink,
            ) in observed:
                continue
            if (
                "before",
                _canonical_address(finding.function_address),
                _canonical_address(source),
                _canonical_address(sink),
            ) in settled:
                refuted.append(finding.function_address)
        return refuted

    @staticmethod
    def _derive_provenance_work_orders(
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Request static evidence required by claims not yet in provenance."""
        observed_flow_paths = set(state.value_flow_paths)
        # Pairs the query has already answered by reporting no same-block edge. It
        # reads a fixed database, so reissuing the order spends a round to be told
        # the same thing; the gap belongs in the finding's uncertainty instead.
        settled_flow_absences = set(state.value_flow_absences)
        requests: list[EvidenceRequest] = []
        for finding in assessment.findings:
            for caller, callee in sorted(
                CandidatePipeline._unmatched_direct_edges(finding, state),
            ):
                requests.append(
                    EvidenceRequest(
                        kind="call_chain",
                        role="before",
                        function_name_or_address=finding.function_address,
                        related_functions=[caller, callee],
                        reason=(
                            "The finding contains a direct transition absent "
                            "from the recorded static provenance."
                        ),
                    ),
                )
            if finding.source_function or finding.sink_function:
                source = finding.source_instruction_address or ""
                sink = finding.sink_instruction_address or ""
                if source and sink:
                    expected_path = (
                        "before",
                        finding.function_name,
                        finding.function_address,
                        source,
                        sink,
                    )
                    settled = (
                        "before",
                        _canonical_address(finding.function_address),
                        _canonical_address(source),
                        _canonical_address(sink),
                    ) in settled_flow_absences
                    if expected_path not in observed_flow_paths and not settled:
                        requests.append(
                            EvidenceRequest(
                                kind="value_flow",
                                role="before",
                                function_name_or_address=finding.function_address,
                                source_instruction_address=source,
                                sink_instruction_address=sink,
                                reason=(
                                    "The source/sink claim requires a direct local "
                                    "microcode def-use result for its named instruction pair."
                                ),
                            ),
                        )
                else:
                    requests.append(
                        EvidenceRequest(
                            kind="microcode_slice",
                            role="before",
                            function_name_or_address=finding.function_address,
                            reason=(
                                "The source/sink claim must identify exact local source and "
                                "sink instruction addresses before value flow is queried."
                            ),
                        ),
                    )
        return CandidatePipeline._dedupe_requests(requests)

    @staticmethod
    def _priors_for_round(
        state: CandidateWorkState,
    ) -> tuple[HypothesisRevision, ...]:
        """Return every latest non-refuted hypothesis for explicit refinement."""
        return tuple(
            revision
            for revision in CandidatePipeline._latest_hypothesis_actions(state).values()
            if revision.action != "refute"
        )

    @staticmethod
    def _semantics_changed(candidate: FunctionEvidencePair) -> bool:
        """Whether the patch altered what the function computes, not just its edges.

        A ``representation_delta`` unit carries no line-level hunk, so pseudocode
        alone cannot localize the change and the exact machine semantics still
        have to be read. A change confined to the call graph alters neither.
        """
        representations = {
            representation
            for unit in candidate.change_units
            for instance in unit.instances
            for representation in instance.representations
        }
        provenance = {unit.provenance for unit in candidate.change_units}
        return bool(representations & {"function", "pseudocode", "assembly"}) or (
            "representation_delta" in provenance
        )

    @staticmethod
    def _negative_review_requirements(
        candidate: FunctionEvidencePair,
    ) -> list[tuple[str, str, str, str]]:
        """Return the (kind, role, selector, reason) evidence a rejection must rest on.

        Scoped to what the patch actually changed. Requesting type, call-graph, and
        microcode evidence for both sides of every candidate spent four tool calls
        per side on questions the change never raised — and because a missing
        result blocks the rejection, an unavailable tool that had no bearing on the
        change turned a legitimately non-security candidate into a lost one.

        Both the work-order derivation and :meth:`_negative_review_is_blocked` read
        this single list, so what is demanded and what blocks can no longer drift.
        """
        if not candidate.change_units:
            return []
        representations = {
            representation
            for unit in candidate.change_units
            for instance in unit.instances
            for representation in instance.representations
        }
        body_changed = bool(
            representations & {"function", "pseudocode", "assembly"},
        )
        needs_microcode = CandidatePipeline._semantics_changed(candidate)
        call_structure_changed = "call_graph" in representations
        requirements: list[tuple[str, str, str, str]] = []
        for side in (candidate.before, candidate.after):
            if side is None or not side.function_address:
                continue
            role = side.role
            selector = side.function_address
            if body_changed:
                requirements.append(
                    (
                        "type_context",
                        role,
                        selector,
                        ("Resolve object and value types before accepting a negative assessment."),
                    )
                )
            # The deterministic bundle already carries this side's callers and
            # callees. Re-asking adds evidence only when the call structure itself
            # changed or the prefetched context was cut short.
            if call_structure_changed or side.context_truncated:
                requirements.append(
                    (
                        "callers",
                        role,
                        selector,
                        (
                            "Inspect incoming semantic context before accepting a "
                            "negative assessment."
                        ),
                    )
                )
                requirements.append(
                    (
                        "callees",
                        role,
                        selector,
                        (
                            "Resolve changed callee semantics before accepting a "
                            "negative assessment."
                        ),
                    )
                )
            if needs_microcode:
                requirements.append(
                    (
                        "microcode_slice",
                        role,
                        selector,
                        ("Inspect transformed memory and lifetime operations before rejection."),
                    )
                )
        return requirements

    @staticmethod
    def _unavailable_evidence_keys(
        candidate: FunctionEvidencePair,
    ) -> set[tuple[str, str, str]]:
        """Return (kind, role, selector) queries this run could not answer."""
        return {
            (
                evidence.request.kind,
                evidence.request.role,
                evidence.request.function_name_or_address,
            )
            for evidence in candidate.targeted_evidence
            if _evidence_unobtainable(evidence.payload)
        }

    @staticmethod
    def _outstanding_requests(
        requirements: list[tuple[str, str, str, str]],
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Turn requirements into the work orders this run has not settled.

        Only successful evidence is recorded as completed, so re-issuing a query
        the run already failed would spend every remaining round on it. Whether a
        remaining gap blocks the decision is judged separately by each caller.
        """
        completed = set(state.completed_work_orders)
        unavailable = CandidatePipeline._unavailable_evidence_keys(candidate)
        requests: list[EvidenceRequest] = []
        for kind, role, selector, reason in requirements:
            if f"{kind}:{role}:{selector}" in completed:
                continue
            if (kind, role, selector) in unavailable:
                continue
            requests.append(
                EvidenceRequest(
                    kind=cast("Any", kind),
                    role=cast("Any", role),
                    function_name_or_address=selector,
                    reason=reason,
                ),
            )
        return requests

    @staticmethod
    def _derive_negative_review_work_orders(
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Require semantic evidence before accepting a negative assessment."""
        requirements = CandidatePipeline._negative_review_requirements(candidate)
        if not requirements:
            return []
        completed = set(state.completed_work_orders)
        unavailable = CandidatePipeline._unavailable_evidence_keys(candidate)
        requests = CandidatePipeline._outstanding_requests(
            requirements,
            candidate,
            state,
        )
        required_microcode = {
            (kind, role, selector)
            for kind, role, selector, _reason in requirements
            if kind == "microcode_slice"
        }
        if (
            required_microcode & unavailable
            and candidate.before is not None
            and candidate.after is not None
            and candidate.before.function_address
            and candidate.after.function_address
            and (f"assembly_diff:before:{candidate.before.function_address}" not in completed)
            and (("assembly_diff", "before", candidate.before.function_address) not in unavailable)
        ):
            requests.append(
                EvidenceRequest(
                    kind="assembly_diff",
                    role="before",
                    function_name_or_address=candidate.before.function_address,
                    paired_function_name_or_address=candidate.after.function_address,
                    reason=(
                        "Microcode is unavailable; exact machine semantics are required "
                        "before accepting a negative assessment."
                    ),
                ),
            )
        return CandidatePipeline._dedupe_requests(requests, candidate)

    @staticmethod
    def _negative_review_is_blocked(candidate: FunctionEvidencePair) -> bool:
        """Whether a required semantic question went unanswered for this candidate.

        Only evidence this candidate's change actually required can block. An
        unavailable tool the change never depended on is a diagnostic, not a
        reason to withhold a rejection.
        """
        requirements = CandidatePipeline._negative_review_requirements(candidate)
        if not requirements:
            return False
        unavailable = CandidatePipeline._unavailable_evidence_keys(candidate)
        missing = {
            (kind, role, selector)
            for kind, role, selector, _reason in requirements
            if (kind, role, selector) in unavailable
        }
        if not missing:
            return False
        if any(kind != "microcode_slice" for kind, _role, _selector in missing):
            return True
        # Microcode has a documented substitute: an assembly diff establishes the
        # same machine semantics for the changed region.
        return not any(
            evidence.request.kind == "assembly_diff" and evidence.payload.get("status") == "success"
            for evidence in candidate.targeted_evidence
        )

    @staticmethod
    def _selector_role(
        candidate: FunctionEvidencePair,
        selector: str,
    ) -> Literal["before", "after"]:
        """Return the side a cited function is known to exist on.

        A body order names a function the claim mentioned, and the claim mentions
        both sides: a patch that introduces a helper is described by naming that
        helper, which exists only after. Ordering every body against ``before``
        spent half of one measured round on ``selector 'sub_X' names no function
        in the before binary``, and the analyst then recorded the function it never
        read as an evidence gap that kept its hypothesis unresolved.

        The candidate's own callee lists settle this deterministically. A function
        both sides call is requested on the before side, which is the side a
        weakness claim is about.
        """
        lowered = selector.lower()

        def names(side: FunctionSideEvidence | None) -> set[str]:
            return {name.lower() for name in side.callees} if side is not None else set()

        before = names(candidate.before) | {name.lower() for name in candidate.removed_callees}
        after = names(candidate.after) | {name.lower() for name in candidate.added_callees}
        if lowered in after and lowered not in before:
            return "after"
        return "before"

    @staticmethod
    def _reachability_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Ask whether a function the claim leans on can run during the candidate.

        A claim about what happens *during* a function's execution is a reachability
        claim about everything that function can reach, and a non-adjacent function
        carries no adjacency evidence at all. Three measured rounds of one candidate
        each ended unresolved on the same sentence — that the evidence did not
        establish whether an intervening operation could run within the changed span
        — while the run had already read that operation's body and never asked
        whether it was reachable. No round used a reachability tool.

        Two signals mark a function the claim leans on: the claim names it, or the
        run spent a work order fetching its body. Direct callees are excluded
        because the candidate's own callee list already answers adjacency, so only
        the distances no listing settles are asked about. Nothing here reads which
        family the hypothesis belongs to.

        A path is provenance for reachability and nothing more: it does not
        establish that the path executes for a given input, and the tool's own
        result says so.
        """
        adjacent: set[str] = set()
        for side in (candidate.before, candidate.after):
            if side is None:
                continue
            adjacent.add(side.function_name.lower())
            adjacent.add(side.function_address.lower())
            adjacent.update(name.lower() for name in side.callees)
        adjacent.update(name.lower() for name in candidate.added_callees)
        adjacent.update(name.lower() for name in candidate.removed_callees)

        asked = {
            related.lower()
            for evidence in state.targeted_evidence
            if _evidence_answered(evidence, "call_path")
            for related in evidence.request.related_functions
        }

        known_functions = _candidate_known_functions(candidate)
        candidates: list[str] = []
        for evidence in state.targeted_evidence:
            if not _evidence_answered(evidence, "pseudocode"):
                continue
            candidates.append(evidence.request.function_name_or_address)
        for hypothesis in assessment.weakness_hypotheses:
            candidates.extend(
                _prose_function_selectors(
                    " ".join(
                        [
                            hypothesis.invariant,
                            hypothesis.causal_operation,
                            hypothesis.exploitation_primitive,
                            hypothesis.demonstrated_effect,
                            hypothesis.uncertainty,
                            *hypothesis.causal_chain,
                        ]
                    ),
                    known_functions,
                ),
            )
        candidates.extend(
            _prose_function_selectors(assessment.conclusion_reason, known_functions),
        )

        origin = (
            candidate.before.function_address
            if candidate.before is not None
            else (candidate.after.function_address if candidate.after is not None else "")
        )
        if not origin:
            return []

        ordered: list[str] = []
        for selector in candidates:
            lowered = selector.lower()
            if lowered in adjacent or lowered in asked or selector in ordered:
                continue
            ordered.append(selector)

        return [
            EvidenceRequest(
                kind="call_path",
                role=CandidatePipeline._selector_role(candidate, selector),
                function_name_or_address=origin,
                related_functions=[selector],
                max_depth=UNRESOLVED_CALLEE_DEPTH_LIMIT,
                reason=(
                    f"The claim depends on what happens while this function runs, and "
                    f"{selector} is not one of its direct callees, so whether "
                    f"{selector} can run within that span is unestablished."
                ),
            )
            for selector in ordered[:UNREAD_FUNCTION_ORDER_LIMIT]
        ]

    @staticmethod
    def _managed_reachability_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Prioritize local value and call-graph facts for an unresolved root claim."""
        if not any(
            skill.skill_id == "managed-reachability-root"
            for skill in state.selected_analysis_skills
        ):
            return []
        hypotheses = [
            hypothesis
            for hypothesis in assessment.weakness_hypotheses
            if hypothesis.evidence_status == "unresolved"
            and "managed-reachability-root" in hypothesis.procedure_ids
        ]
        if not hypotheses:
            return []

        answered = {
            (
                evidence.request.kind,
                evidence.request.role,
                evidence.request.function_name_or_address.lower(),
            )
            for evidence in state.targeted_evidence
            if _evidence_answered(evidence, evidence.request.kind)
        }
        sides = [
            (side.role, side.function_address)
            for side in (candidate.before, candidate.after)
            if side is not None and side.function_address
        ]
        phases: tuple[
            tuple[Literal["pseudocode", "def_use_summary", "callees"], str],
            ...,
        ] = (
            (
                "pseudocode",
                (
                    "Read the complete changed body before deciding what the tagged "
                    "registry write and cursor span mean on this side."
                ),
            ),
            (
                "def_use_summary",
                (
                    "Identify the local storage relations connecting the produced value, "
                    "registry entry, cursor update, and later operations."
                ),
            ),
            (
                "callees",
                (
                    "List resolved calls inside the registered span before deciding "
                    "whether reclamation-capable behavior is reachable."
                ),
            ),
        )
        for kind, reason in phases:
            requests = [
                EvidenceRequest(
                    kind=kind,
                    role=role,
                    function_name_or_address=selector,
                    reason=reason,
                )
                for role, selector in sides
                if (kind, role, selector.lower()) not in answered
            ]
            if requests:
                return requests[:UNREAD_FUNCTION_ORDER_LIMIT]

        priority = {
            "pseudocode": 0,
            "callees": 1,
            "call_path": 2,
        }
        return sorted(
            (
                request
                for hypothesis in hypotheses
                for request in hypothesis.frontier_requests
            ),
            key=lambda request: (
                priority.get(request.kind, 3),
                CandidatePipeline._request_key(request),
            ),
        )[:UNREAD_FUNCTION_ORDER_LIMIT]

    @staticmethod
    def _unread_function_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Request the body of a function a hypothesis names but the run never read.

        A claim may not assign a function a purpose, an allocation behaviour, or a write
        contract without body evidence for that function — the analyst is told so, and
        nothing deterministic held it to it. One measured candidate reached a supported
        conclusion whose own uncertainty named two read callees, said their memory
        contract was not established, and requested neither, so the round that could
        have settled whether the wrapped offset leaves the allocation never ran.

        Only the decompiler-generated names in the claim text are used, and only for
        functions no retained pseudocode already covers.
        """
        already: set[str] = set()
        for evidence in state.targeted_evidence:
            if _evidence_answered(evidence, "pseudocode"):
                already.add(evidence.request.function_name_or_address.lower())
        for side in (candidate.before, candidate.after):
            if side is not None:
                already.add(side.function_name.lower())
                already.add(side.function_address.lower())

        named: list[str] = []
        for hypothesis in assessment.weakness_hypotheses:
            text = " ".join(
                [
                    hypothesis.invariant,
                    hypothesis.causal_operation,
                    hypothesis.exploitation_primitive,
                    hypothesis.demonstrated_effect,
                    hypothesis.uncertainty,
                    *hypothesis.causal_chain,
                ]
            )
            for selector in _prose_function_selectors(
                text,
                _candidate_known_functions(candidate),
            ):
                if selector.lower() not in already and selector not in named:
                    named.append(selector)

        return [
            EvidenceRequest(
                kind="pseudocode",
                role=CandidatePipeline._selector_role(candidate, selector),
                function_name_or_address=selector,
                reason=(
                    f"The claim assigns behaviour to {selector} without body evidence "
                    "for that function."
                ),
            )
            for selector in named[:UNREAD_FUNCTION_ORDER_LIMIT]
        ]

    @staticmethod
    def _unsettled_extent_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Ask what a value reaches when a claim's open question is a local one.

        Body evidence says what a function computes. It does not say which local
        definition reaches which use, and that is the question a stalled claim is
        usually asking: measured wording across candidates is "does not establish
        that a later operation uses the value to index, size, copy, or offset a
        buffer", and local def-use edges are what answer it.

        The run could already order them, but only through
        :meth:`_derive_provenance_work_orders`, which fires on a finding that has
        already named a source or sink function. That makes def-use evidence
        provenance for a claim already made and never the means of settling whether
        one can be made, which is circular exactly when it matters: a hypothesis
        stalls because it cannot name the sink, so the order that would name it never
        runs. Four measured candidates spent every round on call-graph and body
        orders — the only kinds a stalled claim can derive — and each ended by
        recording that the consequence was not established. The one comparable
        candidate that reached its exact record got there because the analyst reached
        for the def-use tools unprompted, which is chance rather than design.

        One order per function, over functions whose bodies the run has read, and
        only while a hypothesis still records an open question, so a claim the
        evidence has settled costs no further rounds.
        """
        if not any(hypothesis.uncertainty.strip() for hypothesis in assessment.weakness_hypotheses):
            return []

        def canonical(selector: str) -> str:
            # The candidate's two sides are addressed by name or by address
            # interchangeably; collapsing them keeps one function from being asked
            # about twice under two spellings.
            for side in (candidate.before, candidate.after):
                if side is not None and selector.lower() in {
                    side.function_name.lower(),
                    side.function_address.lower(),
                }:
                    return side.function_address.lower()
            return selector.lower()

        read: list[str] = []
        settled: set[str] = set()
        crossed: set[str] = set()
        for evidence in state.targeted_evidence:
            request = evidence.request
            if _evidence_answered(evidence, "pseudocode"):
                read.append(request.function_name_or_address)
            elif _evidence_answered(
                evidence,
                "def_use_summary",
                "def_use_edges",
                "value_flow",
            ):
                settled.add(canonical(request.function_name_or_address))
            elif _evidence_answered(evidence, "call_arguments"):
                crossed.add(canonical(request.function_name_or_address))

        # The candidate's own before side arrives in the evidence bundle rather than
        # through an order, so it is absent from the pseudocode requests and would
        # otherwise be the one function this never asks about — while being the
        # function every hypothesis is about.
        if candidate.before is not None:
            read.insert(0, candidate.before.function_address)

        # The cap counts functions, not orders. Counting orders truncated a function
        # midway and asked what its values reach without asking what it passes on,
        # which is the half the open question usually turns on.
        orders: list[EvidenceRequest] = []
        asked = 0
        for selector in read:
            if asked >= UNREAD_FUNCTION_ORDER_LIMIT:
                break
            key = canonical(selector)
            if key in settled:
                continue
            settled.add(key)
            asked += 1
            if key not in crossed:
                crossed.add(key)
                orders.append(
                    EvidenceRequest(
                        kind="call_arguments",
                        role=CandidatePipeline._selector_role(candidate, selector),
                        function_name_or_address=selector,
                        reason=(
                            f"The open question is whether a value in {selector} "
                            "reaches an operation elsewhere, and the local relations "
                            "stop at the function edge. This is the index of every "
                            "call it makes; call list_call_arguments again with "
                            "callee_name_contains set to the one the claim depends "
                            "on to see what that call receives."
                        ),
                    ),
                )
            orders.append(
                EvidenceRequest(
                    kind="def_use_summary",
                    role=CandidatePipeline._selector_role(candidate, selector),
                    function_name_or_address=selector,
                    reason=(
                        f"The claim leaves an open question about what a value in "
                        f"{selector} reaches, which the body text does not answer. "
                        "This names every storage location the function's def-use "
                        "relation covers; read the edges for one of them with "
                        "list_local_def_use_edges to identify or rule out the "
                        "operation the claim depends on."
                    ),
                ),
            )
        return orders

    @staticmethod
    def _unexamined_call_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Walk the calls a retained index names while a claim stays open.

        The index says which calls a function makes; nothing walked it. Everything
        else the run derives is about functions -- their bodies, their callers, their
        local relations -- so a call the claim depends on was examined only if the
        analyst happened to ask. One measured candidate held three calls that write
        memory and two that compute a length, asked about the length, never asked
        about the writes, and closed with the memory question untouched while its
        own uncertainty had drifted onto attacker control.

        Several callees per round, over targets no argument detail covers, so the walk
        terminates and a settled claim buys no rounds. One per round was too slow to
        matter: a measured function called a length helper, an allocator, a canary
        intrinsic and three writes, and five rounds ran out before the walk reached a
        write, while the claim's own uncertainty was by then asking for exactly that
        call's argument data. Nothing here reads
        prose or names a callee: the frontier is the targets the retained index
        already listed.
        """
        if not any(hypothesis.uncertainty.strip() for hypothesis in assessment.weakness_hypotheses):
            return []

        indexed: list[tuple[str, str, str, str]] = []
        examined: set[tuple[str, str]] = set()
        for evidence in state.targeted_evidence:
            request = evidence.request
            if request.kind != "call_arguments":
                continue
            holder = request.function_name_or_address
            if request.related_functions:
                examined.add((holder.lower(), request.related_functions[0].lower()))
                continue
            for target, address in _call_index_targets(evidence.payload):
                entry = (holder, request.role, target, address)
                if entry not in indexed:
                    indexed.append(entry)

        # Address order puts the prologue's canary read and the epilogue's assert
        # logging ahead of the calls the patch touched. One measured candidate spent
        # its rounds on __readfsqword, free and log_assert_failed and reached the
        # write it depended on only at the last record. The patch's own changed
        # instructions are the generic way to rank these: a call the diff marks as
        # changed is where the weakness lives, and no callee is named to say so.
        changed = _changed_instruction_addresses(state)
        if changed:

            def touched(entry: tuple[str, str, str, str]) -> int:
                address = entry[3].lower().lstrip("0x").lstrip("0") or "0"
                return 0 if address in changed else 1

            indexed.sort(key=touched)

        bodies = {
            evidence.request.function_name_or_address.lower()
            for evidence in state.targeted_evidence
            if _evidence_answered(evidence, "pseudocode")
        }
        for side in (candidate.before, candidate.after):
            if side is not None:
                bodies.add(side.function_name.lower())
                bodies.add(side.function_address.lower())

        orders: list[EvidenceRequest] = []
        for holder, role, target, _ in indexed:
            if len(orders) >= UNREAD_FUNCTION_ORDER_LIMIT:
                break
            if (holder.lower(), target.lower()) in examined:
                continue
            examined.add((holder.lower(), target.lower()))
            orders.append(
                EvidenceRequest(
                    kind="call_arguments",
                    role=cast("Literal['before', 'after']", role),
                    function_name_or_address=holder,
                    related_functions=[target],
                    reason=(
                        f"The claim is still open and {holder} calls {target}, whose "
                        "arguments no evidence covers. What that call receives is "
                        "what decides whether the value the claim names reaches the "
                        "operation it performs."
                    ),
                ),
            )
        if orders:
            return orders

        # Arguments say what a call receives; they do not say what it does with it.
        # A claim that stays open after every call's arguments are covered is asking
        # about a callee's own behaviour -- one measured hypothesis carried the whole
        # mechanism and named the return contract of a helper as its only gap, and no
        # rule could order that body because the prose selector matches only
        # decompiler-generated names while the index carries the real symbol. One
        # body per round, because a body is the expensive payload.
        for _, role, target, _address in indexed:
            if target.lower() in bodies:
                continue
            return [
                EvidenceRequest(
                    kind="pseudocode",
                    role=cast("Literal['before', 'after']", role),
                    function_name_or_address=target,
                    reason=(
                        f"Every call's arguments are covered and the claim is still "
                        f"open, so what {target} itself does with what it receives is "
                        "the remaining question."
                    ),
                ),
            ]
        return []

    @staticmethod
    def _unsettled_caller_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Walk one step further out when a claim's open question is post-return.

        State a function leaves behind when it returns is only observable in what
        runs after it, so a hypothesis that records such state and still carries an
        open question depends on its callers. The run already asks for the
        candidate's callers, but nothing walked past the first ring: one measured
        candidate read its single direct caller, recorded that the caller does not
        reuse the slot, and wrote that whether an *outer* caller does so remains
        unestablished — with no rule able to ask.

        This is the caller-side twin of
        :meth:`_unresolved_callee_frontier_orders`. Each round takes one step: a caller
        named by a retained caller listing gets its body ordered, and a caller whose
        body was already read gets its own callers listed. Nothing here reads prose;
        the frontier comes from the tool payloads the run retained.

        It fires only while a hypothesis still records an open question, so a claim
        the evidence has settled costs no further rounds.
        """
        if not any(hypothesis.uncertainty.strip() for hypothesis in assessment.weakness_hypotheses):
            return []

        bodies: set[str] = set()
        listed: set[str] = set()
        frontier: list[tuple[str, str]] = []
        for evidence in state.targeted_evidence:
            kind = evidence.request.kind
            if kind == "pseudocode":
                bodies.add(evidence.request.function_name_or_address.lower())
            elif kind == "callers":
                listed.add(evidence.request.function_name_or_address.lower())
                frontier.extend(_caller_edges(evidence.payload))
        for side in (candidate.before, candidate.after):
            if side is not None:
                bodies.add(side.function_name.lower())
                bodies.add(side.function_address.lower())

        # The walk starts from a callers payload, and every order kind that produces
        # one is derived from a claim the model happened to make, so a candidate whose
        # claims never asked for one had no ring to walk. One measured candidate closed
        # after two rounds while its own hypothesis recorded that whether the caller
        # still holds the released object was unestablished — the one question its
        # callers would have answered, and the one order nothing placed. Who calls a
        # function is a precondition for reasoning about anything it leaves behind, so
        # an open question owes it once.
        if candidate.before is not None and not listed:
            return [
                EvidenceRequest(
                    kind="callers",
                    role="before",
                    function_name_or_address=candidate.before.function_address,
                    reason=(
                        "The claim records an open question about what happens around "
                        "this function, which its own body cannot answer, and no "
                        "caller of it has been listed."
                    ),
                ),
            ]

        orders: list[EvidenceRequest] = []
        seen: set[tuple[str, str]] = set()
        for name, address in frontier:
            selector = name or address
            if not selector or (name.lower(), "body") in seen:
                continue
            if selector.lower() not in bodies and name.lower() not in bodies:
                seen.add((name.lower(), "body"))
                orders.append(
                    EvidenceRequest(
                        kind="pseudocode",
                        role=CandidatePipeline._selector_role(candidate, selector),
                        function_name_or_address=selector,
                        reason=(
                            f"The claim records state that outlives the return, and "
                            f"{selector} calls this function, so what it does after "
                            "the call is where that state is observed."
                        ),
                    ),
                )
                continue
            if selector.lower() in listed or (name.lower(), "callers") in seen:
                continue
            seen.add((name.lower(), "callers"))
            orders.append(
                EvidenceRequest(
                    kind="callers",
                    role=CandidatePipeline._selector_role(candidate, selector),
                    function_name_or_address=selector,
                    reason=(
                        f"{selector} was read and does not settle the open question, "
                        "so the claim rests on what calls it in turn."
                    ),
                ),
            )
        return orders[:UNREAD_FUNCTION_ORDER_LIMIT]

    @staticmethod
    def _unresolved_callee_frontier_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Expand unresolved claims through a bounded, side-aware callee frontier.

        The frontier starts from helpers named by unresolved hypotheses and from
        helpers added or removed by the patch. It reads at most three bodies per
        round and expands at most two resolved-callee rings. Rejections use the same
        closure because excluding an operation also depends on what cited helpers
        can reach.
        """
        unresolved = [
            hypothesis
            for hypothesis in assessment.weakness_hypotheses
            if hypothesis.evidence_status == "unresolved"
        ]
        if not unresolved and assessment.conclusion != "rejected":
            return []

        bodies: set[tuple[str, str]] = set()
        callee_payloads: dict[tuple[str, str], dict] = {}
        for evidence in state.targeted_evidence:
            key = (
                evidence.request.role,
                evidence.request.function_name_or_address.lower(),
            )
            if _evidence_answered(evidence, "pseudocode"):
                bodies.add(key)
                for payload_key in ("function_name", "function_address"):
                    value = str(evidence.payload.get(payload_key) or "").lower()
                    if value:
                        bodies.add((evidence.request.role, value))
            elif _evidence_answered(evidence, "callees"):
                callee_payloads[key] = evidence.payload

        seeds: list[tuple[Literal["before", "after"], str]] = []
        seen_seeds: set[tuple[str, str]] = set()

        def add_seed(role: Literal["before", "after"], selector: str) -> None:
            key = (role, selector.lower())
            if not selector or key in seen_seeds:
                return
            seen_seeds.add(key)
            seeds.append((role, selector))

        known_functions = _candidate_known_functions(candidate)
        for hypothesis in unresolved:
            text = " ".join([
                hypothesis.invariant,
                hypothesis.causal_operation,
                hypothesis.demonstrated_effect,
                hypothesis.uncertainty,
                *hypothesis.causal_chain,
            ])
            for selector in _prose_function_selectors(text, known_functions):
                add_seed(CandidatePipeline._selector_role(candidate, selector), selector)
        rejection_text = " ".join(
            [assessment.conclusion_reason]
            + [refutation.reason for refutation in assessment.hypothesis_refutations]
        )
        for selector in _prose_function_selectors(rejection_text, known_functions):
            add_seed(CandidatePipeline._selector_role(candidate, selector), selector)
        for selector in candidate.removed_callees:
            add_seed("before", selector)
        for selector in candidate.added_callees:
            add_seed("after", selector)

        unread_seeds = [
            (role, selector)
            for role, selector in seeds
            if (role, selector.lower()) not in bodies
        ]
        if unread_seeds:
            return [
                EvidenceRequest(
                    kind="pseudocode",
                    role=role,
                    function_name_or_address=selector,
                    reason=(
                        "An unresolved hypothesis frontier depends on this changed or "
                        "cited helper, whose body has not been inspected on this side."
                    ),
                )
                for role, selector in unread_seeds[:UNREAD_FUNCTION_ORDER_LIMIT]
            ]

        frontier = [(role, selector) for role, selector in seeds]
        discovered = list(frontier)
        for _depth in range(UNRESOLVED_CALLEE_DEPTH_LIMIT):
            next_frontier: list[tuple[Literal["before", "after"], str]] = []
            missing_listings: list[tuple[Literal["before", "after"], str]] = []
            for role, selector in frontier:
                payload = callee_payloads.get((role, selector.lower()))
                if payload is None:
                    missing_listings.append((role, selector))
                    continue
                for edge in payload.get("edges", []):
                    callee = str(edge.get("callee") or edge.get("callee_address") or "")
                    key = (role, callee.lower())
                    if not callee or key in {
                        (known_role, known_selector.lower())
                        for known_role, known_selector in discovered
                    }:
                        continue
                    next_frontier.append((role, callee))
                    discovered.append((role, callee))
            if missing_listings:
                return [
                    EvidenceRequest(
                        kind="callees",
                        role=role,
                        function_name_or_address=selector,
                        reason=(
                            "The unresolved helper body is available, but the "
                            "operations reachable through its resolved callees are not."
                        ),
                    )
                    for role, selector in missing_listings[:UNREAD_FUNCTION_ORDER_LIMIT]
                ]
            unread_next = [
                (role, selector)
                for role, selector in next_frontier
                if (role, selector.lower()) not in bodies
            ]
            if unread_next:
                return [
                    EvidenceRequest(
                        kind="pseudocode",
                        role=role,
                        function_name_or_address=selector,
                        reason=(
                            "This resolved callee lies within the bounded frontier of an "
                            "unresolved hypothesis and its body may settle the missing edge."
                        ),
                    )
                    for role, selector in unread_next[:UNREAD_FUNCTION_ORDER_LIMIT]
                ]
            frontier = next_frontier
            if not frontier:
                break

        unread_children = [
            (role, selector)
            for role, selector in discovered[len(seeds):]
            if (role, selector.lower()) not in bodies
        ]
        return [
            EvidenceRequest(
                kind="pseudocode",
                role=role,
                function_name_or_address=selector,
                reason=(
                    "This resolved callee lies within the bounded frontier of an "
                    "unresolved hypothesis and its body may settle the missing edge."
                ),
            )
            for role, selector in unread_children[:UNREAD_FUNCTION_ORDER_LIMIT]
        ]

    @staticmethod
    def _derive_work_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
    ) -> list[EvidenceRequest]:
        before_selector = candidate.before.function_address if candidate.before is not None else ""
        # A patched-only candidate has no before side, and the orders below name
        # a function to read. They hardcoded the before role and its selector, so
        # for such a candidate every one of them asked the before binary about
        # an empty name: three unanswerable orders per round, and the after-side
        # obligation they were meant to carry was never asked at all.
        primary_role, primary_selector = _primary_side(candidate)
        requests: list[EvidenceRequest] = []
        truncated_hunks = [hunk for hunk in candidate.structured_diff_hunks if hunk.truncated]
        if before_selector and truncated_hunks:
            requests.append(
                EvidenceRequest(
                    kind="pseudocode",
                    role="before",
                    function_name_or_address=before_selector,
                    reason=(
                        "The compact diff omits function body evidence needed to verify "
                        "the proposed root cause."
                    ),
                ),
            )
        if (
            before_selector
            and candidate.after is not None
            and "assembly" in candidate.changed_evidence
            and "pseudocode" not in candidate.changed_evidence
        ):
            requests.append(
                EvidenceRequest(
                    kind="assembly_diff",
                    role="before",
                    function_name_or_address=before_selector,
                    paired_function_name_or_address=candidate.after.function_address,
                    reason=(
                        "An assembly-only delta requires instruction-level evidence "
                        "before it can support a semantic root cause."
                    ),
                ),
            )
        for finding in assessment.findings:
            if not primary_selector:
                break
            if finding.source_function or finding.sink_function:
                source = finding.source_instruction_address or ""
                sink = finding.sink_instruction_address or ""
                if source and sink:
                    requests.append(
                        EvidenceRequest(
                            kind="value_flow",
                            role=primary_role,
                            function_name_or_address=primary_selector,
                            source_instruction_address=source,
                            sink_instruction_address=sink,
                            reason=(
                                "The claimed source-to-sink path requires direct local "
                                "microcode def-use evidence for its instruction pair."
                            ),
                        ),
                    )
                else:
                    requests.append(
                        EvidenceRequest(
                            kind="def_use_edges",
                            role=primary_role,
                            function_name_or_address=primary_selector,
                            reason=(
                                "Identify exact local source and sink instruction addresses "
                                "before requesting value-flow evidence."
                            ),
                        ),
                    )
            for edge in finding.edge_evidence:
                if edge.kind != "direct":
                    continue
                requests.append(
                    EvidenceRequest(
                        kind="call_chain",
                        role=primary_role,
                        function_name_or_address=primary_selector,
                        related_functions=[edge.caller, edge.callee],
                        reason="The proposed direct transition must be verified.",
                    ),
                )
        return CandidatePipeline._dedupe_requests(requests, candidate)

    @staticmethod
    def _normalize_requests(
        requests: list[EvidenceRequest],
        candidate: FunctionEvidencePair | None = None,
    ) -> list[EvidenceRequest]:
        """Normalize agent requests against deterministic candidate identity."""
        normalized: list[EvidenceRequest] = []
        for request in requests:
            if candidate is not None:
                for side in (candidate.before, candidate.after):
                    if (
                        side is not None
                        and request.role == side.role
                        and side.function_address
                        and request.function_name_or_address
                        in {side.function_name, side.function_address}
                    ):
                        request = request.model_copy(
                            update={
                                "function_name_or_address": side.function_address,
                            },
                        )
                        break
            if (
                request.kind == "assembly_diff"
                and candidate is not None
                and candidate.before is not None
                and candidate.after is not None
                and candidate.before.function_address
                and candidate.after.function_address
            ):
                request = request.model_copy(
                    update={
                        "role": "before",
                        "function_name_or_address": candidate.before.function_address,
                        "paired_function_name_or_address": candidate.after.function_address,
                    },
                )
            if request.kind == "call_chain" and len(request.related_functions) < 2:
                selector = (
                    request.related_functions[0]
                    if request.related_functions
                    else request.function_name_or_address
                )
                normalized.extend(
                    (
                        EvidenceRequest(
                            kind="callers",
                            role=request.role,
                            function_name_or_address=selector,
                            reason=request.reason,
                        ),
                        EvidenceRequest(
                            kind="callees",
                            role=request.role,
                            function_name_or_address=selector,
                            reason=request.reason,
                        ),
                    ),
                )
                continue
            if request.kind == "value_flow" and (
                not request.source_instruction_address or not request.sink_instruction_address
            ):
                request = request.model_copy(
                    update={
                        "kind": "microcode_slice",
                        "source_instruction_address": "",
                        "sink_instruction_address": "",
                        "reason": (
                            "Identify exact local source and sink instruction addresses "
                            "before requesting value-flow evidence."
                        ),
                    },
                )
            if request.kind in {"callers", "callees"} and request.related_functions:
                request = request.model_copy(update={"related_functions": []})
            normalized.append(request)
        return normalized

    @staticmethod
    def _dedupe_requests(
        requests: list[EvidenceRequest],
        candidate: FunctionEvidencePair | None = None,
    ) -> list[EvidenceRequest]:
        requests = CandidatePipeline._normalize_requests(requests, candidate)
        unique: dict[_RequestKey, EvidenceRequest] = {}
        completed_requests = CandidatePipeline._normalize_requests(
            [
                evidence.request
                for evidence in (candidate.targeted_evidence if candidate is not None else [])
                if _evidence_attempt_settled(evidence.payload)
            ],
            candidate,
        )
        completed = {CandidatePipeline._request_key(request) for request in completed_requests}
        for request in requests:
            key = CandidatePipeline._request_key(request)
            if key in completed:
                continue
            unique[key] = request
        priority = {
            "pseudocode": 0,
            "microcode_slice": 1,
            "assembly_diff": 2,
            "type_context": 3,
            "memory": 4,
            "address_references": 5,
            # Naming the storage locations a function's def-use relation covers
            # precedes enumerating one location's edges, which precedes confirming
            # one pair from them.
            "def_use_summary": 6,
            "def_use_edges": 6,
            # What a call passes is read alongside the local relation, because the
            # question a stalled claim asks usually crosses that boundary.
            "call_arguments": 6,
            "value_flow": 7,
            "call_chain": 8,
            # Whether a path exists at all precedes verifying a guessed one.
            "call_path": 8,
            "callers": 9,
            "callees": 9,
        }
        return sorted(
            unique.values(),
            key=lambda request: priority[request.kind],
        )

    @staticmethod
    def _request_key(
        request: EvidenceRequest,
    ) -> _RequestKey:
        """Identify an immutable evidence query independently of its rationale."""
        return (
            request.kind,
            request.role,
            request.function_name_or_address,
            tuple(request.related_functions),
            request.paired_function_name_or_address,
            request.source_instruction_address,
            request.sink_instruction_address,
            request.length,
            request.max_depth,
        )

    def _checkpoint(self) -> None:
        """Acquire ``_state_lock`` and snapshot state; for callers not holding it."""
        with self._state_lock:
            self._checkpoint_unlocked()

    def _checkpoint_unlocked(self) -> None:
        """Write one state snapshot while ``_state_lock`` is held."""
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "contract_digest": self.contract_digest,
            "evidence_digest": self.evidence_digest,
            "states": {
                candidate_id: state.model_dump(mode="json")
                for candidate_id, state in self.states.items()
            },
            "assessments": {
                candidate_id: assessment.model_dump(mode="json")
                for candidate_id, assessment in self.assessments.items()
            },
        }
        temporary = self.checkpoint_path.with_suffix(self.checkpoint_path.suffix + ".tmp")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        temporary.replace(self.checkpoint_path)
