"""Per-candidate evidence analysis and targeted refinement orchestration."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, cast

from vdentify.agents.analysis_loop import recompute_finding_scores
from vdentify.agents.evidence_binding import (
    available_evidence_ids,
    bind_assessment_evidence,
)
from vdentify.schemas.models import (
    CAUSAL_CHAIN_MIN_STEPS,
    CandidateAssessment,
    CandidateInvestigation,
    CandidateRunMetrics,
    CandidateState,
    CandidateWorkState,
    CweAdjudication,
    EvidenceRequest,
    FunctionEvidencePair,
    HypothesisRevision,
    TargetedEvidence,
    VulnerabilityFinding,
)
from vdentify.tools.codeql_builder import _canonical_address

_RequestKey = tuple[str, str, str, tuple[str, ...], str, str, str, int | None]

_IDENTITY_LABEL_SEPARATOR = re.compile(r"\s*[/|]\s*")
_IDENTITY_ROLE_ANNOTATION = re.compile(r"\((?:before|after)\)", re.IGNORECASE)
_IDENTITY_HEX_ADDRESS = re.compile(r"0x[0-9a-fA-F]+")


def _identity_name_tokens(value: str) -> set[str]:
    """Split a composite function label into the individual names it mentions.

    Only reached after an exact identity comparison already failed, so a real name
    that itself contains a separator is never split apart.
    """
    stripped = _IDENTITY_ROLE_ANNOTATION.sub(" ", value)
    return {
        token.strip()
        for token in _IDENTITY_LABEL_SEPARATOR.split(stripped)
        if token.strip()
    }


def _identity_address_tokens(value: str) -> set[str]:
    """Return every canonical hex address a composite address label mentions."""
    return {
        _canonical_address(match) for match in _IDENTITY_HEX_ADDRESS.findall(value)
    }


# A finding's prose asserts addresses as fact. Four or more hex digits keeps small
# structure offsets and field indices out of the scan; those are not addresses and
# comparing them against evidence would only produce noise.
_PROSE_ADDRESS = re.compile(r"0[xX][0-9a-fA-F]{4,}")
_PROSE_FUNCTION = re.compile(r"\bsub_[0-9A-Fa-f]{4,}\b")

# Instruction rows in a retained tool payload. The payload is a raw MCP result, so
# its shape is an external boundary rather than a typed model; the reader below
# walks it defensively and ignores anything that is not an instruction listing.
_INSTRUCTION_LIST_KEYS = ("instructions", "microcode", "rows")
_CONTROL_TRANSFER_OPCODES = frozenset(
    {"CALL", "CALLI", "JCND", "JMP", "JUMP", "B", "BL", "BR", "BLR", "GOTO", "ICALL"}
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


def _names_taxonomy_pillar(cwe_id: str) -> bool:
    """Whether a CWE is a Pillar, which organizes the catalog rather than naming a flaw.

    Pillars are the most abstract nodes in MITRE's hierarchy and exist to group Classes.
    A finding that names one states only that some resource-lifetime or access rule was
    broken -- strictly less than the evidence-derived hypothesis already said, since the
    hypothesis proposed a specific record. Class is deliberately left alone: evidence
    genuinely cannot always narrow past a Class, and refusing those would trade a real
    finding for none.
    """
    from vdentify.knowledge_loader import get_cwe_taxonomy

    return get_cwe_taxonomy().is_pillar(cwe_id)


def _prose_addresses(text: str) -> frozenset[int]:
    """Return every address the supplied prose states as a numeric fact."""
    return frozenset(int(match, 16) for match in _PROSE_ADDRESS.findall(text))


UNREAD_FUNCTION_ORDER_LIMIT = 3
"""Body requests derived per round for functions a claim names but never read."""


def _prose_function_selectors(text: str) -> list[str]:
    """Return the decompiler-generated function names the prose states as selectors.

    Only the generated form is matched. A name the decompiler produced is a selector a
    tool accepts verbatim, while an arbitrary noun phrase is not, so nothing here can
    turn description into a request for something that cannot be looked up.
    """
    seen: list[str] = []
    for match in _PROSE_FUNCTION.findall(text):
        if match not in seen:
            seen.append(match)
    return seen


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
                        if isinstance(row, dict)
                        and "address" in row
                        and "text" in row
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
    prior_hypotheses: tuple[HypothesisRevision, ...] = ()
    established_hypotheses: tuple[HypothesisRevision, ...] = ()
    """Every reading the run has established, whatever this round is shown.

    ``prior_hypotheses`` is where the investigation starts from and is withheld
    when starting there could only produce agreement. This is the full ledger,
    so a reading an earlier round established still reaches classification when
    the current round drew a different one.
    """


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
    return sorted({
        side.code_reference.evidence_id
        for side in (candidate.before, candidate.after)
        if side is not None and side.code_reference is not None
    })


class CandidatePipelineObserver(Protocol):
    """Observe pipeline state without coupling scheduling to a frontend."""

    def candidate_started(
        self, candidate: FunctionEvidencePair, state: CandidateWorkState, round_number: int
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
        self, candidate: FunctionEvidencePair, category: str, reason: str
    ) -> None: ...

    def checkpoint_ready(
        self, candidate: FunctionEvidencePair, round_number: int, assessment_path: str
    ) -> None: ...


class NullCandidatePipelineObserver:
    """Default observer used by the CLI and tests that do not need events."""

    def candidate_started(
        self, candidate: FunctionEvidencePair, state: CandidateWorkState, round_number: int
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
        self, candidate: FunctionEvidencePair, category: str, reason: str
    ) -> None:
        pass

    def checkpoint_ready(
        self, candidate: FunctionEvidencePair, round_number: int, assessment_path: str
    ) -> None:
        pass


CANDIDATE_CONTRACT_VERSION = 1
"""Manual escape hatch for a semantic change the digest below cannot observe.

Bump this when a cached investigation must be discarded for a reason that is not a
change to the investigation schema, prompt, or tool set — for example a change in
how the deterministic evidence bundle is built.
"""


def candidate_analysis_contract_digest() -> str:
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
        # The per-family proof procedures it can disclose to itself on demand.
        "analysis_skills": analysis_skill_contract(),
        # The evidence it can acquire for itself.
        "tools": sorted(DEEP_ANALYSIS_TOOLS),
    }
    return hashlib.sha256(
        json.dumps(contract, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


class CandidateInvestigationCache:
    """Persist investigations by their complete deterministic evidence snapshot."""

    def __init__(self, path: Path):
        self.path = path
        self.contract_digest = candidate_analysis_contract_digest()
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, object]] = {}
        self._load()

    @staticmethod
    def _key(
        candidate: FunctionEvidencePair,
        prior_hypotheses: tuple[HypothesisRevision, ...] = (),
    ) -> str:
        payload = {
            "candidate": candidate.model_dump(mode="json"),
            "prior_hypotheses": [
                hypothesis.model_dump(mode="json")
                for hypothesis in prior_hypotheses
            ],
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def get(
        self,
        candidate: FunctionEvidencePair,
        prior_hypotheses: tuple[HypothesisRevision, ...] = (),
    ) -> CandidateInvestigation | None:
        with self._lock:
            payload = self._entries.get(self._key(candidate, prior_hypotheses))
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
    ) -> None:
        if investigation.candidate_id != candidate.candidate_id:
            raise ValueError("Investigation ID does not match candidate ID")
        with self._lock:
            self._entries[
                self._key(candidate, prior_hypotheses)
            ] = investigation.model_dump(mode="json")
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
    ):
        if max_evidence_rounds < 1:
            raise ValueError("max_evidence_rounds must be positive")
        if concurrency < 1:
            raise ValueError("concurrency must be positive")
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
            ).encode("utf-8")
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
                    self._run_candidate(candidate, analyzer)
            elif scheduled:
                with ThreadPoolExecutor(
                    max_workers=min(self.concurrency, len(scheduled)),
                    thread_name_prefix="vdentify-candidate",
                ) as executor:
                    futures = {
                        executor.submit(self._run_candidate, candidate, analyzer): candidate
                        for candidate in scheduled
                    }
                    for future in as_completed(futures):
                        candidate = futures[future]
                        try:
                            future.result()
                        except Exception as error:
                            with self._state_lock:
                                state = self.states[candidate.candidate_id]
                                self._fail_candidate(
                                    candidate,
                                    state,
                                    CandidateState.AGENT_ERROR,
                                    "agent_error",
                                    f"{type(error).__name__}: {error}",
                                )
                                self._checkpoint_unlocked()
        finally:
            self.wall_elapsed_seconds = time.monotonic() - wall_started
        return [
            self.assessments[candidate.candidate_id]
            for candidate in self.candidates
            if candidate.candidate_id in self.assessments
        ]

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
                        candidate, targeted_evidence, round_number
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
                            | {evidence.evidence_id for evidence in new_evidence}
                        )
                        self._record_targeted_provenance(state, new_evidence)
                        state.completed_work_orders.extend(
                            f"{evidence.request.kind}:{evidence.request.role}:"
                            f"{evidence.request.function_name_or_address}"
                            for evidence in new_evidence
                            if evidence.payload.get("status") == "success"
                        )
                        state.metrics.evidence_records = len(state.evidence_ids)
                        state.evidence_requests = []
                        requests = ()
                        self._checkpoint_unlocked()
                if state.state is CandidateState.INSUFFICIENT:
                    break
            with self._state_lock:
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
                            work_orders=requests,
                            round_number=round_number,
                            pipeline_group=self.pipeline_group,
                            frontier_round=self.frontier_round,
                            prior_hypotheses=self._priors_for_round(
                                state, round_index, self.max_evidence_rounds
                            ),
                            established_hypotheses=tuple(state.hypothesis_ledger),
                        )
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
                                candidate, "agent_error", state.failure_reason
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
                    candidate, assessment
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
                self._apply_cvss(assessment)
                previous = self.assessments.get(candidate.candidate_id)
                assessment = self._merge_assessments(previous, assessment, state)
                # Drop findings their own hypothesis and adjudication do not support
                # before any disposition is read off the list, so an unsupported
                # finding cannot carry a candidate to a terminal state and cannot
                # suppress a sibling that the evidence does support.
                kept, unsupported = self._gate_findings(assessment, state)
                had_findings = bool(assessment.findings)
                if unsupported:
                    assessment = assessment.model_copy(update={"findings": kept})
                    state.failure_category = "agent_error"
                    state.failure_reason = (
                        "Dropped unsupported finding(s): " + "; ".join(unsupported)
                    )[:1000]
                    self.observer.candidate_failed(
                        candidate, "agent_error", state.failure_reason
                    )
                self.assessments[candidate.candidate_id] = assessment
                if had_findings and not kept:
                    # Every finding was an agent output error. That is not evidence the
                    # change is benign, so this must not reach the no-findings
                    # disposition below, which can conclude "rejected".
                    if round_index + 1 < self.max_evidence_rounds:
                        self._set_state(
                            candidate, state, CandidateState.CONTEXT_READY
                        )
                        self._checkpoint_unlocked()
                        continue
                    self._retain_accepted_assessment(candidate, state)
                    self._checkpoint_unlocked()
                    break

                if not assessment.findings:
                    pending = self._dedupe_requests(
                        assessment.evidence_requests,
                        candidate,
                    )
                    if pending:
                        state.evidence_requests = pending
                        requests = tuple(pending)
                        self._checkpoint_unlocked()
                        continue
                    state.evidence_requests = []
                    disposition = self._candidate_disposition(assessment)
                    if disposition == "non_security":
                        negative_review = self._derive_negative_review_work_orders(
                            candidate,
                            state,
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
                                candidate, state, CandidateState.CONTEXT_READY
                            )
                            self.observer.candidate_failed(
                                candidate, "agent_error", state.failure_reason
                            )
                            self._checkpoint_unlocked()
                            continue
                        self._fail_candidate(
                            candidate,
                            state,
                            CandidateState.INSUFFICIENT,
                            "pipeline_limitation",
                            (
                                "Security-relevant semantic changes produced no "
                                "classified finding"
                            ),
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
                    all(finding.verified for finding in assessment.findings)
                    and self._supported_gate_satisfied(assessment, state)
                    and not assessment.evidence_requests
                    and not provenance_requests
                ):
                    reversal = state.negative_review_rounds > 0
                    self._set_state(
                        candidate,
                        state,
                        (
                            CandidateState.SUPPORTED
                            if reversal
                            else CandidateState.VERIFIED
                        ),
                    )
                    if reversal:
                        assessment = assessment.model_copy(
                            update={
                                "findings": [
                                    finding.model_copy(update={"verified": False})
                                    for finding in assessment.findings
                                ]
                            }
                        )
                        self.assessments[candidate.candidate_id] = assessment
                    state.evidence_requests = []
                    self._checkpoint_unlocked()
                    break

                pending = self._dedupe_requests(
                    list(assessment.evidence_requests)
                    + provenance_requests,
                    candidate,
                )
                if not pending:
                    pending = self._dedupe_requests(
                        self._derive_work_orders(candidate, assessment)
                        + self._unread_function_orders(
                            candidate, assessment, state
                        ),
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
                    assessment, state
                ):
                    self._set_state(candidate, state, CandidateState.SUPPORTED)
                    state.failure_category = ""
                    state.failure_reason = ""
                    state.evidence_requests = []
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
                candidate, max(1, state.metrics.rounds), self.checkpoint_path.name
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
                "candidate_evidence_insufficient",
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
                diagnostics.append((
                    "pipeline_limitation",
                    "hypothesis_unclassified_pending_evidence",
                    (
                        f"Candidate {candidate.candidate_id}: classification returned "
                        f"no finding for {len(assessment.weakness_hypotheses)} retained "
                        f"hypothesis record(s) while {pending} evidence request(s) "
                        "were still outstanding."
                    ),
                ))
            else:
                diagnostics.append((
                    "agent_error",
                    "hypothesis_unclassified_without_reason",
                    (
                        f"Candidate {candidate.candidate_id}: classification returned "
                        f"no finding for {len(assessment.weakness_hypotheses)} retained "
                        "hypothesis record(s) and requested no further evidence."
                    ),
                ))
        return tuple(diagnostics)

    def reportable_assessments(self) -> list[CandidateAssessment]:
        """Return terminal assessments that may contribute to the final report.

        Supported assessments may contribute suspected findings. Insufficient
        evidence and agent-output failures remain diagnostics and never become
        vulnerability findings.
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
            set(assessment.conclusion_evidence_ids) - available_evidence
        )
        if unknown_conclusion_evidence:
            return (
                "Candidate conclusion references unknown evidence IDs: "
                + ", ".join(unknown_conclusion_evidence)
            )
        serialized_revisions = {
            json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            for revision in state.hypothesis_ledger
        }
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
                return (
                    "Refutation targets unknown hypothesis "
                    f"{refutation.hypothesis_id}"
                )
            revision = withdrawn.model_copy(
                update={"action": "refute", "uncertainty": refutation.reason}
            )
            encoded = json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            if encoded not in serialized_revisions:
                state.hypothesis_ledger.append(revision)
                serialized_revisions.add(encoded)

        refuted_hypotheses = {
            hypothesis_id
            for hypothesis_id, revision in CandidatePipeline._latest_hypothesis_actions(
                state
            ).items()
            if revision.action == "refute"
        }
        round_hypothesis_ids: set[str] = set()
        for hypothesis in assessment.weakness_hypotheses:
            revision = HypothesisRevision.model_validate(
                hypothesis.model_dump(mode="json")
            )
            if revision.hypothesis_id in refuted_hypotheses:
                return (
                    f"Hypothesis {revision.hypothesis_id} was refuted and cannot "
                    "be reintroduced with the same identity"
                )
            if revision.hypothesis_id in round_hypothesis_ids:
                return (
                    f"Round contains multiple revisions for hypothesis "
                    f"{revision.hypothesis_id}"
                )
            round_hypothesis_ids.add(revision.hypothesis_id)
            unknown_evidence = sorted(
                set(revision.evidence_ids) - available_evidence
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
                return (
                    f"Hypothesis {revision.hypothesis_id} does not identify its "
                    "semantic changes"
                )
            if revision.action == "support" and not revision.evidence_ids:
                return (
                    f"Supported hypothesis {revision.hypothesis_id} has no evidence IDs"
                )
            encoded = json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            if encoded not in serialized_revisions:
                state.hypothesis_ledger.append(revision)
                serialized_revisions.add(encoded)

        adjudications = {
            adjudication.hypothesis_id: adjudication
            for adjudication in assessment.cwe_adjudications
        }
        if len(adjudications) != len(assessment.cwe_adjudications):
            return "Round contains multiple CWE adjudications for one hypothesis"
        hypotheses = {
            hypothesis.hypothesis_id: hypothesis
            for hypothesis in assessment.weakness_hypotheses
        }
        if hypotheses:
            for finding in assessment.findings:
                if not finding.hypothesis_id:
                    return "Classified finding does not identify its causal hypothesis"
                finding_hypothesis = hypotheses.get(finding.hypothesis_id)
                if finding_hypothesis is None:
                    return (
                        f"Finding references unknown hypothesis {finding.hypothesis_id}"
                    )
                adjudication = adjudications.get(finding.hypothesis_id)
                if adjudication is None:
                    return (
                        f"Finding for hypothesis {finding.hypothesis_id} has no CWE "
                        "adjudication"
                    )
                if adjudication.selected_cwe_id != finding.cwe_id:
                    return (
                        f"Finding CWE {finding.cwe_id} disagrees with adjudication "
                        f"{adjudication.selected_cwe_id}"
                    )
                expected_rejections = (
                    set(finding_hypothesis.candidate_cwe_ids)
                    - {adjudication.selected_cwe_id}
                )
                missing_rejections = sorted(
                    expected_rejections - set(adjudication.rejected_cwe_ids)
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
                    set(adjudication.evidence_ids) - available_evidence
                )
                if unknown_evidence:
                    return (
                        f"CWE adjudication references unknown evidence IDs: "
                        f"{', '.join(unknown_evidence)}"
                    )
        state.metrics.evidence_records = len(state.evidence_ids)
        state.metrics.hypothesis_revisions = len(state.hypothesis_ledger)

        state.progress_digest = hashlib.sha256(
            json.dumps(
                {
                    "hypotheses": [
                        revision.model_dump(mode="json")
                        for revision in state.hypothesis_ledger
                    ],
                    "evidence_ids": state.evidence_ids,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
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
                for field in ("exploitation_primitive", "causal_chain", "evidence_ids",
                              "uncertainty")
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
    def _finding_rank(finding: VulnerabilityFinding) -> tuple[int, int, int, int, float]:
        """Order competing readings of one change by their static locality first."""
        local_instruction_anchor = (
            len(finding.call_chain) <= 1
            and bool(
                finding.source_instruction_address or finding.sink_instruction_address
            )
        )
        return (
            int(local_instruction_anchor),
            int(finding.verified),
            int(bool(finding.exploitation_primitive)),
            len(finding.ordered_evidence) + len(finding.edge_evidence),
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
        if previous is None:
            return current

        latest_actions = CandidatePipeline._latest_hypothesis_actions(state)
        refuted = {
            hypothesis_id
            for hypothesis_id, revision in latest_actions.items()
            if revision.action == "refute"
        }
        findings: dict[
            tuple[str, ...], tuple[VulnerabilityFinding, CweAdjudication | None]
        ] = {}
        for assessment in (previous, current):
            adjudications = {
                adjudication.hypothesis_id: adjudication
                for adjudication in assessment.cwe_adjudications
            }
            for finding in assessment.findings:
                if finding.hypothesis_id in refuted:
                    continue
                key = CandidatePipeline._finding_key(finding)
                selected = findings.get(key)
                if selected is None:
                    findings[key] = (
                        finding,
                        adjudications.get(finding.hypothesis_id),
                    )
                    continue
                selected_finding, _selected_adjudication = selected
                # A different CWE for one unrefuted hypothesis is a competing
                # taxonomy interpretation, not stronger code evidence. Preserve the
                # accepted interpretation until an explicit refutation changes the
                # underlying causal claim.
                if finding.cwe_id != selected_finding.cwe_id:
                    continue
                if CandidatePipeline._finding_rank(finding) > CandidatePipeline._finding_rank(
                    selected_finding
                ):
                    findings[key] = (
                        finding,
                        adjudications.get(finding.hypothesis_id),
                    )

        merged_findings = [finding for finding, _adjudication in findings.values()]
        merged_adjudications = [
            adjudication
            for _finding, adjudication in findings.values()
            if adjudication is not None
        ]

        return CandidateAssessment(
            candidate_id=current.candidate_id,
            analyses=current.analyses or previous.analyses,
            findings=merged_findings,
            evidence_requests=current.evidence_requests,
            weakness_hypotheses=current.weakness_hypotheses,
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
    def _retained_address_index(
        state: CandidateWorkState,
    ) -> tuple[dict[str, frozenset[int]], frozenset[int]]:
        """Index the addresses each side's retained evidence actually contains.

        Returns the per-role address sets and the addresses that only ever appear as
        a control-transfer destination. Both are read off the retained payloads, so a
        finding is checked against the evidence the run kept rather than against the
        tool transcript the model saw and then paraphrased.
        """
        per_role: dict[str, set[int]] = {"before": set(), "after": set()}
        transfer_targets: set[int] = set()
        for evidence in state.targeted_evidence:
            role = evidence.request.role
            per_role[role] |= _prose_addresses(json.dumps(evidence.payload))
            rows = _instruction_rows(evidence.payload)
            transfer_targets |= _control_transfer_addresses(rows)
        return (
            {role: frozenset(values) for role, values in per_role.items()},
            frozenset(transfer_targets),
        )

    @staticmethod
    def _refuted_address_claim(
        finding: VulnerabilityFinding,
        per_role: dict[str, frozenset[int]],
        transfer_targets: frozenset[int],
    ) -> str:
        """Return why the retained evidence refutes this finding's address claims.

        Two claims are checkable without reading the model's reasoning. An address the
        finding presents as the before side's distinguishing value cannot also sit
        unchanged in the after side's evidence, because then it distinguishes nothing
        and cannot carry a before-side-only defect. And an address that the evidence
        only ever shows as a call or branch destination is a transfer target, so
        describing it as a value the code passes or dereferences misreads the listing.

        Empty when nothing is refuted, including when the prose states no address at
        all -- a finding that argues from structure rather than from constants is
        outside what this check can speak to.
        """
        claimed = _prose_addresses(
            f"{finding.root_cause} {finding.exploitability} {finding.exploitation_primitive} {finding.verification_evidence} {finding.trigger_analysis}"
        )
        for address in sorted(claimed & transfer_targets):
            return (
                f"cites {address:#x} as a data operand, but the retained evidence "
                f"shows it only as a control-transfer destination"
            )
        for address in sorted(
            claimed & per_role["before"] & per_role["after"]
        ):
            return (
                f"cites {address:#x} as a side-specific value, but the retained "
                f"evidence carries it unchanged on both sides"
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
        a finding the model considered fully verified: the others ask whether a claim was
        argued properly, while this one asks whether the evidence says what the claim
        says it says.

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
        per_role, transfer_targets = CandidatePipeline._retained_address_index(state)
        eligible: list[tuple[int, VulnerabilityFinding, HypothesisRevision]] = []
        dropped: list[str] = []
        for index, finding in enumerate(assessment.findings):
            revision = latest.get(finding.hypothesis_id)
            adjudication = adjudications.get(finding.hypothesis_id)
            refuted = CandidatePipeline._refuted_address_claim(
                finding, per_role, transfer_targets
            )
            if refuted:
                dropped.append(f"{_label(finding)}: {refuted}")
            elif _names_taxonomy_pillar(finding.cwe_id):
                dropped.append(
                    f"{_label(finding)}: names a Pillar abstraction, which groups the "
                    f"taxonomy rather than describing a weakness"
                )
            elif revision is None or revision.action != "support":
                dropped.append(f"{_label(finding)}: no hypothesis the latest round supports")
            elif not revision.evidence_ids:
                dropped.append(f"{_label(finding)}: supporting hypothesis cites no evidence")
            elif adjudication is None:
                dropped.append(f"{_label(finding)}: hypothesis carries no CWE adjudication")
            elif adjudication.selected_cwe_id != finding.cwe_id:
                dropped.append(
                    f"{_label(finding)}: adjudication selected "
                    f"{adjudication.selected_cwe_id}"
                )
            elif (
                not revision.exploitation_primitive
                or len(revision.causal_chain) < CAUSAL_CHAIN_MIN_STEPS
            ):
                dropped.append(
                    f"{_label(finding)}: hypothesis names no exploitation primitive and chain"
                )
            else:
                eligible.append((index, finding, revision))

        # Pass 2 — one semantic change backs one finding. Competing interpretations of
        # a single changed hunk are not two vulnerabilities, so the strongest claim
        # takes the change and the rest are dropped. Resolving by _finding_rank rather
        # than by position keeps this from turning on the order the model happened to
        # emit; the original index only breaks exact ties, so the result is stable.
        claimed_changes: set[str] = set()
        survivors: set[int] = set()
        for index, finding, revision in sorted(
            eligible,
            key=lambda item: (CandidatePipeline._finding_rank(item[1]), -item[0]),
            reverse=True,
        ):
            if claimed_changes.intersection(revision.change_ids):
                dropped.append(
                    f"{_label(finding)}: its semantic change already backs a "
                    f"better-supported finding"
                )
                continue
            claimed_changes.update(revision.change_ids)
            survivors.add(index)

        kept = [
            finding
            for index, finding, _ in eligible
            if index in survivors
        ]
        return kept, tuple(dropped)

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
        raise RuntimeError(
            f"Candidate analysis is incomplete; refusing to produce a clean final report. {details}"
        )

    @staticmethod
    def _capture_hook_provenance(
        state: CandidateWorkState,
        trace,
    ) -> None:
        """Persist tool provenance even when structured output conversion fails."""
        state.verified_direct_edges = sorted(
            set(state.verified_direct_edges) | trace.verified_direct_edges
        )
        state.value_flow_paths = sorted(
            set(state.value_flow_paths) | trace.value_flow_paths
        )

    @staticmethod
    def _invalid_static_evidence_reference(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
    ) -> str:
        available = set(available_evidence_ids(candidate))
        for finding in assessment.findings:
            if not finding.verified or finding.call_chain:
                continue
            referenced = {step.evidence_id for step in finding.ordered_evidence}
            unknown = sorted(referenced - available)
            if unknown:
                return "Verified ordered_evidence references unknown evidence IDs: " + ", ".join(
                    unknown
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
        if not scoped_names or not scoped_addresses:
            return ""

        scoped_items = [
            ("analysis", item.function_name, item.function_address)
            for item in assessment.analyses
        ] + [
            ("finding", item.function_name, item.function_address)
            for item in assessment.findings
        ]
        for item_kind, function_name, function_address in scoped_items:
            if (
                function_name in scoped_names
                and _canonical_address(function_address) in scoped_addresses
            ):
                continue
            names = _identity_name_tokens(function_name)
            addresses = _identity_address_tokens(function_address)
            if (
                names
                and names <= scoped_names
                and addresses
                and addresses <= scoped_addresses
            ):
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
                        )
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
                    )
                )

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
        candidates_by_id = {
            candidate.candidate_id: candidate for candidate in self.candidates
        }
        for candidate_id, state in self.states.items():
            requires_graph = any(
                request.kind in graph_kinds for request in state.evidence_requests
            )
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
        """Restore matching candidate state without importing stale candidates."""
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
        candidates_by_id = {
            candidate.candidate_id: candidate for candidate in self.candidates
        }
        for candidate_id in self.states:
            saved_state = saved_states.get(candidate_id)
            if saved_state is not None:
                self.states[candidate_id] = CandidateWorkState.model_validate(saved_state)
            saved_assessment = saved_assessments.get(candidate_id)
            if saved_assessment is not None:
                assessment = CandidateAssessment.model_validate(
                    saved_assessment
                )
                scope_error = self._assessment_scope_error(
                    candidates_by_id[candidate_id], assessment
                )
                if scope_error:
                    state = self.states[candidate_id]
                    state.state = CandidateState.CONTEXT_READY
                    state.failure_category = "agent_error"
                    state.failure_reason = scope_error
                    logger.warning("Discarding invalid checkpoint assessment: %s", scope_error)
                    continue
                self.assessments[candidate_id] = assessment

    @staticmethod
    def _apply_cvss(assessment: CandidateAssessment) -> None:
        recompute_finding_scores(assessment.findings)

    @staticmethod
    def _derive_provenance_work_orders(
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[EvidenceRequest]:
        """Request static evidence required by claims not yet in provenance."""
        observed_edges = {
            (caller, callee)
            for role, caller, _, callee, _ in state.verified_direct_edges
            if role == "before"
        }
        observed_flow_paths = set(state.value_flow_paths)
        requests: list[EvidenceRequest] = []
        for finding in assessment.findings:
            claimed_direct_edges = {
                (edge.caller, edge.callee)
                for edge in finding.edge_evidence
                if edge.kind == "direct"
            }
            for caller, callee in sorted(claimed_direct_edges - observed_edges):
                requests.append(
                    EvidenceRequest(
                        kind="call_chain",
                        role="before",
                        function_name_or_address=finding.function_address,
                        related_functions=[caller, callee],
                        reason=(
                            "The verified finding contains a direct transition absent "
                            "from the recorded static provenance."
                        ),
                    )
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
                    if expected_path not in observed_flow_paths:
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
                            )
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
                        )
                    )
        return CandidatePipeline._dedupe_requests(requests)

    @staticmethod
    def _priors_for_round(
        state: CandidateWorkState,
        round_index: int,
        max_rounds: int,
    ) -> tuple[HypothesisRevision, ...]:
        """Return the hypotheses the next investigation should start from.

        Carrying them forward is what lets a round refine an earlier reading,
        and it is the right default. It stops being right when the round can no
        longer do anything but agree: the analyst is then re-reading its own
        answer, and the rounds bought to explore the candidate are spent
        confirming the first draw of it.

        This applies only while the run holds a single reading. Once it holds
        two, it is already weighing alternatives and the priors are what let a
        round reconcile them; withholding them there would discard an established
        alternative. With one reading, the priors are withheld after a restatement
        or on the last round so the next investigation can provide an independent
        reading without changing the candidate selection contract.

        Withholding them costs nothing — the round was already going to run —
        and loses nothing, because ``established_hypotheses`` still carries the
        established reading into classification. Withholding without that
        reconciliation would allow a later independent draw to replace an
        evidence-backed earlier reading without comparison.
        """
        ledger = tuple(state.hypothesis_ledger)
        if not ledger:
            return ledger
        if any(revision.action == "refute" for revision in ledger):
            return ledger
        if len({revision.hypothesis_id for revision in ledger}) > 1:
            return ledger
        restated = len(ledger) > 1
        if restated or round_index + 1 >= max_rounds:
            return ()
        return ledger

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
            representations & {"function", "pseudocode", "assembly"}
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
                requirements.append((
                    "type_context",
                    role,
                    selector,
                    (
                        "Resolve object and value types before accepting a "
                        "negative assessment."
                    ),
                ))
            # The deterministic bundle already carries this side's callers and
            # callees. Re-asking adds evidence only when the call structure itself
            # changed or the prefetched context was cut short.
            if call_structure_changed or side.context_truncated:
                requirements.append((
                    "callers",
                    role,
                    selector,
                    (
                        "Inspect incoming semantic context before accepting a "
                        "negative assessment."
                    ),
                ))
                requirements.append((
                    "callees",
                    role,
                    selector,
                    (
                        "Resolve changed callee semantics before accepting a "
                        "negative assessment."
                    ),
                ))
            if needs_microcode:
                requirements.append((
                    "microcode_slice",
                    role,
                    selector,
                    (
                        "Inspect transformed memory and lifetime operations "
                        "before rejection."
                    ),
                ))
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
                    kind=cast(Any, kind),
                    role=cast(Any, role),
                    function_name_or_address=selector,
                    reason=reason,
                )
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
            requirements, candidate, state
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
            and (
                f"assembly_diff:before:{candidate.before.function_address}"
                not in completed
            )
            and (
                ("assembly_diff", "before", candidate.before.function_address)
                not in unavailable
            )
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
                )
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
            evidence.request.kind == "assembly_diff"
            and evidence.payload.get("status") == "success"
            for evidence in candidate.targeted_evidence
        )

    @staticmethod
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
            if evidence.request.kind == "pseudocode":
                already.add(evidence.request.function_name_or_address.lower())
        for side in (candidate.before, candidate.after):
            if side is not None:
                already.add(side.function_name.lower())
                already.add(side.function_address.lower())

        named: list[str] = []
        for hypothesis in assessment.weakness_hypotheses:
            text = " ".join([
                hypothesis.invariant,
                hypothesis.causal_operation,
                hypothesis.exploitation_primitive,
                hypothesis.demonstrated_effect,
                hypothesis.uncertainty,
                *hypothesis.causal_chain,
            ])
            for selector in _prose_function_selectors(text):
                if selector.lower() not in already and selector not in named:
                    named.append(selector)

        return [
            EvidenceRequest(
                kind="pseudocode",
                role="before",
                function_name_or_address=selector,
                reason=(
                    f"The claim assigns behaviour to {selector} without body evidence "
                    "for that function."
                ),
            )
            for selector in named[:UNREAD_FUNCTION_ORDER_LIMIT]
        ]

    @staticmethod
    def _derive_work_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
    ) -> list[EvidenceRequest]:
        before_selector = candidate.before.function_address if candidate.before is not None else ""
        requests: list[EvidenceRequest] = []
        truncated_hunks = [hunk for hunk in candidate.diff_hunks if hunk.truncated]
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
                )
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
                )
            )
        for finding in assessment.findings:
            if finding.source_function or finding.sink_function:
                source = finding.source_instruction_address or ""
                sink = finding.sink_instruction_address or ""
                if source and sink:
                    requests.append(
                        EvidenceRequest(
                            kind="value_flow",
                            role="before",
                            function_name_or_address=before_selector,
                            source_instruction_address=source,
                            sink_instruction_address=sink,
                            reason=(
                                "The claimed source-to-sink path requires direct local "
                                "microcode def-use evidence for its instruction pair."
                            ),
                        )
                    )
                else:
                    requests.append(
                        EvidenceRequest(
                            kind="microcode_slice",
                            role="before",
                            function_name_or_address=before_selector,
                            reason=(
                                "Identify exact local source and sink instruction addresses "
                                "before requesting value-flow evidence."
                            ),
                        )
                    )
            for edge in finding.edge_evidence:
                if edge.kind != "direct":
                    continue
                requests.append(
                    EvidenceRequest(
                        kind="call_chain",
                        role="before",
                        function_name_or_address=before_selector,
                        related_functions=[edge.caller, edge.callee],
                        reason="The proposed direct transition must be verified.",
                    )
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
                                "function_name_or_address": side.function_address
                            }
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
                    }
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
                    )
                )
                continue
            if request.kind == "value_flow" and (
                not request.source_instruction_address
                or not request.sink_instruction_address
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
                    }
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
                for evidence in (
                    candidate.targeted_evidence if candidate is not None else []
                )
                if _evidence_attempt_settled(evidence.payload)
            ],
            candidate,
        )
        completed = {
            CandidatePipeline._request_key(request)
            for request in completed_requests
        }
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
            "value_flow": 6,
            "call_chain": 7,
            "callers": 8,
            "callees": 8,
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
