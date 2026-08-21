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
from typing import Any, Literal, Protocol

from pydantic import ValidationError

from vdentify.agents.evidence_binding import (
    available_evidence_ids,
    bind_assessment_evidence,
)
from vdentify.schemas.models import (
    AnalysisSkillProvenance,
    CandidateAssessment,
    CandidateInvestigation,
    CandidateRunMetrics,
    CandidateState,
    CandidateWorkState,
    CweAdjudication,
    FunctionEvidencePair,
    HypothesisRevision,
    ToolEvidence,
    VulnerabilityFinding,
    WeaknessHypothesis,
)
from vdentify.tools.codeql_builder import _canonical_address

_IDENTITY_LABEL_SEPARATOR = re.compile(r"\s*[/|]\s*")
_IDENTITY_ROLE_ANNOTATION = re.compile(r"\((?:before|after)\)", re.IGNORECASE)
_IDENTITY_HEX_ADDRESS = re.compile(r"0x[0-9a-fA-F]+")


#: Decompiler-generated function names a claim's prose may name.
_PROSE_FUNCTION = re.compile(r"\bsub_[0-9A-Fa-f]{4,}\b")
# Candidate tokens for the symbol-name pass. A token only becomes a selector when
# the candidate's own evidence already names it, so this pattern is deliberately
# permissive: it proposes, the evidence decides.
_PROSE_IDENTIFIER = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")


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

# Instruction rows in a retained tool payload. The payload is a raw MCP result, so
# its shape is an external boundary rather than a typed model; the reader below
# walks it defensively and ignores anything that is not an instruction listing.


# A tool that reports evidence as unavailable or unsupported is stating the record
# cannot be produced, not that this attempt missed it.
_UNOBTAINABLE_TOOL_STATUS = frozenset({"unavailable", "unsupported"})


def _evidence_unobtainable(payload: dict[str, Any]) -> bool:
    """Whether a tool result says the evidence cannot be produced at all.

    Permanent unavailability is what separates a gap the analyst could still close
    from one it cannot. A rejection may rest on the second and not on the first, and
    an unanswerable question is a pipeline limitation rather than an agent error, so
    the two have to stay distinguishable in the report.
    """
    return payload.get("status") in _UNOBTAINABLE_TOOL_STATUS


_DIFF_LINE_ADDRESS = re.compile(r"^(both|before|after):\s*(0x[0-9A-Fa-f]+)")


#: Statuses that mean the tool answered the question it was asked. A body it
#: could not generate and a pair it found no edge for are both answers: asking
#: again returns the same one. Anything else is a call that produced no answer,
#: and treating those as answers is what let a transient failure count as
#: evidence read.
_ANSWERED_TOOL_STATUSES = frozenset(
    {
        "success",
        "not_found",
        "unavailable",
        "unsupported",
    }
)


def _evidence_answered(evidence: ToolEvidence, *tool_names: str) -> bool:
    """Whether this transcript entry is an answer from one of the named tools.

    A call that was made is not a question that was answered. A ``get_pseudocode``
    that failed is not a body that was read, and counting it as one is what let a
    transient failure satisfy the obligation to read a function before assigning it
    behaviour.
    """
    if evidence.tool_name not in tool_names:
        return False
    payload = evidence.payload
    if not isinstance(payload, dict):
        return False
    return _tool_reported_status(payload) in _ANSWERED_TOOL_STATUSES


def _evidence_selector(evidence: ToolEvidence) -> str:
    """Return the function or address a transcript entry was about.

    Every BinQL tool that takes a subject names it ``function_name_or_address`` or,
    for the two address-taking tools, ``address``. The arguments are whatever the
    model sent, so a missing key means the call named no subject.
    """
    arguments = evidence.arguments
    for key in (
        "function_name_or_address",
        "address",
        "from_function",
        "before_function",
    ):
        value = arguments.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _evidence_role(evidence: ToolEvidence) -> str:
    """Return the binary side a transcript entry was about, if it named one."""
    role = evidence.arguments.get("role")
    return role if role in {"before", "after"} else ""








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


UNREAD_FUNCTION_ORDER_LIMIT = 3
"""Body requests derived per round for functions a claim names but never read."""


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




@dataclass(frozen=True)
class CandidateAnalysisCall:
    """One deterministic analyzer invocation and its pipeline coordinates."""

    candidate: FunctionEvidencePair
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
    fresh_evidence_ids: tuple[str, ...] = ()
    """Evidence the previous round obtained, which this prompt must carry in full.

    Each round is a fresh crew kickoff, so a tool result the last round read is no
    longer in the model's context and reaches this one only through the prompt. Older
    records are compacted to manifests; these are not.
    """
    outstanding_obligations: tuple[str, ...] = ()
    """Proof obligations the previous round left open, as deterministic sentences.

    The analyst reaches the evidence tools itself, so the pipeline cannot execute a
    query on its behalf and cannot compel one. What it can do is say exactly which
    claim is unsupported and what would support it. These sentences are the whole of
    that: each names a function, an instruction pair, or a side, and the tool whose
    result the gate is looking for. A round that ignores them ends the same way the
    last one did.
    """


CandidateAnalyzer = Callable[
    [CandidateAnalysisCall],
    tuple[CandidateAssessment, CandidateRunMetrics],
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

    Everything below is read from the thing it describes. There is no manual version
    field: a hand-maintained number is one more thing to forget to bump, and it claimed
    to cover semantic changes the digest cannot observe without naming any — while the
    evidence bundle it was meant to guard is already covered, because the cache key
    hashes the candidate itself.
    """
    from vdentify.agents.candidate_analyst import (
        analysis_skill_contract,
        candidate_analyst_prompt_contract,
    )
    from vdentify.agents.crew import INVESTIGATION_TASK_TEMPLATE

    contract = {
        # The schema the model must satisfy, including every nested definition.
        "investigation_schema": CandidateInvestigation.model_json_schema(),
        # The instructions it is written under. ``agent_prompt`` carries
        # FUNCTION_BODY_EVIDENCE_RULE, which is appended to the analyst's backstory.
        "task_template": INVESTIGATION_TASK_TEMPLATE,
        "agent_prompt": candidate_analyst_prompt_contract(),
        # Procedure content is part of the contract: the prompt carries the whole
        # catalog's activation descriptions, and the obligations of any procedure an
        # earlier round named, so an edit to either changes what the analyst was asked.
        "selected_skills": sorted(set(selected_skill_ids)),
        "analysis_skills": analysis_skill_contract(),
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
        accepted: CandidateAssessment | None = None,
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
        if accepted is None:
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
            self._checkpoint_unlocked()
        # Obligations the previous round left open. There is nothing to execute
        # between rounds any more: the analyst holds the evidence tools, so a round
        # that ended with a claim unsupported is followed by a round told which claim
        # and what would support it, not by a batch of queries run on its behalf.
        obligations: tuple[str, ...] = ()
        for round_index in range(self.max_evidence_rounds):
            round_number = round_index + 1
            self.observer.candidate_started(candidate, state, round_number)
            with self._state_lock:
                # Procedures are named by the analyst per round rather than pre-selected,
                # so nothing is added to the record here; it is only kept ordered so the
                # checkpoint it is written to stays byte-stable. What stood here merged an
                # empty selection into the record through two unused imports and a local
                # that was never read, left over from deterministic pre-selection.
                state.selected_analysis_skills = sorted(
                    state.selected_analysis_skills,
                    key=lambda skill: skill.skill_id,
                )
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
                            round_number=round_number,
                            pipeline_group=self.pipeline_group,
                            frontier_round=self.frontier_round,
                            selected_skills=tuple(state.selected_analysis_skills),
                            gate_rejections=tuple(state.gate_rejections),
                            fresh_evidence_ids=tuple(state.last_round_evidence_ids),
                            prior_hypotheses=self._priors_for_round(
                                state,
                            ),
                            outstanding_obligations=obligations,
                        ),
                    )
                except Exception as error:
                    with self._state_lock:
                        state.metrics.rounds += 1
                        state.metrics.elapsed_seconds += time.monotonic() - started
                        state.metrics.tool_calls += trace.tool_calls
                        self._capture_hook_provenance(state, trace)
                        self._capture_tool_evidence(candidate, state, trace)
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
                self._capture_tool_evidence(candidate, state, trace)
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
                    output_error = self._merge_round_artifacts(state, assessment)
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
                        obligations = self._outstanding_obligations(
                            candidate,
                            assessment,
                            state,
                        )
                        self._set_state(
                            candidate,
                            state,
                            CandidateState.CONTEXT_READY,
                        )
                        self._checkpoint_unlocked()
                        continue
                    self._retain_accepted_assessment(candidate, state, previous)
                    self._checkpoint_unlocked()
                    break

                self.assessments[candidate.candidate_id] = assessment

                if not assessment.findings:
                    # Obligations the claim still owes, whether or not it produced a
                    # finding: the body of a function it assigns behaviour to but never
                    # read, and — for a rejection that rests on the two sides being
                    # equivalent — a representation that could have shown otherwise.
                    # What is deliberately absent is a speculative frontier. Reading a
                    # hypothesis' prose "missing" list and opening graph queries for it
                    # introduced functions whose own edges then looked unexamined, and
                    # one measured candidate grew from an eight-thousand-token prompt to
                    # two hundred thousand across four rounds, ending on the same
                    # unresolved sentence it started with.
                    obligations = self._outstanding_obligations(
                        candidate,
                        assessment,
                        state,
                    )
                    if obligations and round_index + 1 < self.max_evidence_rounds:
                        self._set_state(
                            candidate,
                            state,
                            CandidateState.CONTEXT_READY,
                        )
                        if self._candidate_disposition(assessment) == "non_security":
                            state.negative_review_rounds += 1
                        self._checkpoint_unlocked()
                        continue
                    disposition = self._candidate_disposition(assessment)
                    if disposition == "non_security":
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
                obligations = self._outstanding_obligations(
                    candidate,
                    assessment,
                    state,
                )
                if self._supported_gate_satisfied(assessment, state) and not obligations:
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
                    self._checkpoint_unlocked()
                    break

                # A finding whose sites are unverified is not accepted, and the
                # pipeline cannot verify them itself. With rounds left, the claim is
                # named back to the analyst together with the tool that would settle
                # it; on the last round the finding is kept as supported rather than
                # verified, with the gap recorded, or fails the gate outright.
                if round_index + 1 < self.max_evidence_rounds:
                    self._set_state(candidate, state, CandidateState.CONTEXT_READY)
                    self._checkpoint_unlocked()
                    continue
                if self._supported_gate_satisfied(assessment, state):
                    self._set_state(candidate, state, CandidateState.SUPPORTED)
                    state.failure_category = "pipeline_limitation"
                    state.failure_reason = (
                        "Evidence budget exhausted with unresolved proof obligations: "
                        + "; ".join(obligations)
                    )[:1000]
                else:
                    self._fail_candidate(
                        candidate,
                        state,
                        CandidateState.INSUFFICIENT,
                        "pipeline_limitation",
                        "Proof obligations for this claim remain unresolved",
                    )
                self._checkpoint_unlocked()
                break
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

        Evidence the tools could not produce separates the two causes. A candidate whose
        transcript holds a permanently unavailable result has a capability gap: some
        question this run needed answered has no answer available, which is a property
        of the pipeline. Without one, the classifier declined on evidence it had, which
        its task forbids.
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
            unavailable = self._unavailable_evidence_keys(candidate)
            if unavailable:
                diagnostics.append(
                    (
                        "pipeline_limitation",
                        "hypothesis_unclassified_pending_evidence",
                        (
                            f"Candidate {candidate.candidate_id}: classification returned "
                            f"no finding for {len(assessment.weakness_hypotheses)} retained "
                            f"hypothesis record(s) while {len(unavailable)} evidence "
                            "quer(ies) could not be answered at all."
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
                            "hypothesis record(s) on evidence that was available to it."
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

        # Procedures are discovered on demand (loaded via CrewAI skills), not
        # pre-selected, so a hypothesis may name any repository-owned procedure.
        # Validate against the full catalog rather than a pre-activated subset, and
        # do not require that a fixed set of procedures each be evaluated.
        from vdentify.agents.analysis_skill_selection import analysis_skill_catalog

        catalog = set(analysis_skill_catalog())
        claimed_procedures = {
            procedure_id
            for hypothesis in assessment.weakness_hypotheses
            for procedure_id in hypothesis.procedure_ids
        }
        unknown_procedures = sorted(claimed_procedures - catalog)
        if unknown_procedures:
            return (
                "Round references procedures that are not repository-owned: "
                + ", ".join(unknown_procedures)
            )

        round_hypothesis_ids: set[str] = set()
        carried_forward = {
            hypothesis.hypothesis_id for hypothesis in assessment.weakness_hypotheses
        }
        for hypothesis_id, standing in CandidatePipeline._latest_hypothesis_actions(
            state,
        ).items():
            if standing.action == "refute" or hypothesis_id in carried_forward:
                continue
            revision = standing.model_copy(update={"action": "refute"})
            encoded = json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            if encoded not in serialized_revisions:
                pending_revisions.append(revision)
                serialized_revisions.add(encoded)

        for hypothesis in assessment.weakness_hypotheses:
            revision = HypothesisRevision.model_validate(
                hypothesis.model_dump(mode="json"),
            )
            if revision.hypothesis_id in round_hypothesis_ids:
                return f"Round contains multiple revisions for hypothesis {revision.hypothesis_id}"
            round_hypothesis_ids.add(revision.hypothesis_id)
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
                    "evidence",
                    "missing",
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
                        and set(finding_hypothesis.evidence)
                        - set(selected_hypothesis.evidence)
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
        if assessment.conclusion == "unresolved":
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
    def _gate_findings(
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> tuple[list[VulnerabilityFinding], tuple[str, ...]]:
        """Split findings into those their own evidence supports and those it does not.

        A finding qualifies when the latest round still supports its hypothesis, that
        hypothesis cites evidence and names an exploitation primitive with a causal chain, and the
        finding carries exactly the CWE its adjudication selected. One semantic change
        may back only one finding, so a finding claiming an already-claimed change is
        dropped rather than counted as a second vulnerability — competing
        interpretations of a single changed hunk are not two bugs.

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
        eligible: list[tuple[int, VulnerabilityFinding, HypothesisRevision]] = []
        dropped: list[str] = []
        for index, finding in enumerate(assessment.findings):
            revision = latest.get(finding.hypothesis_id)
            adjudication = adjudications.get(finding.hypothesis_id)
            if revision is not None:
                finding.analysis_status = revision.evidence_status
            if _names_taxonomy_pillar(finding.cwe_id):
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
            elif adjudication is None:
                dropped.append(f"{_label(finding)}: hypothesis carries no CWE adjudication")
            elif adjudication.selected_cwe_id != finding.cwe_id:
                dropped.append(
                    f"{_label(finding)}: adjudication selected {adjudication.selected_cwe_id}",
                )
            elif (
                not revision.claim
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
        # Semantic-change ownership was removed together with the
        # semantic-change binding, so competing readings of one change
        # are no longer deduplicated here; every eligible finding is kept.
        # _merge_assessments still collapses findings that share a sink
        # instruction across rounds.
        kept = [finding for _index, finding, _revision in eligible]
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
    def _capture_tool_evidence(
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        trace,
    ) -> None:
        """Fold one round's tool transcript into the candidate's evidence ledger.

        The analyst calls the tools, so this is the only record of what the round
        obtained. It is what the next round is shown, what provenance is attributed
        to, and what a checkpoint restores — a resumed candidate must not have to buy
        its evidence twice.

        Records are content-addressed, so a call repeated with identical arguments
        that returns an identical payload lands on an id already held and is dropped.
        """
        held = set(state.evidence_ids)
        state.last_round_evidence_ids = []
        for record in trace.records:
            if record.evidence_id in held:
                continue
            held.add(record.evidence_id)
            state.last_round_evidence_ids.append(record.evidence_id)
            state.targeted_evidence.append(record)
            candidate.targeted_evidence.append(record)
            # A def-use pair the query answered by reporting no same-block edge is
            # settled: the query is deterministic over a database that does not change
            # during the run, so the same pair asked again returns the same answer.
            # The gate reads these so a claim is not held open on a question that has
            # already been answered against it.
            payload = record.payload
            if (
                record.tool_name == "check_local_microcode_def_use"
                and _tool_reported_status(payload) == "not_found"
                and isinstance(payload.get("function_address"), str)
                and isinstance(payload.get("source_instruction_address"), str)
                and isinstance(payload.get("sink_instruction_address"), str)
            ):
                absence = (
                    _evidence_role(record) or "before",
                    _canonical_address(payload["function_address"]),
                    _canonical_address(payload["source_instruction_address"]),
                    _canonical_address(payload["sink_instruction_address"]),
                )
                if absence not in state.value_flow_absences:
                    state.value_flow_absences.append(absence)
        state.evidence_ids = sorted(held)
        state.metrics.evidence_records = len(state.evidence_ids)

    @staticmethod
    def _outstanding_obligations(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> tuple[str, ...]:
        """Return what this round's claims still owe, as sentences for the next round.

        This is the deterministic half of the investigation. The analyst decides which
        evidence to gather; the pipeline decides whether what it gathered supports what
        it claimed, and says so in terms the next round can act on. Each sentence names
        the claim, the subject, and the tool whose result would close it — the pipeline
        cannot make the call itself, so naming it precisely is the whole of the
        leverage it has.

        Three obligations, each of which was previously a work order the pipeline
        issued on the analyst's behalf:

        * a call transition a finding asserts that no verified edge covers,
        * a source/sink pair with no direct local value-flow result and no settled
          negative for that exact pair,
        * a function the claim assigns behaviour to whose body was never read.
        """
        obligations: list[str] = []
        observed_flows = set(state.value_flow_paths)
        settled_flows = set(state.value_flow_absences)

        for finding in assessment.findings:
            for caller, callee in sorted(
                CandidatePipeline._unmatched_direct_edges(finding, state),
            ):
                obligations.append(
                    f"The finding on {finding.function_name} asserts a direct call from "
                    f"{caller} to {callee} that no verified edge covers. Call "
                    f"verify_call_chain with function_names=['{caller}', '{callee}'] on "
                    "the before side, or drop the transition from the claim."
                )
            if not (finding.source_function or finding.sink_function):
                continue
            source = finding.source_instruction_address or ""
            sink = finding.sink_instruction_address or ""
            if not source or not sink:
                obligations.append(
                    f"The finding on {finding.function_name} claims a source/sink "
                    "relation without naming both instruction addresses. Use "
                    "get_microcode_slice, or summarize_local_def_use_edges followed by "
                    "list_local_def_use_edges, to identify the exact local pair."
                )
                continue
            if (
                "before",
                finding.function_name,
                finding.function_address,
                source,
                sink,
            ) in observed_flows:
                continue
            if (
                "before",
                _canonical_address(finding.function_address),
                _canonical_address(source),
                _canonical_address(sink),
            ) in settled_flows:
                # Answered, and answered against the claim. Asking again returns the
                # same answer, so the gap belongs in the finding's uncertainty.
                continue
            obligations.append(
                f"The source/sink claim on {finding.function_name} has no value-flow "
                f"result for {source} -> {sink}. Call "
                "check_local_microcode_def_use on the before side for that exact pair, "
                "or record the unproven step in the hypothesis' missing edges."
            )

        obligations.extend(
            CandidatePipeline._unread_function_obligations(candidate, assessment, state),
        )
        if CandidatePipeline._candidate_disposition(assessment) == "non_security":
            obligations.extend(
                CandidatePipeline._negative_review_obligations(candidate, state),
            )
        # Order is deterministic and duplicates are dropped; the same round must
        # produce the same prompt.
        return tuple(dict.fromkeys(obligations))

    @staticmethod
    def _unread_function_obligations(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> list[str]:
        """Name functions a claim assigns behaviour to without reading their bodies.

        A claim may not assign a function a purpose, an allocation behaviour, or a
        write contract without body evidence for that function. The analyst is told so
        in its backstory; this is what holds it to it. One measured candidate reached a
        supported conclusion whose own uncertainty named two callees, said their memory
        contract was not established, and never read either, so the round that could
        have settled whether the wrapped offset leaves the allocation never ran.

        A rejection is held to the same obligation. Excluding an operation because a
        helper performs matching reclamation assigns that helper a behaviour, and a
        negative conclusion may no more assert it unread than a positive one.

        Only decompiler-generated names in the claim text are used, and only for
        functions no answered pseudocode result already covers.
        """
        already: set[str] = set()
        for evidence in state.targeted_evidence:
            if _evidence_answered(evidence, "get_pseudocode"):
                already.add(_evidence_selector(evidence).lower())
        for side in (candidate.before, candidate.after):
            if side is not None:
                already.add(side.function_name.lower())
                already.add(side.function_address.lower())

        claim_texts = [
            " ".join([hypothesis.claim, *hypothesis.missing])
            for hypothesis in assessment.weakness_hypotheses
        ]
        claim_texts.append(assessment.conclusion_reason)

        named: list[str] = []
        known_functions = _candidate_known_functions(candidate)
        for text in claim_texts:
            for selector in _prose_function_selectors(text, known_functions):
                if selector.lower() not in already and selector not in named:
                    named.append(selector)
        return [
            f"The claim assigns behaviour to {selector} without body evidence for that "
            f"function. Call get_pseudocode on {selector}, or withdraw the part of the "
            "claim that rests on what it does."
            for selector in named[:UNREAD_FUNCTION_ORDER_LIMIT]
        ]

    @staticmethod
    def _negative_review_obligations(
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
    ) -> list[str]:
        """Require machine-level evidence before a rejection is accepted."""
        requirements = CandidatePipeline._negative_review_requirements(candidate)
        if not requirements:
            return []
        unavailable = CandidatePipeline._unavailable_evidence_keys(candidate)
        answered = {
            (evidence.tool_name, _evidence_role(evidence), _evidence_selector(evidence).lower())
            for evidence in state.targeted_evidence
            if _evidence_answered(evidence, "get_microcode_slice", "get_assembly_diff")
        }
        obligations: list[str] = []
        blocked_microcode = False
        for tool_name, role, selector, reason in requirements:
            if (tool_name, role, selector.lower()) in unavailable:
                blocked_microcode |= tool_name == "get_microcode_slice"
                continue
            if (tool_name, role, selector.lower()) in answered:
                continue
            obligations.append(
                f"{reason} Call {tool_name} on the {role} side for {selector} before "
                "concluding the change is not security relevant."
            )
        if (
            blocked_microcode
            and not obligations
            and candidate.before is not None
            and candidate.after is not None
            and candidate.before.function_address
            and candidate.after.function_address
            and ("get_assembly_diff", "", "") not in unavailable
            and not any(
                evidence.tool_name == "get_assembly_diff"
                for evidence in state.targeted_evidence
            )
        ):
            # Microcode has a documented substitute: an assembly diff establishes the
            # same machine semantics for the changed region. Naming it is the only way
            # the rejection can proceed, because the pipeline cannot make the call.
            obligations.append(
                "Microcode cannot be produced for the changed sides, so exact machine "
                "semantics are still unestablished. Call get_assembly_diff with "
                f"before_function={candidate.before.function_address} and "
                f"after_function={candidate.after.function_address} before concluding "
                "the change is not security relevant."
            )
        return obligations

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
        """Return before-side functions whose investigation reached past the candidate.

        The signal is the analyst's own call-graph queries. A round that read callers,
        callees, or a call path was looking outside the changed function for the rest of
        its claim, so that function is where a wider frontier starts. It used to be read
        off pending work orders; those were the same queries, named before they ran
        rather than after.
        """
        graph_tools = {"get_callers", "get_callees", "verify_call_chain", "find_call_path"}
        seeds: set[str] = set()
        candidates_by_id = {candidate.candidate_id: candidate for candidate in self.candidates}
        for candidate_id, state in self.states.items():
            requires_graph = any(
                evidence.tool_name in graph_tools for evidence in state.targeted_evidence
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
            "tool_calls": sum(
                state.metrics.tool_calls for state in self.states.values()
            ),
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
                selected_skills = ()
                if tuple(restored_state.selected_analysis_skills) != selected_skills:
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

        Read from ``changed_evidence``, which the compact-evidence query reports per
        candidate. It used to be read from semantic change units, which that query no
        longer produces, so this answered False for every candidate and the negative
        review below demanded nothing at all.
        """
        return bool(
            set(candidate.changed_evidence) & {"function", "pseudocode", "assembly"},
        )

    @staticmethod
    def _negative_review_requirements(
        candidate: FunctionEvidencePair,
    ) -> list[tuple[str, str, str, str]]:
        """Return the (tool, role, selector, reason) evidence a rejection must rest on.

        One rule. When the patch changed what the function computes, a rejection that
        rests on the two sides being semantically equivalent has to cite a representation
        that could show otherwise. Normalized pseudocode cannot: it hides operand width,
        signedness, and which memory operation actually executes. So the microcode for
        each changed side is required, and nothing else is.

        What this used to demand is gone: type context for both sides whenever the body
        changed, plus callers and callees whenever the call structure changed. That made a
        negative result cost more to establish than a positive one — up to six extra
        queries before a rejection could be accepted, on questions the change never
        raised. The callers and callees were already in the deterministic bundle, and
        because an unavailable query blocks the rejection, demanding evidence with no
        bearing on the change turned legitimately non-security candidates into lost ones.

        A rejection that assigns a behaviour to a helper is still held to reading that
        helper, by :meth:`_unread_function_obligations`, which reads the rejection's own
        stated reasoning for exactly that.

        Both :meth:`_negative_review_obligations` and :meth:`_negative_review_is_blocked`
        read this single list, so what is demanded and what blocks cannot drift.
        """
        if not CandidatePipeline._semantics_changed(candidate):
            return []
        requirements: list[tuple[str, str, str, str]] = []
        for side in (candidate.before, candidate.after):
            if side is None or not side.function_address:
                continue
            requirements.append(
                (
                    "get_microcode_slice",
                    side.role,
                    side.function_address,
                    (
                        "Normalized pseudocode cannot establish that the two sides are "
                        "semantically equivalent: it hides operand width, signedness, "
                        "and which memory operation executes."
                    ),
                )
            )
        return requirements

    @staticmethod
    def _unavailable_evidence_keys(
        candidate: FunctionEvidencePair,
    ) -> set[tuple[str, str, str]]:
        """Return (tool, role, selector) queries this run could not answer at all."""
        return {
            (
                evidence.tool_name,
                _evidence_role(evidence),
                _evidence_selector(evidence).lower(),
            )
            for evidence in candidate.targeted_evidence
            if _evidence_unobtainable(evidence.payload)
        }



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
            (tool_name, role, selector)
            for tool_name, role, selector, _reason in requirements
            if (tool_name, role, selector.lower()) in unavailable
        }
        if not missing:
            return False
        if any(tool_name != "get_microcode_slice" for tool_name, _role, _selector in missing):
            return True
        # Microcode has a documented substitute: an assembly diff establishes the
        # same machine semantics for the changed region.
        return not any(
            evidence.tool_name == "get_assembly_diff"
            and evidence.payload.get("status") == "success"
            for evidence in candidate.targeted_evidence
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
