"""Per-candidate evidence analysis and targeted refinement orchestration."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections.abc import Callable, Collection
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import ValidationError

from vdentify.agents.evidence_binding import (
    available_evidence_ids,
    bind_assessment_evidence,
)
from vdentify.config.compatible_llm import is_endpoint_failure
from vdentify.schemas.models import (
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


def _edge_endpoint_matches(label: str, name: str, address: str) -> bool:
    """Match a model's composite endpoint label to a typed edge endpoint.

    The model often writes ``sub_x (0x...)`` in a call chain while the edge
    record keeps name and address in separate fields. An endpoint the model spelled
    the same way in both places needs no decomposition. Otherwise address identity
    decides, but only where both sides carry one: an indirect target has a synthetic
    label and no address, and a hex offset inside such a label is not an address to
    match against. Names remain the fallback.
    """
    if label.strip() and label.strip() == name.strip():
        return True
    label_addresses = _identity_address_tokens(label)
    if label_addresses and address:
        return _canonical_address(address) in label_addresses
    cleaned = _IDENTITY_HEX_ADDRESS.sub(" ", label)
    return bool(name) and name in _identity_name_tokens(cleaned)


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


#: Statuses that mean the tool answered the question it was asked. A body it
#: could not generate and a pair it found no edge for are both answers: asking
#: again returns the same one. Anything else is a call that produced no answer,
#: and treating those as answers is what let a transient failure count as
#: evidence read.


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


class LLMEndpointError(RuntimeError):
    """The model endpoint failed a candidate's request after its retries.

    Recorded as an ``agent_error`` it made the case read as complete with the
    candidate unanswered, and scoring counted the provider's outage as a model
    miss: one pass lost 74 of 96 candidates to a gateway's HTTP 502 that way. It
    is raised out of the run instead, so the case fails and can be run again.
    """


@dataclass(frozen=True)
class CandidateAnalysisCall:
    """One deterministic analyzer invocation and its pipeline coordinates."""

    candidate: FunctionEvidencePair
    pipeline_group: str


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
    ) -> None: ...

    def analysis_started(self, candidate: FunctionEvidencePair) -> None: ...

    def analysis_completed(
        self,
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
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
        assessment_path: str,
    ) -> None: ...


class NullCandidatePipelineObserver:
    """Default observer used by the CLI and tests that do not need events."""

    def candidate_started(
        self,
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
    ) -> None:
        pass




    def analysis_started(self, candidate: FunctionEvidencePair) -> None:
        pass

    def analysis_completed(
        self,
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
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
        assessment_path: str,
    ) -> None:
        pass


#: States whose meaning is a conclusion about the candidate. Each one is only
#: coherent alongside the assessment that states it, so a checkpoint offering one
#: without a usable assessment is not resumable.
_CONCLUDED_STATES = frozenset(
    {
        CandidateState.SUPPORTED,
        CandidateState.REJECTED,
    }
)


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
    from vdentify.agents.crew import (
        CLASSIFICATION_TASK_TEMPLATE,
        INVESTIGATION_TASK_TEMPLATE,
        REVIEWER_DIRECTION_BLOCK,
    )
    try:
        from vdentify.config.llm_config import get_config

        model = get_config().llm.resolve_model()
    except RuntimeError:
        model = ""

    contract = {
        # The schema the model must satisfy, including every nested definition.
        "investigation_schema": CandidateInvestigation.model_json_schema(),
        # The instructions it is written under. ``agent_prompt`` carries
        # FUNCTION_BODY_EVIDENCE_RULE, which is appended to the analyst's backstory.
        "task_template": INVESTIGATION_TASK_TEMPLATE,
        # A checkpoint contains the classification result too. Reusing it after
        # changing the classifier prompt or model silently reports the old result.
        "classification_template": CLASSIFICATION_TASK_TEMPLATE,
        "model": model,
        # How a reviewer's direction is framed to the analyst. The note itself is
        # part of the cache key; this is the wording that surrounds it.
        "reviewer_direction_template": REVIEWER_DIRECTION_BLOCK,
        "agent_prompt": candidate_analyst_prompt_contract(),
        # Procedure content is part of the contract: the prompt carries activation
        # descriptions and the in-session loader returns the selected body.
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
        reviewer_note: str = "",
    ) -> str:
        payload = {
            "contract_digest": candidate_analysis_contract_digest(),
            "candidate": candidate.model_dump(mode="json"),
            # An investigation produced under a reviewer's direction answers a
            # different question than one produced without it, so it is not a hit
            # for a plain run — and re-running the same direction still is.
            "reviewer_note": reviewer_note.strip(),
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        ).hexdigest()

    def get(
        self,
        candidate: FunctionEvidencePair,
        reviewer_note: str = "",
    ) -> CandidateInvestigation | None:
        with self._lock:
            payload = self._entries.get(self._key(candidate, reviewer_note))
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
        reviewer_note: str = "",
    ) -> None:
        if investigation.candidate_id != candidate.candidate_id:
            msg = "Investigation ID does not match candidate ID"
            raise ValueError(msg)
        with self._lock:
            self._entries[self._key(candidate, reviewer_note)] = (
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
    """Advance the deterministic candidate set with isolated LLM contexts."""

    def __init__(
        self,
        candidates: list[FunctionEvidencePair],
        checkpoint_path: Path,
        concurrency: int = 1,
        compatible_evidence_digests: frozenset[str] = frozenset(),
        observer: CandidatePipelineObserver | None = None,
        pipeline_group: str = "initial",
    ) -> None:
        if concurrency < 1:
            msg = "concurrency must be positive"
            raise ValueError(msg)
        self.candidates = candidates
        self.checkpoint_path = checkpoint_path
        self.concurrency = concurrency
        self.compatible_evidence_digests = compatible_evidence_digests
        self.observer = observer or NullCandidatePipelineObserver()
        self.pipeline_group = pipeline_group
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

    def run(self, analyzer: CandidateAnalyzer) -> list[CandidateAssessment]:
        """Analyze each candidate and persist progress after every transition."""
        wall_started = time.monotonic()
        scheduled = [
            candidate
            for candidate in self.candidates
            if self.states[candidate.candidate_id].state
            not in {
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
        except LLMEndpointError:
            raise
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
        """Analyze one candidate in one native tool-calling agent session."""
        with self._state_lock:
            state = self.states[candidate.candidate_id]
            candidate.targeted_evidence = list(state.targeted_evidence)
            state.failure_category = ""
            state.failure_reason = ""
            self._set_state(candidate, state, CandidateState.INVESTIGATING)
            self._checkpoint_unlocked()

        self.observer.candidate_started(candidate, state)
        self.observer.analysis_started(candidate)
        from vdentify.agents.llm_hooks import capture_tool_trace

        started = time.monotonic()
        assessment: CandidateAssessment | None = None
        token_metrics: CandidateRunMetrics | None = None
        with capture_tool_trace() as trace:
            try:
                assessment, token_metrics = analyzer(
                    CandidateAnalysisCall(
                        candidate=candidate,
                        pipeline_group=self.pipeline_group,
                    ),
                )
            except Exception as error:
                if is_endpoint_failure(error):
                    # Left unfinished, not checkpointed as an outcome: the
                    # candidate was never answered, and a later run of the
                    # case analyses it again.
                    msg = f"{type(error).__name__}: {error}"
                    raise LLMEndpointError(msg) from error
                with self._state_lock:
                    state.metrics.sessions = 1
                    state.metrics.elapsed_seconds += time.monotonic() - started
                    state.metrics.tool_calls += trace.tool_calls
                    self._capture_tool_evidence(candidate, state, trace)
                    self._fail_candidate(
                        candidate,
                        state,
                        CandidateState.AGENT_ERROR,
                        "agent_error",
                        f"{type(error).__name__}: {error}",
                    )
                    self._checkpoint_unlocked()

        if assessment is not None:
            self.observer.analysis_completed(candidate, assessment)
        with self._state_lock:
            if state.state is not CandidateState.AGENT_ERROR:
                state.metrics.sessions = 1
                state.metrics.elapsed_seconds += time.monotonic() - started
                state.metrics.tool_calls += trace.tool_calls
                self._capture_tool_evidence(candidate, state, trace)
                if assessment is None or token_metrics is None:
                    self._fail_candidate(
                        candidate,
                        state,
                        CandidateState.AGENT_ERROR,
                        "agent_error",
                        "Analyzer returned no typed assessment",
                    )
                else:
                    state.metrics.prompt_tokens += token_metrics.prompt_tokens
                    state.metrics.completion_tokens += token_metrics.completion_tokens
                    state.metrics.total_tokens += token_metrics.total_tokens
                    self._finalize_single_assessment(candidate, state, assessment)
                self._checkpoint_unlocked()
        # Every exit above already checkpointed to disk before reaching here,
        # so this always fires after the candidate's own files are written —
        # notifying per-candidate as each one finishes, rather than the
        # caller batching this after every candidate in the run completes.
        if state.state in {
            CandidateState.SUPPORTED,
            CandidateState.REJECTED,
            CandidateState.INSUFFICIENT,
            CandidateState.AGENT_ERROR,
        }:
            self.observer.checkpoint_ready(candidate, self.checkpoint_path.name)

    def _finalize_single_assessment(
        self,
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        assessment: CandidateAssessment,
    ) -> None:
        """Apply deterministic gates once without restarting investigation."""
        if assessment.candidate_id != candidate.candidate_id:
            self._fail_candidate(
                candidate,
                state,
                CandidateState.AGENT_ERROR,
                "agent_error",
                "Candidate assessment ID does not match the scheduled candidate",
            )
            return

        bind_assessment_evidence(candidate, assessment, set(state.evidence_ids))
        failure: Literal["agent_error", "pipeline_limitation"] = "agent_error"
        output_error = self._assessment_scope_error(candidate, assessment)
        if not output_error:
            output_error, cause = self._invalid_static_evidence_reference(
                candidate,
                assessment,
            )
            if cause:
                failure = cause
        if not output_error:
            output_error = self._validate_assessment_artifacts(state, assessment)
        if output_error:
            self._fail_candidate(
                candidate,
                state,
                CandidateState.AGENT_ERROR
                if failure == "agent_error"
                else CandidateState.INSUFFICIENT,
                failure,
                output_error,
            )
            return

        assessment = self._normalize_assessment_findings(assessment)
        kept, unsupported = self._gate_findings(assessment)
        classified = tuple(assessment.findings)
        if unsupported:
            assessment = assessment.model_copy(update={"findings": kept})
        if classified and not kept:
            # A finding dropped because its record is inadmissible or has no
            # hypothesis is an output error. An unresolved but taxonomically valid
            # finding is kept above with analysis_status=unresolved.
            hypotheses = {
                revision.hypothesis_id: revision
                for revision in assessment.weakness_hypotheses
            }
            unestablished = all(
                (revision := hypotheses.get(finding.hypothesis_id)) is not None
                and revision.evidence_status != "supported"
                for finding in classified
            )
            reason = "Dropped unsupported finding(s): " + "; ".join(unsupported)
            if unestablished:
                self.assessments[candidate.candidate_id] = assessment
                self._fail_candidate(
                    candidate,
                    state,
                    CandidateState.INSUFFICIENT,
                    "pipeline_limitation",
                    reason,
                )
                return
            self._fail_candidate(
                candidate,
                state,
                CandidateState.AGENT_ERROR,
                "agent_error",
                reason,
            )
            return

        self.assessments[candidate.candidate_id] = assessment
        if not assessment.findings:
            disposition = self._candidate_disposition(assessment)
            if disposition == "non_security":
                self._set_state(candidate, state, CandidateState.REJECTED)
            elif any(
                adjudication.decision == "taxonomy_gap"
                for adjudication in assessment.cwe_adjudications
            ):
                self._fail_candidate(
                    candidate,
                    state,
                    CandidateState.INSUFFICIENT,
                    "pipeline_limitation",
                    "The established hypothesis matched no reportable CWE in scope.",
                )
            elif any(
                hypothesis.evidence_status == "supported"
                for hypothesis in assessment.weakness_hypotheses
            ) or assessment.conclusion == "supported":
                self._fail_candidate(
                    candidate,
                    state,
                    CandidateState.AGENT_ERROR,
                    "agent_error",
                    "Security-relevant hypotheses produced no classified finding",
                )
            else:
                self._fail_candidate(
                    candidate,
                    state,
                    CandidateState.INSUFFICIENT,
                    "pipeline_limitation",
                    "Changed-region proof obligations remain unresolved",
                )
            return

        # A candidate that kept an admissible finding is supported. Evidence strength
        # is carried per finding in ``analysis_status``, which the classification stage
        # copies from the hypothesis, so it does not also need a candidate-level rank.
        self._set_state(candidate, state, CandidateState.SUPPORTED)
        unprovable = self._unprovable_transitions(assessment)
        if unprovable:
            state.failure_category = "pipeline_limitation"
            state.failure_reason = (
                "Chain transitions no static query can establish: "
                + "; ".join(unprovable)
            )[:1000]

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
        return (
            agent_errors
            + limitations
            + self._downgraded_status_diagnostics()
            + self._unclassified_diagnostics()
        )

    def _downgraded_status_diagnostics(self) -> tuple[tuple[str, str, str], ...]:
        """Report a supported verdict the completeness gate overrode.

        The gate rewrites ``evidence_status`` in place, so the stored state shows an
        unresolved claim and no reason for it, and the run cannot say whether the
        analyst declined to claim the weakness or was overruled for naming an
        obligation it had not closed. The obligation is that reason.
        """
        return tuple(
            (
                "pipeline_limitation",
                "hypothesis_status_downgraded",
                f"Candidate {candidate_id}: a supported claim was held unresolved for "
                "naming an unmet proof obligation: "
                + "; ".join(
                    obligation[:160]
                    for hypothesis in overridden
                    for obligation in hypothesis.missing
                ),
            )
            for candidate_id, assessment in self.assessments.items()
            if (
                overridden := [
                    hypothesis
                    for hypothesis in assessment.weakness_hypotheses
                    if hypothesis.status_downgraded
                ]
            )
        )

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

    def reopen(self, candidate_id: str) -> bool:
        """Return one concluded candidate to the queue for another investigation.

        A reviewer who asks for more evidence is asking for the candidate to be
        worked again, and :meth:`run` only schedules candidates that have not
        concluded. Dropping the assessment with the state is deliberate: the old
        conclusion was reached without the reviewer's direction, and keeping it
        around would let a run report a conclusion the rerun replaced.
        """
        with self._state_lock:
            state = self.states.get(candidate_id)
            if state is None:
                return False
            state.state = CandidateState.CONTEXT_READY
            state.failure_category = ""
            state.failure_reason = ""
            self.assessments.pop(candidate_id, None)
            return True

    def reportable_assessments(self) -> list[CandidateAssessment]:
        """Return terminal assessments that may contribute to the final report.

        An admissible CWE classification may contribute even when its investigation
        remains unresolved. The finding carries ``analysis_status=unresolved`` and
        the final report is marked incomplete, so this is a reviewable hypothesis,
        not a confirmed vulnerability. Malformed output and taxonomy-inadmissible
        findings remain diagnostics.
        """
        reportable = []
        for candidate in self.candidates:
            state = self.states[candidate.candidate_id]
            assessment = self.assessments.get(candidate.candidate_id)
            if assessment is None or state.state not in {
                CandidateState.SUPPORTED,
                CandidateState.REJECTED,
            }:
                continue
            reportable.append(assessment)
        return reportable

    @staticmethod
    def _validate_assessment_artifacts(
        state: CandidateWorkState,
        assessment: CandidateAssessment,
    ) -> str:
        """Validate one assessment against captured evidence and taxonomy decisions."""
        available_evidence = set(state.evidence_ids)
        unknown_conclusion_evidence = sorted(
            set(assessment.conclusion_evidence_ids) - available_evidence,
        )
        if unknown_conclusion_evidence:
            return "Candidate conclusion references unknown evidence IDs: " + ", ".join(
                unknown_conclusion_evidence
            )
        # A hypothesis may name any repository-owned procedure loaded in-session.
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

        hypothesis_ids: set[str] = set()
        for hypothesis in assessment.weakness_hypotheses:
            if hypothesis.hypothesis_id in hypothesis_ids:
                return f"Investigation repeats hypothesis {hypothesis.hypothesis_id}"
            hypothesis_ids.add(hypothesis.hypothesis_id)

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
                # Only a record the stage could actually have selected is a comparison
                # it owes. The reference it chooses from is built by ``mappable_cwe_ids``,
                # which substitutes a Discouraged proposal with the reportable records on
                # the same branch, and ``_gate_findings`` discards a Pillar or a
                # Discouraged record that is selected anyway. Demanding an explicit
                # rejection of one therefore asked for a decision about something the
                # pipeline withheld and would have refused: one measured run established
                # the out-of-bounds write, selected CWE-787, and lost the candidate to an
                # agent output error for not rejecting CWE-119.
                expected_rejections = {
                    cwe_id
                    for cwe_id in finding_hypothesis.candidate_cwe_ids
                    if not _names_taxonomy_pillar(cwe_id)
                    and not _names_discouraged_mapping(cwe_id)
                } - {adjudication.selected_cwe_id} - chain_cwe_ids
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
        state.metrics.evidence_records = len(state.evidence_ids)
        state.metrics.hypothesis_count = len(assessment.weakness_hypotheses)
        return ""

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
    def _finding_rank(
        finding: VulnerabilityFinding,
        chain_terminal_cwe_id: str = "",
    ) -> tuple[int, int, int, float]:
        """Order competing readings of one change by how well each is established.

        The evidence terms lead: whether the hypothesis behind the reading was
        supported, and how much evidence the reading carries.

        A locality term used to sit between them and confidence, scoring a claim
        anchored to one function's own instructions. It read the finding's
        source and sink instruction addresses, which no query in this pipeline
        could confirm, so it ranked readings by a claim rather than by evidence
        and went with those fields.

        ``chain_terminal_cwe_id`` is an objective property and sits just above
        confidence: a reading that classifies the operation its own chain ends at is
        anchored to a step already written down. One archived candidate tied every
        objective term at zero against a rival on an unrelated chain, so 0.70 against
        0.68 decided which operation the report described. Against an ancestor or
        descendant this only changes arrival order; specificity still decides.
        """
        terminal = chain_terminal_cwe_id.strip()
        return (
            int(finding.analysis_status == "supported"),
            len(finding.ordered_evidence) + len(finding.edge_evidence),
            int(bool(terminal) and finding.cwe_id == terminal),
            finding.confidence,
        )

    @staticmethod
    def _normalize_assessment_findings(
        current: CandidateAssessment,
    ) -> CandidateAssessment:
        """Deduplicate competing findings inside one classified assessment."""
        findings: dict[
            tuple[str, ...],
            tuple[VulnerabilityFinding, CweAdjudication | None, WeaknessHypothesis | None],
        ] = {}
        for assessment in (current,):
            adjudications = {
                adjudication.hypothesis_id: adjudication
                for adjudication in assessment.cwe_adjudications
            }
            hypotheses = {
                hypothesis.hypothesis_id: hypothesis
                for hypothesis in assessment.weakness_hypotheses
            }
            for finding in assessment.findings:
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

        reportable = list(findings.values())

        merged_findings = [finding for finding, _adjudication, _hypothesis in reportable]
        # Keep taxonomy_gap decisions even though they have no finding. They are
        # a valid classification outcome and must remain visible in checkpoints,
        # review, and diagnostics rather than being turned into an agent error.
        merged_adjudications = list(current.cwe_adjudications)

        return CandidateAssessment(
            candidate_id=current.candidate_id,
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
    def _gate_findings(
        assessment: CandidateAssessment,
    ) -> tuple[list[VulnerabilityFinding], tuple[str, ...]]:
        """Keep taxonomically admissible findings and reject unusable records.

        A finding may be a calibrated, unresolved classification: its
        ``analysis_status`` remains tied to the investigation and the report is
        marked incomplete. The gate only removes records the taxonomy forbids or
        findings with no supporting hypothesis. Agreement
        between a finding and its adjudication is *not* re-checked here:
        :meth:`_validate_assessment_artifacts` runs first on the same assessment and
        fails the candidate outright on a missing or disagreeing adjudication, so the
        copies of those checks that stood here could never decide anything. Nor is an
        empty claim, which the schema forbids with ``min_length=10``.

        Every criterion is a property of one finding, so the result selects rather
        than vetoes. A single finding that contradicts its own adjudication used to
        sink every sibling in the assessment with it: the candidate fell to
        ``insufficient``, and a well-supported finding never reached the report even
        though nothing was wrong with its own evidence.
        """
        hypotheses = {
            hypothesis.hypothesis_id: hypothesis
            for hypothesis in assessment.weakness_hypotheses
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
            revision = hypotheses.get(finding.hypothesis_id)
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
            elif revision is None:
                dropped.append(f"{_label(finding)}: no investigation hypothesis supports it")
            elif revision.weakness_side != "before":
                # The run asks which weakness the change removed, so the answer is a
                # property of the side the change replaced. A weakness the other side
                # introduces, or one both sides share, answers a different question:
                # measured on the benchmark's control cases, every such claim was
                # reported against a patch that removed nothing.
                dropped.append(
                    f"{_label(finding)}: its hypothesis places the weakness on the "
                    f"{revision.weakness_side} side, not on the side the change replaced",
                )
            else:
                # Taxonomy classification may remain useful when static analysis
                # cannot close the final witness. Keep the finding with
                # analysis_status=unresolved; the report is explicitly marked
                # incomplete and consumers must not treat it as confirmed.
                eligible.append((index, finding, revision))

        # Pass 2 — nothing left to rank. Supported and unresolved readings both stay
        # available for review; their status is carried on each finding.
        # _normalize_assessment_findings still collapses findings that share a sink
        # instruction.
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
        inconsistency as CWE-130 and, in another run, the buffer access it leads to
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
    def _capture_tool_evidence(
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        trace,
    ) -> None:
        """Fold the agent session's tool transcript into the evidence ledger.

        The analyst calls the tools, so this is the record of what the session
        obtained, what provenance is attributed to, and what a checkpoint restores.

        Records are content-addressed, so a call repeated with identical arguments
        that returns an identical payload lands on an id already held and is dropped.
        """
        held = set(state.evidence_ids)
        for record in trace.records:
            if record.evidence_id in held:
                continue
            held.add(record.evidence_id)
            state.targeted_evidence.append(record)
            candidate.targeted_evidence.append(record)
        state.evidence_ids = sorted(held)
        state.metrics.evidence_records = len(state.evidence_ids)

    @staticmethod
    def _invalid_static_evidence_reference(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
    ) -> tuple[str, Literal["", "agent_error", "pipeline_limitation"]]:
        """Separate a citation the analyst invented from one the run could not bind.

        ``evidence_id`` is ``SkipJsonSchema``: the analyst never sees the field and
        cannot set it. :func:`_resolve_step_evidence_id` fills it and yields an empty
        string when no owned record matches the step's role, name and address. Folding
        that empty id into the unknown set charged the analyst for a binding miss and
        produced a message that named no id at all, so the failure said nothing a
        reader could act on and counted against agent output in the benchmark.
        """
        available = set(available_evidence_ids(candidate))
        for finding in assessment.findings:
            if finding.call_chain:
                expected_edges = len(finding.call_chain) - 1
                if len(finding.edge_evidence) != expected_edges:
                    return (
                        (
                            "call_chain must have one edge_evidence record for each "
                            "adjacent function pair"
                        ),
                        "agent_error",
                    )
                for caller, callee, edge in zip(
                    finding.call_chain[:-1],
                    finding.call_chain[1:],
                    finding.edge_evidence,
                    strict=True,
                ):
                    if not (
                        _edge_endpoint_matches(caller, edge.caller, edge.caller_address)
                        and _edge_endpoint_matches(callee, edge.callee, edge.callee_address)
                    ):
                        return (
                            (
                                "call_chain and edge_evidence describe different "
                                "function transitions"
                            ),
                            "agent_error",
                        )
            unbound = [
                f"{step.role} {step.function_name or step.function_address or '?'}"
                for step in finding.ordered_evidence
                if not step.evidence_id
            ]
            if unbound:
                return (
                    "ordered_evidence cites code this run holds no evidence record "
                    "for: " + ", ".join(dict.fromkeys(unbound)),
                    "pipeline_limitation",
                )
            referenced = {step.evidence_id for step in finding.ordered_evidence}
            unknown = sorted(referenced - available)
            if unknown:
                return (
                    "ordered_evidence references unknown evidence IDs: "
                    + ", ".join(unknown),
                    "agent_error",
                )
        return "", ""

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
            ("finding", item.function_name, item.function_address)
            for item in assessment.findings
        ]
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
            "sessions": sum(state.metrics.sessions for state in self.states.values()),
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
            "hypotheses": sum(
                state.metrics.hypothesis_count for state in self.states.values()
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

        A ``direct`` transition is the only kind a recorded call edge could ever
        resolve; a callback, an interpreter dispatch, or an inferred step is by
        definition not one, so no query over this database could settle it. That
        is what separates the kinds here.

        It does not mean a direct edge was checked. Nothing in this pipeline
        verifies one: the tool that would have is not offered to any stage, so
        every edge kind rests on the model's reading. What the split still buys is
        that the kinds which *cannot* be checked stay named rather than silent.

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
