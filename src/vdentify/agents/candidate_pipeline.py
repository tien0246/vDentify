"""Per-candidate evidence analysis and targeted refinement orchestration."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, cast

from vdentify.agents.analysis_loop import recompute_finding_scores
from vdentify.schemas.models import (
    CandidateAssessment,
    CandidateInvestigation,
    CandidateRunMetrics,
    CandidateState,
    CandidateWorkState,
    ChangeCoverage,
    EvidenceRequest,
    FunctionEvidencePair,
    HypothesisRevision,
    ProofObligation,
    TargetedEvidence,
    VulnerabilityFinding,
)
from vdentify.tools.codeql_builder import _canonical_address


@dataclass(frozen=True)
class CandidateAnalysisCall:
    """One deterministic analyzer invocation and its pipeline coordinates."""

    candidate: FunctionEvidencePair
    work_orders: tuple[EvidenceRequest, ...]
    round_number: int
    pipeline_group: str
    frontier_round: int | None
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


def _change_obligations(candidate: FunctionEvidencePair) -> list[ProofObligation]:
    """Create one negative-proof obligation for every semantic change unit."""
    return [
        ProofObligation(
            obligation_id=hashlib.sha256(
                f"{candidate.candidate_id}\0change_coverage\0{unit.change_id}".encode(
                    "utf-8"
                )
            ).hexdigest()[:24],
            kind="change_coverage",
            change_id=unit.change_id,
            description=(
                "Determine whether this semantic change supports a weakness or is "
                "non-security-relevant using concrete changed-region evidence."
            ),
        )
        for unit in candidate.change_units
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


def candidate_analysis_contract_digest() -> str:
    """Fingerprint code and data that define persisted candidate semantics."""
    package_root = Path(__file__).resolve().parents[1]
    repository_root = package_root.parents[1]
    paths = (
        Path(__file__).resolve(),
        package_root / "agents" / "candidate_analyst.py",
        package_root / "agents" / "crew.py",
        package_root / "cli.py",
        package_root / "cwe_taxonomy.py",
        package_root / "knowledge_loader.py",
        package_root / "schemas" / "models.py",
        repository_root / "mcp_servers" / "binql" / "server.py",
        repository_root / "knowledge" / "cwe-catalog.json",
    )
    digest = hashlib.sha256()
    for path in paths:
        digest.update(str(path.relative_to(repository_root)).encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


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
                proof_obligations=_change_obligations(candidate),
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
                            prior_hypotheses=tuple(state.hypothesis_ledger),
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
                        self._set_state(candidate, state, CandidateState.AGENT_ERROR)
                        self.observer.candidate_failed(
                            candidate, "agent_error", state.failure_reason
                        )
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
                    self._set_state(candidate, state, CandidateState.AGENT_ERROR)
                    break
                state.metrics.prompt_tokens += token_metrics.prompt_tokens
                state.metrics.completion_tokens += token_metrics.completion_tokens
                state.metrics.total_tokens += token_metrics.total_tokens
                if assessment.candidate_id != candidate.candidate_id:
                    self._set_state(candidate, state, CandidateState.AGENT_ERROR)
                    state.failure_category = "agent_error"
                    state.failure_reason = (
                        "Candidate assessment ID does not match the scheduled candidate"
                    )
                    self._checkpoint_unlocked()
                    break
                scope_error = self._assessment_scope_error(candidate, assessment)
                if scope_error:
                    self._set_state(candidate, state, CandidateState.AGENT_ERROR)
                    state.failure_category = "agent_error"
                    state.failure_reason = scope_error
                    self._checkpoint_unlocked()
                    break
                invalid_reference = self._invalid_static_evidence_reference(
                    candidate,
                    assessment,
                )
                if invalid_reference:
                    self._set_state(candidate, state, CandidateState.AGENT_ERROR)
                    state.failure_category = "agent_error"
                    state.failure_reason = invalid_reference
                    self._checkpoint_unlocked()
                    break
                ledger_error = self._merge_round_artifacts(
                    candidate,
                    state,
                    assessment,
                )
                if ledger_error:
                    state.failure_category = "agent_error"
                    state.failure_reason = ledger_error
                    if round_index + 1 < self.max_evidence_rounds:
                        self._set_state(
                            candidate,
                            state,
                            CandidateState.CONTEXT_READY,
                        )
                        self.observer.candidate_failed(
                            candidate,
                            "agent_error",
                            ledger_error,
                        )
                        self._checkpoint_unlocked()
                        continue
                    self._set_state(candidate, state, CandidateState.AGENT_ERROR)
                    self._checkpoint_unlocked()
                    break
                state.failure_category = ""
                state.failure_reason = ""
                self._apply_cvss(assessment)
                previous = self.assessments.get(candidate.candidate_id)
                assessment = self._merge_assessments(previous, assessment, state)
                self.assessments[candidate.candidate_id] = assessment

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
                    disposition = self._candidate_disposition(candidate, state)
                    if disposition == "non_security":
                        self._set_state(candidate, state, CandidateState.REJECTED)
                    elif disposition == "security_relevant":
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
                    self._set_state(candidate, state, CandidateState.VERIFIED)
                    state.evidence_requests = []
                    self._checkpoint_unlocked()
                    break

                pending = self._dedupe_requests(
                    list(assessment.evidence_requests) + provenance_requests,
                    candidate,
                )
                if not pending:
                    pending = self._derive_work_orders(candidate, assessment)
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
            with self._state_lock:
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
        return agent_errors + limitations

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
        known_hypotheses = {
            revision.hypothesis_id for revision in state.hypothesis_ledger
        }
        serialized_revisions = {
            json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            for revision in state.hypothesis_ledger
        }
        round_hypothesis_ids: set[str] = set()
        for hypothesis in assessment.weakness_hypotheses:
            revision = HypothesisRevision.model_validate(
                hypothesis.model_dump(mode="json")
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
                and revision.action in {"propose", "support", "supersede"}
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
            if (
                revision.action == "refute"
                and revision.hypothesis_id not in known_hypotheses
            ):
                return (
                    f"Refutation targets unknown hypothesis {revision.hypothesis_id}"
                )
            if revision.action == "supersede":
                unknown_superseded = sorted(
                    set(revision.supersedes) - known_hypotheses
                )
                if unknown_superseded:
                    return (
                        "Supersede revision references unknown hypotheses: "
                        + ", ".join(unknown_superseded)
                    )
            encoded = json.dumps(
                revision.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
            if encoded not in serialized_revisions:
                state.hypothesis_ledger.append(revision)
                serialized_revisions.add(encoded)
            known_hypotheses.add(revision.hypothesis_id)

        obligations = {
            obligation.obligation_id: obligation
            for obligation in state.proof_obligations
        }
        for hypothesis in assessment.weakness_hypotheses:
            if hypothesis.action not in {"propose", "support"}:
                continue
            requirements = {
                "root_cause": True,
                "primitive": bool(hypothesis.exploitation_primitive),
                "causal_chain": len(hypothesis.causal_chain) >= 2,
                "classification": False,
            }
            for kind, satisfied in requirements.items():
                obligation_id = hashlib.sha256(
                    (
                        f"{candidate.candidate_id}\0{hypothesis.hypothesis_id}"
                        f"\0{kind}"
                    ).encode("utf-8")
                ).hexdigest()[:24]
                obligation = obligations.get(obligation_id)
                if obligation is None:
                    obligation = ProofObligation(
                        obligation_id=obligation_id,
                        kind=cast(
                            Literal[
                                "root_cause",
                                "primitive",
                                "causal_chain",
                                "classification",
                            ],
                            kind,
                        ),
                        hypothesis_id=hypothesis.hypothesis_id,
                        description=(
                            f"Establish {kind.replace('_', ' ')} for hypothesis "
                            f"{hypothesis.hypothesis_id}."
                        ),
                    )
                    obligations[obligation_id] = obligation
                if hypothesis.action == "support" and satisfied:
                    obligation.status = "satisfied"
                    obligation.evidence_ids = list(hypothesis.evidence_ids)

        known_changes = {unit.change_id for unit in candidate.change_units}
        coverage_by_id = {
            coverage.change_id: coverage for coverage in state.change_coverage
        }
        round_coverage_ids: set[str] = set()
        for coverage in assessment.change_coverage:
            if coverage.change_id in round_coverage_ids:
                return (
                    f"Round contains multiple coverage records for "
                    f"{coverage.change_id}"
                )
            round_coverage_ids.add(coverage.change_id)
            if coverage.change_id not in known_changes:
                return f"Coverage references unknown semantic change {coverage.change_id}"
            unknown_evidence = sorted(
                set(coverage.evidence_ids) - available_evidence
            )
            if unknown_evidence:
                return (
                    f"Coverage for {coverage.change_id} references unknown evidence "
                    f"IDs: {', '.join(unknown_evidence)}"
                )
            if coverage.status != "unresolved" and not coverage.evidence_ids:
                return (
                    f"Coverage for {coverage.change_id} requires concrete evidence"
                )
            previous = coverage_by_id.get(coverage.change_id)
            if previous is None or CandidatePipeline._coverage_has_new_information(
                previous,
                coverage,
            ):
                coverage_by_id[coverage.change_id] = coverage
        state.change_coverage = [
            coverage_by_id[change_id] for change_id in sorted(coverage_by_id)
        ]

        coverage_status = {
            coverage.change_id: coverage for coverage in state.change_coverage
        }
        for obligation in state.proof_obligations:
            if obligation.kind != "change_coverage":
                continue
            change_coverage = coverage_status.get(obligation.change_id)
            if change_coverage is None or change_coverage.status == "unresolved":
                obligation.status = "open"
                obligation.evidence_ids = []
            else:
                obligation.status = "satisfied"
                obligation.evidence_ids = list(change_coverage.evidence_ids)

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
                if finding.cwe_id not in finding_hypothesis.candidate_cwe_ids:
                    return (
                        f"Finding CWE {finding.cwe_id} was not proposed by hypothesis "
                        f"{finding.hypothesis_id}"
                    )
                unknown_evidence = sorted(
                    set(adjudication.evidence_ids) - available_evidence
                )
                if unknown_evidence:
                    return (
                        f"CWE adjudication references unknown evidence IDs: "
                        f"{', '.join(unknown_evidence)}"
                    )
                classification_obligation = next(
                    (
                        obligation
                        for obligation in obligations.values()
                        if obligation.kind == "classification"
                        and obligation.hypothesis_id == finding.hypothesis_id
                    ),
                    None,
                )
                if classification_obligation is not None:
                    classification_obligation.status = "satisfied"
                    classification_obligation.evidence_ids = list(
                        adjudication.evidence_ids
                    )

        state.proof_obligations = [
            obligations[obligation_id] for obligation_id in sorted(obligations)
        ]
        state.metrics.evidence_records = len(state.evidence_ids)
        state.metrics.hypothesis_revisions = len(state.hypothesis_ledger)
        state.metrics.semantic_changes_covered = sum(
            coverage.status != "unresolved" for coverage in state.change_coverage
        )

        latest_hypotheses = CandidatePipeline._latest_hypothesis_actions(state)
        active_change_ids = {
            change_id
            for revision in latest_hypotheses.values()
            if revision.action in {"propose", "support"}
            for change_id in revision.change_ids
        }
        supported_change_ids = {
            coverage.change_id
            for coverage in state.change_coverage
            if coverage.status == "supports"
        }
        unsupported_changes = sorted(supported_change_ids - active_change_ids)
        if unsupported_changes:
            return (
                "Security-supporting changes require an active weakness hypothesis: "
                + ", ".join(unsupported_changes)
            )
        contradictory_changes = sorted({
            coverage.change_id
            for coverage in state.change_coverage
            if coverage.status == "non_security"
            and coverage.change_id in active_change_ids
        })
        if contradictory_changes:
            return (
                "Active weakness hypotheses reference non-security changes: "
                + ", ".join(contradictory_changes)
            )
        unresolved_changes = {
            coverage.change_id
            for coverage in state.change_coverage
            if coverage.status == "unresolved"
        }
        if unresolved_changes and not assessment.evidence_requests:
            return (
                "Unresolved semantic changes require a targeted evidence request: "
                + ", ".join(sorted(unresolved_changes))
            )

        state.progress_digest = hashlib.sha256(
            json.dumps(
                {
                    "hypotheses": [
                        revision.model_dump(mode="json")
                        for revision in state.hypothesis_ledger
                    ],
                    "coverage": [
                        coverage.model_dump(mode="json")
                        for coverage in state.change_coverage
                    ],
                    "evidence_ids": state.evidence_ids,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        return ""

    @staticmethod
    def _coverage_has_new_information(
        previous: ChangeCoverage,
        current: ChangeCoverage,
    ) -> bool:
        if previous.status == "unresolved" and current.status != "unresolved":
            return True
        return bool(set(current.evidence_ids) - set(previous.evidence_ids))

    @staticmethod
    def _latest_hypothesis_actions(
        state: CandidateWorkState,
    ) -> dict[str, HypothesisRevision]:
        latest: dict[str, HypothesisRevision] = {}
        for revision in state.hypothesis_ledger:
            latest[revision.hypothesis_id] = revision
            if revision.action == "supersede":
                for hypothesis_id in revision.supersedes:
                    latest[hypothesis_id] = HypothesisRevision(
                        hypothesis_id=hypothesis_id,
                        action="refute",
                        invariant=revision.invariant,
                        causal_operation=revision.causal_operation,
                        exploitation_primitive=revision.exploitation_primitive,
                        demonstrated_effect=revision.demonstrated_effect,
                        causal_chain=revision.causal_chain,
                        candidate_cwe_ids=revision.candidate_cwe_ids,
                        change_ids=revision.change_ids,
                        evidence_ids=revision.evidence_ids,
                        uncertainty=revision.uncertainty,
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
    def _finding_rank(finding: VulnerabilityFinding) -> tuple[int, int, int, float]:
        return (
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
        """Select the strongest admissible finding instead of the latest prose."""
        if previous is None:
            return current.model_copy(
                update={"change_coverage": list(state.change_coverage)}
            )

        latest_actions = CandidatePipeline._latest_hypothesis_actions(state)
        refuted = {
            hypothesis_id
            for hypothesis_id, revision in latest_actions.items()
            if revision.action == "refute"
        }
        findings: dict[tuple[str, ...], VulnerabilityFinding] = {}
        for finding in previous.findings + current.findings:
            if finding.hypothesis_id in refuted:
                continue
            key = CandidatePipeline._finding_key(finding)
            selected = findings.get(key)
            if selected is None or CandidatePipeline._finding_rank(
                finding
            ) > CandidatePipeline._finding_rank(selected):
                findings[key] = finding

        return CandidateAssessment(
            candidate_id=current.candidate_id,
            analyses=current.analyses or previous.analyses,
            findings=list(findings.values()),
            evidence_requests=current.evidence_requests,
            weakness_hypotheses=current.weakness_hypotheses,
            change_coverage=list(state.change_coverage),
            cwe_adjudications=(
                current.cwe_adjudications or previous.cwe_adjudications
            ),
        )

    @staticmethod
    def _candidate_disposition(
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
    ) -> CandidateDisposition:
        if not candidate.change_units:
            return "non_security"
        coverage = {item.change_id: item for item in state.change_coverage}
        expected_ids = {unit.change_id for unit in candidate.change_units}
        if expected_ids - coverage.keys():
            return "unresolved"
        statuses = {
            coverage[change_id].status for change_id in expected_ids
        }
        if "supports" in statuses:
            return "security_relevant"
        if statuses == {"non_security"}:
            return "non_security"
        return "unresolved"

    @staticmethod
    def _supported_gate_satisfied(
        assessment: CandidateAssessment,
        state: CandidateWorkState,
    ) -> bool:
        if not state.proof_obligations:
            return True
        change_obligations = [
            obligation
            for obligation in state.proof_obligations
            if obligation.kind == "change_coverage"
        ]
        if any(obligation.status != "satisfied" for obligation in change_obligations):
            return False
        latest = CandidatePipeline._latest_hypothesis_actions(state)
        adjudications = {
            adjudication.hypothesis_id: adjudication
            for adjudication in assessment.cwe_adjudications
        }
        claimed_changes: set[str] = set()
        for finding in assessment.findings:
            revision = latest.get(finding.hypothesis_id)
            adjudication = adjudications.get(finding.hypothesis_id)
            if (
                revision is None
                or revision.action != "support"
                or not revision.evidence_ids
                or adjudication is None
                or adjudication.selected_cwe_id != finding.cwe_id
            ):
                return False
            if claimed_changes.intersection(revision.change_ids):
                return False
            claimed_changes.update(revision.change_ids)
            coverage = {
                item.change_id: item.status for item in state.change_coverage
            }
            if any(coverage.get(change_id) != "supports" for change_id in revision.change_ids):
                return False
            finding_obligations = [
                obligation
                for obligation in state.proof_obligations
                if obligation.hypothesis_id == finding.hypothesis_id
            ]
            if not finding_obligations or any(
                obligation.status != "satisfied"
                for obligation in finding_obligations
            ):
                return False
        return True

    def require_complete(self) -> None:
        """Reject finalization while a candidate remains in a non-terminal state."""
        incomplete = [
            state
            for state in self.states.values()
            if state.state
            in {
                CandidateState.PENDING,
                CandidateState.CONTEXT_READY,
                CandidateState.INVESTIGATING,
            }
        ]
        if not incomplete:
            return
        details = "; ".join(
            f"{state.candidate_id}={state.state.value}: {state.failure_reason}"
            for state in incomplete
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
        state.value_flow_functions = sorted(
            set(state.value_flow_functions) | trace.value_flow_functions
        )

    @staticmethod
    def _invalid_static_evidence_reference(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
    ) -> str:
        available = {
            side.code_reference.evidence_id
            for side in (candidate.before, candidate.after)
            if side is not None and side.code_reference is not None
        }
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
        """Reject output that is not owned by the scheduled function pair."""
        identities = {
            (
                side.function_name,
                _canonical_address(side.function_address),
            )
            for side in (candidate.before, candidate.after)
            if side is not None and side.function_name and side.function_address
        }
        if not identities:
            return ""

        scoped_items = [
            ("analysis", item.function_name, item.function_address)
            for item in assessment.analyses
        ] + [
            ("finding", item.function_name, item.function_address)
            for item in assessment.findings
        ]
        for item_kind, function_name, function_address in scoped_items:
            identity = (
                function_name,
                _canonical_address(function_address),
            )
            if identity not in identities:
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
            if evidence.request.kind == "value_flow" and payload.get("edges"):
                state.value_flow_functions.append(
                    (
                        evidence.request.role,
                        payload["function_name"],
                        payload["function_address"],
                    )
                )

    def verified_direct_edges(self) -> frozenset[tuple[str, str, str, str, str]]:
        """Return persisted direct-edge provenance across all candidates."""
        return frozenset(
            edge for state in self.states.values() for edge in state.verified_direct_edges
        )

    def value_flow_functions(self) -> frozenset[tuple[str, str, str]]:
        """Return persisted value-flow provenance across all candidates."""
        return frozenset(
            evidence for state in self.states.values() for evidence in state.value_flow_functions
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
            ) or any(
                # Of the obligation kinds this pipeline actually creates
                # (change_coverage, root_cause, causal_chain, primitive,
                # classification), only causal_chain needs call-graph frontier
                # expansion to be discharged.
                obligation.status == "open"
                and obligation.kind == "causal_chain"
                for obligation in state.proof_obligations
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
            "semantic_changes_covered": sum(
                state.metrics.semantic_changes_covered for state in self.states.values()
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
        observed_flow_names = {
            name for role, name, _ in state.value_flow_functions if role == "before"
        }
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
                required_flow_names = {finding.function_name}
                if finding.source_function:
                    required_flow_names.add(finding.source_function)
                if finding.sink_function:
                    required_flow_names.add(finding.sink_function)
                for function_name in sorted(required_flow_names - observed_flow_names):
                    requests.append(
                        EvidenceRequest(
                            kind="value_flow",
                            role="before",
                            function_name_or_address=function_name,
                            reason=(
                                "The source/sink claim requires value-flow evidence for "
                                f"{function_name}."
                            ),
                        )
                    )
        return CandidatePipeline._dedupe_requests(requests)

    @staticmethod
    def _derive_work_orders(
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
    ) -> list[EvidenceRequest]:
        before_selector = candidate.before.function_address if candidate.before is not None else ""
        requests: list[EvidenceRequest] = []
        truncated_hunks = [hunk for hunk in candidate.diff_hunks if hunk.truncated]
        if before_selector and truncated_hunks:
            first_hunk = truncated_hunks[0]
            start_line = max(1, first_hunk.before_start - 10)
            line_count = min(
                200,
                max(1, first_hunk.before_end - start_line + 10),
            )
            requests.append(
                EvidenceRequest(
                    kind="code_slice",
                    role="before",
                    function_name_or_address=before_selector,
                    start_line=start_line,
                    line_count=line_count,
                    reason="The compact diff omits code needed to verify the proposed root cause.",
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
        if before_selector:
            requests.append(
                EvidenceRequest(
                    kind="type_context",
                    role="before",
                    function_name_or_address=before_selector,
                    reason="Parameter and local-variable types are required to assess controllability.",
                )
            )
        for finding in assessment.findings:
            if finding.source_function and finding.sink_function:
                requests.append(
                    EvidenceRequest(
                        kind="value_flow",
                        role="before",
                        function_name_or_address=before_selector,
                        reason="The claimed source-to-sink path requires typed value-flow evidence.",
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
        unique: dict[
            tuple[str, str, str, tuple[str, ...], str, int | None, int, int],
            EvidenceRequest,
        ] = {}
        completed_requests = CandidatePipeline._normalize_requests(
            [
                evidence.request
                for evidence in (
                    candidate.targeted_evidence if candidate is not None else []
                )
                if evidence.payload.get("status")
                in {"success", "unavailable", "unsupported"}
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
            "code_slice": 0,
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
    ) -> tuple[str, str, str, tuple[str, ...], str, int | None, int, int]:
        """Identify an immutable evidence query independently of its rationale."""
        return (
            request.kind,
            request.role,
            request.function_name_or_address,
            tuple(request.related_functions),
            request.paired_function_name_or_address,
            request.length,
            request.start_line,
            request.line_count,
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
