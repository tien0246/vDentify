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
from typing import Literal, Protocol

from vdentify.cvss import calculate_cvss31, severity_for_score
from vdentify.schemas.models import (
    CandidateAssessment,
    CandidateInvestigation,
    CandidateRunMetrics,
    CandidateState,
    CandidateWorkState,
    EvidenceRequest,
    FunctionEvidencePair,
    TargetedEvidence,
)


@dataclass(frozen=True)
class CandidateAnalysisCall:
    """One deterministic analyzer invocation and its pipeline coordinates."""

    candidate: FunctionEvidencePair
    work_orders: tuple[EvidenceRequest, ...]
    round_number: int
    pipeline_group: str
    frontier_round: int | None


CandidateAnalyzer = Callable[
    [CandidateAnalysisCall],
    tuple[CandidateAssessment, CandidateRunMetrics],
]
WorkOrderExecutor = Callable[
    [tuple[EvidenceRequest, ...]],
    list[TargetedEvidence],
]

logger = logging.getLogger(__name__)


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
    def _key(candidate: FunctionEvidencePair) -> str:
        payload = candidate.model_dump(mode="json")
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def get(self, candidate: FunctionEvidencePair) -> CandidateInvestigation | None:
        with self._lock:
            payload = self._entries.get(self._key(candidate))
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
    ) -> None:
        if investigation.candidate_id != candidate.candidate_id:
            raise ValueError("Investigation ID does not match candidate ID")
        with self._lock:
            self._entries[self._key(candidate)] = investigation.model_dump(mode="json")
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
                        state.metrics.elapsed_seconds += time.monotonic() - work_started
                        state.metrics.tool_calls += len(targeted_evidence)
                        candidate.targeted_evidence.extend(targeted_evidence)
                        state.targeted_evidence.extend(targeted_evidence)
                        self._record_targeted_provenance(state, targeted_evidence)
                        state.completed_work_orders.extend(
                            f"{evidence.request.kind}:{evidence.request.role}:"
                            f"{evidence.request.function_name_or_address}"
                            for evidence in targeted_evidence
                            if evidence.payload.get("status") == "success"
                        )
                        state.evidence_requests = []
                        requests = ()
                        self._checkpoint_unlocked()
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
                state.failure_category = ""
                state.failure_reason = ""
                self._apply_cvss(assessment)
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
                    self._set_state(candidate, state, CandidateState.REJECTED)
                    state.evidence_requests = []
                    self._checkpoint_unlocked()
                    break
                provenance_requests = self._derive_provenance_work_orders(
                    assessment,
                    state,
                )
                if (
                    all(finding.verified for finding in assessment.findings)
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
                    self._set_state(candidate, state, CandidateState.INSUFFICIENT)
                    state.failure_category = "pipeline_limitation"
                    state.failure_reason = "No targeted evidence request can close the gap"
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

        Insufficient assessments retain concrete hypotheses, but they can only be
        published as suspected findings. Agent-output failures never contribute a
        stale assessment to the vulnerability report.
        """
        reportable = []
        for candidate in self.candidates:
            state = self.states[candidate.candidate_id]
            assessment = self.assessments.get(candidate.candidate_id)
            if assessment is None or state.state not in {
                CandidateState.VERIFIED,
                CandidateState.REJECTED,
                CandidateState.INSUFFICIENT,
            }:
                continue
            if state.state is CandidateState.INSUFFICIENT:
                assessment = assessment.model_copy(deep=True)
                for finding in assessment.findings:
                    finding.verified = False
                    finding.verification_evidence = ""
            reportable.append(assessment)
        return reportable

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
                CandidatePipeline._canonical_address(side.function_address),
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
                CandidatePipeline._canonical_address(function_address),
            )
            if identity not in identities:
                return (
                    f"Candidate {candidate.candidate_id} returned {item_kind} for "
                    f"out-of-scope function {function_name}@{function_address}"
                )
        return ""

    @staticmethod
    def _canonical_address(address: str) -> str:
        try:
            return hex(int(address, 16))
        except ValueError:
            return address.strip().lower()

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
        for finding in assessment.findings:
            finding.cvss_estimate = calculate_cvss31(finding.cvss_metrics)
            finding.severity = severity_for_score(finding.cvss_estimate)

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
        return list(unique.values())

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
