"""Per-candidate evidence analysis and targeted refinement orchestration."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from patchpoc.cvss import calculate_cvss31, severity_for_score
from patchpoc.schemas.models import (
    CandidateAssessment,
    CandidateRunMetrics,
    CandidateState,
    CandidateWorkState,
    EvidenceRequest,
    FunctionEvidencePair,
    TargetedEvidence,
)

CandidateAnalyzer = Callable[
    [FunctionEvidencePair, tuple[EvidenceRequest, ...]],
    tuple[CandidateAssessment, CandidateRunMetrics],
]
WorkOrderExecutor = Callable[
    [tuple[EvidenceRequest, ...]],
    list[TargetedEvidence],
]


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
                    thread_name_prefix="patchpoc-candidate",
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
                                state.state = CandidateState.AGENT_ERROR
                                state.failure_category = "agent_error"
                                state.failure_reason = (f"{type(error).__name__}: {error}")[:1000]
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
                state.state = CandidateState.CONTEXT_READY
                state.failure_category = ""
                state.failure_reason = ""
            candidate.targeted_evidence = list(state.targeted_evidence)
            requests = tuple(self._normalize_requests(state.evidence_requests))
            state.evidence_requests = list(requests)
            self._checkpoint_unlocked()
        for round_index in range(self.max_evidence_rounds):
            if requests:
                if self.work_order_executor is None:
                    with self._state_lock:
                        state.state = CandidateState.INSUFFICIENT
                        state.failure_category = "pipeline_limitation"
                        state.failure_reason = "No targeted work-order executor is configured"
                        self._checkpoint_unlocked()
                    break
                work_started = time.monotonic()
                try:
                    targeted_evidence = self.work_order_executor(requests)
                except Exception as error:
                    with self._state_lock:
                        state.state = CandidateState.INSUFFICIENT
                        state.failure_category = "pipeline_limitation"
                        state.failure_reason = (f"{type(error).__name__}: {error}")[:1000]
                        state.metrics.elapsed_seconds += time.monotonic() - work_started
                        self._checkpoint_unlocked()
                    break
                else:
                    with self._state_lock:
                        state.metrics.elapsed_seconds += time.monotonic() - work_started
                        state.metrics.tool_calls += len(targeted_evidence)
                        candidate.targeted_evidence.extend(targeted_evidence)
                        state.targeted_evidence.extend(targeted_evidence)
                        self._record_targeted_provenance(state, targeted_evidence)
                        state.completed_work_orders.extend(
                            f"{request.kind}:{request.role}:{request.function_name_or_address}"
                            for request in requests
                        )
                        state.evidence_requests = []
                        requests = ()
                        self._checkpoint_unlocked()
            with self._state_lock:
                state.state = CandidateState.INVESTIGATING
                self._checkpoint_unlocked()
            from patchpoc.agents.llm_hooks import capture_tool_trace

            started = time.monotonic()
            assessment = None
            token_metrics = None
            with capture_tool_trace() as trace:
                try:
                    assessment, token_metrics = analyzer(candidate, requests)
                except Exception as error:
                    with self._state_lock:
                        state.metrics.rounds += 1
                        state.metrics.elapsed_seconds += time.monotonic() - started
                        state.metrics.tool_calls += trace.tool_calls
                        self._capture_hook_provenance(state, trace)
                        state.failure_category = "agent_error"
                        state.failure_reason = (f"{type(error).__name__}: {error}")[:1000]
                        if round_index + 1 < self.max_evidence_rounds:
                            state.state = CandidateState.CONTEXT_READY
                            self._checkpoint_unlocked()
                            continue
                        state.state = CandidateState.AGENT_ERROR
                        self._checkpoint_unlocked()
                    break
            with self._state_lock:
                state.metrics.rounds += 1
                state.metrics.elapsed_seconds += time.monotonic() - started
                state.metrics.tool_calls += trace.tool_calls
                self._capture_hook_provenance(state, trace)
                if assessment is None or token_metrics is None:
                    state.failure_category = "agent_error"
                    state.state = CandidateState.AGENT_ERROR
                    break
                state.metrics.prompt_tokens += token_metrics.prompt_tokens
                state.metrics.completion_tokens += token_metrics.completion_tokens
                state.metrics.total_tokens += token_metrics.total_tokens
                if assessment.candidate_id != candidate.candidate_id:
                    state.state = CandidateState.AGENT_ERROR
                    state.failure_category = "agent_error"
                    state.failure_reason = (
                        "Candidate assessment ID does not match the scheduled candidate"
                    )
                    self._checkpoint_unlocked()
                    break
                invalid_reference = self._invalid_static_evidence_reference(
                    candidate,
                    assessment,
                )
                if invalid_reference:
                    state.state = CandidateState.AGENT_ERROR
                    state.failure_category = "agent_error"
                    state.failure_reason = invalid_reference
                    self._checkpoint_unlocked()
                    break
                state.failure_category = ""
                state.failure_reason = ""
                self._apply_cvss(assessment)
                self.assessments[candidate.candidate_id] = assessment

                if not assessment.findings:
                    state.state = CandidateState.REJECTED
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
                    state.state = CandidateState.VERIFIED
                    state.evidence_requests = []
                    self._checkpoint_unlocked()
                    break

                pending = self._dedupe_requests(
                    list(assessment.evidence_requests) + provenance_requests
                )
                if not pending:
                    pending = self._derive_work_orders(candidate, assessment)
                state.evidence_requests = pending
                if not pending:
                    state.state = CandidateState.INSUFFICIENT
                    state.failure_category = "pipeline_limitation"
                    state.failure_reason = "No targeted evidence request can close the gap"
                    self._checkpoint_unlocked()
                    break
                requests = tuple(pending)
                self._checkpoint_unlocked()
        else:
            with self._state_lock:
                state.state = CandidateState.INSUFFICIENT
                state.failure_category = "pipeline_limitation"
                state.failure_reason = "Evidence rounds exhausted without verification"
                self._checkpoint_unlocked()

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
        payload = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        if payload.get("version") != 1:
            raise RuntimeError("Candidate checkpoint version is incompatible")
        saved_digest = payload.get("evidence_digest")
        if (
            saved_digest != self.evidence_digest
            and saved_digest not in self.compatible_evidence_digests
        ):
            raise RuntimeError("Candidate checkpoint does not match current evidence")
        saved_states = payload.get("states", {})
        saved_assessments = payload.get("assessments", {})
        for candidate_id in self.states:
            saved_state = saved_states.get(candidate_id)
            if saved_state is not None:
                self.states[candidate_id] = CandidateWorkState.model_validate(saved_state)
            saved_assessment = saved_assessments.get(candidate_id)
            if saved_assessment is not None:
                self.assessments[candidate_id] = CandidateAssessment.model_validate(
                    saved_assessment
                )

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
        if before_selector and (
            candidate.has_more_diff_hunks or any(hunk.truncated for hunk in candidate.diff_hunks)
        ):
            requests.append(
                EvidenceRequest(
                    kind="code_slice",
                    role="before",
                    function_name_or_address=before_selector,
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
        return CandidatePipeline._dedupe_requests(requests)

    @staticmethod
    def _normalize_requests(requests: list[EvidenceRequest]) -> list[EvidenceRequest]:
        """Convert incomplete chain requests into explicit graph discovery."""
        normalized: list[EvidenceRequest] = []
        for request in requests:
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
    def _dedupe_requests(requests: list[EvidenceRequest]) -> list[EvidenceRequest]:
        requests = CandidatePipeline._normalize_requests(requests)
        unique: dict[
            tuple[str, str, str, tuple[str, ...], str, int | None],
            EvidenceRequest,
        ] = {}
        for request in requests:
            key = (
                request.kind,
                request.role,
                request.function_name_or_address,
                tuple(request.related_functions),
                request.paired_function_name_or_address,
                request.length,
            )
            unique[key] = request
        return list(unique.values())

    def _checkpoint(self) -> None:
        with self._state_lock:
            self._checkpoint_unlocked()

    def _checkpoint_unlocked(self) -> None:
        """Write one state snapshot while ``_state_lock`` is held."""
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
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
