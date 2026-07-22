"""Projection of candidate-pipeline callbacks into structured runtime events."""

from __future__ import annotations

import threading

from patchpoc.runtime.event_context import event_scope
from patchpoc.runtime.event_sink import emit_event
from patchpoc.runtime.events import (
    EventCategory,
    EventGroup,
    EventStatus,
    build_scope_id,
)
from patchpoc.schemas.models import (
    CandidateAssessment,
    CandidateState,
    CandidateWorkState,
    EvidenceRequest,
    FunctionEvidencePair,
    TargetedEvidence,
)


class EventCandidatePipelineObserver:
    """Emit work-unit lifecycle events without changing pipeline semantics."""

    def __init__(
        self,
        *,
        run_id: str,
        pipeline_group: str,
        frontier_round: int | None = None,
    ) -> None:
        self.run_id = run_id
        self.pipeline_group = pipeline_group
        self.frontier_round = frontier_round
        self.group = (
            EventGroup.FRONTIER if frontier_round is not None else EventGroup.INITIAL
        )
        self._created_scopes: set[str] = set()
        self._rounds: dict[str, int] = {}
        self._lock = threading.Lock()

    def scope_id(
        self, candidate_id: str, stage: str, round_number: int
    ) -> str:
        candidate_scope = build_scope_id(
            "candidate", candidate_id, stage, f"r{round_number}"
        )
        if self.frontier_round is None:
            return candidate_scope
        return build_scope_id(
            "frontier",
            self.frontier_round,
            "candidate",
            candidate_id,
            stage,
            f"r{round_number}",
        )

    def _scope(
        self, candidate: FunctionEvidencePair, stage: str, round_number: int
    ):
        return event_scope(
            run_id=self.run_id,
            scope_id=self.scope_id(candidate.candidate_id, stage, round_number),
            parent_scope_id=None,
            group=self.group,
            candidate_id=candidate.candidate_id,
            frontier_round=self.frontier_round,
            analysis_round=round_number,
            stage=stage,
        )

    def _ensure_created(
        self, candidate: FunctionEvidencePair, stage: str, round_number: int
    ) -> None:
        scope_id = self.scope_id(candidate.candidate_id, stage, round_number)
        with self._lock:
            if scope_id in self._created_scopes:
                return
            self._created_scopes.add(scope_id)
        with self._scope(candidate, stage, round_number):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="scope.created",
                status=EventStatus.PENDING,
                message=f"{stage.replace('_', ' ').title()} R{round_number}",
                data={
                    "stage": stage,
                    "round": round_number,
                    "frontier_round": self.frontier_round,
                    "pipeline_group": self.pipeline_group,
                },
            )

    def candidate_started(
        self,
        candidate: FunctionEvidencePair,
        state: CandidateWorkState,
        round_number: int,
    ) -> None:
        with self._lock:
            self._rounds[candidate.candidate_id] = round_number
        self._ensure_created(candidate, "investigation", round_number)

    def work_orders_started(
        self,
        candidate: FunctionEvidencePair,
        requests: tuple[EvidenceRequest, ...],
        round_number: int,
    ) -> None:
        self._ensure_created(candidate, "work-orders", round_number)
        with self._scope(candidate, "work-orders", round_number):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="scope.started",
                status=EventStatus.RUNNING,
                message=f"Executing {len(requests)} work orders",
                data={"request_count": len(requests)},
            )

    def work_orders_completed(
        self,
        candidate: FunctionEvidencePair,
        results: list[TargetedEvidence],
        round_number: int,
    ) -> None:
        with self._scope(candidate, "work-orders", round_number):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="scope.completed",
                status=EventStatus.COMPLETED,
                message=f"Completed {len(results)} work orders",
                data={"result_count": len(results)},
            )

    def analysis_started(
        self, candidate: FunctionEvidencePair, round_number: int
    ) -> None:
        self._ensure_created(candidate, "investigation", round_number)
        with self._scope(candidate, "investigation", round_number):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="scope.started",
                status=EventStatus.RUNNING,
                message=f"Analyzing candidate R{round_number}",
            )

    def analysis_completed(
        self,
        candidate: FunctionEvidencePair,
        assessment: CandidateAssessment,
        round_number: int,
    ) -> None:
        with self._scope(candidate, "investigation", round_number):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="scope.completed",
                status=EventStatus.COMPLETED,
                message=f"Candidate analysis R{round_number} completed",
                data={"finding_count": len(assessment.findings)},
            )

    def candidate_state_changed(
        self,
        candidate: FunctionEvidencePair,
        old_state: CandidateState,
        new_state: CandidateState,
    ) -> None:
        with self._lock:
            round_number = self._rounds.get(candidate.candidate_id, 1)
        with event_scope(
            run_id=self.run_id,
            scope_id=self.scope_id(candidate.candidate_id, "investigation", round_number),
            parent_scope_id=None,
            group=self.group,
            candidate_id=candidate.candidate_id,
            frontier_round=self.frontier_round,
            stage="candidate",
        ):
            emit_event(
                category=EventCategory.LIFECYCLE,
                name="candidate.state",
                status=(
                    EventStatus.FAILED
                    if new_state is CandidateState.AGENT_ERROR
                    else EventStatus.COMPLETED
                    if new_state
                    in {
                        CandidateState.VERIFIED,
                        CandidateState.REJECTED,
                        CandidateState.INSUFFICIENT,
                    }
                    else EventStatus.RUNNING
                ),
                message=f"{old_state.value} → {new_state.value}",
                data={"old_state": old_state.value, "new_state": new_state.value},
            )

    def candidate_failed(
        self, candidate: FunctionEvidencePair, category: str, reason: str
    ) -> None:
        with self._lock:
            round_number = self._rounds.get(candidate.candidate_id, 1)
        with event_scope(
            run_id=self.run_id,
            scope_id=self.scope_id(candidate.candidate_id, "investigation", round_number),
            parent_scope_id=None,
            group=self.group,
            candidate_id=candidate.candidate_id,
            frontier_round=self.frontier_round,
            stage="candidate",
        ):
            emit_event(
                category=EventCategory.DIAGNOSTIC,
                name="diagnostic.error",
                status=EventStatus.FAILED,
                message=reason,
                data={"failure_category": category},
            )

    def checkpoint_ready(
        self, candidate: FunctionEvidencePair, round_number: int, assessment_path: str
    ) -> None:
        """Tell the frontend this candidate's own checkpoint files are ready.

        Fired once per candidate, right as it reaches VERIFIED/REJECTED/
        INSUFFICIENT/AGENT_ERROR — not batched until every candidate in the
        run finishes, so the Result tab can show whichever candidates are
        already done instead of waiting for the slowest one in the batch.
        `assessment_path` is the pipeline's own checkpoint filename — the
        initial pipeline writes "analysis-state.json", but each frontier
        expansion round writes its own "analysis-state-expand-N.json".
        """
        with self._scope(candidate, "classification", round_number):
            emit_event(
                category=EventCategory.ARTIFACT,
                name="artifact.ready",
                status=EventStatus.COMPLETED,
                message="Candidate checkpoint ready",
                data={
                    "artifact_type": "candidate_assessment",
                    "path": assessment_path,
                    "candidate_id": candidate.candidate_id,
                },
            )
            emit_event(
                category=EventCategory.ARTIFACT,
                name="artifact.ready",
                status=EventStatus.COMPLETED,
                message="Candidate investigation ready",
                data={
                    "artifact_type": "candidate_investigation",
                    "path": "investigation-state.json",
                    "candidate_id": candidate.candidate_id,
                },
            )
