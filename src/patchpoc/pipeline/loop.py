"""Quality-gated analysis loop using the new pipeline."""

from __future__ import annotations

import logging
from typing import Any

from patchpoc.schemas.models import AnalysisContext

logger = logging.getLogger(__name__)


class LoopConfig:
    """Configuration for the analysis loop."""

    def __init__(
        self,
        max_iterations: int = 3,
        accept_threshold: float = 0.7,
        convergence_window: int = 2,
    ):
        self.max_iterations = max_iterations
        self.accept_threshold = accept_threshold
        self.convergence_window = convergence_window


class AnalysisLoop:
    """Quality-gated analysis loop.

    Runs the crew, scores output, and iterates until quality threshold
    is met or convergence is detected.
    """

    def __init__(
        self,
        config: LoopConfig,
        context: AnalysisContext,
        **crew_kwargs: Any,
    ):
        self.config = config
        self.context = context
        self.crew_kwargs = crew_kwargs
        self._best_result: Any = None
        self._best_score: float = -1.0
        self._scores: list[float] = []

    def run(self) -> Any:
        """Execute the analysis loop. Returns the best result."""
        from patchpoc.pipeline.crew import create_analysis_crew

        cve_mode = bool(self.context.cve_id)

        for iteration in range(1, self.config.max_iterations + 1):
            self.context.iteration = iteration
            logger.info(
                "Loop iteration %d/%d", iteration, self.config.max_iterations
            )

            crew = create_analysis_crew(
                cve_mode=cve_mode,
                **self.crew_kwargs,
            )

            inputs = {
                "vuln_db": self.context.vuln_db,
                "patched_db": self.context.patched_db,
                "cve_id": self.context.cve_id,
                "cve_context": "",
            }

            try:
                result = crew.kickoff(inputs=inputs)
            except Exception:
                logger.warning("Iteration %d failed", iteration, exc_info=True)
                if self._best_result is not None:
                    break
                continue

            # Score and track
            score = self._score_result(result)
            self._scores.append(score)

            if score > self._best_score:
                self._best_score = score
                self._best_result = result

            self.context.quality_score = self._best_score

            # Check termination conditions
            if score >= self.config.accept_threshold:
                logger.info(
                    "Quality threshold met: %.2f >= %.2f",
                    score,
                    self.config.accept_threshold,
                )
                break

            if self._has_converged():
                logger.info("Findings converged after %d iterations", iteration)
                break

        return self._best_result

    def _score_result(self, result: Any) -> float:
        """Score a crew result on quality."""
        from patchpoc.agents.analysis_loop import score_report
        from patchpoc.schemas.models import VulnerabilityReport

        report = None
        pydantic_out = getattr(result, "pydantic", None)
        if isinstance(pydantic_out, VulnerabilityReport):
            report = pydantic_out

        if report is None:
            return 0.0

        qs = score_report(report, has_cve=bool(self.context.cve_id))
        return qs.score

    def _has_converged(self) -> bool:
        """Check if scores have plateaued."""
        w = self.config.convergence_window
        if len(self._scores) < w + 1:
            return False
        recent = self._scores[-w:]
        earlier = max(self._scores[:-w])
        return (max(recent) - earlier) < 0.05
