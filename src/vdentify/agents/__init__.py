"""CrewAI agents used by the evidence-first candidate pipeline."""

from vdentify.agents.candidate_analyst import (
    create_candidate_analyst,
    create_candidate_classifier,
)

__all__ = [
    "create_candidate_analyst",
    "create_candidate_classifier",
]
