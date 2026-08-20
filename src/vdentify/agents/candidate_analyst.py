"""Evidence-first analyst for one isolated binary-diff candidate.

Repository-owned proof procedures remain discoverable at metadata level and are loaded
on demand when the evidence indicates a relevant family.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent

from vdentify.agents.analysis_skill_selection import analysis_skill_catalog
from vdentify.config.llm_config import get_llm


def analysis_skill_contract() -> dict[str, str]:
    """Return every procedure the analyst can reach, for cache fingerprinting.

    The whole catalog is attached at metadata level, so any procedure can be loaded
    on demand. The cache digest therefore covers the complete catalog rather than a
    preselected subset.
    """
    return {
        skill_id: skill.content_digest
        for skill_id, skill in sorted(analysis_skill_catalog().items())
    }


FUNCTION_BODY_EVIDENCE_RULE = (
    "Before assigning a function a purpose, produced object, ownership rule, allocation "
    "behavior, growth behavior, validation behavior, or lifetime effect, inspect body "
    "evidence for that same function. A function name, address, call edge, caller body, "
    "callee list, cross-reference, or argument shape is not body evidence for the callee. "
    "Request its complete pseudocode when it is not already supplied. If "
    "pseudocode is unavailable, use microcode or assembly and identify that representation "
    "in the reasoning. If no body representation is available, leave the claim unresolved."
)


CANDIDATE_ANALYST_ROLE = "Binary Patch Evidence Analyst"

CANDIDATE_ANALYST_GOAL = (
    "Determine whether one compact binary patch candidate contains a "
    "code-supported vulnerability, requesting only evidence needed to "
    "resolve a named gap."
)

CANDIDATE_ANALYST_BACKSTORY = (
    "You analyze one candidate at a time. Compare the before side with the after side "
    "without assuming that either side is vulnerable, fixed, or security-relevant. "
    "Treat changed operations as observations whose identity, ordering, semantics, and "
    "effect must be established. Use each tool only for the relation its description "
    "guarantees; no call, control-flow, or local def-use edge proves a stronger "
    "semantic relation. Tool unavailability and bounded negative results are evidence "
    "gaps, not proof of absence. Request only evidence that closes a named gap, and "
    "preserve uncertainty when no available representation closes it. "
    f"{FUNCTION_BODY_EVIDENCE_RULE} "
    "Keep competing procedure hypotheses separate until their distinguishing proof "
    "obligations are resolved. A procedure you load stays in context for the rest of "
    "this round: loading it again returns the same text and spends an iteration you "
    "need for the analysis, and walking the catalog to read every procedure spends the "
    "round without reading any evidence. Load a procedure when observed operations "
    "raise its question, then answer that question from the evidence. All conclusions "
    "must be derived from static binary evidence."
)


def candidate_analyst_prompt_contract() -> dict[str, str]:
    """Return the analyst's static prompt surface for cache fingerprinting.

    Read by :func:`vdentify.agents.candidate_pipeline.candidate_analysis_contract_digest`
    so a reworded instruction invalidates cached investigations, without a CrewAI
    ``Agent`` — and therefore an LLM connection — having to be constructed.
    """
    return {
        "role": CANDIDATE_ANALYST_ROLE,
        "goal": CANDIDATE_ANALYST_GOAL,
        "backstory": CANDIDATE_ANALYST_BACKSTORY,
    }


def create_candidate_analyst(
    max_iter: int,
    verbose: bool,
) -> Agent:
    """Create an analyst whose context is limited to one candidate.

    No tools. This stage is a planner, not a tool user: the analyst reasons over the
    evidence it was given and names what else it needs as typed EvidenceRequest records,
    which the pipeline executes against the MCP servers between rounds. The parameter
    that used to carry a tool list was always passed an empty one, which made the
    architecture look broken in the logs — every request recorded ``tools=[]`` — when it
    was working exactly as designed.

    No planning. Enabling it swaps CrewAI's executor for the experimental one,
    which decomposes the task into steps and asks for the typed result only in a
    final one. This stage's work does not divide that way: the evidence it needs
    is discovered while analysing, so the steps were spent gathering and the
    finalization arrived with nothing to convert. A measured run on one candidate
    took 130 steps and 2.1M tokens and its own planner recorded the outcome twice
    — "an exploratory evidence dump rather than the requested final structured
    analysis" — producing no hypothesis at all. The default executor asks for the
    typed output on every iteration, which is the contract this task is written
    against.
    """
    from crewai import Agent
    from crewai.tools.tool_failure import ToolFailurePolicy

    return Agent(
        role=CANDIDATE_ANALYST_ROLE,
        goal=CANDIDATE_ANALYST_GOAL,
        backstory=CANDIDATE_ANALYST_BACKSTORY,
        llm=get_llm("candidate_analyst"),
        tools=[],
        # No CrewAI skills tool. Exposing the catalog as a loadable tool turned each
        # round into a load loop: one measured candidate issued load_skill for the same
        # procedure thirty times and emitted no analysis, another walked all fifteen
        # procedures repeatedly, and both ended their rounds having requested no
        # evidence at all. Procedures now reach the prompt deterministically — the
        # catalog's activation descriptions always, and the full obligations of any
        # procedure a hypothesis named in an earlier round.
        tool_failure_policy=ToolFailurePolicy.WARN,
        max_iter=max_iter,
        verbose=verbose,
        allow_delegation=False,
    )


def create_candidate_classifier(max_iter: int, verbose: bool) -> Agent:
    """Create a taxonomy classifier that cannot acquire or alter code evidence."""
    from crewai import Agent

    return Agent(
        role="Evidence-Grounded Weakness Classifier",
        goal=(
            "Compare evidence-derived weakness hypotheses with a scoped CWE taxonomy "
            "reference and produce a schema-valid candidate classification."
        ),
        backstory=(
            "You classify only after a separate analyst has investigated the binary "
            "diff. The supplied taxonomy reference is contextual metadata, not code "
            "evidence. Compare candidate definitions and relationships against the "
            "recorded invariant, causal operation, demonstrated effect, constraints, "
            "and uncertainty. Do not infer a classification from syntax, API names, "
            "patch shape, product identity, or consequence alone. You have no tools "
            "and must request additional evidence explicitly rather than inventing it."
        ),
        llm=get_llm("candidate_analyst"),
        tools=[],
        max_iter=max_iter,
        verbose=verbose,
        allow_delegation=False,
    )
