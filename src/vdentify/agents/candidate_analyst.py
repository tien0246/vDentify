"""Evidence-first analyst for one isolated binary-diff candidate.

Per-family proof procedures are selected before one candidate is investigated.
The generic task stays independent of those procedures, and only selected skill
bodies reach the candidate's agent context. Skills live inside the package so their
paths resolve from an installed wheel as well as from a source checkout.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent

from vdentify.agents.analysis_skill_selection import (
    ANALYSIS_SKILLS_ROOT,
    analysis_skill_catalog,
)
from vdentify.config.llm_config import get_llm


def analysis_skill_contract(skill_ids: Iterable[str] | None = None) -> dict[str, str]:
    """Return exact selected skill contents for cache fingerprinting.

    ``None`` is catalog inspection for tests and diagnostics. An iterable, including
    an empty one, is candidate-local and contains no unrelated skill content.
    """
    catalog = analysis_skill_catalog()
    selected = sorted(catalog) if skill_ids is None else sorted(set(skill_ids))
    return {skill_id: catalog[skill_id].source_text for skill_id in selected}


def _crewai_skills(skill_ids: Iterable[str]) -> list:
    """Offer only selected procedures, each still at metadata disclosure.

    CrewAI skills are progressive. ``discover_skills`` returns them at METADATA
    level — name and description only — and ``Agent.set_skills`` preserves that
    level for pre-loaded skills, then attaches a loader tool so the procedure the
    analyst actually reaches for is the only one that enters the prompt. Calling
    ``activate_skill`` here instead promoted every selected procedure to
    INSTRUCTIONS, which CrewAI renders into the prompt on every execution: the
    contract that a procedure is disclosed when it is chosen was replaced by four
    full procedures in every round's context.

    Selection narrows which procedures are offered. It is not a decision that one
    of them applies, so it must not disclose one either.
    """
    from crewai.skills import discover_skills

    selected = set(skill_ids)
    discovered = {
        skill.frontmatter.name: skill
        for skill in discover_skills(ANALYSIS_SKILLS_ROOT)
    }
    unknown = sorted(selected - set(discovered))
    if unknown:
        raise ValueError(f"Unknown analysis skills: {', '.join(unknown)}")
    return [discovered[skill_id] for skill_id in sorted(selected)]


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
    "Treat added, removed, and modified operations as evidence whose semantics and "
    "effect must be established before drawing a conclusion. "
    "Diff hunks and graph deltas are "
    "primary evidence. Full pseudocode remains outside the prompt. Use "
    "get_pseudocode to retrieve the complete body when it resolves a concrete "
    "question, get_function_types for declared type, width, storage, and signature "
    "parameter position, list_local_def_use_edges to find which instruction pairs one "
    "storage location connects, check_local_microcode_def_use to confirm one such "
    "pair, and verify_call_chain for an ordered reachability chain. "
    "get_function_types establishes no external influence, structure field identity, "
    "ownership, lifetime, or alias relationship; establish those from the operations "
    "themselves. Treat only assembly_direct_xref provenance "
    "as direct machine-level verification; preserve Hex-Rays-only edges as "
    "weaker resolved evidence. Resolve address-like constants with read_memory "
    "and get_address_references. Request get_assembly_diff only when the "
    "pseudocode delta is absent or ambiguous. Prefer bounded microcode for "
    "transformed operations when available, but use assembly when Hex-Rays "
    "analysis failed or exact machine semantics matter. An unavailable, unsupported, or "
    "empty def-use result is an evidence limitation, not proof that no flow exists. "
    "A def-use edge is local to one block: it does not join across blocks, resolve a "
    "memory alias, or relate an argument to a callee parameter. "
    "Tool failures include structured reasons and remediation. Correct a retryable "
    "request when possible, and revise claims that depend on unavailable evidence. "
    "Never infer value flow from call adjacency. "
    f"{FUNCTION_BODY_EVIDENCE_RULE} "
    "All conclusions must be derived from static binary evidence."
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


def _analyst_planning_config():
    from crewai.agent.planning_config import PlanningConfig

    return PlanningConfig(
        max_steps=8,
        max_step_iterations=4,
        max_replans=1,
        max_attempts=2,
    )


def create_candidate_analyst(
    tools: list,
    max_iter: int,
    verbose: bool,
    selected_skill_ids: Iterable[str] = (),
) -> Agent:
    """Create an analyst whose context is limited to one candidate."""
    from crewai import Agent
    from crewai.tools.tool_failure import ToolFailurePolicy

    return Agent(
        role=CANDIDATE_ANALYST_ROLE,
        goal=CANDIDATE_ANALYST_GOAL,
        backstory=CANDIDATE_ANALYST_BACKSTORY,
        llm=get_llm("candidate_analyst"),
        tools=list(tools),
        skills=_crewai_skills(selected_skill_ids) or None,
        tool_failure_policy=ToolFailurePolicy.WARN,
        planning=True,
        planning_config=_analyst_planning_config(),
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
