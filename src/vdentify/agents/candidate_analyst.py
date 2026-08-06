"""Evidence-first analyst for one isolated binary-diff candidate."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from crewai import Agent

from vdentify.config.llm_config import get_llm

ANALYSIS_SKILLS_ROOT = Path(__file__).resolve().parent.parent / "analysis_skills"
"""Per-family proof procedures, disclosed only when the analyst reaches for one.

The task template names the invariant families worth testing but not the proof
obligations each one carries. Stating all of them inline would put every family's
procedure in every candidate's prompt, so they are CrewAI skills instead: at agent
setup CrewAI lists each ``SKILL.md``'s name and description and offers a loader
tool, and only the procedure the analyst actually loads enters the prompt.

Lives inside the package so the path resolves from an installed wheel as well as
from a source checkout.
"""


def analysis_skill_contract() -> dict[str, str]:
    """Map each analysis skill's directory name to its verbatim ``SKILL.md``.

    Read by :func:`vdentify.agents.candidate_pipeline.candidate_analysis_contract_digest`.
    A skill's instructions are part of what the analyst was asked, so editing one
    has to invalidate cached investigations exactly as editing the task template
    does.
    """
    return {
        path.parent.name: path.read_text(encoding="utf-8")
        for path in sorted(ANALYSIS_SKILLS_ROOT.glob("*/SKILL.md"))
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


def create_candidate_analyst(
    tools: list,
    max_iter: int,
    verbose: bool,
    cache_handler: Any = None,
) -> Agent:
    """Create an analyst whose context is limited to one candidate.

    ``cache_handler`` is supplied by the caller so tool results survive past this
    agent. A crew builds its own handler per instance and one crew is built per
    candidate round, so the crew's handler expires with the round that created it and
    never answers the next round's repeat of the same call.
    """
    from crewai import Agent
    from crewai.tools.tool_failure import ToolFailurePolicy

    return Agent(
        role=CANDIDATE_ANALYST_ROLE,
        goal=CANDIDATE_ANALYST_GOAL,
        backstory=CANDIDATE_ANALYST_BACKSTORY,
        llm=get_llm("candidate_analyst"),
        tools=list(tools),
        skills=[ANALYSIS_SKILLS_ROOT],
        cache_handler=cache_handler,
        # Stated rather than inherited, because the alternative is wrong here: an
        # unavailable tool result is an evidence limitation the analyst has to
        # reason about and record in uncertainty, not a reason to abort the
        # candidate. WARN records the typed failure and lets it continue.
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
