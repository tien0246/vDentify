"""Evidence-first analyst for one isolated binary-diff candidate."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent

from vdentify.config.llm_config import get_llm


def create_candidate_analyst(tools: list, max_iter: int, verbose: bool) -> "Agent":
    """Create an analyst whose context is limited to one candidate."""
    from crewai import Agent

    return Agent(
        role="Binary Patch Evidence Analyst",
        goal=(
            "Determine whether one compact binary patch candidate contains a "
            "code-supported vulnerability, requesting only evidence needed to "
            "resolve a named gap."
        ),
        backstory=(
            "You analyze one candidate at a time. Diff hunks and graph deltas are "
            "primary evidence. Full pseudocode remains outside the prompt. Use "
            "get_code_slice for the smallest omitted range that resolves a concrete "
            "question, get_function_types for controllability, "
            "trace_value_flow for typed microcode def-use evidence, and verify_call_chain for an "
            "ordered reachability chain. Treat only assembly_direct_xref provenance "
            "as direct machine-level verification; preserve Hex-Rays-only edges as "
            "weaker resolved evidence. Resolve address-like constants with read_memory "
            "and get_address_references. Request get_assembly_diff only when the "
            "pseudocode delta is absent or ambiguous. Prefer bounded microcode for "
            "transformed operations when available, but use assembly when Hex-Rays "
            "analysis failed or exact machine semantics matter. An unavailable or unsupported "
            "trace_value_flow result is an evidence limitation, not proof that no flow exists. "
            "Tool failures include structured reasons and remediation. Correct a retryable "
            "request when possible, and revise claims that depend on unavailable evidence. "
            "Never infer value flow from call adjacency. "
            "All conclusions must be derived from static binary evidence."
        ),
        llm=get_llm("candidate_analyst"),
        tools=list(tools),
        max_iter=max_iter,
        verbose=verbose,
        allow_delegation=False,
    )


def create_candidate_classifier(max_iter: int, verbose: bool) -> "Agent":
    """Create a taxonomy classifier that cannot acquire or alter code evidence."""
    from crewai import Agent

    return Agent(
        role="Evidence-Grounded Weakness Classifier",
        goal=(
            "Compare evidence-derived weakness hypotheses with a scoped CWE taxonomy "
            "reference and produce a schema-valid candidate assessment."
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
