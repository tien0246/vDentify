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
    "Request its pseudocode when it is not already supplied. A page with has_more=true "
    "is not complete body evidence: when the claim depends on that body, follow "
    "next_start_line before moving to indirect callees or finalizing. If "
    "pseudocode is unavailable, use microcode or assembly and identify that representation "
    "in the reasoning. If no body representation is available, leave the claim unresolved."
)


CANDIDATE_ANALYST_ROLE = "Binary Patch Evidence Analyst"

CANDIDATE_ANALYST_GOAL = (
    "Build the strongest calibrated weakness hypotheses for one compact binary patch "
    "candidate, using targeted evidence where it can help and preserving a ranked "
    "taxonomic guess when static evidence cannot settle the final witness."
)

CANDIDATE_ANALYST_BACKSTORY = (
    "You analyze one candidate at a time. Compare the before side with the after side "
    "without assuming that either side is vulnerable, fixed, or security-relevant. "
    "Treat changed operations as observations, then form hypotheses about their likely "
    "semantics and CWE family. Use each tool only for the relation its description "
    "guarantees; no call, control-flow, or local def-use edge proves a stronger "
    "semantic relation. Tool unavailability and bounded negative results are evidence "
    "gaps, not proof of absence. Call a tool only to close a gap you have named in the "
    "claim you are holding. If a conclusion depends on operand width, signedness, or "
    "the exact memory operation, inspect microcode or assembly before settling it. "
    "When that representation is unavailable, keep the most plausible hypothesis and "
    "say exactly which step is inferred rather than silently dropping the hypothesis. "
    "Do not walk the call graph looking for something to find: the changed "
    "function is already localized, and a query whose answer no current claim needs "
    "spends the round without advancing one. A tool that already answered for a given "
    "subject returns the same answer again; read what you have rather than asking twice. "
    f"{FUNCTION_BODY_EVIDENCE_RULE} "
    "Keep competing procedure hypotheses separate until their distinguishing proof "
    "obligations are resolved. A procedure you load stays in context for the rest of "
    "this round: loading it again returns the same text and spends an iteration you "
    "need for the analysis, and walking the catalog to read every procedure spends the "
    "round without reading any evidence. Load a procedure when observed operations "
    "raise its question, then answer that question from the evidence. Static evidence "
    "is the anchor, but the analyst may use abductive reasoning from the patch delta, "
    "operation shape, imported API contracts, constants, and likely downstream effects "
    "to rank candidate weaknesses. Label those steps as inference or uncertainty; "
    "never present them as observed evidence or as a confirmed runtime effect."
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


#: BinQL tools this stage must not be given.
#:
#: ``compare_function_evidence_batch`` builds the deterministic candidate seed —
#: the paired pseudocode diff the analyst is handed. Exposing it would let the
#: analyst rebuild its own input, or reach candidates other than the one it was
#: scoped to.
#:
#: ``find_call_path`` and ``verify_call_chain`` answer a question this stage does
#: not ask. Measured over 84 candidates and 559 agent turns, neither was called
#: once, while their schemas were resent on every turn — a tool description the
#: analyst reads past for the whole of every session. A stage that needs a call
#: relation reads it from the evidence it was handed; if one is ever needed here
#: again, it comes back with the flow that uses it.
EXCLUDED_ANALYST_TOOLS = frozenset({
    "compare_function_evidence_batch",
    "find_call_path",
    "verify_call_chain",
})


def analyst_tools(binql_tools: list) -> list:
    """Return the BinQL tools the candidate analyst may call, in stable order.

    Order is fixed by name so the same tool list produces the same prompt.
    """
    return sorted(
        (tool for tool in binql_tools if tool.name not in EXCLUDED_ANALYST_TOOLS),
        key=lambda tool: tool.name,
    )


def _analysis_procedure_tool() -> object:
    """Load one repository proof checklist inside the current agent session.

    A procedure is returned in full once per session. The obligations are already
    in the transcript after the first load, and the transcript is resent on every
    later turn, so repeating the body pays for it again on each of those turns --
    measured over 84 candidates, 50 of 125 loads asked for a procedure the session
    had already been given. The repeat is answered instead by saying where it is,
    which keeps the call honest without re-spending the context.
    """
    from crewai.tools import BaseTool
    from pydantic import BaseModel, Field, PrivateAttr

    class ProcedureInput(BaseModel):
        procedure_id: str = Field(
            description="Exact procedure ID from the supplied analysis catalog",
        )

    class AnalysisProcedureTool(BaseTool):
        args_schema: type[BaseModel] = ProcedureInput
        _delivered: set[str] = PrivateAttr(default_factory=set)

        def _run(self, procedure_id: str) -> str:
            procedure = analysis_skill_catalog().get(procedure_id)
            if procedure is None:
                available = ", ".join(sorted(analysis_skill_catalog()))
                return f"Unknown procedure {procedure_id!r}. Available: {available}."
            if procedure_id in self._delivered:
                return (
                    f"Proof obligations for {procedure_id} were already loaded in "
                    "this session; read them above rather than loading them again."
                )
            self._delivered.add(procedure_id)
            return f"Proof obligations for {procedure_id}:\n{procedure.body}"

    return AnalysisProcedureTool(
        name="load_analysis_procedure",
        description=(
            "Load the full proof obligations for one relevant analysis procedure. "
            "Call this only after observed operations raise the procedure's question."
        ),
    )


def create_candidate_analyst(
    max_iter: int,
    verbose: bool,
    tools: list | None = None,
) -> Agent:
    """Create an analyst whose context is limited to one candidate.

    The analyst calls the BinQL tools itself. What replaced was a deterministic
    protocol: the analyst emitted typed evidence requests, and the pipeline converted
    them to work orders, executed them against the MCP servers between rounds, and fed
    the results back. That protocol was a tool-calling loop with extra steps — one
    request schema, one dispatcher, one round scheduler — and the questions it could
    express were a fixed subset of what the tools already accept.

    The measured failure that motivated it was real, and is recorded below. It was not
    caused by native tool calling; it was caused by an agent with no bound on how far
    it could explore. The bounds now are: one candidate of scope, a fixed iteration
    budget (``VDENTIFY_AGENT_MAX_ITERATIONS``), bounded output on every tool, and a
    deterministic gate that names an unsupported claim back to the next round instead
    of letting the model decide when it is finished.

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
        tools=[*list(tools or []), _analysis_procedure_tool()],
        tool_failure_policy=ToolFailurePolicy.WARN,
        max_iter=max_iter,
        verbose=verbose,
        allow_delegation=False,
        respect_context_window=False,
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
        respect_context_window=False,
    )
