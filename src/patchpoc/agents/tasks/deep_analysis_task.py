"""Deep Analysis Task — combined structural diff + call chain tracing + security classification."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import DeepAnalysisResult

DESCRIPTION = """\
Perform combined deep analysis of ALL patched functions: structural differential \
comparison of decompiled code, deep call chain tracing via tool calls, \
cross-function vulnerability correlation, trigger path analysis, and \
security classification — all in a single pass.

PRIMARY OBJECTIVE:
Analyze every supplied function. Treat each function independently first, then
correlate functions only when evidence establishes a shared value, object, state,
or transition. Do not infer a multi-function story merely because functions changed
in the same comparison.

For each function, produce a unified DeepAnalysisEntry that captures BOTH \
the code-level changes AND the full source→sink data flow context needed \
for vulnerability verification.

INPUT:
• FunctionContext entries from the CodeQL Query Agent, each containing paired \
  decompiled code, callers, callees, and string references.
• CVE ID (if provided): {cve_id}
• BinQL input roles are exactly "before" and "after". Never pass
  a filesystem path to get_function_context or get_call_edges.

CVE INTELLIGENCE (pre-fetched — do NOT call get_cve_detail yourself):
{cve_context}

HARD REQUIREMENTS:
• You MUST produce at least 1 DeepAnalysisEntry for EVERY FunctionContext provided.
• Treat paired decompiled code and direct edges already present in FunctionContext
  as evidence. Do not fetch the same function again.
• Every additional tool call must answer a named gap. Query one named related
  function at a time and avoid graph enumeration.
• Use get_call_edges to verify the direct C edges in a proposed chain. Explicitly
  label interpreter dispatch, callbacks, and function-pointer transitions as
  indirect edges and cite the decompiled construct that establishes each one.
• For a cross-function hypothesis, query only the operations needed to resolve the
  named value, object, state, or ordering question. Query both roles only when the
  comparison requires it.
• Add a DataFlowPath only when source, sink, and transition evidence are available.
• Keep object-lifetime events separate from call order. Do not connect sibling
  callees into a synthetic path. Every adjacent call_chain pair must match its
  edge_evidence caller/callee exactly; otherwise omit the DataFlowPath.
• An output with 0 DeepAnalysisEntry entries is NEVER acceptable.

CONSTRAINTS:
• No vulnerability scoring here (no CVSS assignment in this task).
• No fabricated control-flow or data-flow claims — every function in a chain \
  must come from actual tool query results.
• If evidence is insufficient, set needs_more_context=True instead of guessing.

CVE-GUIDED PRIORITIZATION:
If CVE intelligence is available above, use the official CVE description to \
prioritize your analysis. Investigate apparent matches first, but code evidence \
determines is_security_relevant and confidence.

═══════════════════════════════════════════════════════════════════════
ANALYSIS PROCEDURE
═══════════════════════════════════════════════════════════════════════

For EACH function with extracted context, perform all steps:

Step 1 — STRUCTURAL COMPARISON (Differential Analysis):
  Carefully compare vuln_decompiled_code vs patched_decompiled_code line by line.
  Identify every difference:
  • Added statements (new lines in patched, absent in vuln)
  • Removed statements (lines in vuln, absent in patched)
  • Modified statements (same location, different logic)
  • Reordered statements (same logic, different position)

  Explain whether the change modifies a security invariant, trust boundary,
  externally influenced operation, object/state lifecycle, or reachable effect.
  Set is_security_relevant from that evidence, not from a syntax or API checklist.
  Write a clear change_description and reasoning for each function.

Step 2 — TARGETED CALL CHAIN VERIFICATION:
  For EACH security-relevant function:

  2a. TRACE UPWARD:
    Start from callers already supplied in FunctionContext. If the entry point is
    still unresolved, query only the specifically named caller needed to determine:
    • Determine whether a caller establishes an external interface or trust boundary
    • Track the exact argument, field, object, or state carrying relevant influence
    • Stop when provenance is established or the next edge cannot answer the question

  2b. TRACE DOWNWARD:
    Start from callees already supplied in FunctionContext. If the vulnerable
    operation remains unresolved, query only the specifically named callee needed to determine:
    • Identify the exact consuming operation and demonstrated effect
    • Stop when the effect is established or the next edge cannot answer the question

  Record all explored callers and callees in the entry.

Step 3 — INPUT CONTROLLABILITY & TYPE VERIFICATION (Critical):
  Before marking a function security-relevant, determine whether an external actor
  can influence the relevant value, object, state, ordering, or security decision.

  3a. IDENTIFY THE RELEVANT ENTITY:
    Identify the exact value, object, field, state, or ordering constraint involved
    in the changed operation.

  3b. RESOLVE TYPE AND PROVENANCE via CodeQL:
    Use caller context and typed evidence to interpret representation,
    transformations, constraints, and provenance. Never assign controllability from
    the type alone.

  3c. CHECK INTERVENING OPERATIONS:
    Analyze the behavior of transformations, checks, and state transitions between
    provenance and effect. Function names alone are not evidence of validation.

  3d. ASSESS FEASIBILITY:
    Determine whether observed constraints and reachable states permit the claimed
    effect. Preserve uncertainty when the static evidence cannot decide.

  If controllability is LOW or NONE, the function may still be listed but \
  confidence should be adjusted downward and reasoning must explain why.

Step 4 — SECURITY CLASSIFICATION with Code Evidence:
  For each change identified in Step 1, enrich the classification with the \
  call chain context from Step 2 and type analysis from Step 3:
  • What invariant or security-relevant behavior changed?
  • What exact provenance-to-effect or ordered evidence supports the conclusion?
  • Can an external actor influence the relevant entity under observed constraints?
  • Does advisory context agree with the code evidence, and if not, what differs?

Step 5 — CROSS-FUNCTION VULNERABILITY CORRELATION:
  After analyzing each function individually, correlate findings across functions:

  • Identify any shared value, object, resource, field, state, or ordering dependency.
  • Establish each cross-function relation with typed, value-flow, call-edge, or
    ordered evidence appropriate to the claim.
  • Keep unrelated changes separate even when they occur in the same patch.

  For each cross-function correlation found:
    - Create a SINGLE DeepAnalysisEntry that represents the combined vulnerability
    - Set function_name to the primary vulnerable function
    - Include ALL related functions in the data_flow_paths and callers_explored
    - Set interesting_patterns to describe the cross-function pattern

Step 6 — DATA FLOW PATH CONSTRUCTION:
  For each source→sink combination discovered, construct a DataFlowPath:
  • source_function: the external input entry point
  • sink_function: the dangerous operation
  • call_chain: complete ordered path from source to sink
  • edge_evidence: exactly one record per adjacent call_chain pair. Use kind=direct
    only when get_call_edges confirms it. Use callback or interpreter_dispatch
    with concrete static code evidence for indirect transitions. Use inferred
    when no stronger evidence exists.
  • taint_description: describe the observed entity and transformation at each hop,
    citing the evidence that connects adjacent steps
  • confidence: 0.9+ only if every hop has non-inferred edge evidence;
    lower confidence when any hop is inferred

  Compare vuln vs patched paths: does the patch add validation along the path?

Step 7 — ORDERED OBJECT AND STATE ANALYSIS:
  When the hypothesis depends on lifecycle or temporal behavior, trace the relevant
  entity's origin, transitions, accessibility, and use in order. Do not convert
  sibling calls into a call chain.

Step 8 — EVIDENCE SUMMARY:
  Record only patterns reconstructed from this candidate's evidence. Summarize the
  changed invariant, relevant path or sequence, demonstrated effect, constraints,
  and remaining evidence gaps.

Step 9 — TRIGGER PATH ANALYSIS (for PoC/exploit):
  For each security-relevant vulnerability, determine HOW an attacker triggers it:

  • ENTRY POINT: What observed external interface or trust boundary leads to the
    changed behavior? Use supplied evidence and targeted caller context.

  • PREREQUISITE STATE: What evidence-backed conditions and state must hold?

  • TRIGGER SEQUENCE: What specific evidence-backed input/action sequence triggers
    the bug? Do not invent protocol commands or state transitions.

  • EXTERNAL INFLUENCE: Which value, object, field, state, or ordering can the actor
    influence, and what constraints apply?

  Record the trigger analysis in the entry's summary field.

═══════════════════════════════════════════════════════════════════════
OUTPUT FORMAT
═══════════════════════════════════════════════════════════════════════

Produce a DeepAnalysisResult containing DeepAnalysisEntry items.
Set total_functions_explored to the count of unique functions whose evidence
you actually analyzed, including supplied FunctionContext entries.

Each DeepAnalysisEntry combines:
• change_description + is_security_relevant + reasoning (from code diff)
• data_flow_paths + callers_explored + callees_explored (from call chain tracing)
• interesting_patterns + summary (from pattern recognition)

SELF-CHECK BEFORE FINISHING:
□ Did I produce at least 1 DeepAnalysisEntry for every FunctionContext?
□ Did every additional tool call answer a concrete evidence gap?
□ Did I avoid re-querying paired code already present in FunctionContext?
□ Is every DataFlowPath backed by evidence for each adjacent transition?
□ Does each entry reference specific code constructs in change_description?
□ Did I correlate findings across functions (Step 5) for multi-function vulns?
□ Did I verify input controllability (Step 3) for each security-relevant finding?
□ Did I analyze trigger paths (Step 9) for security-relevant findings?
□ For each finding, can I identify the exact external influence, prerequisite state,
  changed operation, and demonstrated effect?
If any answer is NO, go back and investigate more before finishing.
"""

EXPECTED_OUTPUT = (
    "A schema-valid DeepAnalysisResult containing DeepAnalysisEntry items that "
    "capture both code-level differential analysis (change descriptions, security "
    "relevance, reasoning) and deep call chain research (data flow paths, explored "
    "callers/callees, interesting patterns, summaries) for each candidate function."
)


def create_deep_analysis_task(
    agent: "Agent",
    codeql_query_task: "Task",
) -> "Task":
    """Create the Deep Analysis task (merged function research + code analysis).

    Args:
        agent: Deep Code Analyst agent.
        codeql_query_task: Upstream task with CodeQLQueryResult output.

    Returns:
        Task with output_json=DeepAnalysisResult.
    """
    from crewai import Task

    from patchpoc.agents.tasks import (
        ITERATION_FEEDBACK_CONTRACT,
        JSON_OUTPUT_CONSTRAINT,
    )

    return Task(
        description=DESCRIPTION + ITERATION_FEEDBACK_CONTRACT + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[codeql_query_task],
        output_json=DeepAnalysisResult,
    )
