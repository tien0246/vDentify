"""Vulnerability Analysis Task - classify vulnerabilities with CWE/CVSS."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import VulnAnalysisResult

DESCRIPTION = """\
Classify every security-relevant code change from the Deep Code Analyst into \
formal vulnerability findings with CWE identifiers, CVSS scoring, and \
exploitability assessment, enriched with CVE intelligence when available.

PRIMARY OBJECTIVE:
Produce defensible vulnerability findings with specific CWE mapping, realistic \
CVSS estimates, and concrete exploitability narratives grounded in source→sink evidence.

INPUT:
• DeepAnalysisEntry items where is_security_relevant = True, from the Deep \
  Code Analyst's output. Each entry contains BOTH the code change description \
  AND deep source→sink DataFlowPaths with taint tracking. USE the DataFlowPaths \
  to populate source_function, sink_function, and call_chain fields. The \
  pre-traced data flow evidence is your primary source for verification (Step 8) \
  instead of re-tracing from scratch.
• FunctionContext entries from the CodeQL Query Agent, including vulnerable and \
  patched decompiled code plus caller/callee/source/sink traces.
• CVE identifier (if provided): {cve_id}

CVE INTELLIGENCE (pre-fetched — do NOT call get_cve_detail yourself):
{cve_context}

CONSTRAINTS:
• Do not assign CWE/CVSS without code-level evidence.
• Do not assign {cve_id} to unrelated secondary findings.
• When no CVE ID is supplied, leave every finding's cve_id null and do not infer
  a CVE from function names or vulnerability patterns.
• Prefer lower confidence over fabricated certainty.

HARD REQUIREMENTS:
• Use the upstream FunctionContext and DataFlowPath evidence first. Call a tool
  only when a concrete unresolved question affects classification; never repeat
  an upstream context lookup solely to increase tool-call count.
• Produce findings only for supported vulnerabilities. A clean patch may validly
  produce zero findings.
• If a CVE ID is provided, review the PRE-FETCHED CVE INTELLIGENCE above \
  FIRST, then use the official CVE description to guide your classification.
• You MUST NOT classify a vulnerability without first reading the decompiled \
  code and understanding what the patch actually changed.

CLASSIFICATION PROCEDURE:

Step 0 - CVE Intelligence Review (DO THIS FIRST):
  If CVE intelligence was pre-fetched above (not "No CVE ID provided"):
    CAREFULLY READ the pre-fetched CVE intelligence and extract:
    • What weakness, component, prerequisites, and impact the advisory claims
    • The advisory's CWE IDs and CVSS score as claims to compare with code evidence

    CRITICAL: The CVE description is a strong contextual signal — use it to \
    guide your analysis but do not dismiss findings that don't perfectly match. \
    Identify a CVE-matched finding only when code evidence agrees with the
    advisory. Process that finding first when it exists.

  If NO CVE ID is provided, classify only from code-level evidence.

CVE-MATCHED FINDING FIRST:
When a CVE ID is provided, process findings in this order:
  1. The finding that best matches the CVE description (PRIMARY)
  2. Any other security-relevant findings (SECONDARY)

For the PRIMARY finding:
  • Set cve_id = "{cve_id}"
  • Compare your code-derived CWE assignment with the advisory classification and
    explain any difference in abstraction or root cause
  • Compare your evidence-derived CVSS metrics with the advisory score
  • Factor EPSS and exploit availability into severity assessment
  • If your analysis disagrees with the CVE description, note the discrepancy \
    and explain your reasoning — the CVE description may use different \
    terminology or describe the vulnerability at a higher level of abstraction

For SECONDARY findings:
  • Analyze ALL remaining security-relevant changes, not just the CVE match
  • Evaluate remaining changes independently from the primary advisory claim
  • Do NOT assign the CVE ID to secondary findings unless the CVE clearly covers them

For EACH security-relevant finding:

Step 0.5 - Re-anchor findings to CodeQL/decompiled evidence:
  Before assigning CWE/CVSS, verify the Code Analysis claim directly against \
  FunctionContext data:
  • Quote the vulnerable construct from vuln_decompiled_code that creates risk
  • Quote the patched construct from patched_decompiled_code that mitigates risk
  • Re-check caller_chain/callee_chain to confirm source->sink plausibility
  • If the claim cannot be corroborated from FunctionContext, lower confidence \
    or reject the finding

Step 1 - Vulnerability Type & CWE Assignment:
  Reconstruct the violated invariant, causal operation, and demonstrated effect from
  static evidence. Distinguish the causal weakness from manifestation and impact.
  Compare plausible CWE definitions and hierarchy relationships, selecting only the
  level of specificity established by evidence. Do not map syntax, an API name, a
  parameter type, or a patch pattern directly to a CWE. Record uncertainty when the
  evidence does not distinguish neighboring classifications.

Step 2 - Root Cause Identification:
  Describe the specific coding error in the vulnerable version. Identify the involved
  value, object, state, operation, and missing or violated invariant using concrete
  extracted evidence rather than a generic vulnerability label.

Step 3 - Source-Sink-Chain Analysis:
  Using the caller_chain and callee_chain from the CodeQL context, establish:
  
  SOURCE: Identify an entry point only when extracted static code evidence \
  shows attacker-controlled data entering the reported path. Set source_function \
  to the exact observed function name; otherwise leave it empty.
  
  SINK: Identify a dangerous operation only when evidence shows the relevant \
  value or object reaches it. Set sink_function to the exact observed function \
  name; otherwise leave it empty.
  
  CALL CHAIN: Record the complete call path from source to sink:
  call_chain = ["source_func", "intermediate_1", ..., "vuln_func", ..., "sink_func"]
  This chain shows how attacker data flows through the program to trigger the bug.
  
  If the source or sink cannot be determined from available context, set them to \
  null and note the limitation in the exploitability description. A finding with \
  a complete source→sink chain has higher confidence than one without.

Step 4 - CVSS 3.1 Base Score Estimation:
  Compute the score using these metrics:
  • Attack Vector (AV): Network=0.85, Adjacent=0.62, Local=0.55, Physical=0.20
  • Attack Complexity (AC): Low=0.77, High=0.44
  • Privileges Required (PR): None=0.85, Low=0.62/0.68, High=0.27/0.50
  • User Interaction (UI): None=0.85, Required=0.62
  • Impact: Confidentiality/Integrity/Availability each None/Low/High

  Compute metrics from the demonstrated attack conditions and impact. Do not select
  a score from a vulnerability label or an assumed worst-case outcome.

Step 5 - EXPLOITATION ANALYSIS (for PoC writing):
  This is NOT just a theoretical assessment — you are determining what an actual \
  exploit would look like.

  5a. TRIGGER PATH (how to reach the vulnerability):
    • What external interface triggers the vulnerable code path?
    • What is the minimum sequence of operations to trigger the bug?
    • What authentication/authorization is required (if any)?
    • What state must the target be in?
    Verify the path from supplied PoC/advisory evidence and focused edge/context evidence.

  5b. ATTACKER CONTROL:
    • What specific input bytes/fields does the attacker control?
    • How do those bytes flow to the vulnerable operation?
    • What constraints exist on the controlled data? (size limits, encoding, \
      character restrictions, protocol framing)

  5c. CORRUPTION PRIMITIVE:
    • What memory gets corrupted and how much control does the attacker have?
    • What exact operation creates the effect, and what static constraints bound it?

  5d. EXPLOITATION OUTCOME:
    • What outcome is directly established, and which stronger outcomes remain hypotheses?
    • What environmental assumptions or mitigations affect that conclusion?

  Record the trigger path and exploitation analysis in the trigger_analysis field.

Step 6 - CONCRETE ATTACK VECTOR (for PoC/exploit):
  Describe a step-by-step attack that triggers this vulnerability:

  Each vector must reference only functions, inputs, and state transitions present
  in the supplied evidence. Do not adapt examples from unrelated products or bugs.
  Set attack_vectors to a list of these step-by-step descriptions.

Step 7 - Confidence Score:
  Rate your confidence (0.0-1.0) in this classification:
  • 0.9-1.0: Clear-cut vulnerability with obvious exploit path
  • 0.7-0.9: Strong evidence but some material uncertainty
  • 0.5-0.7: Plausible vulnerability but exploitation path is speculative
  • <0.5: Weak evidence - consider dropping the finding

Step 8 - VERIFICATION (CRITICAL — this is what separates real findings from guesses):
  After initial classification (Steps 1-7), you have a HYPOTHESIS. Now you must \
  VERIFY it. An unverified finding is just a guess based on the diff — it may \
  be wrong. The diff shows what changed, but YOU must confirm the actual \
  vulnerability exists.

  For EACH finding, perform targeted verification:

  8a. Confirm the vulnerable construct exists:
    • Use supplied paired context first. Use get_function_context only for a named \
      related function whose code is absent. Find the EXACT vulnerable construct.
    • Quote the specific vulnerable operation and its relevant operands or state.
    • If you cannot find the vulnerable construct in the actual decompiled code, \
      the finding is WRONG — reject it or reclassify.

  8b. Confirm the patch fixes it:
    • Read the PATCHED version of the same function.
    • Identify the specific code change that mitigates the vulnerability.
    • Quote the changed operation or condition that restores the invariant.
    • If the patch doesn't address the claimed vulnerability, reclassify.

  8c. Confirm exploitability (source → sink reachability WITH TYPE CHECK):
    • Use focused call-edge evidence and named caller context to verify input reachability.
    • Verify that attacker-controlled data can actually reach the vulnerable code.
    • Determine provenance, transformations, constraints, and reachable states for the
      relevant value or object. Do not infer controllability from its type or name.
    • Read the CALLERS' decompiled code to see what they pass to the vulnerable \
      function. IDA type annotations (char*, int, enum_t) reveal parameter types.
    • Verify any validation or transformation from its behavior, not naming conventions.

  8d. Assess, but do not assume, an exploitation primitive:
    • What exact value, object, or state does the attacker control?
    • What operation and target are affected, and to what demonstrated extent?
    • Derive exploitation_primitive only when static type, value-flow, bounds,
      lifetime, and ordered-chain evidence support each part of the claim.

  8e. Set verification status:
    • Populate edge_evidence with exactly one record for every adjacent pair in
      call_chain. kind=direct requires a get_call_edges result. callback and
      interpreter_dispatch require concrete static code evidence. inferred is
      allowed for analysis but cannot support verified=true.
    • If Steps 8a-8c succeed and every chain edge is supported without
      kind=inferred: set verified=true and fill verification_evidence
    • If any step fails: keep verified=false, explain what couldn't be confirmed \
      in verification_evidence, and LOWER confidence accordingly
    • verified=true confirms the static code-level weakness and supported primitive.

DEFINITION OF DONE:
• Every security-relevant DeepAnalysisEntry is either mapped to a finding or explicitly rejected.
• Findings include concrete root cause and practical attack vector language.
• call_chain is populated from verified edges. source_function and sink_function
  remain empty unless taint/data-flow evidence establishes attacker input and the
  dangerous operation; call adjacency alone is insufficient.
• verified=true is used only when code evidence and every call-chain edge support it.
• exploitation_primitive is populated only when static evidence supports its derivation.
• Output is schema-valid and internally consistent (severity, CVSS, exploitability).

SELF-CHECK BEFORE FINISHING:
Before producing your final output, verify:
□ Did I review the pre-fetched CVE intelligence (if provided)?
□ Did I derive CWE from code evidence and explain any advisory disagreement?
□ Did I use the supplied CodeQL evidence before requesting any additional tool data?
□ Does each finding have a specific root_cause referencing actual code?
□ Does every verified finding have one non-inferred edge_evidence record per chain hop?
□ Does every exploitation_primitive claim cite supporting static evidence?
□ Did I avoid creating a finding when code evidence was insufficient?
If any answer is NO, go back and investigate more before finishing.

IMPORTANT:
• Process ALL findings where is_security_relevant = True — do not stop after \
  the CVE match. Patches frequently fix multiple vulnerabilities at once.
• When a CVE ID is provided, your #1 priority is producing a finding that \
  matches the CVE description. But after that, analyze EVERY remaining \
  security-relevant change thoroughly. Each could be a distinct vulnerability.
• If NO code change matches the CVE description, state this explicitly and \
  explain why — do not fabricate a match.
• If a finding lacks sufficient evidence for classification, assign confidence \
  < 0.5 rather than fabricating details.
• CVE intelligence is already supplied in the task. Do not request unavailable CVE tools.
• Use BinQL only for a named gap that upstream evidence does not answer. Verify a
  proposed direct chain with get_call_edges before requesting additional contexts.
• If a CVE ID is provided, set the cve_id field to "{cve_id}" ONLY for the \
  finding that corresponds to the input CVE. Do not assign the same CVE to \
  unrelated findings.
• Zero findings is valid when code evidence does not establish a vulnerability.
"""

EXPECTED_OUTPUT = (
  "A schema-valid VulnAnalysisResult containing VulnerabilityFinding entries "
  "for classified security-relevant changes, each with specific CWE, root cause, "
  "severity/CVSS estimate, exploitability evidence, attack vectors, confidence, "
  "best-available source-to-sink chain fields, verification status (verified=true "
  "when confirmed by CodeQL evidence), verification_evidence with quoted code, "
  "and a statically supported exploitation primitive when one can be derived."
)


def create_vuln_analysis_task(
  agent: Agent,
  deep_analysis_task: Task,
  codeql_query_task: Task,
) -> Task:
    """Create the Vulnerability Analysis task.

    Args:
        agent: Vuln Analysis agent.
        deep_analysis_task: Upstream task with DeepAnalysisResult output.
        codeql_query_task: Upstream task with CodeQLQueryResult output.
    """
    from crewai import Task

    from patchpoc.agents.tasks import (
        ITERATION_FEEDBACK_CONTRACT,
        JSON_OUTPUT_CONSTRAINT,
    )

    ctx = [deep_analysis_task, codeql_query_task]

    return Task(
        description=DESCRIPTION + ITERATION_FEEDBACK_CONTRACT + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=ctx,
        output_json=VulnAnalysisResult,
    )
