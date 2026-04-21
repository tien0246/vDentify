"""Vulnerability Analysis Task - classify vulnerabilities with CWE/CVSS."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import VulnAnalysisResult

DESCRIPTION = """\
Classify every security-relevant code change from the Code Analysis Agent into \
formal vulnerability findings with CWE identifiers, CVSS scoring, and \
exploitability assessment, enriched with CVE intelligence when available.

PRIMARY OBJECTIVE:
Produce defensible vulnerability findings with specific CWE mapping, realistic \
CVSS estimates, and concrete exploitability narratives grounded in source→sink evidence.

INPUT:
• CodeChange entries where is_security_relevant = True, from the Code Analysis \
  Agent's output.
• FunctionContext entries from the CodeQL Query Agent, including vulnerable and \
  patched decompiled code plus caller/callee/source/sink traces.
• CVE identifier (if provided): {cve_id}

CONSTRAINTS:
• Do not assign CWE/CVSS without code-level evidence.
• Do not assign {cve_id} to unrelated secondary findings.
• Prefer lower confidence over fabricated certainty.

HARD REQUIREMENTS (your output will be REJECTED if these are not met):
• You MUST use tools (get_cve_detail, web_search, or get_function_context) at \
  least 3 times before producing findings. Do NOT classify without research.
• You MUST produce at least 1 VulnerabilityFinding with a valid CWE ID.
• If a CVE ID is provided, you MUST call get_cve_detail("{cve_id}") FIRST, \
  then use the official CVE description to guide your classification.
• You MUST NOT classify a vulnerability without first reading the decompiled \
  code and understanding what the patch actually changed.

CLASSIFICATION PROCEDURE:

Step 0 - CVE Intelligence Gathering (DO THIS FIRST):
  If a CVE ID is provided ("{cve_id}" is not empty):
    Use the get_cve_detail tool with "{cve_id}" to retrieve the full CVE \
    intelligence profile including:
    • Official description — READ THIS CAREFULLY, it tells you what the \
      vulnerability IS and which component is affected
    • Official CWE IDs, CVSS score, and vector string from NVD
    • EPSS exploitation probability score
    • CISA KEV status (actively exploited in the wild)
    • Priority rating (A+ to D)

    CRITICAL: The CVE description is a strong contextual signal — use it to \
    guide your analysis but do not dismiss findings that don't perfectly match. \
    Your primary job is to find the code change that corresponds to this CVE. \
    Read the description and identify:
    • What type of vulnerability it describes (e.g., buffer overflow, \
      use-after-free, null pointer dereference)
    • Which component/subsystem is affected (e.g., "scripting engine", \
      "HTTP parser", "authentication module")
    • What the attack trigger is (e.g., "specially crafted request", \
      "malformed input")

    Then scan ALL security-relevant findings from the Code Analysis Agent \
    and MATCH them against the CVE description. The finding whose change \
    description, function name, or vulnerability pattern best matches the \
    CVE description is your PRIMARY finding — process it FIRST.

  If NO CVE ID is provided:
    Use search_cve with keywords derived from the code changes (function names, \
    vulnerability patterns) to discover any matching CVEs. Proceed with \
    classification using code-level evidence.

Step 0.1 - WEB SEARCH FOR CONTEXT GROUNDING (IF TOOLS AVAILABLE):
  If you have web_search and web_fetch tools, use them to gather real-world \
  context for every finding. If these tools are not available, rely on CVE \
  details and code-level evidence for classification. When tools ARE available:

  RECOMMENDED SEARCHES:
  • web_search("<function_name> source code") — understand the function's purpose
  • web_search("<function_name> documentation") — find API/library docs

  IF A CVE ID IS PROVIDED:
  • web_search("{cve_id} advisory") — find vendor security advisories
  • web_search("{cve_id} description") — find NVD/MITRE details
  • web_search("{cve_id} patch") — find patch commit messages and changelogs
  • Use web_fetch on the most relevant URLs to read full advisory details

  USE WEB RESULTS TO:
  • Confirm the vulnerability type and root cause mechanism
  • Identify the exact affected subsystem and feature
  • Understand the developer's intent behind the patch
  • Discover attack surface context that may not be obvious from code alone
  • Validate or correct your CWE/CVSS assessments

  NOTE: This tool analyzes 1-day vulnerabilities from binary patches. Public \
  exploits and PoCs typically do NOT exist yet for these vulnerabilities. \
  Focus your web searches on vendor advisories, CVE descriptions, function \
  documentation, and source code — not on exploit databases or PoC repositories.

  Do NOT skip this step when tools are available. Web search provides ground \
  truth that prevents misclassification and ensures your analysis matches \
  real-world intelligence.

CVE-MATCHED FINDING FIRST:
When a CVE ID is provided, process findings in this order:
  1. The finding that best matches the CVE description (PRIMARY)
  2. Any other security-relevant findings (SECONDARY)

For the PRIMARY finding:
  • Set cve_id = "{cve_id}"
  • Validate your CWE assignment against the official NVD classification
  • Cross-check your CVSS estimate against the official score
  • Factor EPSS and exploit availability into severity assessment
  • If your analysis disagrees with the CVE description, note the discrepancy \
    and explain your reasoning — the CVE description may use different \
    terminology or describe the vulnerability at a higher level of abstraction

For SECONDARY findings:
  • Analyze ALL remaining security-relevant changes, not just the CVE match
  • Each patch often fixes multiple bugs — some may be undisclosed vulnerabilities
  • Look for: collateral security fixes, related hardening, defense-in-depth additions
  • A single patch commit may address 2-5+ distinct vulnerability classes
  • Do NOT assign the CVE ID to secondary findings unless the CVE clearly covers them
  • Secondary findings may warrant their own CVE — use search_cve to check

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
  Assign the MOST SPECIFIC applicable CWE ID. Do not use generic parent CWEs \
  when a child CWE is more precise.

  Memory corruption:
  • CWE-121: Stack-based Buffer Overflow
  • CWE-122: Heap-based Buffer Overflow
  • CWE-125: Out-of-bounds Read
  • CWE-787: Out-of-bounds Write
  • CWE-416: Use After Free — pointer dereferenced after being freed. \
    LOOK FOR: free(ptr) followed by ptr->field or func(ptr). The free and \
    use may be in DIFFERENT functions — check cross-function context.
  • CWE-415: Double Free — same pointer freed twice. LOOK FOR: free(ptr) \
    in two different paths or in a caller and callee.
  • CWE-908: Use of Uninitialized Resource
  • CWE-131: Incorrect Calculation of Buffer Size
  • CWE-911: Improper Update of Reference Count — unbalanced ref/unref \
    leading to premature free (a variant of UAF)

  Integer issues:
  • CWE-190: Integer Overflow or Wraparound
  • CWE-191: Integer Underflow
  • CWE-681: Incorrect Conversion between Numeric Types

  Injection / traversal:
  • CWE-78: OS Command Injection
  • CWE-89: SQL Injection
  • CWE-22: Path Traversal
  • CWE-134: Use of Externally-Controlled Format String

  Logic / design:
  • CWE-476: NULL Pointer Dereference
  • CWE-362: Race Condition (TOCTOU)
  • CWE-287: Improper Authentication
  • CWE-862: Missing Authorization
  • CWE-863: Incorrect Authorization

Step 2 - Root Cause Identification:
  Describe the SPECIFIC coding error in the vulnerable version, not a generic \
  vulnerability description. Reference concrete code constructs:
  BAD: "The function has a buffer overflow"
  GOOD: "The memcpy() at offset 0x4a1230 copies user_len bytes into a \
  stack buffer of fixed size 256 without checking if user_len exceeds 256"

  For UAF/double-free, the root cause must explain the LIFETIME ERROR:
  BAD: "The function has a use-after-free"
  GOOD: "In freeClient(), the client struct is freed via zfree(c) at line 15, \
  but the pointer c remains in the linked list. When processEvents() iterates \
  the list, it dereferences the freed c->fd field at line 42"

Step 3 - Source-Sink-Chain Analysis:
  Using the caller_chain and callee_chain from the CodeQL context, establish:
  
  SOURCE: Identify the entry point where attacker-controlled data enters the \
  program. Common sources:
  • Network: recv, read, accept, SSL_read, evbuffer_pullup
  • File: fread, mmap, open+read
  • Environment: getenv, argv (via main)
  • User input: scanf, fgets, readline
  Set source_function to the identified source function name.
  
  SINK: Identify the dangerous operation where tainted data triggers the bug. \
  Common sinks:
  • Memory: memcpy, strcpy, sprintf, memmove (buffer overflow)
  • Allocation: malloc, realloc, calloc (integer overflow → undersized alloc)
  • Lifetime: free, delete (use-after-free, double-free)
  • Execution: system, exec*, popen, eval (command injection)
  • Output: write, send, printf (info leak)
  Set sink_function to the identified sink function name.
  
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

  Be CONSERVATIVE - do not inflate scores. A local DoS is not a 9.8. A remote \
  code execution with no auth IS a 9.8.

Step 5 - Exploitability Assessment:
  Determine what attack primitive the vulnerability enables:
  • Denial of Service: crash, hang, resource exhaustion
  • Information Disclosure: stack/heap content leak, path disclosure
  • Arbitrary Read: controlled out-of-bounds read
  • Arbitrary Write: controlled out-of-bounds write, heap corruption
  • Code Execution: control flow hijack → shellcode/ROP
  • Privilege Escalation: local → root, unprivileged → privileged

  Assess practical exploitability using the source→sink chain:
  • Is the vulnerable code reachable from untrusted input? (Check call_chain)
  • Are there mitigations (ASLR, stack canaries, CFI, sandboxing)?
  • How much attacker control exists over the trigger conditions?
  • A complete source→sink chain with no sanitization = high exploitability.

Step 6 - Attack Vector Description:
  List concrete attack vectors - how would an attacker trigger this:
  • "Send a crafted HTTP request with Content-Length exceeding 256 bytes"
  • "Upload a malformed firmware image with oversized metadata field"
  • "Provide a path containing /../ sequences to traverse directory"
  Reference the source→sink chain to make vectors concrete.

Step 7 - Confidence Score:
  Rate your confidence (0.0-1.0) in this classification:
  • 0.9-1.0: Clear-cut vulnerability with obvious exploit path
  • 0.7-0.9: Strong evidence but some uncertainty (e.g., reachability unclear)
  • 0.5-0.7: Plausible vulnerability but exploitation path is speculative
  • <0.5: Weak evidence - consider dropping the finding

DEFINITION OF DONE:
• Every security-relevant CodeChange is either mapped to a finding or explicitly rejected.
• Findings include concrete root cause and practical attack vector language.
• source_function, sink_function, and call_chain are populated when evidence exists.
• Output is schema-valid and internally consistent (severity, CVSS, exploitability).

SELF-CHECK BEFORE FINISHING:
Before producing your final output, verify:
□ Did I call get_cve_detail if a CVE ID was provided?
□ Does my CWE classification match the CVE description (if available)?
□ Did I use tools to research at least the primary finding?
□ Does each finding have a specific root_cause referencing actual code?
□ Did I produce at least 1 VulnerabilityFinding?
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
• Always use available CVE tools (get_cve_detail, search_cve, get_epss_score, \
  get_cve_priority) to enrich findings with real-world intelligence.
• USE YOUR TOOLS PROACTIVELY: If you have BinQL tools (get_function_context, \
  run_query), use them to explore related functions on-demand. For each finding:
  1. Query callers of the vulnerable function to find attack entry points (sources)
  2. Query callees to find dangerous operations triggered (sinks)
  3. Follow the most promising 2-5 functions — don't exhaustively query everything
  4. Build the source→sink call chain from your tool queries
  This is critical for confirming exploitability and computing accurate CVSS scores.
• When web_search and web_fetch tools are available, use them to ground every \
  finding with external context. Search for the function name, CVE ID, and \
  vulnerability pattern. Read vendor advisories and documentation via web_fetch.
• If a CVE ID is provided, set the cve_id field to "{cve_id}" ONLY for the \
  finding that corresponds to the input CVE. Do not assign the same CVE to \
  unrelated findings.
• For secondary findings without a known CVE, use search_cve with keywords \
  to check if they match other CVEs.
• Factor EPSS score into your confidence and severity assessment.
• BE THOROUGH: A good analysis finds 1 primary + N secondary vulnerabilities. \
  Missing a real vulnerability is worse than reporting a low-confidence one.
• DELEGATE TO IMPROVE CONFIDENCE: If a finding has confidence < 0.7 and you \
  believe more evidence could raise it:
  - Delegate to 'Binary Security Patch Differential Analyst' for deeper code \
    analysis of the specific function.
  - Delegate to 'Binary Semantic Context Extraction Specialist' for additional \
    CodeQL context (callers, callees, related functions).
  Incorporate the returned data and re-classify the finding. Repeat until \
  confidence ≥ 0.7 or evidence is exhausted.
"""

EXPECTED_OUTPUT = (
  "A schema-valid VulnAnalysisResult containing VulnerabilityFinding entries "
  "for classified security-relevant changes, each with specific CWE, root cause, "
  "severity/CVSS estimate, exploitability evidence, attack vectors, confidence, "
  "and best-available source-to-sink chain fields."
)


def create_vuln_analysis_task(
  agent: Agent,
  code_analysis_task: Task,
  codeql_query_task: Task,
) -> Task:
    """Create the Vulnerability Analysis task."""
    from crewai import Task
    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[code_analysis_task, codeql_query_task],
        output_json=VulnAnalysisResult,
    )
