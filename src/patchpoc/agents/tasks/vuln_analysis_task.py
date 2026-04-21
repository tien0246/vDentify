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
• Prefer lower confidence over fabricated certainty.

HARD REQUIREMENTS (your output will be REJECTED if these are not met):
• You MUST use tools (get_function_context or run_query) at least 2 times \
  before producing findings. Do NOT classify without investigating the code.
• You MUST produce at least 1 VulnerabilityFinding with a valid CWE ID.
• If a CVE ID is provided, review the PRE-FETCHED CVE INTELLIGENCE above \
  FIRST, then use the official CVE description to guide your classification.
• You MUST NOT classify a vulnerability without first reading the decompiled \
  code and understanding what the patch actually changed.

CLASSIFICATION PROCEDURE:

Step 0 - CVE Intelligence Review (DO THIS FIRST):
  If CVE intelligence was pre-fetched above (not "No CVE ID provided"):
    CAREFULLY READ the pre-fetched CVE intelligence and extract:
    • What type of vulnerability it describes (e.g., buffer overflow, \
      use-after-free, null pointer dereference)
    • Which component/subsystem is affected (e.g., "scripting engine", \
      "HTTP parser", "authentication module")
    • What the attack trigger is (e.g., "specially crafted request", \
      "malformed input")
    • The official CWE IDs and CVSS score — use these to calibrate your \
      classification

    CRITICAL: The CVE description is a strong contextual signal — use it to \
    guide your analysis but do not dismiss findings that don't perfectly match. \
    Your primary job is to find the code change that corresponds to this CVE. \
    Read the description and identify the finding whose change description, \
    function name, or vulnerability pattern best matches — that is your \
    PRIMARY finding. Process it FIRST.

    You may call get_cve_detail("{cve_id}") again ONLY if you need additional \
    fields not included in the pre-fetched data. In most cases, the pre-fetched \
    intelligence is sufficient.

  If NO CVE ID is provided:
    Use search_cve with keywords derived from the code changes (function names, \
    vulnerability patterns) to discover any matching CVEs. Proceed with \
    classification using code-level evidence.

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

Step 5 - EXPLOITATION ANALYSIS (for PoC writing):
  This is NOT just a theoretical assessment — you are determining what an actual \
  exploit would look like.

  5a. TRIGGER PATH (how to reach the vulnerability):
    • What external interface triggers the vulnerable code path?
    • What is the minimum sequence of operations to trigger the bug?
    • What authentication/authorization is required (if any)?
    • What state must the target be in?
    Use trace_callers to verify the path from external input to the vuln function.

  5b. ATTACKER CONTROL:
    • What specific input bytes/fields does the attacker control?
    • How do those bytes flow to the vulnerable operation?
    • What constraints exist on the controlled data? (size limits, encoding, \
      character restrictions, protocol framing)

  5c. CORRUPTION PRIMITIVE:
    • What memory gets corrupted and how much control does the attacker have?
    • Buffer overflow: how many bytes past the boundary? Stack or heap?
    • UAF: what is the freed object's size? Can it be reallocated with controlled data?
    • Integer overflow: what calculation overflows? What downstream allocation/copy \
      uses the overflowed result?

  5d. EXPLOITATION OUTCOME:
    • Denial of Service: guaranteed crash? Or probabilistic?
    • Information Disclosure: what data leaks? Stack? Heap? Where does it go?
    • Code Execution: what gets overwritten? Return address? Function pointer? \
      vtable entry? What mitigations must be bypassed (ASLR, NX, CFI)?
    • Privilege Escalation: from what context to what context?

  Record the trigger path and exploitation analysis in the trigger_analysis field.

Step 6 - CONCRETE ATTACK VECTOR (for PoC/exploit):
  Describe a step-by-step attack that triggers this vulnerability:

  BAD: "Send a crafted request to trigger the overflow"
  GOOD: "1. Connect to the target's Redis instance on port 6379
         2. Send AUTH command if authentication is configured
         3. Send 'SUBSCRIBE channel_name' to allocate a client object
         4. Send 'UNSUBSCRIBE' which frees the pubsub_patterns list
         5. Immediately send 'PUBLISH channel_name payload' which triggers \
            listSearchKey() on the freed list → UAF read at offset +0x20
         6. Control the freed object's content via a SETRANGE to a key that \
            gets allocated in the same slab → arbitrary read/write primitive"

  Each vector must reference the actual functions and code paths from your analysis.
  Set attack_vectors to a list of these step-by-step descriptions.

Step 7 - Confidence Score:
  Rate your confidence (0.0-1.0) in this classification:
  • 0.9-1.0: Clear-cut vulnerability with obvious exploit path
  • 0.7-0.9: Strong evidence but some uncertainty (e.g., reachability unclear)
  • 0.5-0.7: Plausible vulnerability but exploitation path is speculative
  • <0.5: Weak evidence - consider dropping the finding

Step 8 - VERIFICATION (CRITICAL — this is what separates real findings from guesses):
  After initial classification (Steps 1-7), you have a HYPOTHESIS. Now you must \
  VERIFY it. An unverified finding is just a guess based on the diff — it may \
  be wrong. The diff shows what changed, but YOU must confirm the actual \
  vulnerability exists.

  For EACH finding, perform targeted verification:

  8a. Confirm the vulnerable construct exists:
    • Use get_function_context or run_query to read the VULNERABLE version of \
      the function. Find the EXACT code construct that creates the vulnerability.
    • QUOTE the specific vulnerable code (e.g., "memcpy(buf, src, user_len) \
      where buf is char[256] and user_len is unchecked").
    • If you cannot find the vulnerable construct in the actual decompiled code, \
      the finding is WRONG — reject it or reclassify.

  8b. Confirm the patch fixes it:
    • Read the PATCHED version of the same function.
    • Identify the specific code change that mitigates the vulnerability.
    • QUOTE the fix (e.g., "Added: if (user_len > sizeof(buf)) return -1;").
    • If the patch doesn't address the claimed vulnerability, reclassify.

  8c. Confirm exploitability (source → sink reachability WITH TYPE CHECK):
    • Use trace_callers on the vulnerable function to find paths from input sources.
    • Verify that attacker-controlled data can actually reach the vulnerable code.
    • CRITICAL TYPE CHECK: Determine the TYPE of input that reaches the \
      vulnerable parameter:
      - String/buffer from network (recv, read) → HIGH controllability → EXPLOITABLE
      - Integer parsed from untrusted input → HIGH controllability → EXPLOITABLE
      - Enum/bool from a fixed switch/case set → LOW controllability → likely NOT exploitable
      - sizeof()/compile-time constant → NOT controllable → NOT EXPLOITABLE
      - Internally computed value with no input dependency → NOT EXPLOITABLE
    • Read the CALLERS' decompiled code to see what they pass to the vulnerable \
      function. IDA type annotations (char*, int, enum_t) reveal parameter types.
    • Check for validation/sanitization between source and sink: functions matching \
      check/valid/bound/limit/clamp may block the exploit path.
    • If the function is only called internally with hardcoded safe values, the \
      "vulnerability" may not be exploitable — lower confidence significantly.
    • If the parameter type is an enum or boolean, explain WHY it's still exploitable \
      (e.g., "despite being cast to int, the value originates from a parsed header \
      field with no validation") or lower confidence to < 0.5.

  8d. Determine the exploitation primitive:
    • What exactly does the attacker control? (buffer content? length? index? pointer?)
    • What can they corrupt? (stack return address? heap metadata? vtable pointer?)
    • What is the exploitation outcome? (crash/DoS? info leak? code execution?)
    • Set exploitation_primitive to a concrete description, e.g.:
      "Attacker controls the 'len' parameter via HTTP Content-Length header. \
       This enables writing up to 0xFFFF bytes past a 256-byte stack buffer, \
       overwriting the saved return address at rbp+8. With a controlled payload, \
       this gives arbitrary code execution."

  8e. Set verification status:
    • If Steps 8a-8d all succeed: set verified=true, fill verification_evidence \
      with the quoted code and traced paths
    • If any step fails: keep verified=false, explain what couldn't be confirmed \
      in verification_evidence, and LOWER confidence accordingly
    • A verified finding with exploitation_primitive is worth far more than 3 \
      unverified guesses

DEFINITION OF DONE:
• Every security-relevant DeepAnalysisEntry is either mapped to a finding or explicitly rejected.
• Findings include concrete root cause and practical attack vector language.
• source_function, sink_function, and call_chain are populated when evidence exists.
• At least the PRIMARY finding has verified=true with verification_evidence.
• exploitation_primitive is populated for verified findings.
• Output is schema-valid and internally consistent (severity, CVSS, exploitability).

SELF-CHECK BEFORE FINISHING:
Before producing your final output, verify:
□ Did I review the pre-fetched CVE intelligence (if provided)?
□ Does my CWE classification match the CVE description (if available)?
□ Did I use tools to research at least the primary finding?
□ Does each finding have a specific root_cause referencing actual code?
□ Did I VERIFY the primary finding (Step 8) with quoted code evidence?
□ Is exploitation_primitive set for verified findings?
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
• If a CVE ID is provided, set the cve_id field to "{cve_id}" ONLY for the \
  finding that corresponds to the input CVE. Do not assign the same CVE to \
  unrelated findings.
• BE THOROUGH: A good analysis finds 1 primary + N secondary vulnerabilities. \
  Missing a real vulnerability is worse than reporting a low-confidence one.
• DELEGATE TO IMPROVE CONFIDENCE: If a finding has confidence < 0.7 and you \
  believe more evidence could raise it:
  - Delegate to 'Deep Binary Security Analyst' for deeper code \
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
  "best-available source-to-sink chain fields, verification status (verified=true "
  "when confirmed by CodeQL evidence), verification_evidence with quoted code, "
  "and exploitation_primitive describing the concrete attack capability."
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

    from patchpoc.agents.tasks import JSON_OUTPUT_CONSTRAINT

    ctx = [deep_analysis_task, codeql_query_task]

    return Task(
        description=DESCRIPTION + JSON_OUTPUT_CONSTRAINT,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=ctx,
        output_json=VulnAnalysisResult,
    )
