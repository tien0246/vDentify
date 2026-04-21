"""Vulnerability Analysis Task — classify vulnerabilities with CWE/CVSS."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent, Task

from patchpoc.schemas.models import VulnAnalysisResult

DESCRIPTION = """\
Classify every security-relevant code change from the Code Analysis Agent into \
formal vulnerability findings with CWE identifiers, CVSS scoring, and \
exploitability assessment, enriched with CVE intelligence when available.

INPUT:
• CodeChange entries where is_security_relevant = True, from the Code Analysis \
  Agent's output.
• CVE identifier (if provided): {cve_id}

CLASSIFICATION PROCEDURE:

Step 0 — CVE Intelligence Gathering:
  If a CVE ID is provided ("{cve_id}" is not empty):
    Use the get_cve_detail tool with "{cve_id}" to retrieve the full CVE \
    intelligence profile including:
    • Official CWE IDs, CVSS score, and vector string from NVD
    • EPSS exploitation probability score
    • CISA KEV status (actively exploited in the wild)
    • Public PoC and exploit availability (GitHub PoCs, ExploitDB)
    • Priority rating (A+ to D)
    Then use search_cve with relevant keywords from the code changes to find \
    any related CVEs.
    This CVE intelligence MUST be used to:
    • Validate your CWE assignments against the official NVD classification
    • Cross-check your CVSS estimate against the official score
    • Factor EPSS and exploit availability into severity assessment
    • Populate the cve_id field in each VulnerabilityFinding
  If NO CVE ID is provided:
    Use search_cve with keywords derived from the code changes (function names, \
    vulnerability patterns) to discover any matching CVEs. Use get_exploit_availability \
    to check if exploits exist. Proceed with classification using code-level evidence.

For EACH security-relevant finding:

Step 1 — Vulnerability Type & CWE Assignment:
  Assign the MOST SPECIFIC applicable CWE ID. Do not use generic parent CWEs \
  when a child CWE is more precise.

  Memory corruption:
  • CWE-121: Stack-based Buffer Overflow
  • CWE-122: Heap-based Buffer Overflow
  • CWE-125: Out-of-bounds Read
  • CWE-787: Out-of-bounds Write
  • CWE-416: Use After Free
  • CWE-415: Double Free
  • CWE-908: Use of Uninitialized Resource
  • CWE-131: Incorrect Calculation of Buffer Size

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

Step 2 — Root Cause Identification:
  Describe the SPECIFIC coding error in the vulnerable version, not a generic \
  vulnerability description. Reference concrete code constructs:
  BAD: "The function has a buffer overflow"
  GOOD: "The memcpy() at offset 0x4a1230 copies user_len bytes into a \
  stack buffer of fixed size 256 without checking if user_len exceeds 256"

Step 3 — CVSS 3.1 Base Score Estimation:
  Compute the score using these metrics:
  • Attack Vector (AV): Network=0.85, Adjacent=0.62, Local=0.55, Physical=0.20
  • Attack Complexity (AC): Low=0.77, High=0.44
  • Privileges Required (PR): None=0.85, Low=0.62/0.68, High=0.27/0.50
  • User Interaction (UI): None=0.85, Required=0.62
  • Impact: Confidentiality/Integrity/Availability each None/Low/High

  Be CONSERVATIVE — do not inflate scores. A local DoS is not a 9.8. A remote \
  code execution with no auth IS a 9.8.

Step 4 — Exploitability Assessment:
  Determine what attack primitive the vulnerability enables:
  • Denial of Service: crash, hang, resource exhaustion
  • Information Disclosure: stack/heap content leak, path disclosure
  • Arbitrary Read: controlled out-of-bounds read
  • Arbitrary Write: controlled out-of-bounds write, heap corruption
  • Code Execution: control flow hijack → shellcode/ROP
  • Privilege Escalation: local → root, unprivileged → privileged

  Assess practical exploitability:
  • Is the vulnerable code reachable from untrusted input?
  • Are there mitigations (ASLR, stack canaries, CFI, sandboxing)?
  • How much attacker control exists over the trigger conditions?

Step 5 — Attack Vector Description:
  List concrete attack vectors — how would an attacker trigger this:
  • "Send a crafted HTTP request with Content-Length exceeding 256 bytes"
  • "Upload a malformed firmware image with oversized metadata field"
  • "Provide a path containing /../ sequences to traverse directory"

Step 6 — Confidence Score:
  Rate your confidence (0.0-1.0) in this classification:
  • 0.9-1.0: Clear-cut vulnerability with obvious exploit path
  • 0.7-0.9: Strong evidence but some uncertainty (e.g., reachability unclear)
  • 0.5-0.7: Plausible vulnerability but exploitation path is speculative
  • <0.5: Weak evidence — consider dropping the finding

IMPORTANT:
• Only process findings where is_security_relevant = True.
• If a finding lacks sufficient evidence for classification, assign confidence \
  < 0.5 rather than fabricating details.
• Always use available CVE tools (get_cve_detail, search_cve, get_epss_score, \
  get_exploit_availability) to enrich findings with real-world intelligence.
• If a CVE ID is provided, set the cve_id field to "{cve_id}" for findings that \
  correspond to the input CVE.
• If no CVE ID is provided, attempt to discover matching CVEs via search_cve \
  and set the cve_id field if a match is found.
• If the CVE advisory describes a different vulnerability type than what you \
  observe in the code diff, note the discrepancy and explain your reasoning.
• Factor EPSS score and exploit availability into your confidence and severity.
"""

EXPECTED_OUTPUT = (
    "A VulnAnalysisResult containing a VulnerabilityFinding for each security-"
    "relevant code change. Each finding includes: function name and address, "
    "vulnerability type, CWE ID, associated CVE ID (if known), specific root "
    "cause, severity level, CVSS 3.1 estimate (cross-referenced with NVD and "
    "EPSS data when available), exploitability description informed by exploit "
    "availability intelligence, concrete attack vectors, and a confidence score."
)


def create_vuln_analysis_task(agent: Agent, code_analysis_task: Task) -> Task:
    """Create the Vulnerability Analysis task."""
    from crewai import Task

    return Task(
        description=DESCRIPTION,
        expected_output=EXPECTED_OUTPUT,
        agent=agent,
        context=[code_analysis_task],
        output_pydantic=VulnAnalysisResult,
    )
