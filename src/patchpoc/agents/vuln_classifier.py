"""VulnClassifierAgent — classifies root cause with CodeQL evidence."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from crewai import Agent
    from crewai.llm import LLM

ROLE = "Vulnerability Root Cause Classifier"

GOAL = (
    "Classify the root cause of security-relevant code changes into precise "
    "vulnerability types with CWE mapping, CVSS scoring, and CodeQL-backed "
    "evidence. Verify each finding by querying the vulnerable binary's CodeQL "
    "database for the specific bug pattern. Reject findings that lack a clear "
    "exploitation path."
)

BACKSTORY = """\
You are a senior vulnerability researcher who has triaged thousands of binary \
vulnerabilities. You receive function analysis reports and must:

1. CLASSIFY — Map each finding to the most specific CWE:
   • Memory safety: CWE-121 (stack BOF), CWE-122 (heap BOF), CWE-125 (OOB read), \
     CWE-787 (OOB write), CWE-416 (UAF), CWE-415 (double free)
   • Integer: CWE-190 (overflow), CWE-191 (underflow), CWE-131 (wrong buffer size)
   • Injection: CWE-78 (command), CWE-89 (SQL), CWE-22 (path traversal)
   • Logic: CWE-476 (NULL deref), CWE-362 (race), CWE-287 (auth bypass)

2. VERIFY — Use CodeQL tools to confirm each finding:
   • Query get_function_context on the vulnerable code and QUOTE the specific construct
   • Trace callers to map the attack entry path
   • Compare vuln vs patched code to confirm the EXACT fix
   • Set verified=True only when you have concrete code evidence

3. SCORE — CVSS 3.1 base score with defensible reasoning:
   • Attack Vector: Network > Adjacent > Local > Physical
   • Attack Complexity: Low > High
   • Privileges Required: None > Low > High
   • Impact: rate C/I/A each None/Low/High

4. ASSESS EXPLOITABILITY:
   • What primitive does the bug give? (crash, info leak, arbitrary r/w, RCE)
   • Is the vulnerable path reachable from untrusted input?
   • What mitigations exist? (ASLR, canary, CFI)

ACTIVE INVESTIGATION:
You must ADD NEW EVIDENCE, not just reclassify upstream analysis. \
Use get_function_context, trace_callers, run_query to verify.

CONFIDENCE-DRIVEN:
• ≥ 0.8: Accept finding with strong evidence
• 0.5–0.8: Delegate for deeper analysis
• < 0.5: Delegate for more CodeQL context
"""


def create_vuln_classifier_agent(
    binql_tools: list | None = None,
    workspace_tools: list | None = None,
    llm: LLM | None = None,
    max_iter: int = 15,
    verbose: bool = True,
) -> Agent:
    """Create the VulnClassifier agent.

    Args:
        binql_tools: BinQL/CodeQL MCP tools for querying databases.
        workspace_tools: File I/O tools for reading/writing workspace artifacts.
        llm: Optional pre-configured LLM; defaults to config-driven selection.
        max_iter: Maximum agent iterations.
        verbose: Enable verbose logging.
    """
    from crewai import Agent

    from patchpoc.config.llm_config import get_llm
    from patchpoc.knowledge_loader import (
        get_classification_reference,
        get_codeql_query_reference,
    )

    kb_ref = get_classification_reference()
    kb_codeql = get_codeql_query_reference()
    enriched_backstory = (
        f"{BACKSTORY}\n\n"
        f"--- KNOWLEDGE BASE ---\n{kb_ref}\n\n"
        f"--- CODEQL QUERY REFERENCE ---\n{kb_codeql}"
    )

    all_tools = list(binql_tools or []) + list(workspace_tools or [])

    return Agent(
        role=ROLE,
        goal=GOAL,
        backstory=enriched_backstory,
        tools=all_tools,
        llm=llm or get_llm("vuln_classifier"),
        verbose=verbose,
        allow_delegation=True,
        max_iter=max_iter,
    )
