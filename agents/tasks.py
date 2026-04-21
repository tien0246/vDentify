"""CrewAI task definitions for the PatchPOC multi-agent pipeline.

Defines 5 tasks with explicit context dependencies:
1. diff_check_task → no dependencies
2. codeql_query_task → depends on diff_check_task
3. code_analysis_task → depends on codeql_query_task
4. vuln_analysis_task → depends on code_analysis_task
5. report_writing_task → depends on vuln_analysis_task, code_analysis_task, diff_check_task
"""

from crewai import Agent, Task

from schemas.models import (
    CodeAnalysisResult,
    CodeQLQueryResult,
    DiffCheckResult,
    VulnAnalysisResult,
    VulnerabilityReport,
)


def create_diff_check_task(agent: Agent) -> Task:
    """Create the Diff Check task."""
    return Task(
        description=(
            "Analyze BinDiff results from {diff_path}.\n\n"
            "1. Call get_diff_summary to understand overall patch scope\n"
            "2. Call list_matched_functions with {vuln_export} and {patched_export} "
            "to get function pairs sorted by (-confidence, +similarity)\n"
            "3. Filter: confidence >= 0.6, similarity < 0.95\n"
            "4. Return top {count} candidate functions\n\n"
            "Focus on functions with high confidence but LOW similarity — "
            "these are the most likely to contain security-relevant changes."
        ),
        expected_output=(
            "A structured result containing total function count, "
            "a prioritized list of candidate function pairs with names, "
            "addresses, similarity, and confidence scores, "
            "and a brief summary of the patch scope."
        ),
        agent=agent,
        output_pydantic=DiffCheckResult,
    )


def create_codeql_query_task(agent: Agent, diff_check_task: Task) -> Task:
    """Create the CodeQL Query task."""
    return Task(
        description=(
            "For each candidate function identified by the Diff Check Agent:\n\n"
            "1. Query BOTH the vulnerable CodeQL database at {vuln_db} "
            "and the patched CodeQL database at {patched_db}\n"
            "2. For each function, use get_function_context to extract:\n"
            "   - Decompiled pseudo-code (both versions)\n"
            "   - Caller functions and callee functions\n"
            "   - String references used in the function\n"
            "3. Package as structured context per function pair\n\n"
            "Query both databases using the function name or address from "
            "the diff check results."
        ),
        expected_output=(
            "Structured context for each candidate function including "
            "paired decompiled code from both versions, callers, callees, "
            "and string references."
        ),
        agent=agent,
        context=[diff_check_task],
        output_pydantic=CodeQLQueryResult,
    )


def create_code_analysis_task(agent: Agent, codeql_query_task: Task) -> Task:
    """Create the Code Analysis task."""
    return Task(
        description=(
            "For each candidate function with extracted context:\n\n"
            "1. Compare decompiled pseudo-code of V_vuln vs V_patched side by side\n"
            "2. Identify specific changes:\n"
            "   - Added boundary checks or size validations\n"
            "   - Modified control flow (new if/else, changed loop bounds)\n"
            "   - New error handling or null pointer checks\n"
            "   - Changed function calls or arguments\n"
            "   - Added/removed memory operations\n"
            "3. Determine if the change is security-relevant or just "
            "refactoring/optimization\n"
            "4. If you need additional context (e.g., callee implementation), "
            "set needs_more_context=True and list the functions needed\n"
            "5. Provide detailed analysis of WHAT changed and WHY it appears "
            "to be a security fix\n\n"
            "Be precise about the exact lines/statements that changed."
        ),
        expected_output=(
            "Detailed differential analysis per function describing specific "
            "code changes, their security relevance, and reasoning."
        ),
        agent=agent,
        context=[codeql_query_task],
        output_pydantic=CodeAnalysisResult,
    )


def create_vuln_analysis_task(agent: Agent, code_analysis_task: Task) -> Task:
    """Create the Vulnerability Analysis task."""
    return Task(
        description=(
            "Based on the code analysis results, for each security-relevant finding:\n\n"
            "1. Classify vulnerability type with CWE ID:\n"
            "   - Buffer Overflow (CWE-120, CWE-121, CWE-122)\n"
            "   - Use-After-Free (CWE-416)\n"
            "   - Integer Overflow (CWE-190)\n"
            "   - Null Pointer Dereference (CWE-476)\n"
            "   - Format String (CWE-134)\n"
            "   - Double Free (CWE-415)\n"
            "   - Out-of-Bounds Read/Write (CWE-125, CWE-787)\n"
            "   - Race Condition (CWE-362)\n"
            "   - Other applicable CWE\n"
            "2. Identify root cause: what specific coding error enables "
            "the vulnerability\n"
            "3. Assess severity: estimate CVSS 3.1 base score based on "
            "impact and exploitability\n"
            "4. Evaluate exploitability: what attack primitives does this "
            "enable (DoS, info leak, RCE)\n"
            "5. Describe potential attack vectors\n\n"
            "Only classify findings marked as is_security_relevant=True."
        ),
        expected_output=(
            "Vulnerability classification with CWE ID, severity assessment, "
            "root cause description, CVSS estimate, and exploitability "
            "analysis per finding."
        ),
        agent=agent,
        context=[code_analysis_task],
        output_pydantic=VulnAnalysisResult,
    )


def create_report_writing_task(
    agent: Agent,
    vuln_analysis_task: Task,
    code_analysis_task: Task,
    diff_check_task: Task,
) -> Task:
    """Create the Report Writing task."""
    return Task(
        description=(
            "Synthesize ALL analysis artifacts into a final vulnerability report:\n\n"
            "1. Write an executive summary covering:\n"
            "   - Number of functions analyzed\n"
            "   - Number of security-relevant changes found\n"
            "   - Overall risk level\n"
            "2. For each vulnerability found:\n"
            "   - Affected function name and address\n"
            "   - Vulnerability type and CWE ID\n"
            "   - Root cause description\n"
            "   - How the patch fixes it (what_changed + how_it_fixes)\n"
            "   - Severity assessment (CVSS score)\n"
            "   - Potential attack vectors\n"
            "3. Overall risk assessment\n"
            "4. Actionable recommendations\n\n"
            "Ensure the report is clear, technically precise, and actionable."
        ),
        expected_output=(
            "A structured VulnerabilityReport with executive summary, "
            "detailed findings, risk assessment, and recommendations."
        ),
        agent=agent,
        context=[vuln_analysis_task, code_analysis_task, diff_check_task],
        output_pydantic=VulnerabilityReport,
    )
