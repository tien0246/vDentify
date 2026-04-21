"""CrewAI agent definitions for the PatchPOC multi-agent pipeline.

Defines 5 specialized agents:
1. Diff Check Agent — analyzes BinDiff results
2. CodeQL Query Agent — extracts semantic context via CodeQL
3. Code Analysis Agent — performs differential code analysis
4. Vulnerability Analysis Agent — classifies vulnerabilities
5. Report Writer Agent — synthesizes the final report
"""

from crewai import Agent, LLM

from config.llm_config import get_llm


def create_diff_check_agent(
    diff_mcp_tools: list | None = None,
    llm: LLM | None = None,
) -> Agent:
    """Create the Diff Check Agent.

    This agent analyzes BinDiff results to identify and prioritize
    functions modified by security patches.
    """
    return Agent(
        role="Binary Diff Specialist",
        goal=(
            "Identify and prioritize functions modified by security patches "
            "by analyzing BinDiff results with high confidence and low similarity."
        ),
        backstory=(
            "You are an expert binary analyst specializing in patch diffing. "
            "You understand BinDiff metrics deeply and can distinguish "
            "security-relevant changes from routine optimizations. "
            "You focus on functions with high confidence but low similarity "
            "scores, as these are most likely to contain security fixes."
        ),
        tools=diff_mcp_tools or [],
        llm=llm or get_llm("diff_check"),
        verbose=True,
        allow_delegation=False,
    )


def create_codeql_query_agent(
    binql_mcp_tools: list | None = None,
    llm: LLM | None = None,
) -> Agent:
    """Create the CodeQL Query Agent.

    This agent extracts semantic context for candidate functions
    by formulating and executing QL queries.
    """
    return Agent(
        role="CodeQL Query Specialist",
        goal=(
            "Extract semantic context for candidate functions by formulating "
            "and executing QL queries against the pre-built CodeQL databases."
        ),
        backstory=(
            "You are a CodeQL expert who can write precise queries to extract "
            "decompiled code, call graphs, string references, and control flow "
            "information from binary databases. You query both the vulnerable "
            "and patched versions to provide paired context for analysis."
        ),
        tools=binql_mcp_tools or [],
        llm=llm or get_llm("codeql_query"),
        verbose=True,
        allow_delegation=False,
    )


def create_code_analysis_agent(llm: LLM | None = None) -> Agent:
    """Create the Code Analysis Agent.

    This agent performs detailed differential analysis of decompiled
    pseudo-code between vulnerable and patched versions.
    """
    return Agent(
        role="Code Analysis Expert",
        goal=(
            "Perform detailed differential analysis of decompiled pseudo-code "
            "between vulnerable and patched versions to identify specific logic "
            "changes introduced by the security patch."
        ),
        backstory=(
            "You are a senior reverse engineer who excels at reading decompiled "
            "C code and understanding the semantic implications of code changes "
            "at the binary level. You can identify added boundary checks, "
            "modified control flow, new error handling, and changed function "
            "calls that indicate security fixes."
        ),
        tools=[],  # pure reasoning, no tools
        llm=llm or get_llm("code_analysis"),
        verbose=True,
        allow_delegation=False,
    )


def create_vuln_analysis_agent(
    cve_tools: list | None = None,
    llm: LLM | None = None,
) -> Agent:
    """Create the Vulnerability Analysis Agent.

    This agent classifies identified code changes into vulnerability
    categories, determines root causes, and assesses severity.
    """
    return Agent(
        role="Vulnerability Classification Specialist",
        goal=(
            "Classify identified code changes into vulnerability categories, "
            "determine root causes, assess severity, and evaluate exploitability."
        ),
        backstory=(
            "You are a vulnerability researcher with deep knowledge of CWE "
            "classifications, common vulnerability patterns (buffer overflows, "
            "use-after-free, integer overflows), and exploit primitives. "
            "You can estimate CVSS scores and identify potential attack vectors "
            "based on the nature of the vulnerability and its context."
        ),
        tools=cve_tools or [],
        llm=llm or get_llm("vuln_analysis"),
        verbose=True,
        allow_delegation=False,
    )


def create_report_writer_agent(llm: LLM | None = None) -> Agent:
    """Create the Report Writer Agent.

    This agent synthesizes all analysis findings into a comprehensive,
    structured vulnerability report.
    """
    return Agent(
        role="Security Report Writer",
        goal=(
            "Synthesize all analysis findings into a comprehensive, structured "
            "vulnerability report conforming to the Pydantic output schema."
        ),
        backstory=(
            "You are a technical writer specializing in security advisories "
            "and vulnerability reports. You produce clear, actionable reports "
            "that combine technical depth with readability. You ensure all "
            "findings are properly documented with CWE IDs, CVSS scores, "
            "root cause descriptions, and remediation guidance."
        ),
        tools=[],  # pure synthesis, no tools
        llm=llm or get_llm("report_writer"),
        verbose=True,
        allow_delegation=False,
    )
