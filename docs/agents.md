# Agent Pipeline

PatchPOC uses a 4-agent sequential pipeline built on [CrewAI](https://github.com/joaomdmoura/crewAI). Each agent has a specialized role, access to specific tools, and produces a typed Pydantic output that flows to downstream agents.

BinDiff candidate selection (previously handled by a Diff Check Agent) is now performed deterministically in the CLI before the crew runs. The result (`DiffCheckResult`) is injected as context into the first agent.

## Pipeline Overview

```
[BinDiff Candidate Selection (deterministic, CLI preprocessing)]
       │
       ▼
CodeQL Query → Code Analysis → Vulnerability Analysis → Report Writer
```

| # | Agent | Role | Tools | Output |
|---|-------|------|-------|--------|
| 1 | CodeQL Query | CodeQL Query Specialist | BinQL MCP | `CodeQLQueryResult` |
| 2 | Code Analysis | Code Analysis Expert | BinQL MCP | `DeepAnalysisResult` |
| 3 | Vulnerability Analysis | Vulnerability Classifier | BinQL MCP | `VulnAnalysisResult` |
| 4 | Report Writer | Security Report Writer | None (synthesis) | `VulnerabilityReport` |

---

## BinDiff Candidate Selection (Preprocessing)

BinDiff candidate selection runs deterministically in the CLI before the agent crew starts. It analyzes BinDiff results to find functions where confidence ≥ 0.6 and similarity < 0.95 - high-confidence matches with meaningful code changes that are the most likely security patches. No LLM is involved.

**Output Schema:**
```python
class DiffCheckResult(BaseModel):
    total_functions: int           # Total matched functions in diff
    candidate_functions: list[CandidateFunction]  # Prioritized candidates
    summary: str                   # Brief summary of patch scope
```

The `DiffCheckResult` is injected as context into Agent 1 (CodeQL Query).

---

## Agent 1: CodeQL Query Agent

**Role:** CodeQL Query Specialist

**Goal:** Extract semantic context for candidate functions by formulating and executing QL queries against pre-built CodeQL databases.

**Backstory:** CodeQL expert who can write precise queries to extract decompiled code, call graphs, string references, and control flow information from binary databases.

**Tools:**
- `compare_function_context(vulnerable_function, patched_function)` - Retrieve one paired context using BinDiff identities

**Task:** For each candidate function from BinDiff, retrieve exactly one paired
vulnerable/patched context without expanding the call graph.

**Context Dependencies:** Receives `DiffCheckResult` from deterministic preprocessing (injected as context).

**Output Schema:**
```python
class CodeQLQueryResult(BaseModel):
    function_contexts: list[FunctionContext]
```

Where each `FunctionContext` contains:
```python
class FunctionContext(BaseModel):
    function_name: str
    address: str
    vuln_decompiled_code: str       # Decompiled C from vulnerable version
    patched_decompiled_code: str    # Decompiled C from patched version
    callers: list[str]
    callees: list[str]
    string_references: list[str]
```

---

## Agent 2: Code Analysis Agent

**Role:** Code Analysis Expert

**Goal:** Perform detailed differential analysis of decompiled pseudo-code between vulnerable and patched versions to identify specific logic changes.

**Backstory:** Senior reverse engineer who excels at reading decompiled C code and understanding the semantic implications of code changes at the binary level.

**Tools:** None - this agent uses pure reasoning.

**Task:** Compare decompiled pseudo-code side by side, identifying:
- Added boundary checks
- Modified control flow
- New error handling
- Changed function calls
- Security-relevant vs. refactoring changes

If additional context is needed (e.g., callee implementations), the agent specifies which functions to query.

**Context Dependencies:** Receives `CodeQLQueryResult` from Agent 1.

**Output Schema:**
```python
class CodeAnalysisResult(BaseModel):
    changes: list[CodeChange]
```

Where each `CodeChange` contains:
```python
class CodeChange(BaseModel):
    function_name: str
    change_description: str          # What changed
    is_security_relevant: bool       # Security-related or refactoring?
    reasoning: str                   # Why it is/isn't security-relevant
    needs_more_context: bool         # Request additional callee context
    additional_functions_needed: list[str]
```

---

## Agent 3: Vulnerability Analysis Agent

**Role:** Vulnerability Classification Specialist

**Goal:** Classify code changes into vulnerability categories, determine root causes, assess severity, and evaluate exploitability.

**Backstory:** Vulnerability researcher with deep knowledge of CWE classifications, common vulnerability patterns, and exploit primitives.

**Tools:**
- `search_cve(keywords)` - Search CVE databases by keyword
- `get_cve_detail(cve_id)` - Get full CVE detail from NVD

**Task:** For each security-relevant finding:
1. Classify vulnerability type with CWE ID
2. Identify root cause (specific coding error)
3. Assess severity with CVSS estimate
4. Evaluate exploitability (DoS, info leak, RCE)
5. Describe attack vectors

**Context Dependencies:** Receives `CodeAnalysisResult` from Agent 2.

**Output Schema:**
```python
class VulnAnalysisResult(BaseModel):
    findings: list[VulnerabilityFinding]
```

Where each `VulnerabilityFinding` contains:
```python
class VulnerabilityFinding(BaseModel):
    function_name: str
    function_address: str
    vulnerability_type: str          # e.g., Buffer Overflow
    cwe_id: str                      # e.g., CWE-120
    root_cause: str                  # Specific coding error
    severity: SeverityLevel          # CRITICAL/HIGH/MEDIUM/LOW/INFO
    cvss_estimate: float             # 0.0-10.0
    exploitability: str              # DoS, info leak, RCE, etc.
    attack_vectors: list[str]
    confidence: float                # 0.0-1.0
```

---

## Agent 4: Report Writer Agent

**Role:** Security Report Writer

**Goal:** Synthesize all analysis findings into a comprehensive, structured vulnerability report.

**Backstory:** Technical writer specializing in security advisories and vulnerability reports.

**Tools:** None - this agent performs pure synthesis.

**Task:** Combine all artifacts into a final report with:
- Executive summary
- Per-vulnerability details (function, CWE, root cause, patch description, severity)
- Overall risk assessment
- Recommendations

**Context Dependencies:** Receives outputs from Agents 2 and 3, plus the `DiffCheckResult` from preprocessing.

**Output Schema:**
```python
class VulnerabilityReport(BaseModel):
    executive_summary: str
    binary_info: str
    total_findings: int
    findings: list[VulnerabilityReportEntry]
    overall_risk_assessment: str
    recommendations: list[str]
```

---

## Context Flow Diagram

```
BinDiff Candidate Selection (deterministic, CLI)
    │
    ├──→ Agent 1 (CodeQL Query)  ← receives DiffCheckResult
    │        │
    │        └──→ Agent 2 (Code Analysis)  ← receives CodeQLQueryResult
    │                 │
    │                 └──→ Agent 3 (Vuln Analysis)  ← receives CodeAnalysisResult
    │                          │
    ├──────────────────────────┘
    │                          │
    └──→ Agent 4 (Report Writer) ← receives VulnAnalysisResult + 
                                           CodeAnalysisResult +
                                           DiffCheckResult
```

## CrewAI Configuration

The crew runs in **sequential** mode (`Process.sequential`), meaning each agent completes before the next starts. All agents have `allow_delegation=False` - they cannot transfer work to other agents.

```python
crew = Crew(
    agents=[codeql_query, code_analysis, vuln_analysis, report_writer],
    tasks=[codeql_task, analysis_task, vuln_task, report_task],
    process=Process.sequential,
    verbose=False,  # Prompts are suppressed to prevent leaking agent instructions
)
```

## Iterative Refinement

After the main pipeline completes, PatchPOC checks if any Code Analysis findings
flagged `needs_more_context=True`. If so, a lightweight **refinement crew** (3 agents)
runs to fetch and analyze those specific functions:

```
CodeQL Query → Code Analysis → Vuln Analysis  (targeting specific functions)
```

This loop runs up to `max_refinement_iterations` times (default: 2). New findings
are deduplicated and merged into the final report.

Configure in `.env`:
```dotenv
PATCHPOC_MAX_REFINEMENT_ITERATIONS=2
```

## Knowledge Base Integration

Knowledge is retrieved after candidate investigation, never bulk-injected into an
agent backstory. The investigation stage first records the changed invariant, causal
operation, demonstrated effect, constraints, and uncertainty. It then proposes a small
set of CWE hypotheses. `knowledge_loader.py` returns only those taxonomy records plus
their ancestors and same-parent alternatives. A separate tool-free classification
stage compares that scoped reference with the static evidence.

The local `knowledge/cwe-catalog.json` is generated from MITRE's CWE Comprehensive
View. Refresh it with `uv run python tools/update_cwe_catalog.py`; analysis never
performs a runtime network request.

Files under `knowledge/vuln-patterns/` are human research notes. They are not agent
decision tables and are not included in model prompts.

## Per-Agent LLM Configuration

Different agents can use different LLM backends:

```dotenv
PATCHPOC_LLM_AGENT_MODELS={"codeql_query":"gpt-4o","deep_analysis":"anthropic/claude-sonnet-4-20250514","vuln_analysis":"anthropic/claude-sonnet-4-20250514","report_writer":"gpt-4o"}
```
