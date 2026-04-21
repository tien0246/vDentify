# Agent Pipeline

PatchPOC uses a 5-agent sequential pipeline built on [CrewAI](https://github.com/joaomdmoura/crewAI). Each agent has a specialized role, access to specific tools, and produces a typed Pydantic output that flows to downstream agents.

## Pipeline Overview

```
Diff Check → CodeQL Query → Code Analysis → Vulnerability Analysis → Report Writer
```

| # | Agent | Role | Tools | Output |
|---|-------|------|-------|--------|
| 1 | Diff Check | Binary Diff Specialist | Diff MCP | `DiffCheckResult` |
| 2 | CodeQL Query | CodeQL Query Specialist | BinQL MCP | `CodeQLQueryResult` |
| 3 | Code Analysis | Code Analysis Expert | None (reasoning) | `CodeAnalysisResult` |
| 4 | Vulnerability Analysis | Vulnerability Classifier | CVE Crawler | `VulnAnalysisResult` |
| 5 | Report Writer | Security Report Writer | None (synthesis) | `VulnerabilityReport` |

---

## Agent 1: Diff Check Agent

**Role:** Binary Diff Specialist

**Goal:** Identify and prioritize functions modified by security patches by analyzing BinDiff results with high confidence and low similarity.

**Backstory:** Expert binary analyst specializing in patch diffing. Understands BinDiff metrics deeply and can distinguish security-relevant changes from routine optimizations.

**Tools:**
- `get_diff_summary(diff_path)` — Overall similarity/confidence metrics
- `list_matched_functions(diff_path, ...)` — Matched function pairs sorted by (-confidence, +similarity)
- `list_unmatched_functions(diff_path, ...)` — Functions unique to one binary version

**Task:** Analyze BinDiff results to find functions where confidence ≥ 0.6 and similarity < 0.95. These represent high-confidence matches with meaningful code changes — the most likely security patches.

**Output Schema:**
```python
class DiffCheckResult(BaseModel):
    total_functions: int           # Total matched functions in diff
    candidate_functions: list[CandidateFunction]  # Prioritized candidates
    summary: str                   # Brief summary of patch scope
```

---

## Agent 2: CodeQL Query Agent

**Role:** CodeQL Query Specialist

**Goal:** Extract semantic context for candidate functions by formulating and executing QL queries against pre-built CodeQL databases.

**Backstory:** CodeQL expert who can write precise queries to extract decompiled code, call graphs, string references, and control flow information from binary databases.

**Tools:**
- `run_query(database_path, ql_query)` — Execute arbitrary CodeQL query
- `get_function_context(database_path, function_name_or_address)` — Decompiled code + callers + callees + strings
- `list_functions(database_path)` — List all functions with metadata

**Task:** For each candidate function from the Diff Check Agent, query BOTH the vulnerable and patched CodeQL databases to extract decompiled pseudo-code, caller/callee relationships, and string references.

**Context Dependencies:** Receives `DiffCheckResult` from Agent 1.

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

## Agent 3: Code Analysis Agent

**Role:** Code Analysis Expert

**Goal:** Perform detailed differential analysis of decompiled pseudo-code between vulnerable and patched versions to identify specific logic changes.

**Backstory:** Senior reverse engineer who excels at reading decompiled C code and understanding the semantic implications of code changes at the binary level.

**Tools:** None — this agent uses pure reasoning.

**Task:** Compare decompiled pseudo-code side by side, identifying:
- Added boundary checks
- Modified control flow
- New error handling
- Changed function calls
- Security-relevant vs. refactoring changes

If additional context is needed (e.g., callee implementations), the agent specifies which functions to query.

**Context Dependencies:** Receives `CodeQLQueryResult` from Agent 2.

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

## Agent 4: Vulnerability Analysis Agent

**Role:** Vulnerability Classification Specialist

**Goal:** Classify code changes into vulnerability categories, determine root causes, assess severity, and evaluate exploitability.

**Backstory:** Vulnerability researcher with deep knowledge of CWE classifications, common vulnerability patterns, and exploit primitives.

**Tools:**
- `search_cve(keywords)` — Search CVE databases by keyword
- `get_cve_detail(cve_id)` — Get full CVE detail from NVD

**Task:** For each security-relevant finding:
1. Classify vulnerability type with CWE ID
2. Identify root cause (specific coding error)
3. Assess severity with CVSS estimate
4. Evaluate exploitability (DoS, info leak, RCE)
5. Describe attack vectors

**Context Dependencies:** Receives `CodeAnalysisResult` from Agent 3.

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

## Agent 5: Report Writer Agent

**Role:** Security Report Writer

**Goal:** Synthesize all analysis findings into a comprehensive, structured vulnerability report.

**Backstory:** Technical writer specializing in security advisories and vulnerability reports.

**Tools:** None — this agent performs pure synthesis.

**Task:** Combine all artifacts into a final report with:
- Executive summary
- Per-vulnerability details (function, CWE, root cause, patch description, severity)
- Overall risk assessment
- Recommendations

**Context Dependencies:** Receives outputs from Agents 1, 3, and 4.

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
Agent 1 (Diff Check)
    │
    ├──→ Agent 2 (CodeQL Query)  ← receives DiffCheckResult
    │        │
    │        └──→ Agent 3 (Code Analysis)  ← receives CodeQLQueryResult
    │                 │
    │                 └──→ Agent 4 (Vuln Analysis)  ← receives CodeAnalysisResult
    │                          │
    ├──────────────────────────┘
    │                          │
    └──→ Agent 5 (Report Writer) ← receives VulnAnalysisResult + 
                                           CodeAnalysisResult +
                                           DiffCheckResult
```

## CrewAI Configuration

The crew runs in **sequential** mode (`Process.sequential`), meaning each agent completes before the next starts. All agents have `allow_delegation=False` — they cannot transfer work to other agents.

```python
crew = Crew(
    agents=[diff_check, codeql_query, code_analysis, vuln_analysis, report_writer],
    tasks=[diff_task, codeql_task, analysis_task, vuln_task, report_task],
    process=Process.sequential,
    verbose=True,
)
```

## Per-Agent LLM Configuration

Different agents can use different LLM backends:

```yaml
# config.yml
agent_models:
  diff_check: gpt-4o              # Fast, tool-using
  codeql_query: gpt-4o            # Fast, tool-using
  code_analysis: anthropic/claude-sonnet-4-20250514  # Deep reasoning
  vuln_analysis: anthropic/claude-sonnet-4-20250514  # Deep reasoning
  report_writer: gpt-4o           # Good at structured output
```
