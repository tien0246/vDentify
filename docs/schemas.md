# Pydantic Schema Reference

All inter-agent communication in PatchPOC uses typed Pydantic models. CrewAI's `output_pydantic` parameter on Tasks forces the LLM to return structured, validated data.

All models are defined in `src/patchpoc/schemas/models.py`.

---

## Deterministic BinDiff Selection Output

### `CandidateFunction`

A function pair identified by BinDiff as potentially modified by a security patch.

| Field | Type | Description |
|-------|------|-------------|
| `primary_name` | `str` | Function name in the vulnerable binary |
| `primary_address` | `str` | Hex address in the vulnerable binary |
| `secondary_name` | `str` | Function name in the patched binary |
| `secondary_address` | `str` | Hex address in the patched binary |
| `similarity` | `float` | BinDiff similarity score (0.0-1.0) |
| `confidence` | `float` | BinDiff confidence score (0.0-1.0) |

### `DiffCheckResult`

Output from deterministic BinDiff candidate selection (CLI preprocessing, not a CrewAI agent).

| Field | Type | Description |
|-------|------|-------------|
| `total_functions` | `int` | Total matched functions in the diff |
| `candidate_functions` | `list[CandidateFunction]` | Prioritized candidate functions |
| `summary` | `str` | Brief summary of patch scope |

---

## CodeQL Query Agent Output

### `FunctionContext`

Semantic context for a function pair extracted from one role-aware multi-binary CodeQL dataset.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `function_name` | `str` | - | Function name |
| `address` | `str` | - | Hex address |
| `vuln_decompiled_code` | `str` | - | Decompiled C from vulnerable version |
| `patched_decompiled_code` | `str` | - | Decompiled C from patched version |
| `callers` | `list[str]` | `[]` | Functions that call this function |
| `callees` | `list[str]` | `[]` | Functions called by this function |
| `string_references` | `list[str]` | `[]` | String literals referenced |
| `code_diff` | `str` | `""` | Unified diff between vuln and patched code |

### `CodeQLQueryResult`

Complete output from the CodeQL Query Agent.

| Field | Type | Description |
|-------|------|-------------|
| `function_contexts` | `list[FunctionContext]` | Context for each candidate function |

---

## Code Analysis Agent Output

### `CodeChange`

Analysis of a specific code change between vulnerable and patched versions.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `function_name` | `str` | - | Function containing the change |
| `change_description` | `str` | - | What specifically changed |
| `is_security_relevant` | `bool` | - | Whether the change is security-related |
| `reasoning` | `str` | - | Why this is or isn't security-relevant |
| `needs_more_context` | `bool` | `False` | Whether additional callee context is needed |
| `additional_functions_needed` | `list[str]` | `[]` | Functions to query for more context |

### `CodeAnalysisResult`

Complete output from the Code Analysis Agent.

| Field | Type | Description |
|-------|------|-------------|
| `changes` | `list[CodeChange]` | List of analyzed code changes |

---

## Vulnerability Analysis Agent Output

### `SeverityLevel`

Enumeration of vulnerability severity levels.

| Value | Description |
|-------|-------------|
| `CRITICAL` | CVSS 9.0-10.0 |
| `HIGH` | CVSS 7.0-8.9 |
| `MEDIUM` | CVSS 4.0-6.9 |
| `LOW` | CVSS 0.1-3.9 |
| `INFO` | Informational only |

### `VulnerabilityFinding`

A classified vulnerability finding.

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `function_name` | `str` | - | Affected function name |
| `function_address` | `str` | - | Hex address of the function |
| `vulnerability_type` | `str` | - | e.g., Buffer Overflow, Use-After-Free |
| `cwe_id` | `str` | - | CWE identifier (e.g., CWE-120, CWE-416) |
| `cve_id` | `str \| None` | `None` | Associated CVE ID if known |
| `root_cause` | `str` | - | Specific coding error enabling the vulnerability |
| `severity` | `SeverityLevel` | - | Severity classification |
| `cvss_estimate` | `float` | `0.0 ≤ x ≤ 10.0` | Estimated CVSS 3.1 score |
| `exploitability` | `str` | - | Attack primitives: DoS, info leak, RCE, etc. |
| `attack_vectors` | `list[str]` | - | Potential attack vectors |
| `confidence` | `float` | `0.0 ≤ x ≤ 1.0` | Agent confidence in this classification |
| `source_function` | `str \| None` | `None` | Entry point where attacker data enters |
| `sink_function` | `str \| None` | `None` | Dangerous operation triggered by tainted data |
| `call_chain` | `list[str]` | `[]` | Function call chain from source to sink |

### `VulnAnalysisResult`

Complete output from the Vulnerability Analysis Agent.

| Field | Type | Description |
|-------|------|-------------|
| `findings` | `list[VulnerabilityFinding]` | Classified vulnerability findings |

---

## Report Writer Agent Output

### `PatchDescription`

Description of how a patch addresses a vulnerability.

| Field | Type | Description |
|-------|------|-------------|
| `what_changed` | `str` | Summary of the code change |
| `how_it_fixes` | `str` | How the patch addresses the vulnerability |

### `VulnerabilityReportEntry`

A single vulnerability in the final report.

| Field | Type | Description |
|-------|------|-------------|
| `function_name` | `str` | Affected function name |
| `function_address` | `str` | Hex address |
| `vulnerability_type` | `str` | Vulnerability class |
| `cwe_id` | `str` | CWE identifier |
| `cve_id` | `str \| None` | Associated CVE ID |
| `root_cause` | `str` | Root cause description |
| `patch_description` | `PatchDescription` | What changed and how it fixes |
| `severity` | `SeverityLevel` | Severity classification |
| `cvss_estimate` | `float` | CVSS 3.1 estimate |
| `exploitability` | `str` | Exploitability assessment |
| `attack_vectors` | `list[str]` | Attack vectors |
| `source_function` | `str \| None` | Entry point where attacker data enters |
| `sink_function` | `str \| None` | Dangerous operation triggered by tainted data |
| `call_chain` | `list[str]` | Function call chain from source to sink |

### `VulnerabilityReport`

The final structured output of the entire pipeline.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `cve_id` | `str \| None` | `None` | Associated CVE ID for this analysis |
| `executive_summary` | `str` | - | High-level summary of all findings |
| `binary_info` | `str` | - | Target binary metadata |
| `total_findings` | `int` | - | Number of vulnerabilities found |
| `findings` | `list[VulnerabilityReportEntry]` | - | Detailed vulnerability entries |
| `overall_risk_assessment` | `str` | - | Overall risk evaluation |
| `cve_correlation` | `str \| null` | `null` | Correlation with a supplied CVE advisory |
| `recommendations` | `list[str]` | `[]` | Remediation recommendations |

---

## Validation Rules

Pydantic enforces the following constraints:

- `cvss_estimate`: Must be between `0.0` and `10.0` (inclusive)
- `confidence`: Must be between `0.0` and `1.0` (inclusive)
- `severity`: Must be one of the `SeverityLevel` enum values
- All `str` fields are required unless marked with a default
- All `list` fields default to empty lists where indicated

### Example: Creating Models Programmatically

```python
from schemas.models import (
    VulnerabilityReport,
    VulnerabilityReportEntry,
    PatchDescription,
    SeverityLevel,
)

report = VulnerabilityReport(
    executive_summary="Analysis reveals a critical path traversal...",
    binary_info="httpd 2.4.49 → 2.4.50 (ELF x86_64)",
    total_findings=1,
    findings=[
        VulnerabilityReportEntry(
            function_name="ap_normalize_path",
            function_address="0x4a1230",
            vulnerability_type="Path Traversal",
            cwe_id="CWE-22",
            root_cause="Insufficient path normalization allows /../ bypass",
            patch_description=PatchDescription(
                what_changed="Added recursive normalization loop",
                how_it_fixes="Ensures all /../ sequences are fully resolved",
            ),
            severity=SeverityLevel.CRITICAL,
            cvss_estimate=9.8,
            exploitability="Remote code execution via crafted URI path",
            attack_vectors=["HTTP GET with path traversal payload"],
        )
    ],
    overall_risk_assessment="Critical - immediate patching required",
    recommendations=["Update to patched version", "Deploy WAF rules"],
)

# Serialize to JSON
print(report.model_dump_json(indent=2))
```
