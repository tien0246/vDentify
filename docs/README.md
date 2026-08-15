# vDentify Documentation

**Evidence-Gated Binary Patch Vulnerability Analysis**

vDentify analyzes two ELF x86_64 binaries (vulnerable and patched versions) to localize and classify exploitable vulnerabilities in the unpatched binary. Deterministic BinDiff selection and evidence gathering seed three LLM stages assembled with CrewAI: per-candidate investigation, per-candidate classification, and one evidence report crew.

The stages are a pipeline, not a negotiation. Each hands the next a validated Pydantic model — `CandidateInvestigation` → `CandidateAssessment` → `VulnerabilityReport` — and deterministic gates decide what passes between them. Two of the three crews hold a single agent running a single task, every agent is constructed with `allow_delegation=False`, and `candidate_concurrency` defaults to 1; where concurrency is enabled it replicates one agent across candidates rather than having different agents collaborate. Only the report crew runs two agents in sequence.

---

## Table of Contents

### Getting Started
- **[Setup & Installation](setup.md)** - Prerequisites, dependencies, Docker build, LLM configuration

### Core Documentation
- **[Architecture Overview](architecture.md)** - System design, data flow, project structure
- **[Usage Guide](usage.md)** - CLI reference, Makefile targets, Docker Compose services
- **[Configuration](configuration.md)** - `.env`, LLM backends, and per-agent models

### Technical Reference
- **[Agent Pipeline](agents.md)** - the LLM stages, their roles, tools, and context dependencies
- **[Docker Preprocessing](preprocessing.md)** - IDA, BinExport, BinDiff, CodeQL pipeline
- **[MCP Servers](mcp-servers.md)** - Diff and BinQL tool APIs
- **[Pydantic Schemas](schemas.md)** - All output model definitions and validation rules

### Evaluation
- **[Research Benchmark](benchmark.md)** - Official AIxCC native C benchmark, binary oracles, CWE/family scoring, and cost metrics

### Contributing
- **[Development Guide](development.md)** - Testing, linting, adding agents/tools, debugging

---

## Quick Reference

### Full Pipeline

```bash
vdentify --vuln ./vuln_binary --patched ./patched_binary
```

### Architecture Diagram

```
Binaries → Docker (IDA + BinDiff + CodeQL)
              → MCP Servers (query layer)
                 → deterministic seeding → per-candidate LLM analysis
                    → evidence report crew → deterministic finalization
                       → Vulnerability Report (Pydantic JSON)
```

### Analysis Pipeline

| # | Stage | Input | Output |
|---|-------|-------|--------|
| 1 | BinDiff candidate selection (deterministic) | BinDiff + BinExport artifacts | `DiffCheckResult` |
| 2 | Compact evidence per candidate (deterministic) | Candidate functions | `FunctionEvidencePair` bundle |
| 3 | Investigation (LLM, BinQL tools) | Compact evidence | `CandidateInvestigation` |
| 4 | Classification (LLM, scoped CWE) | Investigation | `CandidateAssessment` |
| 5 | Frontier expansion (deterministic, default 1 round) | Findings + patched-only functions | More candidates through stages 2-4 |
| 6 | Evidence Report crew (LLM) | All assessments | `VulnerabilityReport` |
| 7 | Finalization (deterministic) | Report | Provenance-gated report, recomputed CVSS, `QualityScore` |

Stages 3 and 4 run per candidate in an isolated LLM context. See
[Agent Pipeline](agents.md) for the full description.
