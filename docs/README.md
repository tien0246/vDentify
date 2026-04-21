# PatchPOC Documentation

**AI-Powered Multi-Agent Binary Patch Vulnerability Analysis**

PatchPOC analyzes two ELF x86_64 binaries (vulnerable and patched versions) to localize and classify exploitable vulnerabilities in the unpatched binary using a 5-agent CrewAI pipeline.

---

## Table of Contents

### Getting Started
- **[Setup & Installation](setup.md)** — Prerequisites, dependencies, Docker build, LLM configuration

### Core Documentation
- **[Architecture Overview](architecture.md)** — System design, data flow, project structure
- **[Usage Guide](usage.md)** — CLI reference, Makefile targets, Docker Compose services
- **[Configuration](configuration.md)** — LLM backends, per-agent models, environment variables

### Technical Reference
- **[Agent Pipeline](agents.md)** — 5 agents, their roles, tools, and context dependencies
- **[Docker Preprocessing](preprocessing.md)** — IDA, BinExport, BinDiff, CodeQL pipeline
- **[MCP Servers](mcp-servers.md)** — Diff, BinQL, CVE Crawler tool APIs
- **[Pydantic Schemas](schemas.md)** — All output model definitions and validation rules

### Contributing
- **[Development Guide](development.md)** — Testing, linting, adding agents/tools, debugging

---

## Quick Reference

### Full Pipeline

```bash
patchpoc --vuln ./vuln_binary --patched ./patched_binary --cve CVE-2024-1234
```

### Architecture Diagram

```
Binaries → Docker (IDA + BinDiff + CodeQL)
              → MCP Servers (query layer)
                 → CrewAI Agents (5-stage analysis)
                    → Vulnerability Report (Pydantic JSON)
```

### Agent Pipeline

| # | Agent | Input | Output |
|---|-------|-------|--------|
| 1 | Diff Check | BinDiff results | Candidate functions |
| 2 | CodeQL Query | Candidate functions | Decompiled code + context |
| 3 | Code Analysis | Code context | Security-relevant changes |
| 4 | Vuln Analysis | Code changes | CWE classification + CVSS |
| 5 | Report Writer | All findings | Structured vulnerability report |
