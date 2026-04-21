# Usage Guide

## Complete Pipeline

The full analysis pipeline has two phases:

1. **Preprocessing** - Docker container runs IDA + BinExport + BinDiff + CodeQL
2. **Analysis** - CrewAI multi-agent crew analyzes the preprocessed data

### Single Command (Full Pipeline)

```bash
make run VULN=./samples/vuln_binary PATCHED=./samples/patched_binary CVE=CVE-2024-1234
```

Or using the CLI directly:

```bash
patchpoc --vuln ./samples/vuln_binary --patched ./samples/patched_binary --cve CVE-2024-1234
```

To analyze without a specific CVE (all patches):

```bash
patchpoc --vuln ./samples/vuln_binary --patched ./samples/patched_binary
```

### Separate Phases

#### Phase 1: Preprocessing Only

```bash
make preprocess VULN=./samples/vuln_binary PATCHED=./samples/patched_binary
```

Or:

```bash
patchpoc --vuln ./samples/vuln_binary --patched ./samples/patched_binary --cve CVE-2024-1234 --skip-analysis
```

This produces the output directory:

```
output/
├── vuln/
│   ├── vuln.BinExport
│   └── codeql-db/
├── patched/
│   ├── patched.BinExport
│   └── codeql-db/
└── diff.BinDiff
```

#### Phase 2: Analysis Only

```bash
make analyze OUTPUT=./output
```

Or:

```bash
patchpoc --vuln ./samples/vuln --patched ./samples/patched \
    --output ./output --skip-preprocessing --cve CVE-2024-1234
```

---

## CLI Reference

```
usage: patchpoc [-h] --vuln PATH --patched PATH [--cve CVE_ID] [--output PATH]
               [--count N] [--skip-preprocessing] [--docker-image NAME]
               [--start-servers] [--output-json PATH] [--verbose]
```

### Required Arguments

| Argument | Description |
|----------|-------------|
| `--vuln PATH` | Path to the vulnerable binary (ELF x86_64) |
| `--patched PATH` | Path to the patched binary (ELF x86_64) |

### Optional Arguments

| Argument | Default | Description |
|----------|---------|-------------|
| `--cve CVE_ID` | - | CVE identifier for enrichment (if omitted, analyzes all patches) |
| `--output PATH` | `./output` | Output directory for preprocessing results |
| `--count N` | `10` | Number of top candidate functions to analyze |
| `--skip-preprocessing` | `false` | Skip Docker preprocessing (use existing output) |
| `--docker-image NAME` | `patchpoc-preprocessor` | Docker image name |
| `--start-servers` | `false` | Auto-start MCP servers via docker-compose before analysis |
| `--output-json PATH` | - | Write JSON report to file |
| `--verbose` | `false` | Enable verbose agent output |

### Examples

```bash
# Basic analysis with CVE enrichment
patchpoc --vuln vuln_httpd --patched patched_httpd --cve CVE-2024-1234

# Analyze without CVE (all patches analyzed)
patchpoc --vuln vuln_httpd --patched patched_httpd

# Analyze with more candidates, verbose output
patchpoc --vuln vuln.elf --patched patched.elf --cve CVE-2024-5678 --count 20 --verbose

# Re-run analysis on existing preprocessed data
patchpoc --vuln vuln.elf --patched patched.elf --cve CVE-2024-5678 \
    --output ./previous_output --skip-preprocessing

# Export JSON report
patchpoc --vuln vuln.elf --patched patched.elf --cve CVE-2024-5678 \
    --output-json report.json
```

---

## Makefile Targets

### Build & Setup

```bash
make install          # Install core dependencies
make dev-install      # Install dev dependencies
make clean            # Remove caches and build artifacts
```

### Development

```bash
make test             # Run test suite
make test-cov         # Run tests with coverage report
make lint             # Run ruff linter
make format           # Format code with black + ruff
make type-check       # Run mypy type checker
```

### Docker

```bash
make docker-build-preprocessor  # Build preprocessing image
make docker-build-diff          # Build Diff MCP server image
make docker-build-binql         # Build BinQL MCP server image
make docker-build-cve           # Build CVE MCP server image
make docker-up                  # Start MCP servers
make docker-down                # Stop all containers
make docker-logs                # View container logs
```

### Analysis

```bash
make preprocess VULN=<path> PATCHED=<path> [OUTPUT=<dir>]
make analyze [OUTPUT=<dir>] [COUNT=<n>]
make run VULN=<path> PATCHED=<path> CVE=<cve-id> [OUTPUT=<dir>] [COUNT=<n>]
```

---

## Docker Compose Services

```bash
# Start MCP servers (background)
docker compose up -d diff-server binql-server cve-server

# Or start all services
docker compose up -d

# Run preprocessor
docker compose --profile preprocess run --rm preprocessor \
    --vuln /data/input/vuln --patched /data/input/patched

# View logs
docker compose logs -f diff-server

# Stop everything
docker compose down
```

---

## Output Format

### Console Output

The agent pipeline logs progress to the console with timestamps:

```
[*] Phase 1: Docker preprocessing...
[*]   IDA analysis complete (42.3s)
[*]   BinExport + BinDiff complete (18.7s)
[*]   TRAP + CodeQL DB complete (31.2s)
[*] Phase 2: Multi-agent analysis...
[*]   BinDiff Selection: Found 8 candidate functions (deterministic)
[*]   CodeQL Query: Retrieved context for 8 functions (deterministic)
[*]   Code Analysis: 3 security-relevant changes identified (deterministic)
[*]   Vulnerability Analysis: 2 vulnerabilities classified (deterministic)
[*]   Report Writer: Final report generated (LLM)
[*] Analysis complete.
```

### JSON Report

When `--output-json` is specified, the report is written as structured JSON:

```json
{
  "executive_summary": "Analysis of the binary patch reveals...",
  "binary_info": "Target: httpd 2.4.49 → 2.4.50 (ELF x86_64)",
  "total_findings": 2,
  "findings": [
    {
      "function_name": "ap_normalize_path",
      "function_address": "0x4a1230",
      "vulnerability_type": "Path Traversal",
      "cwe_id": "CWE-22",
      "root_cause": "Insufficient path normalization...",
      "patch_description": {
        "what_changed": "Added recursive normalization loop...",
        "how_it_fixes": "Ensures all /../ sequences are resolved..."
      },
      "severity": "critical",
      "cvss_estimate": 9.8,
      "exploitability": "Remote code execution via crafted URI",
      "attack_vectors": ["HTTP request with path traversal"]
    }
  ],
  "overall_risk_assessment": "Critical severity...",
  "recommendations": ["Update to patched version immediately"]
}
```

---

## Working with Existing Data

If you have pre-computed BinDiff or CodeQL results from other tools:

1. Organize them in the expected directory structure:
   ```
   output/
   ├── vuln/
   │   ├── vuln.BinExport
   │   └── codeql-db/
   ├── patched/
   │   ├── patched.BinExport
   │   └── codeql-db/
   └── diff.BinDiff
   ```

2. Run analysis only:
   ```bash
   patchpoc --vuln dummy --patched dummy \
       --output ./output --skip-preprocessing
   ```
