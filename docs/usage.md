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

Use the interactive frontend with the same arguments:

```bash
patchpoc-tui --vuln ./samples/vuln_binary --patched ./samples/patched_binary \
  --cve CVE-2024-1234 --output ./output --start-servers
```

The original `patchpoc` command remains available and continues to print the Rich final
report. The TUI only changes presentation; both commands produce the same validated
`VulnerabilityReport`.

To analyze without a specific CVE (all patches):

```bash
patchpoc --vuln ./samples/vuln_binary --patched ./samples/patched_binary
```

### Separate Phases

#### Phase 1: Preprocessing Only

```bash
make preprocess VULN=./samples/vuln_binary PATCHED=./samples/patched_binary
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
make tui-install      # Install pinned frontend dependencies with Bun
```

### Development

```bash
make test             # Run test suite
make test-cov         # Run tests with coverage report
make lint             # Run ruff linter
make format           # Format code with black + ruff
make type-check       # Run mypy type checker
make tui-test         # Run Bun frontend tests
make tui-typecheck    # Run strict TypeScript checks
make tui-build        # Build a portable Bun bundle in tui/dist
make check-all        # Run Python checks, frontend types, and frontend tests
```

### Docker

```bash
make docker-build-preprocessor  # Build preprocessing image
make docker-build-diff          # Build Diff MCP server image
make docker-build-binql         # Build BinQL MCP server image
make docker-up                  # Start MCP servers
make docker-down                # Stop all containers
make docker-logs                # View container logs
```

### Analysis

```bash
make preprocess VULN=<path> PATCHED=<path> [OUTPUT=<dir>]
make analyze [OUTPUT=<dir>] [COUNT=<n>]
make run VULN=<path> PATCHED=<path> CVE=<cve-id> [OUTPUT=<dir>] [COUNT=<n>]
make tui VULN=<path> PATCHED=<path> CVE=<cve-id> [OUTPUT=<dir>] [COUNT=<n>]
```

## OpenTUI Controls

The sidebar is a stable workflow rather than a raw event list. System phases appear once,
and every candidate occupies one row named after its function even when refinement creates
multiple investigation, work-order, and classification scopes. Selecting a candidate
aggregates its rounds without mixing operations from another candidate.

- Click a work unit, or focus the list with `Tab` and use the arrow keys. Press `Enter`
  to open its detail view in a narrow terminal.
- Use **Activity**, **Evidence**, **Result**, and **Issues** to inspect multi-agent LLM/tool
  operations, extracted artifacts, validated results, and actionable warnings or errors.
  Ordinary backend INFO lines are activity, not issues.
- Scroll the focused log with the keyboard or mouse. Once you scroll away from the bottom,
  incoming events do not move the viewport. **Jump to latest** restores follow mode.
- Drag across selectable text to copy it. ANSI control codes are removed before clipboard
  delivery; OSC 52 is attempted before the platform clipboard fallback.
- Cycle **Filter** to show all, running, failed, candidate, system, or report work units.
- Choose **Stop analysis**, then confirm, to send a graceful interrupt to the structured
  backend. Cancelling the confirmation leaves the run untouched.
- Completed and failed runs remain visible for inspection. Choose **Exit** or press `q`
  after the backend has stopped.

At 120 columns and above, the dashboard uses a fixed sidebar and detail pane. From 80 to
119 columns the sidebar uses a compact fixed width. Below 80 columns it switches between the
list and detail screens, and below 20 rows it condenses headers and descriptions. Selection,
tabs, and per-scope scroll positions survive layout changes.

---

## Docker Compose Services

```bash
# Start MCP servers (background)
docker compose up -d diff-server binql-server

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
