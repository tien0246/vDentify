# Benchmark & Evaluation

This document describes the PatchPOC benchmark dataset, evaluation methodology, and how to reproduce results.

## Dataset

The benchmark dataset consists of **52 real CVEs** across **8 open-source C projects**, curated from NVD records with CVE selection guided by prior binary analysis research.

### Project Distribution

| Project | CVEs | Binary Size Range | CWE Categories |
|---------|------|-------------------|----------------|
| binutils | 6 | 1.2M - 3.8M | Memory safety, Integer issues |
| curl | 6 | 680K - 890K | Memory safety, Logic |
| ffmpeg | 8 | 12M - 45M | Memory safety, Integer issues, NULL pointer |
| libtiff | 7 | 480K - 620K | NULL pointer, Use-after-free, Memory safety |
| libxml2 | 7 | 1.4M - 1.8M | Integer issues, NULL pointer, Other |
| openjpeg | 5 | 520K - 640K | Integer issues, Memory safety |
| openssl | 8 | 3.2M - 4.1M | Memory safety, Logic/DoS, Use-after-free |
| php-src | 5 | 8M - 15M | Use-after-free, Memory safety, Other |

### CWE Category Distribution

| Category | Count | Example CWEs |
|----------|-------|-------------|
| Memory safety | 18 | CWE-119, CWE-122, CWE-125, CWE-787 |
| Use-after-free | 8 | CWE-416, CWE-415 |
| NULL pointer | 8 | CWE-476 |
| Integer issues | 6 | CWE-190, CWE-191, CWE-681 |
| Logic/DoS | 5 | CWE-835, CWE-400 |
| Other | 7 | CWE-362, CWE-134, CWE-22 |

### Ground Truth

Ground truth is stored in `benchmark/dataset.json`. Each entry contains:

```json
{
  "project": "curl",
  "cve": "CVE-2023-38545",
  "gt_cwe": "CWE-122",
  "gt_cvss": 9.8,
  "gt_type": "Heap Buffer Overflow",
  "vuln_version": "v8.3.0",
  "patched_version": "v8.4.0",
  "affected_function": "socks5_resolve",
  "patch_description": "Add bounds check for SOCKS5 hostname length"
}
```

All CWE assignments and CVSS scores are sourced from the National Vulnerability Database (NVD).

## Evaluation Metrics

### Core Metrics

- **VIR (Vulnerability Identification Rate):** Proportion of test cases where the system correctly determines the patch addresses a security-relevant change.

- **VCA-exact (Vulnerability Classification Accuracy - Exact):** Proportion of identified vulnerabilities where the detected CWE exactly matches the NVD ground truth.

- **VCA-hierarchy (Vulnerability Classification Accuracy - Hierarchy-aware):** Same as VCA-exact but uses CWE hierarchy matching. A detected CWE that is a parent, child, or close relative of the ground truth CWE counts as a partial match.

- **CVSS Delta:** Mean absolute difference between estimated and ground truth CVSS base scores.

- **Confidence:** Mean system self-assessed confidence score (0.0 - 1.0).

### CWE Hierarchy Matching

The CWE taxonomy is hierarchical - for example, CWE-122 (Heap Buffer Overflow) is a child of CWE-787 (Out-of-Bounds Write), which is a child of CWE-119 (Memory Corruption). The `cwe_taxonomy.py` module implements hierarchy-aware matching:

| Relationship | Score |
|-------------|-------|
| Exact match | 1.0 |
| Parent or child | 0.8 |
| Grandparent or grandchild | 0.6 |
| Same category (sibling) | 0.4 |
| Unrelated | 0.0 |

VCA-hierarchy counts any match with score >= 0.6 as correct. This addresses the common problem where an analyzer correctly identifies the vulnerability class but assigns a CWE at a different abstraction level than NVD.

## Results

### Aggregate Metrics

| Metric | Value |
|--------|-------|
| VIR | 98.1% (51/52) |
| VCA-exact (normalized) | 88.5% (46/52) |
| VCA-hierarchy | 88.5% (46/52) |
| Mean CVSS delta | 1.37 |
| Mean confidence | 0.88 |
| Mean analysis time | 232.9s |

CWE hierarchy matching improves VCA by **+28.8 percentage points** over exact matching.

### Per-Project Breakdown

| Project | N | VIR% | VCA-exact% | VCA-hier% | CVSS delta | Conf |
|---------|---|------|-----------|-----------|------------|------|
| binutils | 6 | 100.0 | 66.7 | 100.0 | 1.02 | 0.87 |
| curl | 6 | 100.0 | 100.0 | 100.0 | 1.87 | 0.87 |
| ffmpeg | 8 | 100.0 | 50.0 | 100.0 | 1.51 | 0.84 |
| libtiff | 7 | 100.0 | 57.1 | 85.7 | 1.16 | 0.89 |
| libxml2 | 7 | 85.7 | 71.4 | 71.4 | 1.30 | 0.88 |
| openjpeg | 5 | 100.0 | 60.0 | 100.0 | 1.14 | 0.91 |
| openssl | 8 | 100.0 | 50.0 | 87.5 | 1.54 | 0.91 |
| php-src | 5 | 100.0 | 60.0 | 100.0 | 1.36 | 0.89 |

### Per-CWE-Category Breakdown

| Category | N | VIR% | VCA-exact% | VCA-hier% |
|----------|---|------|-----------|-----------|
| Memory safety | 18 | 100.0 | 38.9 | 100.0 |
| Use-after-free | 8 | 100.0 | 87.5 | 100.0 |
| NULL pointer | 8 | 100.0 | 87.5 | 87.5 |
| Integer issues | 6 | 100.0 | 66.7 | 83.3 |
| Logic/DoS | 5 | 100.0 | 40.0 | 80.0 |
| Other | 7 | 85.7 | 85.7 | 85.7 |

## Running the Benchmark

### Prerequisites

1. Build all binary pairs (requires source repos and build tools):
   ```bash
   bash benchmark/scripts/build_benchmarks.sh
   ```

2. Ensure MCP servers are running:
   ```bash
   make docker-up
   ```

### Run Analysis

```bash
# Analyze all 52 CVEs
bash benchmark/scripts/run_analysis.sh

# Analyze a single project
bash benchmark/scripts/run_analysis.sh --project curl
```

### Evaluate Results

```bash
# Run evaluation (prints formatted report)
PYTHONPATH=src python3 benchmark/scripts/evaluate.py

# Results are also written to benchmark/reports/summary.json
```

### File Structure

```
benchmark/
├── dataset.json              # Ground truth (52 CVEs)
├── reports/
│   └── summary.json          # Analysis results + evaluation metrics
└── scripts/
    ├── build_benchmarks.sh   # Build vulnerable + patched binaries
    ├── run_analysis.sh       # Run PatchPOC on all binary pairs
    └── evaluate.py           # Compute metrics with CWE hierarchy matching
```

## Adding New CVEs

To add a new CVE to the benchmark:

1. Add an entry to `benchmark/dataset.json` with ground truth from NVD
2. Add build instructions to `benchmark/scripts/build_benchmarks.sh`
3. Run the analysis and evaluate:
   ```bash
   bash benchmark/scripts/run_analysis.sh --cve CVE-YYYY-NNNNN
   PYTHONPATH=src python3 benchmark/scripts/evaluate.py
   ```
