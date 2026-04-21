# CWE Hierarchy for Binary Vulnerability Analysis

## Overview

This document describes the Common Weakness Enumeration (CWE) hierarchy used by
PatchPOC for classifying and correlating vulnerabilities found during binary
patch analysis. The hierarchy is based on the official MITRE CWE tree with
pragmatic single-parent choices for CWEs that have multiple parents. The match
scoring system supports exact, parent-child, grandparent, and category-level
matching to account for the inherent ambiguity in automated CWE classification.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-119 | Improper Restriction of Memory Buffer Ops | Memory safety root |
| CWE-120 | Buffer Copy without Checking Size | Alias for CWE-787 |
| CWE-121 | Stack-based Buffer Overflow | Child of CWE-787 |
| CWE-122 | Heap-based Buffer Overflow | Child of CWE-787 |
| CWE-125 | Out-of-bounds Read | Child of CWE-119 |
| CWE-131 | Incorrect Calculation of Buffer Size | Under CWE-682 |
| CWE-190 | Integer Overflow or Wraparound | Under CWE-682 |
| CWE-191 | Integer Underflow | Under CWE-682 |
| CWE-200 | Exposure of Sensitive Information | Info disclosure root |
| CWE-252 | Unchecked Return Value | Under CWE-703 |
| CWE-362 | Race Condition | Under CWE-691 |
| CWE-400 | Uncontrolled Resource Consumption | Under CWE-664 |
| CWE-415 | Double Free | Child of CWE-825 |
| CWE-416 | Use After Free | Child of CWE-825 |
| CWE-476 | NULL Pointer Dereference | Under CWE-703 |
| CWE-681 | Incorrect Numeric Type Conversion | Under CWE-682 |
| CWE-787 | Out-of-bounds Write | Child of CWE-119 |
| CWE-835 | Infinite Loop | Under CWE-691 |
| CWE-908 | Use of Uninitialized Resource | Under CWE-665 |

## Binary-Level Indicators

### Hierarchy structure (parent -> children):

**Memory Safety (CWE-664 -> CWE-119)**:
CWE-119 -> CWE-120, CWE-787, CWE-125, CWE-129, CWE-170, CWE-466, CWE-786, CWE-788, CWE-805, CWE-824, CWE-825
CWE-787 -> CWE-121, CWE-122, CWE-123, CWE-124
CWE-125 -> CWE-126, CWE-127
CWE-825 -> CWE-416, CWE-415

**Integer Issues (CWE-682)**:
CWE-682 -> CWE-190, CWE-191, CWE-193, CWE-369, CWE-468, CWE-469, CWE-198, CWE-131, CWE-681, CWE-704
CWE-190 -> CWE-680
CWE-131 -> CWE-135, CWE-467
CWE-681 -> CWE-195, CWE-196, CWE-194, CWE-197

**Null Pointer / Return Value (CWE-703)**:
CWE-703 -> CWE-476, CWE-252, CWE-241
CWE-252 -> CWE-253
CWE-476 -> CWE-690

**Logic / Control Flow (CWE-691)**:
CWE-691 -> CWE-362, CWE-835, CWE-674, CWE-670
CWE-362 -> CWE-367

### Match scoring at binary level:
- Exact CWE match: score 1.0
- Parent/child (1 step): score 0.8
- Grandparent/grandchild (2 steps): score 0.6
- Same category (shared ancestor): score 0.4
- Unrelated: score 0.0

## Patch Patterns

When a CWE is mis-classified due to symptom-vs-root-cause confusion, the
hierarchy allows partial credit. Common confusions in binary analysis:

- CWE-400 (resource consumption) detected instead of CWE-835 (infinite loop) - parent-child
- CWE-787 (OOB write) detected instead of CWE-122 (heap overflow) - parent-child
- CWE-476 (null deref) detected instead of CWE-252 (unchecked return) - same category
- CWE-190 (integer overflow) detected instead of CWE-680 (int overflow to BOF) - parent-child

Normalisation aliases map common specific CWEs to their canonical broader form:
CWE-120 -> CWE-787, CWE-121 -> CWE-787, CWE-122 -> CWE-787, CWE-415 -> CWE-416

## Cross-Function Analysis

The CWE hierarchy helps cross-function vulnerability correlation:
- Multiple findings under the same CWE subtree often indicate a single root cause
- Findings under different subtrees suggest independent vulnerabilities
- Parent CWEs (e.g., CWE-119) serve as abstraction boundaries for grouping

## Exploit Primitives

CWE categories map to exploitation primitive classes:
- Memory safety (CWE-119 tree): read/write primitives, control flow hijack
- Integer (CWE-682 tree): size confusion leading to buffer issues
- Null pointer (CWE-703 tree): denial of service, crash
- Logic (CWE-691 tree): denial of service, resource exhaustion
- Injection (CWE-707 tree): code execution, data exfiltration
