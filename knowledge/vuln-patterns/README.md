# Vulnerability Pattern Knowledge Base

Binary-level vulnerability patterns for patch analysis. Each file documents
a vulnerability class with CWEs, binary indicators, patch patterns, and
cross-function analysis strategies.

Supporting knowledge base files:

- `index.md` — Fast catalog with one-line summaries and tags
- `log.md` — Append-only change log for maintenance operations

## Taxonomy

### Memory Safety

- [Buffer Overflow](buffer-overflow.md) — Stack/heap overflows, off-by-one
- [Use-After-Free & Double-Free](use-after-free.md) — Pointer lifetime errors
- [Out-of-Bounds Access](out-of-bounds.md) — Read/write beyond allocation
- [Uninitialized Memory](uninitialized-memory.md) — Info leak via uninitialized data

### Integer & Type

- [Integer Issues](integer-issues.md) — Overflow, underflow, truncation, signedness
- [Type Confusion](type-confusion.md) — Object type misuse, vtable corruption
- [Format String](format-string.md) — Uncontrolled format specifiers

### Concurrency

- [Race Conditions](race-conditions.md) — TOCTOU, data races, signal handlers

### Logic & Design

- [Null Pointer Dereference](null-pointer-deref.md) — Missing NULL checks
- [Command & Code Injection](injection.md) — OS command, eval, deserialization
- [Authentication & Authorization](auth-bypass.md) — Missing/broken access control
- [Resource Management](resource-management.md) — FD/memory leaks, unbounded allocation
- [Cryptographic Weaknesses](crypto-weaknesses.md) — Weak algo, bad randomness, hardcoded keys
- [Information Disclosure](info-disclosure.md) — Memory leak, error messages, timing

## How to Use

These files are human research notes. They are not injected into agent prompts and
must not be treated as executable decision rules. Agent classification uses
just-in-time taxonomy retrieval from hypotheses formed after static evidence analysis.
The runtime taxonomy source is `knowledge/cwe-catalog.json`, generated from MITRE's
CWE Comprehensive View by `tools/update_cwe_catalog.py`.

Each file follows a consistent structure:

1. **Overview** — What the vulnerability class is
2. **CWE Identifiers** — Specific CWEs with descriptions
3. **Binary-Level Indicators** — What to look for in decompiled code
4. **Patch Patterns** — What security fixes look like
5. **Cross-Function Analysis** — How to trace the bug across function boundaries
6. **Exploit Primitives** — What an attacker gains from this bug
7. **Examples** — Concrete pseudo-code patterns

Indicators and examples are investigative leads only. They must not state that a
syntax form, API, patch shape, product, or observed consequence necessarily maps to a
specific CWE. Classification requires evidence for the violated invariant, causal
operation, demonstrated effect, and relevant taxonomy distinction.

## Maintenance Workflow

1. Add or revise pattern details in the relevant vulnerability page.
2. Update `index.md` when summaries or taxonomy placement changes.
3. Append an operation record to `log.md` with an ISO-8601 UTC timestamp.
4. Keep cross-links and terminology consistent across related pages.
