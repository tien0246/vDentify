# Vulnerability Pattern Index

## Memory Safety

- [buffer-overflow](buffer-overflow.md) — Stack and heap overwrite patterns with overflow-specific fix motifs ( #memory-safety #overflow #bounds)
- [use-after-free](use-after-free.md) — Lifetime and ownership errors including UAF and double-free paths ( #memory-safety #uaf #ownership)
- [out-of-bounds](out-of-bounds.md) — Read/write operations that exceed valid allocation bounds ( #memory-safety #oob #indexing)
- [uninitialized-memory](uninitialized-memory.md) — Leaks and undefined behavior from uninitialized stack/heap state ( #memory-safety #initialization #leak)

## Integer And Type

- [integer-issues](integer-issues.md) — Overflow, truncation, signedness, and arithmetic guard failures ( #integer #numeric #validation)
- [type-confusion](type-confusion.md) — Mismatched object interpretation, casts, and layout assumptions ( #types #casting #memory-layout)
- [format-string](format-string.md) — Uncontrolled format specifiers enabling read/write primitives ( #input-validation #printf #memory-corruption)

## Concurrency

- [race-conditions](race-conditions.md) — TOCTOU and synchronization faults across threads, callbacks, and signal handlers ( #concurrency #race #synchronization)

## Logic And Design

- [null-pointer-deref](null-pointer-deref.md) — Missing nullability checks and unchecked return value flows ( #logic #robustness #null-checks)
- [injection](injection.md) — Command/code/data interpretation flaws from untrusted input paths ( #injection #input-validation #execution)
- [auth-bypass](auth-bypass.md) — Broken authentication, authorization, and state transition checks ( #auth #authorization #state-machine)
- [resource-management](resource-management.md) — Resource lifecycle bugs causing leaks, exhaustion, and cleanup imbalance ( #resource-management #dos #lifecycle)
- [crypto-weaknesses](crypto-weaknesses.md) — Weak primitives, key handling mistakes, and verification gaps ( #crypto #key-management #randomness)
- [info-disclosure](info-disclosure.md) — Sensitive data leakage via memory, logs, errors, or side channels ( #disclosure #privacy #side-channel)

## Notes

- Pattern pages are intended to follow a common structure: Overview, CWE Identifiers, Binary-Level Indicators, Patch Patterns, Cross-Function Analysis, Exploit Primitives, and Examples.
- Use this index for quick navigation; use each page for implementation-level indicators and patch signatures.
