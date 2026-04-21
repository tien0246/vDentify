# Integer Issues

## Overview

Integer vulnerabilities arise from mishandling of numeric types: overflow wraps
large values to small, underflow wraps negative to large unsigned, truncation
drops high bits, and signedness confusion treats negative as huge positive.
These often gate buffer allocations or length checks, leading to memory corruption.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-190 | Integer Overflow or Wraparound | a + b wraps past MAX |
| CWE-191 | Integer Underflow | a - b wraps past 0 for unsigned |
| CWE-681 | Incorrect Conversion between Numeric Types | Truncation or widening |
| CWE-195 | Signed to Unsigned Conversion Error | Negative → huge positive |
| CWE-196 | Unsigned to Signed Conversion Error | Large → negative |
| CWE-197 | Numeric Truncation Error | 64-bit → 32-bit drops bits |
| CWE-369 | Divide By Zero | Missing zero check |

## Binary-Level Indicators

```c
// Integer overflow in allocation size
size_t total = count * element_size;     // overflow if count is large
buf = malloc(total);                     // allocates tiny buffer
memcpy(buf, data, count * element_size); // copies far more than allocated

// Signed/unsigned comparison
int len = get_length();        // could be negative
if (len > MAX_SIZE) return;    // negative passes this check!
memcpy(buf, data, len);        // len cast to size_t → huge copy

// Truncation: 64-bit to 32-bit
uint64_t big_len = parse_length_header();
uint32_t len = (uint32_t)big_len;  // truncated
buf = malloc(len);                  // small allocation
memcpy(buf, data, big_len);        // copies using original large value

// Underflow in subtraction
unsigned int remaining = total - consumed;  // if consumed > total → wraps to huge
memcpy(dst, src, remaining);                // massive copy

// Off-by-one leading to integer issue
size = strlen(input);       // doesn't count null terminator
buf = malloc(size);         // one byte short
strcpy(buf, input);         // writes null terminator past allocation
```

## Patch Patterns

```c
// FIX 1: Overflow check before multiplication
if (count > SIZE_MAX / element_size) return ERROR;
size_t total = count * element_size;

// FIX 2: Use safe math functions
if (__builtin_mul_overflow(count, element_size, &total)) return ERROR;

// FIX 3: Changed signed to unsigned
unsigned int len = get_length();
// or added explicit negative check:
int len = get_length();
if (len < 0 || len > MAX_SIZE) return ERROR;

// FIX 4: Added cast with range check
uint64_t big_len = parse_length_header();
if (big_len > UINT32_MAX) return ERROR;
uint32_t len = (uint32_t)big_len;

// FIX 5: Underflow guard
if (consumed > total) return ERROR;
unsigned int remaining = total - consumed;

// FIX 6: +1 for null terminator
buf = malloc(size + 1);
```

## Cross-Function Analysis

- **Type mismatch across boundaries**: Function A returns `int`, function B
  stores it in `unsigned short` — trace parameter types through the call chain.
- **Length parsing vs. use**: Parser extracts length as 32-bit, consumer uses it
  as 16-bit — look for truncation at function boundaries.
- **Arithmetic on user input**: Trace multiplication/addition of user-controlled
  values through multiple functions to find where overflow occurs.
- **Implicit cast at call site**: Calling `void foo(size_t len)` with an `int`
  argument — negative becomes huge.

## Exploit Primitives

| Pattern | Primitive | Impact |
|---------|-----------|--------|
| Overflow in malloc size | Undersized heap allocation | Heap overflow → code exec |
| Negative length as unsigned | Massive memcpy | Stack/heap smash |
| Truncation of length | Small allocation, large copy | Heap overflow |
| Underflow in remaining calc | Huge copy/read | OOB read/write |
| Overflow in loop bound | Infinite/huge loop | DoS or OOB access |

## Examples

### Integer overflow in allocation size
```c
// VULN: multiplication overflow → undersized allocation
size_t total = num_elements * element_size;  // can wrap to small value
char *buf = malloc(total);
for (int i = 0; i < num_elements; i++)
    memcpy(buf + i * element_size, data[i], element_size);  // heap overflow

// PATCHED: overflow check before multiplication
if (num_elements > SIZE_MAX / element_size) return ERROR;
size_t total = num_elements * element_size;
char *buf = malloc(total);
```

### Signedness confusion
```c
// VULN: signed int used as unsigned size parameter
int len = parse_length(header);  // returns -1 on error
memcpy(dst, src, len);           // -1 becomes 0xFFFFFFFF → massive copy

// PATCHED: validate before use
int len = parse_length(header);
if (len < 0 || len > MAX_PAYLOAD) return ERROR;
memcpy(dst, src, (size_t)len);
```

## Real-World CVE Patterns

- **CVE-2021-22555** (Linux netfilter): integer underflow in nft_payload —
  length subtraction underflowed to large value, enabling heap OOB write.
- **CVE-2019-14287** (sudo): unsigned integer underflow — UID -1 was treated
  as 0 (root), bypassing user restrictions.
- **CVE-2021-3156** (sudo): off-by-one heap overflow via integer miscalculation
  in argument parsing — escape character counting was off.

Pattern: Integer overflow CVEs most commonly occur in allocation size calculations
(`count * size`) and length arithmetic (`total - header_len`), especially at
boundaries between signed and unsigned types.
