# Out-of-Bounds Access

## Overview

Out-of-bounds (OOB) read/write occurs when code accesses memory outside the
allocated region — before the start or after the end. OOB reads leak sensitive
data (Heartbleed-style); OOB writes corrupt adjacent memory.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-125 | Out-of-bounds Read | Read past buffer end |
| CWE-787 | Out-of-bounds Write | Write past buffer end |
| CWE-119 | Improper Restriction of Operations within Bounds | Generic parent |
| CWE-129 | Improper Validation of Array Index | Index not checked |
| CWE-193 | Off-by-One Error | Boundary calculation off by 1 |
| CWE-823 | Use of Out-of-range Pointer Offset | Negative or excessive offset |

## Binary-Level Indicators

```c
// OOB Read: array index from user input without bounds check
value = array[user_index];  // user_index >= array_size → OOB read

// OOB Write: same pattern with write
array[user_index] = user_value;  // arbitrary write primitive

// Off-by-one: fence-post error
char buf[N];
for (i = 0; i <= N; i++) buf[i] = src[i];  // writes buf[N], one past end

// Negative index: signed integer used as index
int idx = parse_int(input);  // could be negative
data[idx] = value;           // reads/writes before buffer start

// Struct field access with wrong offset
// (type confusion variant — cast to wrong struct type)
wrong_struct_t *p = (wrong_struct_t *)buf;
p->field_at_offset_64;  // if buf < 64 bytes → OOB

// Heap OOB via realloc race
buf = realloc(buf, new_size);  // another thread still uses old size
```

## Patch Patterns

```c
// FIX 1: Added index bounds check
if (idx < 0 || idx >= array_size) return ERROR;

// FIX 2: Fixed off-by-one
for (i = 0; i < N; i++)  // changed <= to <

// FIX 3: Capped length to buffer size
len = MIN(user_len, sizeof(buf));

// FIX 4: Used unsigned type for index
unsigned int idx = (unsigned int)parse_int(input);
if (idx >= array_size) return ERROR;

// FIX 5: Added size check before struct access
if (buf_len < sizeof(struct_t)) return ERROR;
```

## Cross-Function Analysis

- **Index origin**: Where does the array index come from? Trace through callers
  to find if it's user-controlled.
- **Buffer size tracking**: The buffer may be allocated in one function with size N,
  but accessed in another function that assumes size M > N.
- **Realloc patterns**: Buffer resized in one function, old size used in another.
- **String length confusion**: `strlen()` vs buffer capacity — off-by-one for
  null terminator is extremely common.
- **Calculated offsets**: When array[base + offset] is used, both `base` and
  `offset` could cause OOB. Check both sources.
- **Signed vs unsigned comparison**: `if (idx < size)` where idx is signed —
  negative idx passes the check but wraps to large unsigned value.

## Exploit Primitives

| Pattern | Primitive | Impact |
|---------|-----------|--------|
| OOB read of adjacent heap object | Info leak | ASLR bypass, secret leak |
| OOB read of stack | Stack content leak | Canary bypass, address leak |
| OOB write of heap metadata | Allocator corruption | Arbitrary write |
| OOB write of adjacent object | Type confusion | Code execution |
| OOB write of return address | Control flow hijack | Code execution |
| Relative OOB write (index) | Precise overwrite | Targeted corruption |
| OOB read with attacker index | Controlled leak address | Full memory read |

## Examples

### Off-by-one in string handling
```c
// VULN: null terminator written one byte past buffer
char buf[256];
for (i = 0; i <= 256; i++)   // should be i < 256
    buf[i] = src[i];

// PATCHED:
for (i = 0; i < 256; i++)
    buf[i] = src[i];
```

### Negative index bypass
```c
// VULN: signed comparison allows negative index
void get_item(int idx) {
    if (idx < MAX_ITEMS) {        // passes if idx is negative
        return items[idx];         // negative index → reads before array
    }
}

// PATCHED: added lower bound check
void get_item(int idx) {
    if (idx < 0 || idx >= MAX_ITEMS) return NULL;
    return items[idx];
}
```

### Heap OOB via size mismatch
```c
// VULN: allocated with old size, accessed with new size
buf = malloc(old_count * sizeof(int));
// ... later, count increases but buf not reallocated
for (i = 0; i < new_count; i++)
    buf[i] = compute(i);  // OOB write when new_count > old_count

// PATCHED: realloc when count changes
buf = realloc(buf, new_count * sizeof(int));
if (!buf) return ERROR;
```

## Real-World CVE Patterns

- **CVE-2014-0160** (Heartbleed): OOB read in OpenSSL — heartbeat message
  with length field larger than actual payload, causing `memcpy` to read
  beyond the buffer into adjacent heap memory (leaked private keys).
- **CVE-2023-4863** (libwebp): OOB write in Huffman table construction —
  insufficient size validation led to writing past allocated table.
- **CVE-2021-3156** (sudo Baron Samedit): heap OOB write via backslash
  parsing — off-by-one in argument escaping allowed heap corruption.

Pattern: OOB vulnerabilities often arise from size/length mismatches between
allocation and access, especially when sizes come from different sources or
are computed at different times.
