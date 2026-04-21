# Buffer Overflow

## Overview

A buffer overflow occurs when data is written beyond the bounds of an allocated
buffer, corrupting adjacent memory. Stack overflows can overwrite return addresses
(control flow hijack); heap overflows can corrupt allocator metadata or adjacent
objects.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-120 | Buffer Copy without Checking Size | Generic parent |
| CWE-121 | Stack-based Buffer Overflow | Local buffer on stack |
| CWE-122 | Heap-based Buffer Overflow | Heap-allocated buffer |
| CWE-123 | Write-what-where Condition | Arbitrary write via overflow |
| CWE-124 | Buffer Underwrite | Write before buffer start |
| CWE-131 | Incorrect Calculation of Buffer Size | Alloc too small |
| CWE-805 | Buffer Access with Incorrect Length | Wrong length param |

## Binary-Level Indicators

### In decompiled code, look for:

```c
// VULNERABLE: No bounds check before memcpy
memcpy(stack_buf, user_input, user_len);

// VULNERABLE: strcpy with no length limit
strcpy(dest, src);  // src may exceed dest size

// VULNERABLE: sprintf without size limit
sprintf(buf, "%s", user_string);

// VULNERABLE: Loop writes past buffer end
for (i = 0; i <= buf_size; i++)  // off-by-one: should be <
    buf[i] = data[i];

// VULNERABLE: Integer overflow in size calculation
size = count * element_size;  // can wrap to small value
buf = malloc(size);
memcpy(buf, data, count * element_size);  // copies more than allocated
```

### Indicators at binary level:
- `memcpy`, `memmove`, `strcpy`, `strncpy`, `sprintf`, `snprintf` calls where
  the length argument comes from user input without validation
- Stack buffer (local variable) used as destination with external-length copy
- Heap buffer allocated with one size, copied with a different (larger) size
- Loop bound derived from external input without cap

## Patch Patterns

```c
// FIX 1: Added bounds check
if (user_len > sizeof(stack_buf))
    return ERROR;
memcpy(stack_buf, user_input, user_len);

// FIX 2: Replaced unsafe function
strncpy(dest, src, sizeof(dest) - 1);
dest[sizeof(dest) - 1] = '\0';

// FIX 3: Used safe formatting
snprintf(buf, sizeof(buf), "%s", user_string);

// FIX 4: Fixed off-by-one
for (i = 0; i < buf_size; i++)  // changed <= to <

// FIX 5: Integer overflow check before allocation
if (count > SIZE_MAX / element_size)
    return ERROR;
size = count * element_size;
```

## Cross-Function Analysis

- **Trace the length parameter**: Where does `user_len` come from? Follow it
  through callers to find the input source (recv, read, HTTP header parsing).
- **Check allocation vs. copy sizes**: The buffer may be allocated in one
  function but copied-into in another. Compare `malloc(N)` with `memcpy(buf, data, M)`.
- **Look at wrapper functions**: Custom `my_read()` or `parse_header()` may
  return unchecked lengths passed to vulnerable memcpy.
- **Error paths**: Buffer overflow fixes often add early-return on size check
  failure — look for new `return ERROR` or `goto cleanup` paths.

## Exploit Primitives

| Overflow Type | Primitive | Impact |
|--------------|-----------|--------|
| Stack buffer | Return address overwrite | Code execution (ROP/shellcode) |
| Stack buffer | Saved frame pointer overwrite | Stack pivot → code execution |
| Stack buffer | Local variable corruption | Logic bypass, info leak |
| Heap buffer | Allocator metadata corruption | Arbitrary write → code execution |
| Heap buffer | Adjacent object corruption | Type confusion, vtable hijack |
| Heap buffer | Function pointer overwrite | Direct code execution |

## Examples

### Stack-based (CWE-121)
```c
// VULN: processCommand reads user input into fixed stack buffer
void processCommand(char *input, int len) {
    char buf[256];
    memcpy(buf, input, len);  // no check: len > 256 → stack smash
}

// PATCHED: added bounds check
void processCommand(char *input, int len) {
    char buf[256];
    if (len > sizeof(buf) - 1) return;  // ← FIX
    memcpy(buf, input, len);
    buf[len] = '\0';
}
```

### Heap-based (CWE-122)
```c
// VULN: allocation uses header length, copy uses actual data length
buf = malloc(header->content_length);
memcpy(buf, body, actual_body_length);  // actual > header → heap overflow

// PATCHED: validate consistency
if (actual_body_length > header->content_length) return ERROR;
```

## Real-World CVE Patterns

- **CVE-2014-0160** (Heartbleed): heap buffer over-read in OpenSSL — heartbeat
  payload length field larger than actual data, causing `memcpy` beyond buffer.
  Fix: added bounds check `payload + 1 + 2 + payload > end`.
- **CVE-2017-5638** (Apache Struts): stack buffer overflow in multipart parser —
  oversized Content-Type header overflowed fixed-size stack buffer.
- **CVE-2023-25136** (OpenSSH): double-free of buffer in pre-authentication code —
  error path freed buffer that was later freed again in cleanup.
- **CVE-2021-3156** (sudo Baron Samedit): heap buffer overflow in sudoedit
  argument parsing — backslash escaping wrote one byte past allocation.

Pattern: Buffer overflow CVEs typically involve (1) missing bounds check before
memcpy/strcpy, (2) integer overflow in size calculation leading to undersized
allocation, or (3) off-by-one in loop bounds or null terminator handling.
