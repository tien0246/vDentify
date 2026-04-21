# Null Pointer Dereference

## Overview

Null pointer dereference occurs when code accesses memory through a pointer
that is NULL. In most environments this causes a segfault (DoS). On systems
without NULL page protection, or with exploitable side effects before the
crash, it can lead to code execution.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-476 | NULL Pointer Dereference | Core issue |
| CWE-690 | Unchecked Return Value to NULL Pointer Dereference | malloc/calloc without check |
| CWE-252 | Unchecked Return Value | General missing check pattern |

## Binary-Level Indicators

```c
// Missing NULL check after allocation
buf = malloc(size);
memcpy(buf, data, size);  // crash if malloc returned NULL

// Missing NULL check after lookup
node = find_node(key);
node->value = new_value;  // crash if key not found

// Inconsistent NULL checking
obj = get_object(id);
if (obj->type == EXPECTED) {  // dereference BEFORE check
    // ...
}
if (obj == NULL) return;  // check comes too late

// NULL returned from external function
FILE *fp = fopen(path, "r");
fread(buf, 1, size, fp);  // crash if file not found

// Conditional NULL with multiple paths
obj = condition ? create_obj() : NULL;
// ... many lines of code ...
obj->method();  // forgot that obj can be NULL on one path
```

## Patch Patterns

```c
// FIX 1: Added NULL check after allocation
buf = malloc(size);
if (buf == NULL) return ERROR;

// FIX 2: Added NULL check after lookup
node = find_node(key);
if (node == NULL) return NOT_FOUND;

// FIX 3: Moved NULL check before first dereference
obj = get_object(id);
if (obj == NULL) return;
if (obj->type == EXPECTED) { ... }

// FIX 4: Added NULL check in error path
FILE *fp = fopen(path, "r");
if (fp == NULL) { log_error(); return; }

// FIX 5: Initialize to safe default
obj = condition ? create_obj() : &default_obj;
```

## Cross-Function Analysis

- **Return value contracts**: Does function A document returning NULL on error?
  Does caller B check for it?
- **Error propagation chains**: Function returns NULL, caller stores it in
  struct, later function dereferences the struct field.
- **Partial initialization**: Constructor sets some fields but leaves others
  NULL. Later code assumes all fields are valid.
- **Resource exhaustion paths**: Under memory pressure, allocations fail and
  return NULL more frequently.

## Exploit Primitives

| Pattern | Primitive | Impact |
|---------|-----------|--------|
| Simple NULL deref | Crash (SIGSEGV) | Denial of Service |
| NULL deref after mmap(0) | Access mapped page at address 0 | Code execution (legacy/embedded) |
| NULL deref with side effects before crash | State corruption before SIGSEGV | Logic bypass |
| NULL function pointer call | Jump to address 0 | Code execution if page mappable |
| NULL check bypass via side effects | Skip security check | Privilege escalation |

## Examples

### Missing malloc return check
```c
// VULN: no NULL check after malloc
char *buf = malloc(size);
memcpy(buf, src, size);  // NULL deref if malloc fails

// PATCHED:
char *buf = malloc(size);
if (buf == NULL) return -ENOMEM;
memcpy(buf, src, size);
```

### Error propagation without NULL check
```c
// VULN: lookup result used without validation
user_t *user = find_user(username);
if (user->is_admin) {   // NULL deref if user not found
    grant_access();
}

// PATCHED:
user_t *user = find_user(username);
if (user == NULL) return -ENOENT;
if (user->is_admin) {
    grant_access();
}
```

## Real-World CVE Patterns

- **CVE-2019-9213** (Linux kernel): missing NULL check in mmap — allowed
  mapping address 0, enabling NULL pointer exploitation on certain architectures.
- **CVE-2009-2692** (Linux kernel sendpage): NULL function pointer in socket
  operations — `sock_sendpage()` called NULL ops → code exec via mmap(0).
- **CVE-2023-1829** (Linux tcindex): NULL pointer dereference in traffic
  control — missing check after hash table lookup.

Pattern: NULL pointer CVEs typically appear after resource lookup/allocation
functions that return NULL on failure, with the NULL check missing in the caller.
In kernel space, NULL deref can be exploitable if userspace can mmap page 0.
