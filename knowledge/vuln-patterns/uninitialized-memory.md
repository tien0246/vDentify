# Uninitialized Memory

## Overview

Using memory before it has been explicitly initialized can leak sensitive data
from previous allocations (stack or heap) or cause unpredictable behavior when
the garbage value is used as a pointer, size, or control variable.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-908 | Use of Uninitialized Resource | Generic |
| CWE-457 | Use of Uninitialized Variable | Local/stack variable |
| CWE-824 | Access of Uninitialized Pointer | Pointer used before set |
| CWE-665 | Improper Initialization | Resource not properly initialized |

## Binary-Level Indicators

```c
// Stack variable not initialized on all paths
int result;
if (cond) {
    result = compute();
}
return result;  // uninitialized if !cond

// Struct allocated but not zeroed
struct ctx *c = malloc(sizeof(*c));
// missing: memset(c, 0, sizeof(*c))
if (c->callback)       // reads garbage
    c->callback(c);    // calls garbage address → crash or code exec

// Partial initialization
memset(buf, 0, 64);    // only clears first 64 bytes
send(fd, buf, 128, 0); // leaks 64 bytes of previous heap content

// Union with different-sized members
union { int i; char buf[256]; } u;
u.i = 42;              // only sets 4 bytes
send(fd, u.buf, 256, 0); // leaks 252 bytes of stack
```

## Patch Patterns

```c
// FIX 1: Zero-initialize at declaration
int result = 0;

// FIX 2: Use calloc instead of malloc
struct ctx *c = calloc(1, sizeof(*c));

// FIX 3: Added memset after malloc
struct ctx *c = malloc(sizeof(*c));
memset(c, 0, sizeof(*c));

// FIX 4: Initialize on all paths
int result;
if (cond) {
    result = compute();
} else {
    result = DEFAULT;  // ← added
}

// FIX 5: Clear full buffer before send
memset(buf, 0, sizeof(buf));  // changed 64 → sizeof(buf)
```

## Cross-Function Analysis

- **Allocation site vs. use site**: Object allocated (malloc) in one function,
  fields read in another — check if all fields are initialized between.
- **Error paths**: A field may be initialized on success but not on error,
  yet the error path still accesses it.
- **Stack reuse**: A function reuses stack space from a previous call — locals
  from the previous frame become "uninitialized" values in the current frame.

## Exploit Primitives

| Pattern | Primitive | Impact |
|---------|-----------|--------|
| Uninit stack var leaked to network | Info disclosure | ASLR bypass, secret leak |
| Uninit heap object sent to client | Info disclosure | Adjacent object data leak |
| Uninit function pointer called | Control flow hijack | Code execution |
| Uninit size used in allocation | Undersized alloc → overflow | Code execution |
| Uninit flag used in auth check | Auth bypass | Privilege escalation |

## Examples

### Uninitialized stack variable used as flag
```c
// VULN: 'authenticated' not initialized — may contain non-zero from previous frame
void handle_request(request_t *req) {
    int authenticated;  // NOT initialized
    if (req->has_auth_header) {
        authenticated = check_credentials(req);
    }
    if (authenticated) {  // may be true even without auth header
        serve_protected_resource(req);
    }
}

// PATCHED: initialize to safe default
void handle_request(request_t *req) {
    int authenticated = 0;  // ← initialized
    if (req->has_auth_header) {
        authenticated = check_credentials(req);
    }
    if (authenticated) {
        serve_protected_resource(req);
    }
}
```

### Heap info leak via partial initialization
```c
// VULN: struct partially initialized, rest leaks previous heap content
response_t *resp = malloc(sizeof(response_t));
resp->status = 200;
resp->content_type = "text/html";
// resp->padding and resp->reserved NOT set — contain old heap data
send(client_fd, resp, sizeof(response_t), 0);  // leaks heap bytes

// PATCHED: zero-initialize
response_t *resp = calloc(1, sizeof(response_t));
resp->status = 200;
resp->content_type = "text/html";
```

## Real-World CVE Patterns

- **CVE-2019-15504** (Linux wifi): uninitialized stack buffer leaked to
  userspace in ath6kl driver — kernel stack data exposed via ioctl response.
- **CVE-2017-7308** (Linux AF_PACKET): uninitialized heap data leaked via
  packet socket — kernel heap memory readable by unprivileged user.
- **CVE-2020-12352** (BleedingTooth): uninitialized stack memory in Linux
  Bluetooth L2CAP — leaked kernel stack contents to remote attackers.

Pattern: Uninitialized memory CVEs are most dangerous when kernel stack/heap
data is leaked to userspace or over the network, enabling ASLR bypass and
subsequent exploitation of other vulnerabilities.
