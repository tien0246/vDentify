# Resource Management Vulnerabilities

## Overview

Resource management vulnerabilities occur when programs fail to properly acquire,
track, or release system resources — file descriptors, sockets, memory, locks,
handles, or database connections. Leaks cause denial of service; improper release
ordering causes crashes or exploitable states. These bugs are subtle in binary
analysis because the leak/mismanagement may only manifest under high load or
specific error paths.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-401 | Missing Release of Memory after Effective Lifetime | Memory leak |
| CWE-404 | Improper Resource Shutdown or Release | Generic resource leak |
| CWE-772 | Missing Release of Resource after Effective Lifetime | FD/handle leak |
| CWE-775 | Missing Release of File Descriptor after Effective Lifetime | FD leak → DoS |
| CWE-400 | Uncontrolled Resource Consumption | No limit on resource usage |
| CWE-770 | Allocation of Resources Without Limits | Unbounded allocation |
| CWE-771 | Missing Reference to Active Allocated Resource | Lost pointer → leak |
| CWE-674 | Uncontrolled Recursion | Stack exhaustion |
| CWE-834 | Excessive Iteration | CPU exhaustion via loop |

## Binary-Level Indicators

### File descriptor / handle leaks:
```c
// VULNERABLE: FD not closed on error path
int fd = open(path, O_RDONLY);
if (read(fd, buf, size) < 0) {
    return ERROR;              // fd leaked!
}
close(fd);

// VULNERABLE: Socket leak in accept loop
while (1) {
    int client = accept(listenfd, NULL, NULL);
    if (fork() == 0) {
        handle_client(client);
        exit(0);
    }
    // Missing: close(client) in parent process → FD leak per connection
}

// VULNERABLE: Overwritten handle without closing previous
file->fd = open(new_path, O_RDONLY);  // old fd lost, never closed
```

### Memory leaks:
```c
// VULNERABLE: Early return without freeing
char *buf = malloc(size);
if (validate(buf) < 0)
    return ERROR;         // buf leaked

// VULNERABLE: Overwritten pointer without freeing
obj->data = malloc(new_size);    // old obj->data leaked
memcpy(obj->data, src, new_size);

// VULNERABLE: Error path skips cleanup
char *a = malloc(100);
char *b = malloc(200);
if (b == NULL) return ERROR;  // 'a' leaked
```

### Unbounded resource consumption:
```c
// VULNERABLE: No limit on connections/allocations
while ((conn = accept(fd, NULL, NULL)) >= 0) {
    connections[count++] = conn;  // no limit on count → exhaustion
}

// VULNERABLE: Recursive parsing without depth limit
void parse_nested(node_t *parent) {
    node_t *child = parse_child();
    parse_nested(child);  // no depth limit → stack overflow
}

// VULNERABLE: Decompression bomb
output_size = decompress(input, output);  // no limit on output_size
```

## Patch Patterns

```c
// FIX 1: Close FD in error path
int fd = open(path, O_RDONLY);
if (read(fd, buf, size) < 0) {
    close(fd);           // ← added
    return ERROR;
}
close(fd);

// FIX 2: Added goto-cleanup pattern
char *buf = malloc(size);
if (!buf) goto cleanup;
// ... work ...
cleanup:
    free(buf);           // always reached
    return result;

// FIX 3: Free before overwrite
free(obj->data);         // ← added: free old before new
obj->data = malloc(new_size);

// FIX 4: Added resource limits
if (count >= MAX_CONNECTIONS) {
    close(conn);
    continue;            // reject excess connections
}

// FIX 5: Added recursion depth limit
void parse_nested(node_t *parent, int depth) {
    if (depth > MAX_DEPTH) return ERROR;  // ← added
    node_t *child = parse_child();
    parse_nested(child, depth + 1);
}

// FIX 6: Added decompression size limit
if (expected_output_size > MAX_DECOMPRESSED) return ERROR;
```

## Cross-Function Analysis

- **Resource lifecycle**: Track where a resource (FD, pointer, handle) is
  acquired, used, and released. The acquire and release are often in different
  functions — look for missing release in error paths.
- **Ownership transfer**: When a pointer/FD is passed to another function,
  who is responsible for releasing it? Unclear ownership → leak or double-free.
- **Error path coverage**: Enumerate all error return paths. Does each path
  properly release all resources acquired before the error?
- **Wrapper functions**: Custom allocators (`my_alloc()`) may not be matched
  by corresponding `my_free()` calls — search for both.
- **Container cleanup**: When a container (list, hash table) is destroyed,
  are all contained resources released? Or just the container structure?

## Exploit Primitives

| Pattern | Primitive | Impact |
|---------|-----------|--------|
| FD exhaustion | Process runs out of file descriptors | DoS — can't accept connections |
| Memory exhaustion | Process OOM-terminated | DoS |
| FD reuse after leak | New socket gets leaked FD number | Connection hijack |
| Lock leak (deadlock) | Thread holds lock through error | DoS — system hangs |
| Unbounded allocation | Attacker controls alloc count/size | Memory exhaustion DoS |
| Stack exhaustion via recursion | Deep nesting crashes process | DoS |
| Decompression bomb | Small input → huge output | Memory/disk exhaustion |

## Examples

### FD leak in error path
```c
// VULN: database connection leaked on auth failure
db_conn_t *conn = db_connect(host, port);
if (!authenticate(conn, user, pass)) {
    return AUTH_FAILED;    // conn never closed → FD leak
}
// ... use conn ...
db_close(conn);

// PATCHED:
db_conn_t *conn = db_connect(host, port);
if (!authenticate(conn, user, pass)) {
    db_close(conn);        // ← added
    return AUTH_FAILED;
}
```

### Unbounded allocation DoS
```c
// VULN: attacker controls number of elements allocated
uint32_t count = read_uint32(stream);
element_t *arr = malloc(count * sizeof(element_t));  // count = 2^30 → 16GB alloc

// PATCHED: cap allocation
uint32_t count = read_uint32(stream);
if (count > MAX_ELEMENTS) return ERROR;
element_t *arr = malloc(count * sizeof(element_t));
```

## Real-World CVE Patterns

- **CVE-2019-9517** (HTTP/2 Internal Data Buffering): unbounded memory growth
  in HTTP/2 server — client sent window updates but never read data, causing
  server to buffer unlimited response data.
- **CVE-2018-6789** (Exim): buffer overflow triggered by resource management
  error — base64 decoding allocated wrong buffer size on specific input length.
- **CVE-2023-44487** (HTTP/2 Rapid Reset): resource exhaustion via rapid stream
  creation/reset — server allocated resources per stream, attacker reset
  immediately but server didn't free fast enough.

Pattern: Resource management CVEs often manifest as DoS — the most common
pattern is unbounded allocation controlled by attacker input (connection count,
message size, nesting depth). In binary analysis, look for missing limits on
user-controlled loop bounds, allocation sizes, and recursion depth.
