# Information Disclosure

## Overview

Information disclosure vulnerabilities expose sensitive data to unauthorized
parties. In binary analysis, these manifest as memory content leaks (stack
or heap data), error messages revealing internal state, timing side-channels,
and uninitialized memory reads that expose prior contents.

## CWE Identifiers

| CWE | Name | Notes |
| ----- | ------ | ------- |
| CWE-200 | Exposure of Sensitive Information | Generic info leak |
| CWE-209 | Information Exposure Through Error Message | Verbose error details |
| CWE-532 | Insertion of Sensitive Information into Log File | Credentials in logs |
| CWE-125 | Out-of-bounds Read | Memory beyond buffer exposed |
| CWE-908 | Use of Uninitialized Resource | Stack/heap data leaked |
| CWE-203 | Observable Discrepancy | Timing or error oracle |
| CWE-215 | Insertion of Sensitive Information Into Debugging Code | Debug strings left in |

## Binary-Level Indicators

```c
// Over-read: sending more bytes than the actual data
int data_len = compute_length(msg);  // can return value > actual size
send(sock, buf, data_len, 0);       // leaks bytes beyond message

// Uninitialized stack buffer in response
char response[256];
// Missing: memset(response, 0, sizeof(response));
snprintf(response, sizeof(response), "OK: %s", result);
// If result is short, remaining bytes contain old stack data
send(sock, response, sizeof(response), 0);  // sends full 256 bytes

// Error message leaking internals
if (connect(sock, addr, len) < 0) {
    snprintf(errmsg, sizeof(errmsg),
             "Failed to connect to internal host %s:%d: %s",
             internal_host, internal_port, strerror(errno));
    send_to_client(errmsg);  // leaks internal hostname and port
}

// Heartbleed-style: length from user, data from server
uint16_t payload_len = ntohs(*(uint16_t *)request);
memcpy(response, payload, payload_len);  // copies payload_len from server memory
send(sock, response, payload_len, 0);    // leaks server heap content

// Debug code left in production
#ifdef DEBUG
printf("Key: ");
for (int i = 0; i < 32; i++) printf("%02x", key[i]);
printf("\n");
#endif
// If DEBUG is defined in release build → key leaked to stdout
```

## Patch Patterns

```c
// FIX 1: Validate length against actual data
if (data_len > actual_size) data_len = actual_size;
send(sock, buf, data_len, 0);

// FIX 2: Zero-initialize buffers
char response[256];
memset(response, 0, sizeof(response));

// FIX 3: Send only used portion
size_t used = strlen(response);
send(sock, response, used, 0);

// FIX 4: Sanitize error messages
send_to_client("Connection failed");  // generic, no internals

// FIX 5: Bounds check on user-provided length
if (payload_len > actual_payload_size) return ERROR;

// FIX 6: Removed debug code
// Deleted printf of key material
```

## Cross-Function Analysis

- **Response construction**: Trace from data source to network send. Is the
  send length validated against actual data length?
- **Error handlers**: Follow error paths — do they include internal details
  (paths, addresses, keys) in messages sent to clients?
- **Logging**: Check log functions for credential, key, or token parameters.
- **Buffer reuse**: Is a buffer used for sensitive data, then reused for
  non-sensitive output without clearing?

## Exploit Primitives

| Pattern | Primitive | Impact |
| --------- | ----------- | -------- |
| Heap over-read | Memory content leak | ASLR bypass, secret recovery |
| Stack data in response | Stack canary / address leak | Exploit chain enabler |
| Verbose error messages | Internal topology disclosure | Reconnaissance |
| Uninitialized memory sent | Previous operation data | Credential/key theft |
| Timing oracle | Byte-by-byte comparison info | Token/hash recovery |
| Debug output in release | Key/secret logging | Full key compromise |

## Examples

```c
// Example 1: Length confusion leaks adjacent memory
int reply(client_t *c, const char *payload, uint32_t user_len) {
  char buf[128];
  size_t n = snprintf(buf, sizeof(buf), "OK:%s", payload);
  // attacker controls user_len, can exceed n
  return send(c->fd, buf, user_len, 0);
}

// Patch: clamp send length to initialized bytes
int reply(client_t *c, const char *payload, uint32_t user_len) {
  char buf[128] = {0};
  size_t n = snprintf(buf, sizeof(buf), "OK:%s", payload);
  size_t safe = (user_len < n) ? user_len : n;
  return send(c->fd, buf, safe, 0);
}

// Example 2: Diagnostic endpoint returns secrets
int debug_dump(session_t *s, char *out, size_t out_sz) {
  return snprintf(out, out_sz, "uid=%d token=%s key=%s", s->uid, s->token, s->kek);
}

// Patch: redact sensitive fields
int debug_dump(session_t *s, char *out, size_t out_sz) {
  return snprintf(out, out_sz, "uid=%d token=<redacted> key=<redacted>", s->uid);
}
```

## Real-World CVE Patterns

- **CVE-2014-0160** (Heartbleed): heap buffer over-read in OpenSSL TLS
  heartbeat — leaked server memory including private keys, session tokens.
- **CVE-2018-1002105** (Kubernetes): API server proxy allowed unauthorized
  access to cluster backend — error response included internal endpoint info.
- **CVE-2019-11043** (PHP-FPM): path_info buffer underread — leaked adjacent
  memory contents in PHP process memory.

Pattern: Info disclosure CVEs commonly involve (1) buffer over-reads that leak
adjacent memory, (2) error messages exposing internal state, or (3) uninitialized
memory sent in responses. These are often chained with other vulnerabilities —
ASLR bypass via info leak enables exploitation of memory corruption bugs.
