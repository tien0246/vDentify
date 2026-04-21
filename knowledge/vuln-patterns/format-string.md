# Format String Vulnerabilities

## Overview

Format string bugs occur when user-controlled input is passed as the format
argument to printf-family functions. Attackers can read stack/memory with `%x`/`%s`
and write arbitrary values with `%n`. Despite being a "classic" bug class, format
string vulnerabilities still appear in modern software — especially in logging
code, error handlers, and custom diagnostic functions.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-134 | Use of Externally-Controlled Format String | Core issue |
| CWE-135 | Incorrect Calculation of Multi-Byte String Length | Related to wide-char format |
| CWE-116 | Improper Encoding or Escaping of Output | Broader category |

## Binary-Level Indicators

### Direct format string usage:
```c
// VULNERABLE: user input as format string
printf(user_input);           // classic format string bug
fprintf(logfile, user_input);
syslog(LOG_ERR, user_input);
snprintf(buf, sz, user_input);

// VULNERABLE: format string from parsed data
char *msg = parse_message(packet);
printf(msg);  // msg is attacker-controlled

// NOT vulnerable (format string is hardcoded):
printf("%s", user_input);  // safe — %s is literal
```

### Indirect patterns (common in real code):
```c
// VULNERABLE: Wrapper function passes through format string
void log_error(const char *msg) {
    syslog(LOG_ERR, msg);      // msg used as format string
}
// caller: log_error(user_input);  → format string bug

// VULNERABLE: Error message constructed from user data
void report_failure(const char *reason) {
    char buf[512];
    snprintf(buf, sizeof(buf), reason);  // reason is format string
    write_log(buf);
}

// VULNERABLE: Custom varargs wrapper missing format attribute
void my_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}
// If called with: my_printf(user_string);
```

### Binary/assembly-level detection:
```
; x86-64: format string should be a .rodata pointer (RIP-relative LEA)
; SAFE pattern:
lea  rdi, [rip + 0x1234]   ; RDI = pointer to ".rodata" string literal
call printf

; VULNERABLE pattern:
mov  rdi, rax               ; RDI = variable (could be user-controlled)
call printf
; or:
mov  rdi, [rbp-0x28]        ; RDI = stack variable (could be user-controlled)
call fprintf

; Key: check if first arg to printf-family is a register/stack var
; vs a .rodata string constant (LEA with RIP-relative addressing)
```

## Patch Patterns

```c
// FIX 1: Added explicit format string
printf("%s", user_input);   // user_input is now data, not format

// FIX 2: Replaced with safer function
fputs(user_input, stdout);  // no format interpretation at all

// FIX 3: Used fixed format
syslog(LOG_ERR, "Error: %s", user_input);

// FIX 4: Added __attribute__((format)) to wrapper
void log_error(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));
// Now compiler warns if called with non-literal format

// FIX 5: Replaced printf-family with write/puts
// Removed syslog(LOG_ERR, errmsg);
// Added: write(log_fd, errmsg, strlen(errmsg));
```

## Cross-Function Analysis

- **Trace the format argument**: Follow the first argument to printf-family
  through callers to determine if it's user-controlled.
- **Logging functions**: Custom `log_message(char *msg)` wrappers that internally
  call `syslog(LOG_ERR, msg)` are the most common vulnerability pattern.
- **Error message formatting**: Error handlers that pass error strings to printf.
- **Translation/i18n**: `gettext()` or lookup-table strings used as format —
  if the translation table is corrupted, the format string is attacker-controlled.
- **Configuration-driven messages**: Format strings loaded from config files
  or databases — if config is writable, format string is controllable.

## Exploit Primitives

| Technique | Primitive | Impact |
|-----------|-----------|--------|
| `%x` / `%p` reading | Stack content leak | ASLR bypass, canary leak |
| `%s` reading | Arbitrary memory read | Secret/key leak |
| `%n` writing | Arbitrary memory write | GOT overwrite → code exec |
| `%*d` + `%n` | Controlled write value | Precise 4-byte write |
| `%hn` / `%hhn` | 2-byte / 1-byte writes | Granular overwrites |
| Direct parameter access `%N$x` | Non-sequential stack read | Targeted leak |
| Repeated `%n` writes | Multiple memory writes | Overwrite function pointer table |

## Examples

### Classic syslog injection
```c
// VULN: user-controlled hostname passed to syslog
void log_connection(const char *client_host) {
    syslog(LOG_INFO, client_host);  // format string bug
}

// PATCHED:
void log_connection(const char *client_host) {
    syslog(LOG_INFO, "Connection from: %s", client_host);
}
```

### Wrapper function pattern (most common in real CVEs)
```c
// VULN: error reporting wrapper
void report_error(connection_t *conn, const char *msg) {
    char buf[1024];
    snprintf(buf, sizeof(buf), msg);  // msg used as format
    send(conn->fd, buf, strlen(buf), 0);
}
// attacker sends: "%08x.%08x.%08x.%n" → stack leak + write

// PATCHED:
void report_error(connection_t *conn, const char *msg) {
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", msg);  // msg is now data
    send(conn->fd, buf, strlen(buf), 0);
}
```

## Real-World CVE Patterns

- **CVE-2012-0809** (sudo): format string in sudo's debug logging — user-controlled
  program name passed directly to sudo_debug() which called fprintf(stderr, fmt).
- **CVE-2015-8617** (PHP): format string in PHP's zend_throw_or_error() — exception
  message used as format argument.
- **CVE-2019-11815** (Linux kernel): format string in SCTP networking — user data
  from SCTP INIT chunk used in pr_warn() format argument.

Pattern: Most real-world format string CVEs involve wrapper/helper functions that
inadvertently pass user data as the format argument to a printf-family call deeper
in the call chain.
