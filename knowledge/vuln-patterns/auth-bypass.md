# Logic Bugs: Authentication & Authorization Bypass

## Overview

Logic vulnerabilities arise from flawed program logic rather than memory
corruption. Missing access control checks, incorrect authentication flows,
and flawed state machines allow attackers to bypass security boundaries.
These are common in network daemons, protocol implementations, and
privilege management code.

## CWE Identifiers

| CWE | Name | Notes |
| ----- | ------ | ------- |
| CWE-287 | Improper Authentication | Missing or broken auth |
| CWE-862 | Missing Authorization | No access control check |
| CWE-863 | Incorrect Authorization | Wrong privilege check |
| CWE-269 | Improper Privilege Management | Privilege escalation |
| CWE-284 | Improper Access Control | Generic access control flaw |
| CWE-306 | Missing Authentication for Critical Function | Unauthenticated admin action |
| CWE-754 | Improper Check for Unusual or Exceptional Conditions | Error handling bypass |

## Binary-Level Indicators

```c
// Missing authentication check
void handle_admin_command(client_t *c, char *cmd) {
    // No check for c->authenticated or c->is_admin
    execute_admin_action(cmd);
}

// Bypassable authentication
if (client->auth_token != NULL) {
    // attacker sends empty string → non-NULL but invalid
    process_authenticated_request(client);
}

// Incorrect privilege check
if (user->role == ROLE_ADMIN || user->role == ROLE_MODERATOR) {
    // Missing: ROLE_SUPER_ADMIN also needs access
    // Or: any role >= ROLE_MODERATOR instead of explicit check
}

// State machine confusion
switch (conn->state) {
    case STATE_CONNECTED:
        handle_login(conn, msg);
        break;
    case STATE_AUTHENTICATED:
        handle_command(conn, msg);
        break;
    // Missing: what if conn->state is an unexpected value?
    // Default case missing → falls through to authenticated path
}

// Early return skips security check
int process_request(request_t *req) {
    if (req->cached) return send_cached(req);  // skips auth check below
    if (!check_auth(req)) return -1;
    return process(req);
}

// Return value confusion
int auth_result = authenticate(user, pass);
if (auth_result) {  // Does 1 mean success or failure?
    grant_access();  // Depends on convention — bug if reversed
}
```

## Patch Patterns

```c
// FIX 1: Added missing authentication check
if (!client->authenticated) return send_error(client, "Not authenticated");

// FIX 2: Validate token properly
if (client->auth_token == NULL || strlen(client->auth_token) == 0) return ERROR;
if (!verify_token(client->auth_token)) return ERROR;

// FIX 3: Added default case to state machine
default:
    log_error("Invalid state");
    disconnect(conn);
    return;

// FIX 4: Moved auth check before early return
if (!check_auth(req)) return -1;
if (req->cached) return send_cached(req);

// FIX 5: Added privilege check to previously unprotected function
if (user->privilege_level < REQUIRED_LEVEL) return ACCESS_DENIED;
```

## Cross-Function Analysis

- **Entry point to privileged action**: Trace from network input to privileged
  operations. Is there a continuous chain of auth checks?
- **State transitions**: Map the state machine. Are there transitions that
  skip authentication states?
- **Error handlers**: Do error paths drop privileges or maintain them?
  Can an error be triggered to enter a privileged state?
- **Configuration-dependent checks**: Auth checks that can be disabled by
  configuration — what if config is attacker-controlled?

## Exploit Primitives

| Pattern | Primitive | Impact |
| --------- | ----------- | -------- |
| Missing auth check | Unauthenticated access | Full compromise |
| State machine confusion | Skip authentication state | Unauthorized access |
| Privilege check bypass | Privilege escalation | Admin access |
| Return value confusion | Auth bypass | Unauthorized access |
| Error path privilege retention | Privilege escalation after error | Elevated access |

## Examples

```c
// Example 1: Missing authorization check in admin endpoint
int rotate_signing_key(request_t *req) {
  if (!req->user->authenticated) return ERR_AUTH;
  // Missing: req->user->is_admin check
  return apply_new_key(req->body);
}

// Patch: enforce role-based authorization
int rotate_signing_key(request_t *req) {
  if (!req->user->authenticated) return ERR_AUTH;
  if (!req->user->is_admin) return ERR_FORBIDDEN;
  return apply_new_key(req->body);
}

// Example 2: Failure-open logic on auth backend timeout
int authorize(request_t *req) {
  int rc = check_acl_with_timeout(req->user, req->resource);
  if (rc < 0) return ALLOW;  // dangerous: timeout grants access
  return rc;
}

// Patch: failure-closed behavior
int authorize(request_t *req) {
  int rc = check_acl_with_timeout(req->user, req->resource);
  if (rc < 0) return DENY;
  return rc;
}
```

## Real-World CVE Patterns

- **CVE-2023-22515** (Atlassian Confluence): broken access control — setup
  endpoint accessible after initial installation, allowing unauthenticated
  admin account creation.
- **CVE-2021-26855** (ProxyLogon): SSRF-based authentication bypass in
  Microsoft Exchange — attacker could authenticate as any user by spoofing
  server-side request origin.
- **CVE-2019-0708** (BlueKeep): missing authentication in Windows RDP —
  pre-auth code path allowed remote code execution without credentials.

Pattern: Auth bypass CVEs commonly involve (1) endpoints missing auth checks
entirely, (2) state machine violations where auth steps can be skipped, or
(3) comparison logic errors in credential validation (timing, type confusion).
