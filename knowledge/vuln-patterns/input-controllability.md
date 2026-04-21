# Input Controllability & Type-Aware Vulnerability Assessment

## Overview

**A function is only vulnerable if an attacker can inject arbitrary, controlled input
that reaches the vulnerable code path.** Identifying a "dangerous" function (memcpy,
free, system) in a diff is NOT sufficient — you must prove that attacker-controlled
data of the right TYPE and VALUE RANGE can reach the vulnerable parameter.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| N/A | Cross-cutting concern | Applies to ALL vulnerability types |

Input controllability is not a CWE itself but a prerequisite for ALL exploitable
vulnerabilities. Without attacker-controlled input of the right type reaching
the vulnerable code, no CWE is exploitable regardless of what the code does.

## The Controllability Chain

For a vulnerability to be exploitable, ALL of these must be true:

1. **Source exists**: External input enters the program (network, file, env, user)
2. **Path exists**: A call chain connects the source to the vulnerable function
3. **Type is controllable**: The input parameter is a type the attacker can
   manipulate (string, buffer, integer from parsing) — NOT an enum, constant,
   or internally-computed value
4. **Value range is sufficient**: The attacker can provide values that trigger
   the bug (e.g., length > buffer size, not just 0 or 1)
5. **No sanitization blocks**: No validation/check along the path prevents the
   malicious value from reaching the sink

## Type Classification for Controllability

### HIGH controllability (attacker chooses arbitrary values):
- `char *` / `void *` buffer from network read/file parse
- `size_t` / `int` length derived from parsing untrusted input
- String fields from protocol messages (HTTP headers, Redis commands, JSON keys)
- Binary data from file formats (image dimensions, chunk sizes, offsets)

### MEDIUM controllability (attacker influences but with constraints):
- Integer parsed from input but range-checked (e.g., 0 ≤ x ≤ 1024)
- String after partial sanitization (length-limited but content free)
- Struct fields where some members are controlled and others are internal
- Values that pass through a lookup table with limited entries

### LOW controllability (attacker has minimal influence):
- Boolean/flag values (only true/false)
- Enum values from a switch/case on a small fixed set
- Indices into small arrays (0–N where N < 10)
- Values derived from internal program state, not input

### NO controllability (not exploitable):
- Constants and compile-time values
- Hardware-derived values (RDTSC, CPUID)
- Values computed from internal state with no input dependency
- Loop counters that don't depend on input length

## CodeQL Queries for Type Inference

### Identify argument types at call sites
Use decompiled code to determine the type of arguments passed to dangerous functions.
The decompiled code from IDA shows type annotations — examine them.

```ql
// Find what types of arguments flow into dangerous sinks
import Binary
from Binary::Call c, Binary::Function sink
where sink.getName().matches("%memcpy%")
  and c.getCallee() = sink
select c.getCaller().getName() as caller,
       c.getCaller().getDecompiledCodeString() as code,
       c.getInstruction().getAddress() as call_site
```

### Trace string vs enum parameters
```ql
// Find functions that take string-like input (referenced strings suggest string processing)
import Binary
from Binary::Function f, Binary::Instruction i, Binary::Operand o, Binary::String s
where i.getFunction() = f
  and o.getInstruction() = i
  and o.getValue() = s.getAddress()
  and (s.getValue().matches("%error%") or s.getValue().matches("%format%")
       or s.getValue().matches("%usage%"))
select f.getName(), s.getValue()
```

### Identify validation/sanitization functions in the call path
```ql
// Find validation checks between input and sink
import Binary
from Binary::Call c
where c.getCallee().getName().matches("%check%")
   or c.getCallee().getName().matches("%valid%")
   or c.getCallee().getName().matches("%sanitiz%")
   or c.getCallee().getName().matches("%clamp%")
   or c.getCallee().getName().matches("%bound%")
   or c.getCallee().getName().matches("%limit%")
   or c.getCallee().getName().matches("%max%")
   or c.getCallee().getName().matches("%min%")
select c.getCaller().getName(), c.getCallee().getName()
```

## Verification Methodology

### Step 1: Identify the vulnerable parameter
Read the decompiled code of the vulnerable function. Identify WHICH parameter
or variable is involved in the dangerous operation:
- `memcpy(dst, src, len)` → which of dst/src/len comes from input?
- `free(ptr)` → where was ptr allocated? Can attacker control its lifetime?
- `system(cmd)` → is cmd a hardcoded string or user-derived?

### Step 2: Trace the parameter's origin
Follow the parameter backwards through callers:
- Is it a function argument? → Check what the caller passes
- Is it a struct field? → Check where the struct is populated
- Is it a local computation? → Check what input feeds the computation
- Is it a global? → Check all writers to that global

### Step 3: Determine the type at the source
At the source (where input enters the program), determine:
- What is the wire format? (binary protocol, text protocol, file format)
- What parsing occurs? (atoi, strtol, sscanf, custom parser)
- What type does the parsed value have? (string, int, fixed enum)
- What validation exists at the parse point?

### Step 4: Assess value range
Can the attacker provide values that trigger the vulnerability?
- Buffer overflow: can len be > buffer_size? Or is it capped at parse time?
- Integer overflow: can the multiplied value exceed INT_MAX? What's the input range?
- UAF: can the attacker control the order of alloc/free/use operations?
- Command injection: can the string contain shell metacharacters? Or is it filtered?

## Common False Positive Patterns

### 1. "Dangerous function" with internal-only arguments
```c
// NOT VULNERABLE: size is computed from internal constant
memcpy(buf, data, sizeof(struct_t));  // sizeof is compile-time
```

### 2. Enum dispatch — no injection possible
```c
// NOT VULNERABLE: action comes from switch on enum, not user string
switch(msg->type) {  // type is enum {GET, SET, DEL}
    case GET: handle_get(msg); break;
    case SET: handle_set(msg); break;
}
```

### 3. Validated input before sink
```c
// NOT VULNERABLE: length is checked before use
if (user_len > MAX_BUF) return -1;
memcpy(buf, data, user_len);  // user_len is bounded
```

### 4. Internal pointer lifecycle (no external timing control)
```c
// PROBABLY NOT EXPLOITABLE as UAF:
// Free and re-use happen in same function call, no async race
ptr = alloc_obj();
process(ptr);
free_obj(ptr);
// ptr is not used after this point in any code path
```

## Key Insight for Binary Analysis

In binary analysis (without source), you can infer controllability from:
1. **Decompiled code type annotations** — IDA/Ghidra annotate parameters with
   types like `char *`, `int`, `void *`, `enum_t`
2. **String references** — if a function references format strings or error
   messages mentioning "input", "request", "user", "client", it likely
   processes external data
3. **Call patterns** — functions called after recv/read/parse likely process
   controlled data; functions called during init/cleanup likely don't
4. **Argument propagation** — if caller passes its own parameter directly to
   the vulnerable function, the controllability propagates upward
5. **Switch/dispatch patterns** — if the function is reached through a
   command dispatch table, the specific command determines reachability
   but the command's PAYLOAD determines controllability

## Binary-Level Indicators

```
// HIGH controllability: function takes char*/void* from network handler
// HIGH controllability: size_t/int parameter derived from parsing
// MEDIUM: integer after range check (bounded but still attacker-influenced)
// LOW: enum/bool parameter from fixed switch/case
// NONE: sizeof()/compile-time constant as argument
// Check for recv/read/fgets in caller chain → external data source
// Check for check/valid/bound/limit/clamp in call path → sanitization
```

## Patch Patterns

When a patch adds input validation, type checking, or bounds enforcement,
it suggests the unpatched code was missing controllability guards:
- Added: `if (len > MAX) return -1;` → length was controllable and unbounded
- Added: `if (type != EXPECTED) return;` → type confusion was possible
- Added: `ptr = NULL;` after `free(ptr)` → pointer was accessible after free
- Changed: `system(user_str)` → `execv(fixed_path, args)` → removed string injection

## Cross-Function Analysis

Input controllability must be traced ACROSS function boundaries:
- If function A passes its parameter to function B, and function A's parameter
  comes from network input, then function B's parameter is also controllable.
- For UAF: the free() may be in function A, but the dangling use in function B.
  Both functions' callers must be analyzed to understand the timing.
- For dispatch: the dispatch function determines WHICH handler is called,
  but the handler's parameters carry the controllable payload.

## Exploit Primitives

| Controllability Level | Exploit Impact | Example |
|----------------------|----------------|---------|
| HIGH (string/buffer) | Full control of sink operation | RCE via command injection, heap overflow via unchecked memcpy |
| HIGH (parsed integer) | Size/offset manipulation | Integer overflow → undersized alloc → heap overflow |
| MEDIUM (bounded input) | Limited manipulation | DoS via edge-case values, info leak via OOB read within bounds |
| LOW (enum/bool) | Minimal impact | Wrong code path selection, limited state corruption |
| NONE (constant) | Not exploitable | No attack surface regardless of sink type |
