# CodeQL Binary Database Query Reference

## Schema Overview

The binary CodeQL database is built from IDA Pro analysis (via BinExport → TRAP → CodeQL).
All queries use `import Binary;` and the classes defined in `Binary.qll`.

## Available Classes

| Class | Primary Key | Key Methods |
|-------|-------------|-------------|
| `Function` | name, address | `getName()`, `getAddressStart()`, `getFuncSize()`, `getDecompiledCodeString()` |
| `Call` | caller→callee | `getCaller()`, `getCallee()`, `getInstruction()` |
| `Instruction` | address | `getMnemonic()`, `getFunction()`, `getAddress()` |
| `BasicBlock` | address range | `getFunction()`, `getSegment()` |
| `Successor` | block→block | `getPredecessor()`, `getSuccessor()` |
| `Operand` | instruction index | `getValue()`, `getAccessType()`, `getTargetFunction()` |
| `String` | value, address | `getValue()`, `getAddress()`, `getLength()` |
| `Name` | value, address | `getValue()`, `getAddress()` |
| `DecompiledCode` | function | `getCode()`, `getFunction()` |
| `DatabaseMetadata` | file | `getArchitecture()`, `getBitness()`, `getMd5()` |

## Security Analysis Queries

### Find callers of a specific function
```ql
import Binary
from Binary::Function f, Binary::Call c
where c.getCallee().getName() = "TARGET_FUNCTION"
select c.getCaller().getName(), c.getCaller().getAddressStart()
```

### Find callees of a specific function
```ql
import Binary
from Binary::Function f, Binary::Call c
where c.getCaller().getName() = "TARGET_FUNCTION"
select c.getCallee().getName()
```

### Find all functions that call free/release (UAF analysis)
```ql
import Binary
from Binary::Call c
where c.getCallee().getName().matches("%free%")
   or c.getCallee().getName().matches("%release%")
   or c.getCallee().getName().matches("%destroy%")
   or c.getCallee().getName().matches("%unref%")
select c.getCaller().getName(), c.getCallee().getName(),
       c.getCaller().getAddressStart()
```

### Find all functions that call malloc/alloc (allocation sites)
```ql
import Binary
from Binary::Call c
where c.getCallee().getName().matches("%malloc%")
   or c.getCallee().getName().matches("%calloc%")
   or c.getCallee().getName().matches("%realloc%")
   or c.getCallee().getName().matches("%alloc%")
select c.getCaller().getName(), c.getCallee().getName(),
       c.getCaller().getAddressStart()
```

### Find dangerous sink functions (memcpy, strcpy, system, etc.)
```ql
import Binary
from Binary::Call c
where c.getCallee().getName().matches("%memcpy%")
   or c.getCallee().getName().matches("%strcpy%")
   or c.getCallee().getName().matches("%sprintf%")
   or c.getCallee().getName().matches("%strcat%")
   or c.getCallee().getName() = "system"
   or c.getCallee().getName().matches("%exec%")
   or c.getCallee().getName() = "popen"
select c.getCaller().getName(), c.getCallee().getName(),
       c.getInstruction().getAddress()
```

### Trace 2-level caller chain (who calls the callers?)
```ql
import Binary
from Binary::Call c1, Binary::Call c2
where c1.getCallee().getName() = "TARGET_FUNCTION"
  and c2.getCallee() = c1.getCaller()
select c2.getCaller().getName() as level2_caller,
       c1.getCaller().getName() as level1_caller,
       "TARGET_FUNCTION" as target
```

### Find functions that reference a specific string
```ql
import Binary
from Binary::Function f, Binary::Instruction i, Binary::Operand o, Binary::String s
where i.getFunction() = f
  and o.getInstruction() = i
  and s.getValue().matches("%keyword%")
  and o.getValue() = s.getAddress()
select f.getName(), s.getValue()
```

### Get decompiled code for a function
```ql
import Binary
from Binary::Function f
where f.getName() = "TARGET_FUNCTION"
select f.getName(), f.getDecompiledCodeString()
```

### Find large functions (potential complex logic / attack surface)
```ql
import Binary
from Binary::Function f
where f.getFuncSize() > 500
select f.getName(), f.getFuncSize(), f.getAddressStart()
order by f.getFuncSize() desc
```

### Memory lifecycle: find alloc→free pairs through same caller
```ql
import Binary
from Binary::Call alloc_call, Binary::Call free_call
where (alloc_call.getCallee().getName().matches("%malloc%")
    or alloc_call.getCallee().getName().matches("%calloc%"))
  and (free_call.getCallee().getName().matches("%free%")
    or free_call.getCallee().getName().matches("%release%"))
  and alloc_call.getCaller() = free_call.getCaller()
select alloc_call.getCaller().getName() as function,
       alloc_call.getCallee().getName() as allocator,
       free_call.getCallee().getName() as deallocator
```

### Find functions with both read and write operations on same object
```ql
import Binary
from Binary::Call read_call, Binary::Call write_call
where (read_call.getCallee().getName().matches("%read%")
    or read_call.getCallee().getName().matches("%recv%")
    or read_call.getCallee().getName().matches("%fgets%"))
  and (write_call.getCallee().getName().matches("%memcpy%")
    or write_call.getCallee().getName().matches("%strcpy%")
    or write_call.getCallee().getName().matches("%write%"))
  and read_call.getCaller() = write_call.getCaller()
select read_call.getCaller().getName() as function,
       read_call.getCallee().getName() as input_source,
       write_call.getCallee().getName() as output_sink
```

### Find input source functions (network/file/user input)
```ql
import Binary
from Binary::Function f, Binary::Call c
where c.getCaller() = f
  and (c.getCallee().getName().matches("%recv%")
    or c.getCallee().getName().matches("%read%")
    or c.getCallee().getName().matches("%fread%")
    or c.getCallee().getName().matches("%accept%")
    or c.getCallee().getName() = "getenv"
    or c.getCallee().getName().matches("%scanf%")
    or c.getCallee().getName().matches("%fgets%")
    or c.getCallee().getName().matches("%SSL_read%"))
select f.getName(), c.getCallee().getName() as source_type,
       f.getAddressStart()
```

### Find functions with error-handling patterns (check/verify/validate)
```ql
import Binary
from Binary::Call c
where c.getCallee().getName().matches("%check%")
   or c.getCallee().getName().matches("%verify%")
   or c.getCallee().getName().matches("%validate%")
   or c.getCallee().getName().matches("%assert%")
   or c.getCallee().getName().matches("%guard%")
select c.getCaller().getName(), c.getCallee().getName()
```

### Find callers that match a pattern (e.g., all "parse" functions)
```ql
import Binary
from Binary::Function f, Binary::Call c
where f.getName().matches("%parse%")
  and c.getCaller() = f
select f.getName(), c.getCallee().getName()
```

## Query Tips

1. **Use `matches()` with wildcards**: `getName().matches("%free%")` finds any function containing "free"
2. **Chain queries**: First find callers, then query those callers' callers for deeper traces
3. **Start broad, then narrow**: Use pattern matching to find candidate functions, then get specific context
4. **Always check both databases**: Differences between vuln and patched reveal the fix
5. **Prefer `get_function_context` tool**: It returns decompiled code + callers + callees in one call. Use `run_query` only when you need custom analysis (e.g., 2-level call chains, pattern matching across functions)
6. **Query budget**: Aim for 5-15 targeted queries. One precise query is worth more than 50 broad ones.

## Semantic & Type Inference Queries

Use CodeQL to infer whether data reaching a vulnerable function is actually
attacker-controllable. This is CRITICAL — a function is only exploitable if
user input of the right type and value range can reach it.

### Trace input propagation: who calls the vulnerable function and what do they pass?
```ql
// Get decompiled code of all CALLERS of a vulnerable function
// to see what arguments they pass — are they user-controlled or internal?
import Binary
from Binary::Call c
where c.getCallee().getName() = "VULNERABLE_FUNCTION"
select c.getCaller().getName(),
       c.getCaller().getDecompiledCodeString(),
       c.getInstruction().getAddress()
```

### Find validation/sanitization between source and sink
```ql
// Identify functions that perform bounds checking or input validation
// If these sit between the source and the vulnerable function, the
// vulnerability may not be exploitable
import Binary
from Binary::Call c
where c.getCallee().getName().matches("%check%")
   or c.getCallee().getName().matches("%valid%")
   or c.getCallee().getName().matches("%sanitiz%")
   or c.getCallee().getName().matches("%bound%")
   or c.getCallee().getName().matches("%limit%")
   or c.getCallee().getName().matches("%clamp%")
select c.getCaller().getName(), c.getCallee().getName()
```

### Identify command dispatch tables (enum vs string input)
```ql
// Find functions that appear in a dispatch pattern — reached through a
// command table. The dispatch function name tells you the entry point;
// its decompiled code shows whether it's string-dispatched (controllable)
// or enum-dispatched (limited controllability)
import Binary
from Binary::Function f, Binary::Call c
where f.getName().matches("%dispatch%")
   or f.getName().matches("%handle_%")
   or f.getName().matches("%process_%")
   or f.getName().matches("%cmd_%")
   or f.getName().matches("%command%")
select f.getName(), c.getCallee().getName(),
       f.getDecompiledCodeString()
```

### Determine if a function processes external data (string reference heuristic)
```ql
// Functions referencing error/format strings about input, request, client,
// or user are likely processing external data
import Binary
from Binary::Function f, Binary::Instruction i, Binary::Operand o, Binary::String s
where i.getFunction() = f
  and o.getInstruction() = i
  and o.getValue() = s.getAddress()
  and (s.getValue().matches("%request%")
    or s.getValue().matches("%client%")
    or s.getValue().matches("%input%")
    or s.getValue().matches("%user%")
    or s.getValue().matches("%invalid%")
    or s.getValue().matches("%malform%")
    or s.getValue().matches("%overflow%")
    or s.getValue().matches("%too long%")
    or s.getValue().matches("%too large%"))
select f.getName(), s.getValue()
```
