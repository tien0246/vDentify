# Type Confusion

## Overview

Type confusion occurs when code treats an object as a different type than it
actually is. In C/C++, this typically involves incorrect casts, union misuse,
or polymorphism errors. At binary level, this manifests as accessing fields at
wrong offsets or calling through a corrupted vtable. Type confusion is one of
the most dangerous modern vulnerability classes — it enables arbitrary
read/write without needing a traditional memory corruption.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-843 | Access of Resource Using Incompatible Type | Generic type confusion |
| CWE-704 | Incorrect Type Conversion | Cast to wrong type |
| CWE-588 | Attempt to Access Child of Non-structure Pointer | Wrong struct cast |
| CWE-681 | Incorrect Conversion between Numeric Types | Integer ↔ pointer confusion |

## Binary-Level Indicators

### Tagged union / variant type confusion:
```c
// Wrong struct cast based on type field
if (obj->type == TYPE_A) {
    struct_a *a = (struct_a *)obj;
} else {
    struct_b *b = (struct_b *)obj;  // what if type field is corrupted?
    b->func_ptr();                  // calls from wrong offset
}

// Union type confusion
union value {
    int64_t as_int;
    double  as_float;
    char   *as_string;
};
// If code writes as_int but reads as_string → pointer from int value

// Variant/tagged union without tag check
variant_t *v = get_variant();
// Missing: check v->tag == EXPECTED_TYPE
use_as_string(v->data);  // data might be an integer, not a pointer
```

### C++ vtable confusion:
```c
// Object cast to base class but is actually derived
// vptr points to wrong vtable → wrong virtual function called
// At assembly level:
mov  rax, [rdi]          // load vtable pointer from object
call [rax + 0x18]        // vtable dispatch — wrong vtable → wrong function

// VULNERABLE: static_cast without type verification
Base *obj = get_object();
Derived *d = static_cast<Derived*>(obj);  // no runtime check
d->derived_method();  // if obj isn't Derived → type confusion

// VULNERABLE: C-style cast in C++ (same as reinterpret_cast)
Node *node = (Node *)generic_ptr;  // no type check
node->process();  // wrong vtable if generic_ptr is wrong type
```

### Interpreter/engine patterns:
```c
// VULNERABLE: JavaScript engine type confusion (V8, SpiderMonkey style)
// Value is tagged: low bits indicate type (int, object, string, etc.)
// Type check missing or bypassed:
Value v = get_argument(0);
// Missing: if (v.tag != TAG_OBJECT) throw TypeError;
Object *obj = v.as_object();  // interprets int as pointer → type confusion
obj->get_property("x");       // dereferences attacker-controlled "pointer"

// VULNERABLE: JIT compilation type confusion
// JIT assumes variable is always integer based on profiling
// Attacker provides object after JIT compiles → wrong machine code executes
// Speculative optimization without proper type guard
int x = args[0];              // JIT assumes int, no guard
array[x] = value;             // if args[0] is object, x = pointer value → OOB

// VULNERABLE: Serialization type confusion
// Binary reads type tag from stream, uses it to select struct layout
uint8_t type = read_byte(stream);
// Missing: bounds check on type
handler_table[type](stream);  // OOB function pointer call if type > max
```

### Object lifecycle type confusion:
```c
// VULNERABLE: Object freed, reallocated as different type
free(obj_a);                  // obj_a was TypeA
obj_b = malloc(sizeof(TypeB));// reuses same memory
// dangling pointer to obj_a still exists
obj_a->type_a_method();       // actually calling into TypeB data
// This is a UAF+type confusion combo — very exploitable
```

## Patch Patterns

```c
// FIX 1: Added type tag validation
if (obj->type != EXPECTED_TYPE) return ERROR;

// FIX 2: Changed to safe downcast with runtime check
// C++: dynamic_cast with NULL check
Derived *d = dynamic_cast<Derived*>(base);
if (d == nullptr) return ERROR;

// C: explicit type field check before cast
if (obj->type != OBJ_TYPE_CONNECTION) return ERROR;
connection_t *conn = (connection_t *)obj;

// FIX 3: Added bounds check on type discriminant
if (obj->type >= MAX_TYPES) return ERROR;

// FIX 4: Added type guard in JIT-compiled code
// Before: assume integer
// After: type check bailout
if (typeof(args[0]) != "number") { deoptimize(); return; }

// FIX 5: Separated storage for different types
// Instead of union, use distinct allocations with type-safe accessors

// FIX 6: Added RTTI/type check before virtual dispatch
// Replaced static_cast with dynamic_cast + null check
```

## Cross-Function Analysis

- **Object creation**: Where is the type tag set? Can it be corrupted between
  creation and use? Is the tag set atomically or can there be a TOCTOU?
- **Polymorphic dispatch**: Find the vtable/function pointer table. Are all
  entries valid for the actual object type? Can the vtable pointer be overwritten?
- **Serialization/deserialization**: Type tag from network/file may not match
  the actual object layout. Check bounds on type discriminants.
- **Container heterogeneity**: A list holding objects of mixed types — what
  happens if code assumes all elements are the same type?
- **JIT/interpreter boundaries**: When optimized code makes type assumptions
  based on profiling data, verify that type guards exist for deoptimization.
- **Object pools/caches**: Objects of different types sharing the same memory
  pool — can a freed TypeA object be reused as TypeB?

## Exploit Primitives

| Pattern | Primitive | Impact |
|---------|-----------|--------|
| vtable pointer overwrite | Virtual call hijack | Code execution |
| Union type confusion | Pointer from integer | Arbitrary read/write |
| Struct field offset mismatch | Wrong field access | Info leak or write |
| Type tag corruption | Wrong code path | Logic bypass → code exec |
| JIT type guard bypass | Speculative type mismatch | OOB access → arbitrary R/W |
| Serialization type confusion | Handler table OOB | Code execution |
| Object reuse across types | Controlled field overlap | Fake object construction |

## Examples

### Tagged union without validation
```c
// VULN: no type check before accessing variant data
void process_value(value_t *val) {
    // Missing: if (val->type != TYPE_STRING) return;
    char *str = val->data.as_string;
    printf("Value: %s\n", str);  // if val is integer, interprets int as ptr
}

// PATCHED:
void process_value(value_t *val) {
    if (val->type != TYPE_STRING) {
        printf("Value: <non-string>\n");
        return;
    }
    char *str = val->data.as_string;
    printf("Value: %s\n", str);
}
```

### Object pool type confusion
```c
// VULN: TypeA freed, memory reused for TypeB, dangling pointer uses TypeA layout
pool_free(conn);  // frees connection object
req = pool_alloc(sizeof(request_t));  // same slot, different type
// later:
conn->send_response();  // uses request_t data as connection_t vtable → crash/exec

// PATCHED: poison freed memory
pool_free(conn);
memset(conn, 0xDE, sizeof(*conn));  // ← poison freed memory
conn = NULL;                         // ← null dangling pointer
```

## Real-World CVE Patterns

- **CVE-2022-1096** (Chrome V8): type confusion in V8 JavaScript engine —
  JIT compiler made incorrect type assumptions allowing pointer/integer confusion.
- **CVE-2021-21224** (Chrome V8): integer/pointer type confusion in optimized code
  leading to out-of-bounds access.
- **CVE-2023-4863** (libwebp): type confusion in Huffman coding — wrong type used
  for table lookup leading to heap buffer overflow.
- **CVE-2023-36802** (Windows): type confusion in Microsoft Streaming Service Proxy —
  kernel object type mismatch leading to privilege escalation.

Pattern: Most type confusion CVEs involve either (1) missing type tag validation
in variant/union types, (2) unsafe downcasts in C++ without runtime checks, or
(3) JIT compiler optimizations that bypass type guards.
