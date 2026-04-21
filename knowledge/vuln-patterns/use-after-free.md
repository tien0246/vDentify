# Use-After-Free & Double-Free

## Overview

Use-After-Free (UAF) occurs when a pointer is dereferenced after the memory it
points to has been freed. The freed memory may be reallocated for a different
purpose, so the dangling pointer now accesses attacker-controlled data.

Double-Free occurs when `free()` is called twice on the same pointer, corrupting
the allocator's internal structures (free lists), leading to arbitrary write.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-416 | Use After Free | Dereference after free |
| CWE-415 | Double Free | Same pointer freed twice |
| CWE-825 | Expired Pointer Dereference | Use of pointer after scope ends |
| CWE-911 | Improper Update of Reference Count | Ref count error → premature free |
| CWE-672 | Operation on Resource after Expiration | Generic lifetime error |

## Binary-Level Indicators

### Direct UAF patterns:
```c
// Pattern 1: Free then use in same function
free(obj);
// ... some code ...
obj->callback(obj->data);  // UAF: obj is freed

// Pattern 2: Free in error path, use in normal path
if (error) {
    free(ptr);
    // missing return!
}
ptr->field = value;  // UAF if error occurred

// Pattern 3: Free in callback, use after callback returns
obj->destroy_callback(obj);  // may free obj
obj->ref_count--;            // UAF if callback freed obj

// Pattern 4: Iterator invalidation
for (node = list->head; node; node = node->next) {
    if (should_remove(node)) {
        free(node);          // freed
    }
    // next iteration: node->next dereferences freed node
}
```

### Cross-function UAF patterns:
```c
// Function A: frees the object
void closeConnection(conn_t *c) {
    free(c->buffer);
    free(c);
}

// Function B: still has pointer to freed object
void processEvent(event_t *ev) {
    conn_t *c = ev->conn;  // dangling pointer
    send(c->fd, c->buffer, c->len, 0);  // UAF
}
```

### Reference counting errors:
```c
// Missing ref increment
obj_ref(obj);       // should be here but isn't
schedule_async(obj); // async task holds pointer
obj_unref(obj);     // drops to 0, frees obj
// async task later: obj->method()  → UAF

// Unbalanced ref/unref in error path
obj_ref(obj);
if (setup_fails) {
    return ERROR;   // missing obj_unref → leak (not UAF, but related)
}
// or conversely:
if (setup_fails) {
    obj_unref(obj); // extra unref → premature free
    return ERROR;
}
obj_unref(obj);     // double-unref → double-free
```

### Double-free patterns:
```c
// Pattern 1: Free in two branches
if (cond) {
    cleanup(ptr);  // frees ptr
}
free(ptr);         // double-free if cond was true

// Pattern 2: Shared ownership confusion
void funcA(obj_t *o) { free(o); }
void funcB(obj_t *o) { free(o); }  // both callers think they own it
```

## Patch Patterns

```c
// FIX 1: NULL after free (prevents double-free and some UAF)
free(ptr);
ptr = NULL;

// FIX 2: Check before use
if (ptr == NULL) return;
ptr->field = value;

// FIX 3: Add reference counting
obj_ref(conn);          // ← added
schedule_callback(conn);
// ... callback will obj_unref when done

// FIX 4: Fix error path - add missing return
if (error) {
    free(ptr);
    return;             // ← added return
}

// FIX 5: Deferred free (mark as dead, free later)
obj->state = STATE_DEAD;  // ← mark instead of immediate free
// ... later in safe context:
if (obj->state == STATE_DEAD) { free(obj); }

// FIX 6: Save next pointer before free (iterator fix)
for (node = list->head; node; node = next) {
    next = node->next;  // ← save before potential free
    if (should_remove(node)) {
        free(node);
    }
}

// FIX 7: Removed dangling pointer from container
list_remove(obj);       // ← added: remove from list before free
free(obj);

// FIX 8: Added state/flag check
if (obj->freed) return;  // ← added guard
obj->callback(obj);
```

## Cross-Function Analysis

UAF bugs almost always span multiple functions. To detect them:

1. **Find the FREE site**: Search for `free()`, `kfree()`, `g_free()`, `delete`,
   `release()`, `unref()`, `put()`, `destroy()`, `close()` in the candidate function.

2. **Find the USE site**: After identifying the free, find all code paths that
   can still reach the pointer:
   - The pointer is stored in a struct field → other functions access that field
   - The pointer is in a global/static list → iteration can reach it
   - The pointer is returned to the caller → caller uses the return value
   - An async callback holds a copy of the pointer

3. **Trace the allocation**: Find where `malloc`/`calloc`/`new` created the object
   to understand its lifecycle.

4. **Check all paths between free and use**: Are there any conditions that prevent
   the use after free? The patch may add such a condition.

5. **Key questions**:
   - Is the pointer set to NULL after free?
   - Is the pointer removed from any container (list, hash table) before free?
   - Is there a state flag checked before use?
   - Is there a reference count, and is it correctly maintained?

## Exploit Primitives

| Pattern | Primitive | Impact |
|---------|-----------|--------|
| UAF on struct with function pointer | vtable/callback hijack | Code execution |
| UAF on struct with data pointer | Read/write through controlled pointer | Arbitrary R/W |
| UAF with heap spray | Replacement object overlaps freed object | Type confusion → code exec |
| Double-free | Allocator metadata corruption | Arbitrary write → code exec |
| UAF on file descriptor struct | FD reuse attack | Privilege escalation |
| UAF on network connection struct | Connection hijack | Auth bypass |

## Heap Feng Shui Context

UAF exploitation often requires controlling what occupies the freed memory:
- Attacker triggers allocation of same size after the free
- The new allocation reuses the freed chunk
- Attacker controls the content of the new allocation
- When the dangling pointer is used, it reads attacker data

Look for: patterns where attacker can control allocation timing and content
after a free event. Network servers with per-request allocations are prime
targets.

## Real-World CVE Patterns

- **CVE-2022-2588** (Linux cls_route): UAF in network traffic classifier —
  route4_change() freed filter while it was still referenced in the active list.
  Patch added proper reference counting.
- **CVE-2022-42703** (Linux mm): UAF in page table management — VMA reuse
  after munmap() due to missing TLB flush, enabling page table manipulation.
- **CVE-2023-3390** (Linux netfilter): UAF in nft_set — reference to set
  element maintained after set destruction, triggered by concurrent operations.
- **CVE-2021-22555** (Linux netfilter): UAF/double-free in x_tables — setsockopt
  freed compat entry while kernel still used it.

Pattern: UAF CVEs in Linux kernel typically involve reference counting errors,
concurrent access to shared objects (especially in networking subsystems), and
callback/timer handler races. User-space UAF often involves event loop handlers
where an object is freed in one handler but still referenced in another.

**Key lesson for binary analysis**: UAF fixes often look subtle — a single
`obj_ref(obj)` added, a NULL assignment after free, or a state flag check
before use. The free and use are almost always in different functions.
