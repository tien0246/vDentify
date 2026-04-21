# Race Conditions

## Overview

Race conditions occur when the outcome depends on the timing of concurrent
operations. TOCTOU (Time-of-Check-to-Time-of-Use) bugs check a condition,
then act on it, but the condition can change between check and use. Data races
occur when threads access shared data without proper synchronization.

## CWE Identifiers

| CWE | Name | Notes |
|-----|------|-------|
| CWE-362 | Concurrent Execution Using Shared Resource with Improper Synchronization | Generic race |
| CWE-367 | TOCTOU Race Condition | Check-then-act pattern |
| CWE-364 | Signal Handler Race Condition | Async signal unsafe |
| CWE-366 | Race Condition within a Thread | Reentrancy issues |
| CWE-820 | Missing Synchronization | No lock on shared data |
| CWE-421 | Race Condition During Access to Alternate Channel | Side channel race |

## Binary-Level Indicators

```c
// TOCTOU: file system race
if (access(path, W_OK) == 0) {  // CHECK
    // attacker replaces file with symlink here
    fd = open(path, O_WRONLY);   // USE: different file!
    write(fd, data, len);
}

// Data race: unprotected shared state
// Thread 1:
global_list->count++;
global_list->items[count] = new_item;

// Thread 2 (no lock):
for (i = 0; i < global_list->count; i++)
    process(global_list->items[i]);  // may read partially written data

// Signal handler race
volatile int flag = 0;
void handler(int sig) {
    free(global_buf);    // free in signal handler
    flag = 1;
}
// Main code:
process(global_buf);     // UAF if signal delivered here
if (flag) cleanup();

// Double-checked locking (broken in C without atomics)
if (instance == NULL) {
    lock();
    if (instance == NULL) {
        instance = malloc(sizeof(*instance));
        init(instance);  // another thread may see non-NULL but uninitialized
    }
    unlock();
}
```

## Patch Patterns

```c
// FIX 1: Atomic check-and-act
fd = open(path, O_WRONLY | O_NOFOLLOW);  // open directly, no separate check
if (fd < 0) return ERROR;

// FIX 2: Added mutex
pthread_mutex_lock(&list_lock);
global_list->items[count] = new_item;
global_list->count++;
pthread_mutex_unlock(&list_lock);

// FIX 3: Signal-safe operations only
void handler(int sig) {
    flag = 1;  // only set flag, defer cleanup to main loop
}

// FIX 4: Use atomic operations
__atomic_store_n(&instance, new_instance, __ATOMIC_RELEASE);

// FIX 5: File descriptor based (instead of path based)
fstat(fd, &st);  // check using fd, not path — no TOCTOU
```

## Cross-Function Analysis

- **Shared state identification**: Find global variables, struct fields, and
  heap objects accessed from multiple call sites without locks.
- **Lock ordering**: If locks are acquired in different orders in different
  functions, deadlock or missing protection may result.
- **Callback timing**: Callbacks invoked during iteration may modify the
  data structure being iterated — iterator invalidation race.
- **Signal handlers**: List all signal handlers. Check if they access any
  global state that main code also accesses.

## Exploit Primitives

| Pattern | Primitive | Impact |
|---------|-----------|--------|
| TOCTOU file race | Symlink attack | Privilege escalation, arbitrary file write |
| Data race on pointer | Dangling pointer in race window | UAF → code exec |
| Data race on length | Inconsistent length/data | OOB access |
| Signal handler UAF | Free in handler, use in main | Code execution |
| Lock-free update race | Partially initialized object visible | Type confusion |

## Examples

### TOCTOU file race
```c
// VULN: check and use with time gap
if (access(filepath, W_OK) == 0) {   // check
    // attacker replaces filepath with symlink here
    fd = open(filepath, O_WRONLY);     // use — may open different file
    write(fd, data, len);
}

// PATCHED: open first, then check ownership via fd
fd = open(filepath, O_WRONLY | O_NOFOLLOW);
if (fd < 0) return ERROR;
struct stat st;
fstat(fd, &st);  // check via fd, not path
if (st.st_uid != expected_uid) { close(fd); return ERROR; }
```

### Data race on shared counter
```c
// VULN: non-atomic reference count update
void release(obj_t *obj) {
    obj->refcount--;                   // RACE: read-modify-write
    if (obj->refcount == 0)
        free(obj);                     // double-free if two threads hit 0
}

// PATCHED: atomic decrement
void release(obj_t *obj) {
    if (__atomic_sub_fetch(&obj->refcount, 1, __ATOMIC_ACQ_REL) == 0)
        free(obj);
}
```

## Real-World CVE Patterns

- **CVE-2016-5195** (Dirty COW): race condition in Linux kernel copy-on-write —
  TOCTOU between page table check and write allowed writing to read-only mappings.
- **CVE-2022-0847** (Dirty Pipe): race condition in Linux pipe buffer management —
  incomplete flag clearing allowed overwriting read-only files.
- **CVE-2021-4154** (Linux cgroup): use-after-free via race condition in cgroup1
  file descriptor handling — concurrent operations on shared state.

Pattern: Race condition CVEs are especially dangerous in kernel code where
shared data structures are accessed concurrently. The most impactful ones
allow writing to read-only resources or cause UAF via concurrent free/use.
