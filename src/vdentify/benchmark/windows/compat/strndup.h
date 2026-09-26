/* MinGW-w64's C runtime has no strndup. Harness sources that call it are
 * compiled with -include of this header so the call resolves to a definition
 * with the POSIX contract instead of an implicit int-returning declaration. */
#ifndef VDENTIFY_MINGW_STRNDUP_H
#define VDENTIFY_MINGW_STRNDUP_H
#include <stdlib.h>
#include <string.h>

static inline char *vdentify_strndup(const char *source, size_t limit) {
    size_t length = strnlen(source, limit);
    char *copy = malloc(length + 1);
    if (copy != NULL) {
        memcpy(copy, source, length);
        copy[length] = '\0';
    }
    return copy;
}
#define strndup vdentify_strndup
#endif
