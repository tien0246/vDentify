#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int copy_field(const unsigned char *input, size_t length) {
    char field[16];

    if (length > sizeof(field)) {
        return -1;
    }
    memcpy(field, input, length);
    return (unsigned char)field[0];
}

int main(int argc, char **argv) {
    if (argc != 2) {
        return 2;
    }
    return copy_field((const unsigned char *)argv[1], strlen(argv[1]));
}
