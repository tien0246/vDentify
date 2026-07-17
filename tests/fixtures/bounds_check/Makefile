CC ?= cc
CFLAGS ?= -O0 -g -fno-inline

.PHONY: all clean

all: before after

before: before.c
	$(CC) $(CFLAGS) -o $@ $<

after: after.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf before after before.dSYM after.dSYM
