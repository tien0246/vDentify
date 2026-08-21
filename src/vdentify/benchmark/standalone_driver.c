/* Minimal libFuzzer-compatible entry point for non-fuzzing builds.
 *
 * A harness defines LLVMFuzzerTestOneInput and expects the engine to supply
 * main(). vDentify does not fuzz: it decompiles the linked binary, so what the
 * engine contributes has to be an entry point and nothing else. Every engine
 * base-builder ships also links coverage instrumentation or a fork-server
 * runtime, whose code and string table then appear in the binary under
 * analysis.
 */
#include <stdio.h>
#include <stdlib.h>

extern int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);
__attribute__((weak)) extern int LLVMFuzzerInitialize(int *argc, char ***argv);

static int run_file(const char *path) {
  FILE *handle = fopen(path, "rb");
  if (handle == NULL) {
    return 1;
  }
  if (fseek(handle, 0, SEEK_END) != 0) {
    fclose(handle);
    return 1;
  }
  long length = ftell(handle);
  if (length < 0 || fseek(handle, 0, SEEK_SET) != 0) {
    fclose(handle);
    return 1;
  }
  unsigned char *data = (unsigned char *)malloc((size_t)length + 1);
  if (data == NULL) {
    fclose(handle);
    return 1;
  }
  size_t read = fread(data, 1, (size_t)length, handle);
  fclose(handle);
  LLVMFuzzerTestOneInput(data, read);
  free(data);
  return 0;
}

int main(int argc, char **argv) {
  if (LLVMFuzzerInitialize != NULL) {
    LLVMFuzzerInitialize(&argc, &argv);
  }
  for (int index = 1; index < argc; index++) {
    if (run_file(argv[index]) != 0) {
      fprintf(stderr, "could not read %s\n", argv[index]);
    }
  }
  return 0;
}
