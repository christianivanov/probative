/* A libFuzzer target built without a sanitizer: recent libFuzzer still
 * reports the SEGV through UBSan's signal handler. */
#include <stddef.h>
#include <stdint.h>
#include "common.h"

NOINLINE static void touch(int *p) { *p = 1; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data;
  if (size > 0)
    touch((int *)(uintptr_t)sink);
  return 0;
}
