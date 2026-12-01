/* A trap (SIGILL), which no sanitizer handles by default: libFuzzer itself
 * reports a deadly signal. */
#include <stddef.h>
#include <stdint.h>
#include "common.h"

NOINLINE static void unreachable_state(void) { __builtin_trap(); }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data;
  if (size > 0 && sink == 0)
    unreachable_state();
  return 0;
}
