#include <stddef.h>
#include <stdint.h>
#include "common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data;
  if (size > 0)
    for (;;)
      sink++;
  return 0;
}
