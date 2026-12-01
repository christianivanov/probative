#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data;
  if (size > 0) {
    char *block = malloc((size_t)1 << 30);
    if (block)
      memset(block, 1, (size_t)1 << 30);
    sink = block ? block[sink] : 0;
    free(block);
  }
  return 0;
}
