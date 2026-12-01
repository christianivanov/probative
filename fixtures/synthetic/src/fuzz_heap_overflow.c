/* A libFuzzer target whose crash depends on the input length. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

NOINLINE static void decode_record(const uint8_t *data, size_t size) {
  uint8_t *record = malloc(4);
  keep = record;
  memcpy(record, data, 4);
  record[size] = 0;
  free(record);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 4)
    decode_record(data, size);
  return 0;
}
