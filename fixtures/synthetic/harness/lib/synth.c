#include <stdlib.h>
#include "synth.h"

static void *volatile keep;

int synth_decode(const uint8_t *data, size_t size) {
  uint8_t *record = malloc(8);
  keep = record;
  for (size_t i = 0; i < size; i++)
    record[i] = data[i];
  int first = record[0];
  free(record);
  return first;
}
