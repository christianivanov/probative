#include <stdint.h>
#include "common.h"

static char bytes[16] __attribute__((aligned(8)));

NOINLINE static uint32_t read_u32(const char *p) { return *(const uint32_t *)p; }

int main(void) {
  sink = (int)read_u32(bytes + 1);
  return 0;
}
