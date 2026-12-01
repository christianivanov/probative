#include <stdint.h>
#include "common.h"

NOINLINE static int read_at(uintptr_t address) { return *(volatile int *)address; }

int main(void) {
  sink = read_at((uintptr_t)0x7f0000dead00);
  return 0;
}
