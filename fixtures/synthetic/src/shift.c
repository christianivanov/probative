#include "common.h"

NOINLINE static int scale(int value, int bits) { return value << bits; }

int main(void) {
  sink = scale(1, sink + 40);
  return 0;
}
