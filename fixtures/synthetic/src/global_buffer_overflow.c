#include "common.h"

static int table[8] = {1, 2, 3, 4, 5, 6, 7, 8};

NOINLINE static int lookup(int index) { return table[index]; }

int main(void) {
  sink = lookup(sink + 8);
  return 0;
}
