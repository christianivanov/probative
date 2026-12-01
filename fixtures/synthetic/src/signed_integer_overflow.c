#include <limits.h>
#include "common.h"

NOINLINE static int add(int a, int b) { return a + b; }

int main(void) {
  sink = add(INT_MAX, sink + 1);
  return 0;
}
