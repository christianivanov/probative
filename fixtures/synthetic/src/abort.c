#include <assert.h>
#include "common.h"

NOINLINE static void check_length(int length) { assert(length < 4); }

int main(void) {
  check_length(sink + 4);
  return 0;
}
