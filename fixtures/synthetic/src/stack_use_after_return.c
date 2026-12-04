/* Built in the default runtime mode: reported only with
 * detect_stack_use_after_return=1 in ASAN_OPTIONS, which Probative sets. */
#include "common.h"

NOINLINE static int *local_counter(void) {
  int counter = 3;
  int *volatile escape = &counter;
  return escape;
}

int main(void) {
  int *counter = local_counter();
  sink = *counter;
  return 0;
}
