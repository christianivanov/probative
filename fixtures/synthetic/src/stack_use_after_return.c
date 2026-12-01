/* Built with -fsanitize-address-use-after-return=always. */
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
