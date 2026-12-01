/* A stand-in for vendored code: the bug is here, outside the project. */
#include <stdlib.h>

__attribute__((noinline)) int minilib_sum(const int *values, int count) {
  int total = 0;
  for (int i = 0; i <= count; i++)
    total += values[i];
  return total;
}
