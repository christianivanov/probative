#include <stdlib.h>
#include "common.h"

int minilib_sum(const int *values, int count);

int main(void) {
  int *values = calloc(4, sizeof *values);
  sink = minilib_sum(values, 4);
  free(values);
  return 0;
}
