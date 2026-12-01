#include "common.h"

NOINLINE static int count_bucket(int bucket) {
  int histogram[8] = {0};
  histogram[sink] = 1;
  return histogram[bucket];
}

int main(void) {
  sink = count_bucket(sink + 8);
  return 0;
}
