#include "common.h"

NOINLINE static int descend(int depth) {
  volatile char frame[256];
  frame[0] = (char)depth;
  return descend(depth + 1) + frame[0];
}

int main(void) {
  sink = descend(0);
  return 0;
}
