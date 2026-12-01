#include "common.h"

NOINLINE static void fill(int count) {
  volatile char name[16];
  for (int i = 0; i <= count; i++)
    name[i] = 'a';
}

int main(void) {
  fill(16);
  return 0;
}
