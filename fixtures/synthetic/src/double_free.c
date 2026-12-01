#include <stdlib.h>
#include "common.h"

NOINLINE static void release(char *buffer) { free(buffer); }

int main(void) {
  char *buffer = malloc(32);
  release(buffer);
  release(buffer);
  return 0;
}
