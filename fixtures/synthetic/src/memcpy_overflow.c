/* The faulting frame is ASan's memcpy interceptor (runtime code). */
#include <stdlib.h>
#include <string.h>
#include "common.h"

NOINLINE static void copy_name(char *dest, const char *src, size_t length) {
  memcpy(dest, src, length);
}

int main(void) {
  char *dest = malloc(8);
  keep = dest;
  const char src[16] = "abcdefghijklmno";
  copy_name(dest, src, sizeof src + (size_t)sink);
  free(dest);
  return 0;
}
