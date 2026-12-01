#include <stdlib.h>
#include "common.h"

NOINLINE static void store_byte(char *buffer, int index) { buffer[index] = 'x'; }

NOINLINE static void parse_header(int length) {
  char *buffer = malloc(8);
  keep = buffer;
  store_byte(buffer, length);
  free(buffer);
}

int main(void) {
  parse_header(sink + 8);
  return 0;
}
