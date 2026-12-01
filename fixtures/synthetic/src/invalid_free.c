#include <stdlib.h>
#include "common.h"

static char record[32];

NOINLINE static void release_field(char *field) { free(field); }

int main(void) {
  keep = record;
  release_field(record + 8);
  return 0;
}
