#include "common.h"

struct config {
  int verbose;
};

NOINLINE static int is_verbose(const struct config *c) { return c->verbose; }

int main(void) {
  struct config *volatile missing = 0;
  sink = is_verbose(missing);
  return 0;
}
