/* An undefined-behavior check outside the kinds Probative names: "other". */
#include <stdbool.h>
#include <string.h>
#include "common.h"

NOINLINE static int flag_value(const bool *flag) { return *flag ? 1 : 0; }

int main(void) {
  bool flag;
  char raw = 3;
  memcpy(&flag, &raw, 1);
  sink = flag_value(&flag);
  return 0;
}
