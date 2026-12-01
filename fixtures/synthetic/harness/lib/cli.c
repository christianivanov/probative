/* The recipe's declared binary: decodes its first argument's bytes. */
#include <string.h>
#include "synth.h"

int main(int argc, char **argv) {
  if (argc < 2)
    return 2;
  return synth_decode((const uint8_t *)argv[1], strlen(argv[1])) > 0 ? 0 : 1;
}
