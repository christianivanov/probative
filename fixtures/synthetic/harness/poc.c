/* Harness PoC in C: a 16-byte record for an 8-byte buffer. */
#include <string.h>
#include "synth.h"

int main(void) {
  uint8_t record[16];
  memset(record, 'A', sizeof record);
  return synth_decode(record, sizeof record) == 'A' ? 0 : 1;
}
