// Harness PoC in C++: the index one past the end of the table.
#include "synth.h"

int main() {
  synth::Table table(4);
  return table.lookup(4);
}
