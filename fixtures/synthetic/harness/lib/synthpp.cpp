#include "synth.h"

namespace synth {
Table::Table(size_t size) : values_(new int[size]()) {}
Table::~Table() { delete[] values_; }
int Table::lookup(size_t index) const { return values_[index]; }
} // namespace synth
