// operator new cannot return null: even with allocator_may_return_null=1,
// ASan reports an allocation it cannot satisfy. Running out of memory is not
// a memory error; the oracle counts it as a resource limit.
#include <cstddef>
#include "common.h"

NOINLINE char *allocate(std::size_t size) { return new char[size]; }

int main() {
  // 16 TiB, above ASan's maximum allocation size.
  std::size_t size = (std::size_t{1} << 44) + static_cast<std::size_t>(sink);
  keep = allocate(size);
  return 0;
}
