// C++ names for the normalization rules: a namespace, an anonymous
// namespace, a class template and a const member function.
#include <cstddef>
#include <vector>
#include "common.h"

namespace demo {
namespace {
template <typename T> class Window {
public:
  explicit Window(std::size_t size) : data_(new T[size]) {}
  ~Window() { delete[] data_; }
  NOINLINE T at(std::size_t index) const { return data_[index]; }

private:
  T *data_;
};
} // namespace

NOINLINE int read_sample(const std::vector<int> &lengths) {
  Window<int> window(4);
  return window.at(lengths.size());
}
} // namespace demo

int main() {
  std::vector<int> lengths(4);
  sink = demo::read_sample(lengths);
  return 0;
}
