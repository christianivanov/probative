#ifndef SYNTH_H
#define SYNTH_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Decodes a record. Deliberate bug: writes past an 8-byte buffer when
 * size > 8. */
int synth_decode(const uint8_t *data, size_t size);

#ifdef __cplusplus
}

namespace synth {
/* A table of values. Deliberate bug: lookup() does not check the index. */
class Table {
public:
  explicit Table(size_t size);
  ~Table();
  Table(const Table &) = delete;
  Table &operator=(const Table &) = delete;
  int lookup(size_t index) const;

private:
  int *values_;
};
} // namespace synth
#endif

#endif
