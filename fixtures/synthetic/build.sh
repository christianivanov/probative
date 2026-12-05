#!/bin/sh
# Compiles the synthetic fixtures. Runs inside a container from the pinned
# OSS-Fuzz base-builder image, without network, never on the host: see
# crates/probative-sandbox/tests/fixture_generator.rs.
set -eu
cd /src/fixtures/src
mkdir -p /out/bin

# Section 7.3 of the design: the flags Probative adds for each sanitizer.
ASAN="-fsanitize=address -fno-omit-frame-pointer -g -O1"
UBSAN="-fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g -O1"

for name in heap_buffer_overflow_write stack_buffer_overflow global_buffer_overflow \
  heap_use_after_free double_free invalid_free stack_overflow null_deref \
  segv_unknown_address abort memcpy_overflow echo clean; do
  clang $ASAN -o "/out/bin/$name" "$name.c"
done
# The default runtime mode of use-after-return detection, as in OSS-Fuzz
# builds: the bug is only reported because Probative's ASAN_OPTIONS set
# detect_stack_use_after_return=1.
clang $ASAN -o /out/bin/stack_use_after_return stack_use_after_return.c
clang++ $ASAN -o /out/bin/heap_buffer_overflow_read heap_buffer_overflow_read.cpp
clang++ $ASAN -o /out/bin/new_out_of_memory new_out_of_memory.cpp
clang $ASAN -o /out/bin/dependency_frame dependency_frame.c third_party/minilib.c

for name in signed_integer_overflow shift division_by_zero out_of_bounds_index \
  misaligned_access null_pointer_ub invalid_bool; do
  clang $UBSAN -o "/out/bin/$name" "$name.c"
done

clang $ASAN -fsanitize=fuzzer -o /out/fuzz_heap_overflow fuzz_heap_overflow.c
clang $ASAN -fsanitize=fuzzer -o /out/fuzz_timeout fuzz_timeout.c
clang $ASAN -fsanitize=fuzzer -o /out/fuzz_oom fuzz_oom.c
clang $ASAN -fsanitize=fuzzer -o /out/fuzz_deadly_signal fuzz_deadly_signal.c
clang -fsanitize=fuzzer -fno-omit-frame-pointer -g -O1 -o /out/fuzz_segv fuzz_segv.c

# A copy without symbols, for unsymbolized stacks.
cp /out/bin/heap_buffer_overflow_write /out/bin/unsymbolized
strip /out/bin/unsymbolized

cp "$(command -v llvm-symbolizer)" /out/llvm-symbolizer
chmod -R a+rX /out
