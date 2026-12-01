# Synthetic library for harness PoCs

A tiny C and C++ library with one deliberate bug each, and a harness PoC in
each language that calls it. The opt-in test
`crates/probative-build/tests/harness.rs` serves `lib/` as a git repository
over `file://`, builds it with a manual recipe and compiles the harnesses with
`compile_harness`, all in containers. Nothing here is a real project's code.
