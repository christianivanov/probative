/* Shared helpers for the synthetic fixtures. Each program has one minimal,
 * deliberate bug and nothing else; none of them reads its input except
 * echo.c and the fuzz targets. */
#ifndef FIXTURE_COMMON_H
#define FIXTURE_COMMON_H
#define NOINLINE __attribute__((noinline))
/* Keep the optimizer from removing or folding the faulty access: values read
 * from `sink` are unknown at compile time, and pointers stored in `keep`
 * escape. */
static volatile int sink;
static void *volatile keep;
#endif
