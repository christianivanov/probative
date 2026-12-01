/* A command-line tool that rejects its input and quotes it in the error
 * message, as many parsers do. Built with ASan, but has no bug: anything
 * that looks like a sanitizer report in its output came from the input. */
#include <stdio.h>

int main(int argc, char **argv) {
  if (argc < 2)
    return 2;
  FILE *f = fopen(argv[1], "rb");
  if (!f)
    return 2;
  char line[512];
  fputs("error: invalid input:\n", stderr);
  while (fgets(line, sizeof line, f))
    fputs(line, stderr);
  fclose(f);
  return 1;
}
