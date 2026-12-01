/* No bug: reads its input and exits normally. */
#include <stdio.h>

int main(int argc, char **argv) {
  if (argc < 2)
    return 2;
  FILE *f = fopen(argv[1], "rb");
  if (!f)
    return 2;
  int bytes = 0;
  while (fgetc(f) != EOF)
    bytes++;
  fclose(f);
  printf("%d bytes\n", bytes);
  return 0;
}
