/* The recipe's network client: connects to 127.0.0.1:<port>, reads one
 * record and decodes it with synth_decode(). */
#include <arpa/inet.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
#include "synth.h"

int main(int argc, char **argv) {
  if (argc < 2)
    return 2;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(atoi(argv[1]));
  inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0)
    return 3;
  uint8_t record[64];
  ssize_t n = read(fd, record, sizeof record);
  close(fd);
  if (n <= 0)
    return 4;
  return synth_decode(record, (size_t)n) > 0 ? 0 : 1;
}
