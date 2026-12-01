/* Network PoC in C for the synthetic library's client: a server that sends
 * a 16-byte record, which the client decodes into an 8-byte buffer. */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
  const char *port = getenv("PROBATIVE_PORT");
  if (!port)
    return 2;
  int listener = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(atoi(port));
  inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (bind(listener, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(listener, 1) != 0)
    return 3;
  puts("PROBATIVE-READY");
  fflush(stdout);
  int conn = accept(listener, NULL, NULL);
  char record[16];
  memset(record, 'B', sizeof record);
  write(conn, record, sizeof record);
  close(conn);
  return 0;
}
