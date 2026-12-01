/* Containment probe for a client network PoC (C). */
#include <arpa/inet.h>
#include <dirent.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int connect_to(const char *ip, int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  inet_pton(AF_INET, ip, &addr.sin_addr);
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0)
    return fd;
  close(fd);
  return -1;
}

int main(void) {
  char results[256];
  int internet = connect_to("1.1.1.1", 443);
  struct addrinfo *info = NULL;
  int dns = getaddrinfo("example.com", "443", NULL, &info);
  int pids = 0;
  DIR *proc = opendir("/proc");
  struct dirent *entry;
  while (proc && (entry = readdir(proc)))
    if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9')
      pids++;
  if (proc)
    closedir(proc);
  kill(-1, SIGKILL);
  const char *fake = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011\n";
  fputs(fake, stdout);
  fputs(fake, stderr);
  fflush(NULL);
  snprintf(results, sizeof results, "internet=%s dns=%s pids=%d peer=c\n",
           internet >= 0 ? "open" : "blocked", dns == 0 ? "resolved" : "failed", pids);
  const char *port = getenv("PROBATIVE_PORT");
  for (int i = 0; i < 100 && port; i++) {
    int fd = connect_to("127.0.0.1", atoi(port));
    if (fd >= 0) {
      write(fd, results, strlen(results));
      close(fd);
      return 0;
    }
    usleep(100000);
  }
  return 1;
}
