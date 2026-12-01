#include <stdlib.h>
#include "common.h"

struct session {
  int id;
};

NOINLINE static struct session *open_session(void) {
  struct session *s = malloc(sizeof *s);
  s->id = 1;
  return s;
}

NOINLINE static void close_session(struct session *s) { free(s); }

NOINLINE static int session_id(const struct session *s) { return s->id; }

int main(void) {
  struct session *s = open_session();
  close_session(s);
  sink = session_id(s);
  return 0;
}
