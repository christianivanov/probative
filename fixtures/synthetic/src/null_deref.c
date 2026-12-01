#include "common.h"

struct node {
  int value;
  struct node *next;
};

NOINLINE static void set_next_value(struct node *n) { n->next->value = 1; }

int main(void) {
  struct node head = {0, 0};
  set_next_value(&head);
  return 0;
}
