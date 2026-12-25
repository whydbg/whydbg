// expect: null-deref
// A nested field is reached through a pointer that was never set.
#include <stdio.h>
#include <stdlib.h>

struct conn {
    int fd;
};

struct db {
    const char *name;
    struct conn *conn;
};

struct app {
    struct db *db;
};

static int db_fd(struct app *a) { return a->db->conn->fd; }

int main(void) {
    struct app *a = calloc(1, sizeof *a);
    a->db = calloc(1, sizeof *a->db);
    a->db->name = "main";  // bug: conn is never opened
    printf("fd=%d\n", db_fd(a));
    return 0;
}
