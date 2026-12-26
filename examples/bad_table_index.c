// expect: out-of-bounds
/* A message header carries a 4-byte type id that indexes a table of handler
 * names. The id is trusted: a corrupted header sends the lookup gigabytes
 * past the end of the table. */
#include <stdio.h>
#include <string.h>

static const char *type_names[8] = {
    "hello", "ping", "pong", "data", "ack", "nack", "bye", "error",
};

static const char *type_name(int type) {
    return type_names[type];  /* bug: no check that type < 8 */
}

static void handle(const unsigned char *msg) {
    int type;
    memcpy(&type, msg, sizeof type);
    printf("message: %s\n", type_name(type));
}

int main(void) {
    const unsigned char good[] = {3, 0, 0, 0, 'x'};
    const unsigned char bad[] = {'A', 'A', 'A', 'A', 'x'};  /* corrupted header */
    handle(good);
    handle(bad);
    return 0;
}
