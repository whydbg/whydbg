// expect: null-deref
/* A lookup table that was never allocated: an error path leaves `table` NULL
 * and the caller does not check it. Indexing it lands a whole page past zero,
 * so the fault address is above the first page -- but it is still a
 * null-pointer dereference, not an out-of-bounds access into a real block. */
static int *table;                           /* never set, so NULL */
static int lookup(int i) { return table[i]; }  /* bug: table is NULL */
int main(void) { return lookup(2048); }      /* &table[2048] == 0x2000 */
