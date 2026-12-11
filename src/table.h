#ifndef PCAPSCOPE_TABLE_H
#define PCAPSCOPE_TABLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Hash table from a pair of integers to an integer. Zero-initialize to use. */
typedef struct {
    uint64_t a, b, value;
    bool used;
} table_entry;

typedef struct {
    table_entry *entries;
    size_t capacity, count;
} table;

/* Returns the value slot for a key, inserting it with value 0 when absent.
 * Returns NULL when out of memory. The next call may invalidate the pointer. */
uint64_t *table_get(table *t, uint64_t a, uint64_t b, bool *inserted);

void table_free(table *t);

#endif
