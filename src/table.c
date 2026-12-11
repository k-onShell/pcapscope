#include "table.h"

#include <stdlib.h>

static uint64_t mix(uint64_t a, uint64_t b) {
    uint64_t x = a * 0x9e3779b97f4a7c15u ^ b;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9u;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebu;
    return x ^ (x >> 31);
}

/* Finds the key, or the empty slot where it belongs. Capacity is a power of two. */
static table_entry *find(table_entry *entries, size_t capacity, uint64_t a, uint64_t b) {
    size_t index = (size_t)mix(a, b) & (capacity - 1);
    while (entries[index].used && (entries[index].a != a || entries[index].b != b))
        index = (index + 1) & (capacity - 1);
    return &entries[index];
}

static bool grow(table *t) {
    size_t capacity = t->capacity ? t->capacity * 2 : 64;
    table_entry *entries = calloc(capacity, sizeof *entries);
    if (!entries)
        return false;
    for (size_t i = 0; i < t->capacity; i++) {
        table_entry *old = &t->entries[i];
        if (old->used)
            *find(entries, capacity, old->a, old->b) = *old;
    }
    free(t->entries);
    t->entries = entries;
    t->capacity = capacity;
    return true;
}

uint64_t *table_get(table *t, uint64_t a, uint64_t b, bool *inserted) {
    /* Keep the load below 3/4 so probing stays short and always ends. */
    if (t->count >= t->capacity / 4 * 3 && !grow(t))
        return NULL;
    table_entry *entry = find(t->entries, t->capacity, a, b);
    *inserted = !entry->used;
    if (!entry->used) {
        *entry = (table_entry){.a = a, .b = b, .used = true};
        t->count++;
    }
    return &entry->value;
}

void table_free(table *t) {
    free(t->entries);
    *t = (table){0};
}
