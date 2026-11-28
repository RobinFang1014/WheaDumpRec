/*
 * reclist.h - in-memory list of collected error records.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *data;
    size_t len;
    uint64_t sortkey;     /* event FILETIME, or input order for raw input */
    size_t seq;           /* insertion order (stable tie-break) */
    char when[32];        /* event time (local), "" for raw input */
    char source[200];     /* where the record came from */
} dr_item;

typedef struct {
    dr_item *v;
    size_t n, cap;
    size_t duplicates;    /* records skipped by de-duplication */
} dr_list;

/* Copies data. Returns 0 on success, 1 if skipped as duplicate, -1 on OOM. */
int dr_list_add(dr_list *l, const uint8_t *data, size_t len, uint64_t sortkey,
                const char *when, const char *source, int dedupe);
void dr_list_sort(dr_list *l);
void dr_list_free(dr_list *l);
