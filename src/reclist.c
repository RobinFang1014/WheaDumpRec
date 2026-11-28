/*
 * reclist.c - in-memory list of collected error records.
 */
#include "reclist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int dr_list_add(dr_list *l, const uint8_t *data, size_t len, uint64_t sortkey,
                const char *when, const char *source, int dedupe)
{
    dr_item *it;
    if (dedupe) {
        size_t i;
        for (i = 0; i < l->n; i++) {
            if (l->v[i].len == len && memcmp(l->v[i].data, data, len) == 0) {
                l->duplicates++;
                return 1;
            }
        }
    }
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 64;
        dr_item *nv = (dr_item *)realloc(l->v, nc * sizeof(dr_item));
        if (!nv) {
            return -1;
        }
        l->v = nv;
        l->cap = nc;
    }
    it = &l->v[l->n];
    it->data = (uint8_t *)malloc(len ? len : 1);
    if (!it->data) {
        return -1;
    }
    memcpy(it->data, data, len);
    it->len = len;
    it->sortkey = sortkey;
    it->seq = l->n;
    snprintf(it->when, sizeof(it->when), "%s", when ? when : "");
    snprintf(it->source, sizeof(it->source), "%s", source ? source : "");
    l->n++;
    return 0;
}

static int cmp_item(const void *a, const void *b)
{
    const dr_item *x = (const dr_item *)a, *y = (const dr_item *)b;
    if (x->sortkey != y->sortkey) {
        return x->sortkey < y->sortkey ? -1 : 1;
    }
    return x->seq < y->seq ? -1 : x->seq > y->seq ? 1 : 0;
}

void dr_list_sort(dr_list *l)
{
    if (l->n > 1) {
        qsort(l->v, l->n, sizeof(dr_item), cmp_item);
    }
}

void dr_list_free(dr_list *l)
{
    size_t i;
    for (i = 0; i < l->n; i++) {
        free(l->v[i].data);
    }
    free(l->v);
    l->v = NULL;
    l->n = l->cap = 0;
}
