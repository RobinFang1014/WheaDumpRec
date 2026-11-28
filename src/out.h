/*
 * out.h - console output helpers (aligned "label : value" lines, bit lists,
 * hex dumps). All decoders print through these so the layout is uniform.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#if defined(__GNUC__)
#define DR_PRINTF(a, b) __attribute__((format(printf, a, b)))
#else
#define DR_PRINTF(a, b)
#endif

#define DR_COUNTOF(a) (sizeof(a) / sizeof((a)[0]))

/* Column where the ':' of a field line is placed. */
#define DR_LABEL_COLUMN 36

typedef struct {
    int bit;            /* bit position */
    const char *name;   /* human readable name */
} dr_bitname;

extern FILE *g_out;

void out_line(int indent, const char *fmt, ...) DR_PRINTF(2, 3);
void out_field(int indent, const char *label, const char *fmt, ...) DR_PRINTF(3, 4);
void out_rule(char ch);

/*
 * Print "label : 0x%08x" followed by one line per set bit:
 *      [12] Poisoned TLP Received
 * Unknown set bits are printed as "[n] Reserved/unknown".
 */
void out_bits(int indent, const char *label, uint64_t value, int width_bits,
              const dr_bitname *names, size_t count);

/* Build "A, B, C" from the set bits (unknown bits -> "bit n"). Returns buf. */
char *bits_to_str(char *buf, size_t size, uint64_t value,
                  const dr_bitname *names, size_t count);

/* Classic 16-bytes-per-line hex dump. base = offset shown in the first column. */
void out_hexdump(int indent, const uint8_t *data, size_t len, size_t base);

/* Lookup in a small string table, returns "Unknown" when out of range. */
const char *str_or_unknown(const char *const *table, size_t count, size_t index);

/* bounded snprintf append */
void str_append(char *buf, size_t size, const char *fmt, ...) DR_PRINTF(3, 4);
