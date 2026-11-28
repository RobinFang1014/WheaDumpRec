/*
 * gesb.h - ACPI Generic Error Status Block decoder (dumprec /g).
 *
 * The Generic Error Status Block (ACPI 6.x, 18.3.2.7.1, Table 18.11) is the
 * format firmware uses for
 *   - the BERT Boot Error Region (errors from the previous boot), and
 *   - GHES / GHESv2 error status blocks (firmware-first error reporting).
 * Each Generic Error Data Entry (Table 18.12) carries a section whose body
 * uses the UEFI CPER section formats, so the CPER section decoders are reused.
 * The block has no signature, which is why it has its own option instead of
 * being auto-detected by /b.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define GESB_HEADER_SIZE 20u

/* Decode and print a block starting at p[0]. Returns the number of
 * consistency problems found (0 = block is well formed). */
int gesb_decode(const uint8_t *p, size_t len, int hexdump);

/* One-line summary (also runs the consistency checks). */
void gesb_summary(const uint8_t *p, size_t len, char *buf, size_t size);

/* p starts with an ACPI "BERT" table header. */
int gesb_is_bert_table(const uint8_t *p, size_t len);
void gesb_print_bert_table(const uint8_t *p, size_t len);

/* Heuristic, used only for the hint printed by /b. */
int gesb_looks_plausible(const uint8_t *p, size_t len);
