/*
 * rawinput.h - locate CPER records inside arbitrary input.
 *
 * Accepted input:
 *   - binary CPER record(s), possibly concatenated or embedded in other data
 *   - hex text: "435045521002ffff...", "43 50 45 52 ...", "0x43, 0x50, ..."
 *   - hex dumps with offset column (hexdump -C, xxd, PowerShell Format-Hex)
 *   - Event Viewer XML / Get-WinEvent output (RawData / ErrorRecord hex)
 *   - Event Viewer "Binary data - In Words" view (little-endian DWORDs)
 *   - UTF-8, UTF-16LE and UTF-16BE text (PowerShell '>' writes UTF-16LE)
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Called for each record found. data points at the "CPER" signature; len is
 * min(RecordLength, bytes remaining). Return nonzero to stop scanning. */
typedef int (*dr_found_fn)(const uint8_t *data, size_t len, size_t offset, void *ctx);

/* Returns the number of records found; *format receives a short description
 * of how the input was interpreted. */
size_t dr_scan_input(const uint8_t *buf, size_t len, dr_found_fn fn, void *ctx,
                     const char **format);

/* Convert input that has no signature to scan for (e.g. a Generic Error
 * Status Block) into bytes starting at offset 0. Binary input is copied;
 * text is parsed as hex. If the text contains hex-dump lines, only those
 * are used so headers cannot shift offset 0. Returns malloc'ed buffer. */
uint8_t *dr_input_to_bytes(const uint8_t *buf, size_t len, size_t *outlen, const char **format);

/* Read a whole file ("-" = stdin). Returns malloc'ed buffer or NULL. */
uint8_t *dr_read_file(const char *path, size_t *len);
