/*
 * out.c - console output helpers.
 */
#include "out.h"

#include <stdarg.h>
#include <string.h>
#include <inttypes.h>

FILE *g_out;

static void indent_to(int indent)
{
    fprintf(g_out, "%*s", indent * 2, "");
}

void out_line(int indent, const char *fmt, ...)
{
    va_list ap;
    indent_to(indent);
    va_start(ap, fmt);
    vfprintf(g_out, fmt, ap);
    va_end(ap);
    fputc('\n', g_out);
}

void out_field(int indent, const char *label, const char *fmt, ...)
{
    va_list ap;
    int width = DR_LABEL_COLUMN - indent * 2;
    if (width < 1) {
        width = 1;
    }
    indent_to(indent);
    fprintf(g_out, "%-*s: ", width, label);
    va_start(ap, fmt);
    vfprintf(g_out, fmt, ap);
    va_end(ap);
    fputc('\n', g_out);
}

void out_rule(char ch)
{
    char line[79];
    memset(line, ch, sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    fprintf(g_out, "%s\n", line);
}

static const char *bit_name(int bit, const dr_bitname *names, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (names[i].bit == bit) {
            return names[i].name;
        }
    }
    return NULL;
}

void out_bits(int indent, const char *label, uint64_t value, int width_bits,
              const dr_bitname *names, size_t count)
{
    int bit;
    if (width_bits <= 16) {
        out_field(indent, label, "0x%04" PRIx64, value);
    } else if (width_bits <= 32) {
        out_field(indent, label, "0x%08" PRIx64, value);
    } else {
        out_field(indent, label, "0x%016" PRIx64, value);
    }
    for (bit = 0; bit < width_bits && bit < 64; bit++) {
        if (value & ((uint64_t)1 << bit)) {
            const char *n = bit_name(bit, names, count);
            out_line(indent + 1, "[%2d] %s", bit, n ? n : "Reserved/unknown");
        }
    }
}

char *bits_to_str(char *buf, size_t size, uint64_t value,
                  const dr_bitname *names, size_t count)
{
    int bit;
    if (size == 0) {
        return buf;
    }
    buf[0] = '\0';
    for (bit = 0; bit < 64; bit++) {
        if (value & ((uint64_t)1 << bit)) {
            const char *n = bit_name(bit, names, count);
            if (buf[0] != '\0') {
                str_append(buf, size, ", ");
            }
            if (n) {
                str_append(buf, size, "%s", n);
            } else {
                str_append(buf, size, "bit %d", bit);
            }
        }
    }
    if (buf[0] == '\0') {
        str_append(buf, size, "none");
    }
    return buf;
}

void out_hexdump(int indent, const uint8_t *data, size_t len, size_t base)
{
    size_t off, i;
    for (off = 0; off < len; off += 16) {
        char hex[16 * 3 + 2];
        char asc[17];
        size_t n = (len - off) < 16 ? (len - off) : 16;
        hex[0] = '\0';
        for (i = 0; i < 16; i++) {
            if (i < n) {
                str_append(hex, sizeof(hex), "%02x%s", data[off + i], i == 7 ? "  " : " ");
                asc[i] = (data[off + i] >= 0x20 && data[off + i] < 0x7f) ? (char)data[off + i] : '.';
            } else {
                str_append(hex, sizeof(hex), "%s", i == 7 ? "    " : "   ");
                asc[i] = ' ';
            }
        }
        asc[16] = '\0';
        out_line(indent, "%04zx: %s |%s|", base + off, hex, asc);
    }
}

const char *str_or_unknown(const char *const *table, size_t count, size_t index)
{
    if (index < count && table[index] != NULL) {
        return table[index];
    }
    return "Unknown";
}

void str_append(char *buf, size_t size, const char *fmt, ...)
{
    size_t used = strlen(buf);
    va_list ap;
    if (used + 1 >= size) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(buf + used, size - used, fmt, ap);
    va_end(ap);
}
