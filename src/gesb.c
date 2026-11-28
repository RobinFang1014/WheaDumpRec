/*
 * gesb.c - ACPI Generic Error Status Block (BERT region / GHES) decoder.
 *
 * Generic Error Status Block (ACPI Table 18.11), 20-byte header:
 *   0x00 Block Status      [0] UE Valid [1] CE Valid [2] Multiple UE
 *                          [3] Multiple CE [13:4] Error Data Entry Count
 *   0x04 Raw Data Offset   (from the start of the block)
 *   0x08 Raw Data Length
 *   0x0C Data Length       (total bytes of all Generic Error Data Entries)
 *   0x10 Error Severity    0 Recoverable, 1 Fatal, 2 Corrected, 3 None
 *   0x14 Generic Error Data Entries...
 *
 * Generic Error Data Entry (ACPI Table 18.12):
 *   0x00 Section Type (GUID)   0x18 Error Data Length
 *   0x10 Error Severity        0x1C FRU Id (GUID)
 *   0x14 Revision              0x2C FRU Text [20]
 *   0x16 Validation Bits       0x40 Timestamp (only if Revision >= 0x0300)
 *   0x17 Flags                 header = 72 bytes (rev >= 3.0) or 64 bytes
 */
#include "gesb.h"
#include "cper.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define MAX_PROBLEMS 32

typedef struct {
    int count;
    char msg[MAX_PROBLEMS][200];
} problems;

static void problem(problems *pr, int indent, const char *fmt, ...) DR_PRINTF(3, 4);

static void problem(problems *pr, int indent, const char *fmt, ...)
{
    char buf[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    out_line(indent, "!! %s", buf);
    if (pr->count < MAX_PROBLEMS) {
        snprintf(pr->msg[pr->count], sizeof(pr->msg[0]), "%s", buf);
    }
    pr->count++;
}

static const char *const k_gesb_sev[] = { "Recoverable", "Fatal", "Corrected", "None" };

static const dr_bitname k_block_status[] = {
    { 0, "Uncorrectable Error Valid" }, { 1, "Correctable Error Valid" },
    { 2, "Multiple Uncorrectable Errors" }, { 3, "Multiple Correctable Errors" },
};

static const dr_bitname k_entry_valid[] = {
    { 0, "FRU Id" }, { 1, "FRU String" }, { 2, "Timestamp" },
};

static const char *sev_str(uint32_t s)
{
    return str_or_unknown(k_gesb_sev, DR_COUNTOF(k_gesb_sev), s);
}

static size_t entry_header_size(uint16_t rev)
{
    return (rev >> 8) >= 3 ? 72u : 64u;
}

/* ----------------------------------------------------------- BERT -- */

int gesb_is_bert_table(const uint8_t *p, size_t len)
{
    return len >= 36 && memcmp(p, "BERT", 4) == 0;
}

void gesb_print_bert_table(const uint8_t *p, size_t len)
{
    char oem[7], tid[9];
    memcpy(oem, p + 10, 6);
    oem[6] = '\0';
    memcpy(tid, p + 16, 8);
    tid[8] = '\0';
    out_line(0, "ACPI BERT table (Boot Error Record Table) - this is the table, not the error data");
    out_field(1, "Length", "%u", rd32(p, 4));
    out_field(1, "Revision", "%u", p[8]);
    out_field(1, "OEM ID / Table ID", "\"%s\" / \"%s\"", oem, tid);
    if (len >= 48) {
        out_field(1, "Boot Error Region Length", "0x%x (%u bytes)", rd32(p, 36), rd32(p, 36));
        out_field(1, "Boot Error Region Address", "0x%016" PRIx64, rd64(p, 40));
        out_line(0, "%s", "");
        out_line(0, "Dump the Boot Error Region and decode it with /g, e.g. in the UEFI Shell:");
        out_line(1, "dmem 0x%" PRIx64 " 0x%x > bert.txt", rd64(p, 40), rd32(p, 36));
        out_line(1, "dumprec /g bert.txt");
        out_line(0, "On Linux the region is /sys/firmware/acpi/tables/data/BERT.");
    } else {
        out_line(1, "!! table shorter than 48 bytes");
    }
}

/* -------------------------------------------------------- heuristic -- */

int gesb_looks_plausible(const uint8_t *p, size_t len)
{
    uint32_t st, dlen, sev;
    unsigned count, major;
    if (len < GESB_HEADER_SIZE + 64) {
        return 0;
    }
    st = rd32(p, 0);
    count = (unsigned)bits(st, 13, 4);
    dlen = rd32(p, 12);
    sev = rd32(p, 16);
    major = rd16(p, GESB_HEADER_SIZE + 20) >> 8;
    return count >= 1 && count <= 64 && (st & 3) && sev <= 3 && dlen >= 64 &&
           dlen <= len && (major == 2 || major == 3);
}

/* ----------------------------------------------------------- decode -- */

static int decode(const uint8_t *p, size_t len, int hexdump, char *sum, size_t sumsize)
{
    problems pr;
    uint32_t st, raw_off, raw_len, dlen, sev;
    unsigned count, parsed = 0;
    size_t data_end, avail_end, off;
    char buf[200];
    int stopped = 0;

    memset(&pr, 0, sizeof(pr));
    out_line(0, "Generic Error Status Block (ACPI 18.3.2.7.1)");
    if (len < GESB_HEADER_SIZE) {
        problem(&pr, 1, "input is %zu bytes, shorter than the 20-byte block header", len);
        if (sum) {
            snprintf(sum, sumsize, "invalid: shorter than 20 bytes");
        }
        return pr.count;
    }
    st = rd32(p, 0);
    raw_off = rd32(p, 4);
    raw_len = rd32(p, 8);
    dlen = rd32(p, 12);
    sev = rd32(p, 16);
    count = (unsigned)bits(st, 13, 4);

    out_field(1, "Block Status", "0x%08x", st);
    out_field(2, "Flags", "%s", bits_to_str(buf, sizeof(buf), st & 0xF, k_block_status,
                                             DR_COUNTOF(k_block_status)));
    out_field(2, "Error Data Entry Count", "%u", count);
    out_field(1, "Raw Data Offset", "0x%x", raw_off);
    out_field(1, "Raw Data Length", "0x%x (%u bytes)", raw_len, raw_len);
    out_field(1, "Data Length", "0x%x (%u bytes)", dlen, dlen);
    out_field(1, "Error Severity", "%s (%u)", sev_str(sev), sev);

    if (st == 0 && dlen == 0) {
        out_line(1, "No error recorded (Block Status = 0, Data Length = 0).");
        if (sum) {
            snprintf(sum, sumsize, "empty - no error recorded");
        }
        return 0;
    }

    if (st & 0xFFFFC000u) {
        problem(&pr, 1, "Block Status reserved bits [31:14] are set (0x%08x)", st & 0xFFFFC000u);
    }
    if (count > 0 && !(st & 3)) {
        problem(&pr, 1, "Error Data Entry Count is %u but neither UE Valid nor CE Valid is set", count);
    }
    if (count == 0 && (st & 3)) {
        problem(&pr, 1, "UE/CE Valid is set but Error Data Entry Count is 0");
    }
    if (count == 0 && dlen > 0) {
        problem(&pr, 1, "Data Length is %u but Error Data Entry Count is 0", dlen);
    }
    if (sev > 3) {
        problem(&pr, 1, "Error Severity %u is not a defined value (0-3)", sev);
    }

    data_end = GESB_HEADER_SIZE + (size_t)dlen;
    avail_end = data_end;
    if (data_end > len) {
        problem(&pr, 1, "Data Length needs 0x%zx bytes but only 0x%zx are present; decoding what is there",
                data_end, len);
        avail_end = len;
    }

    off = GESB_HEADER_SIZE;
    while (off < avail_end && parsed < 1024) {
        const uint8_t *e = p + off;
        uint16_t rev;
        size_t hsize, body_off, body_end, eff_end;
        uint32_t esev, elen;
        uint8_t valid, flags;
        dr_guid type;
        const char *name;
        char gs[40];

        out_line(0, "%s", "");
        if (off + 64 > avail_end) {
            problem(&pr, 0, "Entry %u: only %zu bytes left at offset 0x%zx, a header needs 64 or 72",
                    parsed, avail_end - off, off);
            stopped = 1;
            break;
        }
        rev = rd16(e, 0x14);
        hsize = entry_header_size(rev);
        if (off + hsize > avail_end) {
            problem(&pr, 0, "Entry %u: revision 0x%04x header needs %zu bytes, only %zu left",
                    parsed, rev, hsize, avail_end - off);
            stopped = 1;
            break;
        }
        type = rdguid(e, 0);
        esev = rd32(e, 0x10);
        valid = e[0x16];
        flags = e[0x17];
        elen = rd32(e, 0x18);
        name = guid_name(&type);

        out_line(0, "Generic Error Data Entry %u: %s%s", parsed, name ? name : guid_str(&type, gs),
                 (flags & 1) ? "  [PRIMARY]" : "");
        out_line(1, "Entry Header (block offset 0x%zx, %zu bytes)", off, hsize);
        cper_print_guid(2, "Section Type", e, 0);
        out_field(2, "Error Severity", "%s (%u)", sev_str(esev), esev);
        out_field(2, "Revision", "0x%04x (%u.%u)", rev, rev >> 8, rev & 0xFF);
        out_field(2, "Validation Bits", "0x%02x [%s]", valid,
                  bits_to_str(buf, sizeof(buf), valid, k_entry_valid, DR_COUNTOF(k_entry_valid)));
        out_field(2, "Flags", "0x%02x [%s]", flags, cper_section_flags_str(flags, buf, sizeof(buf)));
        out_field(2, "Error Data Length", "0x%x (%u bytes)", elen, elen);
        if (valid & 1) {
            cper_print_guid(2, "FRU Id", e, 0x1C);
        }
        if (valid & 2) {
            cper_print_fru_text(2, e + 0x2C);
        }
        if (valid & 4) {
            if (hsize == 72) {
                int was_bcd;
                cper_format_timestamp(e + 0x40, buf, sizeof(buf), &was_bcd);
                out_field(2, "Timestamp", "%s%s%s", buf, (e[0x43] & 1) ? " (precise)" : "",
                          was_bcd ? " [BCD encoded]" : "");
            } else {
                problem(&pr, 2, "Timestamp Valid is set but revision 0x%04x has no Timestamp field "
                                "(needs >= 0x0300)", rev);
            }
        }
        if ((rev >> 8) != 2 && (rev >> 8) != 3) {
            problem(&pr, 2, "Revision 0x%04x is not 2.x or 3.x; assuming a %zu-byte header", rev, hsize);
        }
        if (valid & 0xF8) {
            problem(&pr, 2, "Validation Bits reserved bits set (0x%02x)", valid & 0xF8);
        }
        if (esev > 3) {
            problem(&pr, 2, "Error Severity %u is not a defined value (0-3)", esev);
        }

        body_off = off + hsize;
        body_end = body_off + (size_t)elen;
        if (body_end > data_end) {
            problem(&pr, 2, "Error Data Length runs past Data Length (entry ends at 0x%zx, "
                            "block data ends at 0x%zx)", body_end, data_end);
        }
        eff_end = body_end < avail_end ? body_end : avail_end;
        if (eff_end > len) {
            eff_end = len;
        }
        out_line(1, "Body");
        if (elen == 0) {
            out_line(2, "(empty)");
        } else {
            if (eff_end < body_end) {
                out_line(2, "(only %zu of %u bytes present)", eff_end - body_off, elen);
            }
            cper_decode_section(&type, p + body_off, eff_end - body_off, 2, hexdump);
        }
        if (sum && parsed == 0) {
            snprintf(sum, sumsize, "%-13s ", sev_str(sev));
            cper_section_summary(&type, p + body_off, eff_end - body_off, sum, sumsize);
        }
        parsed++;
        off = body_end;
        if (body_end > avail_end) {
            stopped = 1;
            break;
        }
    }

    out_line(0, "%s", "");
    if (parsed != count) {
        problem(&pr, 0, "Block Status says %u entr%s, %u found in Data Length", count,
                count == 1 ? "y" : "ies", parsed);
    }
    if (!stopped && off != data_end && data_end <= len) {
        problem(&pr, 0, "entries end at 0x%zx but Data Length ends the block data at 0x%zx", off, data_end);
    }

    if (raw_len > 0) {
        if (raw_off < GESB_HEADER_SIZE || (size_t)raw_off > len || (size_t)raw_len > len - raw_off) {
            problem(&pr, 0, "Raw Data (offset 0x%x, length 0x%x) lies outside the %zu-byte input",
                    raw_off, raw_len, len);
        } else {
            if ((size_t)raw_off < data_end) {
                problem(&pr, 0, "Raw Data (offset 0x%x) overlaps the Generic Error Data Entries "
                                "(which end at 0x%zx)", raw_off, data_end);
            }
            out_line(0, "Raw Data (%u bytes at block offset 0x%x)", raw_len, raw_off);
            out_hexdump(1, p + raw_off, raw_len, raw_off);
            out_line(0, "%s", "");
        }
    }

    {
        size_t used = data_end;
        size_t i, nonzero = 0;
        if (raw_len && (size_t)raw_off + raw_len > used) {
            used = (size_t)raw_off + raw_len;
        }
        for (i = used; i < len; i++) {
            nonzero += p[i] != 0;
        }
        if (used < len && nonzero) {
            out_line(0, "(%zu bytes after the end of the block were not decoded, %zu non-zero)",
                     len - used, nonzero);
            out_line(0, "%s", "");
        }
    }

    if (pr.count == 0) {
        out_line(0, "Consistency check: OK");
    } else {
        int i;
        out_line(0, "Consistency check: %d problem(s)", pr.count);
        for (i = 0; i < pr.count && i < MAX_PROBLEMS; i++) {
            out_line(1, "%d. %s", i + 1, pr.msg[i]);
        }
    }
    if (sum) {
        if (parsed == 0 && sum[0] == '\0') {
            snprintf(sum, sumsize, "%-13s (no entries)", sev_str(sev));
        }
        str_append(sum, sumsize, "  [%u entr%s%s", parsed, parsed == 1 ? "y" : "ies",
                   pr.count ? ", " : "]");
        if (pr.count) {
            str_append(sum, sumsize, "%d problem(s)]", pr.count);
        }
    }
    return pr.count;
}

int gesb_decode(const uint8_t *p, size_t len, int hexdump)
{
    return decode(p, len, hexdump, NULL, 0);
}

void gesb_summary(const uint8_t *p, size_t len, char *buf, size_t size)
{
#ifdef _WIN32
    FILE *null = fopen("NUL", "w");
#else
    FILE *null = fopen("/dev/null", "w");
#endif
    FILE *saved = g_out;
    buf[0] = '\0';
    if (null) {
        g_out = null;
    }
    decode(p, len, 0, buf, size);
    g_out = saved;
    if (null) {
        fclose(null);
    }
}
