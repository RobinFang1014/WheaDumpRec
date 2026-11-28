/*
 * sec_mem.c - Platform Memory Error Section (UEFI N.2.5) and
 *             Platform Memory Error Section 2 (UEFI N.2.6, UEFI 2.7+).
 */
#include "cper.h"

#include <inttypes.h>

static const char *const k_mem_err_type[] = {
    "Unknown", "No error", "Single-bit ECC", "Multi-bit ECC",
    "Single-symbol ChipKill ECC", "Multi-symbol ChipKill ECC", "Master abort",
    "Target abort", "Parity error", "Watchdog timeout", "Invalid address",
    "Mirror broken", "Memory sparing", "Scrub corrected error",
    "Scrub uncorrected error", "Physical memory map-out event"
};

static const char *mem_type(unsigned t)
{
    return str_or_unknown(k_mem_err_type, DR_COUNTOF(k_mem_err_type), t);
}

/* ------------------------------------------------- Memory (v1), 80B -- */

void sec_memory(const uint8_t *d, size_t len, int in)
{
    uint64_t v;
    uint8_t ext;
    uint16_t bank;
    if (sec_too_short(in, len, 73)) {
        return;
    }
    v = rd64(d, 0);
    ext = len > 73 ? d[73] : 0;
    bank = rd16(d, 38);

    out_field(in, "Validation Bits", "0x%016" PRIx64, v);
    if (bit(v, 0)) {
        cper_print_error_status(in, "Error Status", rd64(d, 8));
    }
    if (bit(v, 14)) {
        out_field(in, "Memory Error Type", "%s (%u)", mem_type(d[72]), d[72]);
    }
    if (bit(v, 1)) {
        out_field(in, "Physical Address", "0x%016" PRIx64, rd64(d, 16));
    }
    if (bit(v, 2)) {
        out_field(in, "Physical Address Mask", "0x%016" PRIx64, rd64(d, 24));
    }
    if (bit(v, 3)) {
        out_field(in, "Node", "%u", rd16(d, 32));
    }
    if (bit(v, 4)) {
        out_field(in, "Card", "%u", rd16(d, 34));
    }
    if (bit(v, 5)) {
        out_field(in, "Module", "%u", rd16(d, 36));
    }
    if (bit(v, 6)) {
        out_field(in, "Bank", "%u (0x%04x)", bank, bank);
    }
    if (bit(v, 19)) {
        out_field(in, "Bank Group", "%u", bank >> 8);
    }
    if (bit(v, 20)) {
        out_field(in, "Bank Address", "%u", bank & 0xFF);
    }
    if (bit(v, 7)) {
        out_field(in, "Device", "%u", rd16(d, 40));
    }
    if (bit(v, 8) || bit(v, 18)) {
        uint32_t row = rd16(d, 42);
        if (bit(v, 18)) {
            row |= (uint32_t)(ext & 0x3) << 16;  /* row bits 16-17 */
        }
        out_field(in, "Row", "%u (0x%x)%s", row, row, bit(v, 18) ? " incl. extended bits" : "");
    }
    if (bit(v, 9)) {
        out_field(in, "Column", "%u", rd16(d, 44));
    }
    if (bit(v, 10)) {
        out_field(in, "Bit Position", "%u", rd16(d, 46));
    }
    if (bit(v, 21)) {
        out_field(in, "Chip Identification", "%u", (ext >> 5) & 0x7);
    }
    if (bit(v, 11)) {
        out_field(in, "Requestor ID", "0x%016" PRIx64, rd64(d, 48));
    }
    if (bit(v, 12)) {
        out_field(in, "Responder ID", "0x%016" PRIx64, rd64(d, 56));
    }
    if (bit(v, 13)) {
        out_field(in, "Target ID", "0x%016" PRIx64, rd64(d, 64));
    }
    if (len >= 80) {
        if (bit(v, 15)) {
            out_field(in, "Rank Number", "%u", rd16(d, 74));
        }
        if (bit(v, 16)) {
            out_field(in, "Card Handle (SMBIOS Type 16)", "0x%04x", rd16(d, 76));
        }
        if (bit(v, 17)) {
            out_field(in, "Module Handle (SMBIOS Type 17)", "0x%04x", rd16(d, 78));
        }
    }
}

void sum_memory(const uint8_t *d, size_t len, char *buf, size_t size)
{
    uint64_t v;
    if (len < 73) {
        return;
    }
    v = rd64(d, 0);
    if (bit(v, 14)) {
        str_append(buf, size, "%s", mem_type(d[72]));
    }
    if (bit(v, 1)) {
        str_append(buf, size, " PA 0x%" PRIx64, rd64(d, 16));
    }
    if (bit(v, 3)) {
        str_append(buf, size, " Node %u", rd16(d, 32));
    }
    if (bit(v, 4)) {
        str_append(buf, size, " Card %u", rd16(d, 34));
    }
    if (bit(v, 5)) {
        str_append(buf, size, " Module %u", rd16(d, 36));
    }
    if (len >= 80 && bit(v, 17)) {
        str_append(buf, size, " Handle 0x%04x", rd16(d, 78));
    }
}

/* ------------------------------------------------ Memory 2, 96B -- */

void sec_memory2(const uint8_t *d, size_t len, int in)
{
    uint64_t v;
    uint16_t bank;
    if (sec_too_short(in, len, 96)) {
        return;
    }
    v = rd64(d, 0);
    bank = rd16(d, 38);

    out_field(in, "Validation Bits", "0x%016" PRIx64, v);
    if (bit(v, 0)) {
        cper_print_error_status(in, "Error Status", rd64(d, 8));
    }
    if (bit(v, 13)) {
        out_field(in, "Memory Error Type", "%s (%u)", mem_type(d[61]), d[61]);
    }
    if (bit(v, 14)) {
        out_field(in, "Status", "0x%02x", d[62]);
    }
    if (bit(v, 1)) {
        out_field(in, "Physical Address", "0x%016" PRIx64, rd64(d, 16));
    }
    if (bit(v, 2)) {
        out_field(in, "Physical Address Mask", "0x%016" PRIx64, rd64(d, 24));
    }
    if (bit(v, 3)) {
        out_field(in, "Node", "%u", rd16(d, 32));
    }
    if (bit(v, 4)) {
        out_field(in, "Card", "%u", rd16(d, 34));
    }
    if (bit(v, 5)) {
        out_field(in, "Module", "%u", rd16(d, 36));
    }
    if (bit(v, 6)) {
        out_field(in, "Bank", "%u (0x%04x)", bank, bank);
    }
    if (bit(v, 20)) {
        out_field(in, "Bank Group", "%u", bank >> 8);
    }
    if (bit(v, 21)) {
        out_field(in, "Bank Address", "%u", bank & 0xFF);
    }
    if (bit(v, 7)) {
        out_field(in, "Device", "%u", rd32(d, 40));
    }
    if (bit(v, 8)) {
        out_field(in, "Row", "%u (0x%x)", rd32(d, 44), rd32(d, 44));
    }
    if (bit(v, 9)) {
        out_field(in, "Column", "%u", rd32(d, 48));
    }
    if (bit(v, 10)) {
        out_field(in, "Rank", "%u", rd32(d, 52));
    }
    if (bit(v, 11)) {
        out_field(in, "Bit Position", "%u", rd32(d, 56));
    }
    if (bit(v, 12)) {
        out_field(in, "Chip ID", "%u", d[60]);
    }
    if (bit(v, 15)) {
        out_field(in, "Requestor ID", "0x%016" PRIx64, rd64(d, 64));
    }
    if (bit(v, 16)) {
        out_field(in, "Responder ID", "0x%016" PRIx64, rd64(d, 72));
    }
    if (bit(v, 17)) {
        out_field(in, "Target ID", "0x%016" PRIx64, rd64(d, 80));
    }
    if (bit(v, 18)) {
        out_field(in, "Card Handle (SMBIOS Type 16)", "0x%08x", rd32(d, 88));
    }
    if (bit(v, 19)) {
        out_field(in, "Module Handle (SMBIOS Type 17)", "0x%08x", rd32(d, 92));
    }
}

void sum_memory2(const uint8_t *d, size_t len, char *buf, size_t size)
{
    uint64_t v;
    if (len < 96) {
        return;
    }
    v = rd64(d, 0);
    if (bit(v, 13)) {
        str_append(buf, size, "%s", mem_type(d[61]));
    }
    if (bit(v, 1)) {
        str_append(buf, size, " PA 0x%" PRIx64, rd64(d, 16));
    }
    if (bit(v, 3)) {
        str_append(buf, size, " Node %u", rd16(d, 32));
    }
    if (bit(v, 5)) {
        str_append(buf, size, " Module %u", rd16(d, 36));
    }
    if (bit(v, 10)) {
        str_append(buf, size, " Rank %u", rd32(d, 52));
    }
    if (bit(v, 19)) {
        str_append(buf, size, " Handle 0x%x", rd32(d, 92));
    }
}
