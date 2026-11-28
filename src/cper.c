/*
 * cper.c - CPER record header, section descriptors and section dispatch.
 *
 * UEFI Spec Appendix N.2.1 (Record Header) and N.2.2 (Section Descriptor).
 * On Windows these are WHEA_ERROR_RECORD_HEADER / _SECTION_DESCRIPTOR.
 */
#include "cper.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* --------------------------------------------------------- dispatch -- */

typedef struct {
    const dr_guid *guid;
    const char *short_name;
    dr_section_fn decode;
    dr_summary_fn summary;
} section_handler;

static const section_handler k_handlers[] = {
    { &GUID_SEC_PROC_GENERIC, "ProcGeneric", sec_proc_generic, sum_proc_generic },
    { &GUID_SEC_PROC_IA32X64, "IA32/X64",    sec_proc_ia32x64, sum_proc_ia32x64 },
    { &GUID_SEC_PROC_ARM,     "ARM",         sec_proc_arm,     sum_proc_arm },
    { &GUID_SEC_MEMORY,       "Memory",      sec_memory,       sum_memory },
    { &GUID_SEC_MEMORY2,      "Memory2",     sec_memory2,      sum_memory2 },
    { &GUID_SEC_PCIE,         "PCIe",        sec_pcie,         sum_pcie },
    { &GUID_SEC_PCI_BUS,      "PCI-Bus",     sec_pci_bus,      sum_pci_bus },
    { &GUID_SEC_PCI_DEV,      "PCI-Dev",     sec_pci_dev,      sum_pci_dev },
    { &GUID_SEC_FW_ERR_REF,   "FwErrRef",    sec_fw_err_ref,   NULL },
    { &GUID_SEC_WHEA_XPF_MCA, "XPF-MCA",     sec_whea_xpf_mca, sum_whea_xpf_mca },
};

static const section_handler *find_handler(const dr_guid *g)
{
    size_t i;
    for (i = 0; i < DR_COUNTOF(k_handlers); i++) {
        if (guid_eq(g, k_handlers[i].guid)) {
            return &k_handlers[i];
        }
    }
    return NULL;
}

/* ----------------------------------------------------------- tables -- */

static const char *const k_severity[] = {
    "Recoverable", "Fatal", "Corrected", "Informational"
};

const char *cper_severity_str(uint32_t sev)
{
    return str_or_unknown(k_severity, DR_COUNTOF(k_severity), sev);
}

static const dr_bitname k_hdr_valid[] = {
    { 0, "Platform ID" }, { 1, "Timestamp" }, { 2, "Partition ID" },
};

static const dr_bitname k_hdr_flags[] = {
    { 0, "Recovered" },
    { 1, "Previous Error" },
    { 2, "Simulated" },
    { 3, "Device Driver (Windows)" },
};

static const dr_bitname k_desc_flags[] = {
    { 0, "Primary" },
    { 1, "Containment Warning" },
    { 2, "Reset" },
    { 3, "Error Threshold Exceeded" },
    { 4, "Resource Not Accessible" },
    { 5, "Latent Error" },
    { 6, "Propagated" },
    { 7, "Overflow" },
};

static const dr_bitname k_desc_valid[] = {
    { 0, "FRU ID" }, { 1, "FRU String" },
};

/* -------------------------------------------------------- helpers -- */

int sec_too_short(int indent, size_t have, size_t need)
{
    if (have < need) {
        out_line(indent, "!! Section body truncated: %zu bytes present, %zu required",
                 have, need);
        return 1;
    }
    return 0;
}

static const char *const k_err_status_type[0x1B] = {
    /* 0x00 */ NULL,
    /* 0x01 */ "ERR_INTERNAL - error internal to the component",
    NULL, NULL,
    /* 0x04 */ "ERR_MEM - storage error in DRAM memory",
    /* 0x05 */ "ERR_TLB - storage error in TLB",
    /* 0x06 */ "ERR_CACHE - storage error in cache",
    /* 0x07 */ "ERR_FUNCTION - error in functional unit(s)",
    /* 0x08 */ "ERR_SELFTEST - component failed self test",
    /* 0x09 */ "ERR_FLOW - overflow/undervalue of internal queue",
    NULL, NULL, NULL, NULL, NULL, NULL,
    /* 0x10 */ "ERR_BUS - error detected on the bus",
    /* 0x11 */ "ERR_MAP - virtual address not found on IO-TLB/IO-PDIR",
    /* 0x12 */ "ERR_IMPROPER - improper access",
    /* 0x13 */ "ERR_UNIMPL - access to unmapped memory address",
    /* 0x14 */ "ERR_LOL - loss of lockstep",
    /* 0x15 */ "ERR_RESPONSE - response not associated with a request",
    /* 0x16 */ "ERR_PARITY - bus parity error",
    /* 0x17 */ "ERR_PROTOCOL - bus protocol error",
    /* 0x18 */ "ERR_ERROR - bus PATH_ERROR",
    /* 0x19 */ "ERR_TIMEOUT - bus operation timeout",
    /* 0x1A */ "ERR_POISONED - read of poisoned data",
};

const char *cper_error_status_type(unsigned type)
{
    return str_or_unknown(k_err_status_type, DR_COUNTOF(k_err_status_type), type);
}

/* UEFI N.2.6 "Error Status" (shared by memory and PCI sections). */
void cper_print_error_status(int indent, const char *label, uint64_t status)
{
    static const dr_bitname flags[] = {
        { 16, "Address" }, { 17, "Control" }, { 18, "Data" }, { 19, "Responder" },
        { 20, "Requester" }, { 21, "First Error" }, { 22, "Overflow" },
    };
    char buf[160];
    unsigned type = (unsigned)bits(status, 15, 8);
    out_field(indent, label, "0x%016" PRIx64, status);
    out_field(indent + 1, "Error Type", "0x%02x %s", type, cper_error_status_type(type));
    out_field(indent + 1, "Flags", "%s",
              bits_to_str(buf, sizeof(buf), status & 0x7F0000u, flags, DR_COUNTOF(flags)));
}

static int ts_valid(unsigned sec, unsigned min, unsigned hour, unsigned day,
                    unsigned mon, unsigned year, unsigned cent)
{
    return sec < 60 && min < 60 && hour < 24 && day >= 1 && day <= 31 &&
           mon >= 1 && mon <= 12 && year < 100 && cent >= 19 && cent <= 21;
}

static int is_bcd(uint8_t v) { return (v & 0x0F) <= 9 && (v >> 4) <= 9; }
static unsigned bcd(uint8_t v) { return (unsigned)((v >> 4) * 10 + (v & 0x0F)); }

/*
 * Timestamp bytes: sec, min, hour, flags (bit0 = precise), day, month, year,
 * century. Windows writes binary values; the UEFI text and Linux treat the
 * fields as BCD. Accept whichever interpretation is a valid date.
 */
int cper_format_timestamp(const uint8_t *t, char *buf, size_t size, int *was_bcd)
{
    unsigned v[7];
    int i;
    static const int idx[7] = { 0, 1, 2, 4, 5, 6, 7 };

    for (i = 0; i < 7; i++) {
        v[i] = t[idx[i]];
    }
    *was_bcd = 0;
    if (!ts_valid(v[0], v[1], v[2], v[3], v[4], v[5], v[6])) {
        int ok = 1;
        for (i = 0; i < 7; i++) {
            ok &= is_bcd(t[idx[i]]);
            v[i] = bcd(t[idx[i]]);
        }
        if (!ok || !ts_valid(v[0], v[1], v[2], v[3], v[4], v[5], v[6])) {
            snprintf(buf, size, "invalid (raw %02x %02x %02x %02x %02x %02x %02x %02x)",
                     t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]);
            return 0;
        }
        *was_bcd = 1;
    }
    snprintf(buf, size, "%02u%02u-%02u-%02u %02u:%02u:%02u",
             v[6], v[5], v[4], v[3], v[2], v[1], v[0]);
    return 1;
}

void cper_timestamp_str(const uint8_t *p, size_t len, char *buf, size_t size)
{
    int was_bcd;
    buf[0] = '\0';
    if (len < CPER_HEADER_SIZE || !(rd32(p, 16) & 2)) {
        return;
    }
    if (!cper_format_timestamp(p + 24, buf, size, &was_bcd)) {
        buf[0] = '\0';
    }
}

int cper_looks_valid(const uint8_t *p, size_t len)
{
    return len >= CPER_HEADER_SIZE &&
           rd32(p, 0) == CPER_SIGNATURE_START &&
           rd32(p, 6) == CPER_SIGNATURE_END &&
           rd32(p, 20) >= CPER_HEADER_SIZE;
}

void cper_print_guid(int indent, const char *label, const uint8_t *p, size_t off)
{
    char gs[40];
    dr_guid g = rdguid(p, off);
    const char *name = guid_name(&g);
    if (name) {
        out_field(indent, label, "%s (%s)", guid_str(&g, gs), name);
    } else {
        out_field(indent, label, "%s", guid_str(&g, gs));
    }
}

/* ------------------------------------------------ shared helpers -- */

void cper_print_fru_text(int indent, const uint8_t *t)
{
    char fru[21];
    size_t i;
    for (i = 0; i < 20; i++) {
        uint8_t c = t[i];
        if (c == 0) {
            break;
        }
        fru[i] = (c >= 0x20 && c < 0x7F) ? (char)c : '.';
    }
    fru[i] = '\0';
    out_field(indent, "FRU Text", "\"%s\"", fru);
}

char *cper_section_flags_str(uint32_t flags, char *buf, size_t size)
{
    return bits_to_str(buf, size, flags, k_desc_flags, DR_COUNTOF(k_desc_flags));
}

void cper_decode_section(const dr_guid *type, const uint8_t *data, size_t len, int indent,
                         int hexdump)
{
    const section_handler *h = find_handler(type);
    if (h) {
        h->decode(data, len, indent);
    } else {
        out_line(indent, "(no decoder for this section type - raw data follows)");
    }
    if (!h || hexdump) {
        out_line(indent, "Raw section data (%zu bytes):", len);
        out_hexdump(indent + 1, data, len, 0);
    }
}

void cper_section_summary(const dr_guid *type, const uint8_t *data, size_t len, char *buf,
                          size_t size)
{
    const section_handler *h = find_handler(type);
    char gs[40];
    str_append(buf, size, "%s", h ? h->short_name : guid_str(type, gs));
    if (h && h->summary) {
        char s[200];
        s[0] = '\0';
        h->summary(data, len, s, sizeof(s));
        if (s[0]) {
            str_append(buf, size, ": %s", s);
        }
    }
}

/* ----------------------------------------------------------- header -- */

static void decode_header(const uint8_t *p, size_t len)
{
    char buf[200];
    uint16_t rev = rd16(p, 4);
    uint32_t sev = rd32(p, 12);
    uint32_t valid = rd32(p, 16);
    uint32_t reclen = rd32(p, 20);
    uint32_t flags = rd32(p, 104);
    int was_bcd;

    out_line(0, "Record Header");
    out_field(1, "Signature", "CPER  (end 0x%08x)", rd32(p, 6));
    out_field(1, "Revision", "0x%04x (%u.%u)", rev, rev >> 8, rev & 0xFF);
    out_field(1, "Section Count", "%u", rd16(p, 10));
    out_field(1, "Error Severity", "%s (%u)", cper_severity_str(sev), sev);
    out_field(1, "Validation Bits", "0x%08x [%s]", valid,
              bits_to_str(buf, sizeof(buf), valid, k_hdr_valid, DR_COUNTOF(k_hdr_valid)));
    out_field(1, "Record Length", "0x%x (%u bytes)", reclen, reclen);
    if (reclen > len) {
        out_line(1, "!! Record truncated: only %zu bytes available", len);
    }
    if (valid & 2) {
        cper_format_timestamp(p + 24, buf, sizeof(buf), &was_bcd);
        out_field(1, "Timestamp", "%s%s%s", buf, (p[27] & 1) ? " (precise)" : "",
                  was_bcd ? " [BCD encoded]" : "");
    }
    if (valid & 1) {
        cper_print_guid(1, "Platform ID", p, 32);
    }
    if (valid & 4) {
        cper_print_guid(1, "Partition ID", p, 48);
    }
    cper_print_guid(1, "Creator ID", p, 64);
    cper_print_guid(1, "Notification Type", p, 80);
    out_field(1, "Record ID", "0x%016" PRIx64, rd64(p, 96));
    out_field(1, "Flags", "0x%08x [%s]", flags,
              bits_to_str(buf, sizeof(buf), flags, k_hdr_flags, DR_COUNTOF(k_hdr_flags)));
    out_field(1, "Persistence Info", "0x%016" PRIx64, rd64(p, 108));
}

/* ------------------------------------------------------- descriptor -- */

static void decode_descriptor(const uint8_t *d)
{
    char buf[200];
    uint32_t flags = rd32(d, 12);
    uint8_t valid = rd8(d, 10);
    uint32_t sev = rd32(d, 48);
    uint16_t rev = rd16(d, 8);

    out_line(1, "Descriptor");
    out_field(2, "Section Offset / Length", "0x%x / 0x%x (%u bytes)",
              rd32(d, 0), rd32(d, 4), rd32(d, 4));
    out_field(2, "Revision", "0x%04x (%u.%u)", rev, rev >> 8, rev & 0xFF);
    out_field(2, "Validation Bits", "0x%02x [%s]", valid,
              bits_to_str(buf, sizeof(buf), valid, k_desc_valid, DR_COUNTOF(k_desc_valid)));
    out_field(2, "Flags", "0x%08x [%s]", flags,
              bits_to_str(buf, sizeof(buf), flags, k_desc_flags, DR_COUNTOF(k_desc_flags)));
    cper_print_guid(2, "Section Type", d, 16);
    out_field(2, "Section Severity", "%s (%u)", cper_severity_str(sev), sev);
    if (valid & 1) {
        cper_print_guid(2, "FRU ID", d, 32);
    }
    if (valid & 2) {
        cper_print_fru_text(2, d + 52);
    }
}

/* ----------------------------------------------------------- record -- */

void cper_decode_record(const uint8_t *p, size_t len, const dr_decode_opts *opts)
{
    uint32_t reclen;
    unsigned count, i;
    size_t avail;

    if (!cper_looks_valid(p, len)) {
        out_line(0, "!! Not a valid CPER record (bad signature or length)");
        if (len) {
            out_hexdump(1, p, len < 256 ? len : 256, 0);
        }
        return;
    }

    reclen = rd32(p, 20);
    avail = reclen < len ? reclen : len;
    count = rd16(p, 10);

    decode_header(p, len);

    for (i = 0; i < count; i++) {
        size_t doff = CPER_HEADER_SIZE + (size_t)i * CPER_DESCRIPTOR_SIZE;
        const uint8_t *d;
        dr_guid type;
        const char *name;
        uint32_t soff, slen;
        char gs[40];

        out_line(0, "%s", "");
        if (doff + CPER_DESCRIPTOR_SIZE > avail) {
            out_line(0, "!! Section descriptor %u lies beyond the record (offset 0x%zx)", i, doff);
            break;
        }
        d = p + doff;
        type = rdguid(d, 16);
        name = guid_name(&type);
        out_line(0, "Section %u of %u: %s%s", i, count,
                 name ? name : guid_str(&type, gs),
                 (rd32(d, 12) & 1) ? "  [PRIMARY]" : "");
        decode_descriptor(d);

        soff = rd32(d, 0);
        slen = rd32(d, 4);
        if ((size_t)soff >= avail) {
            out_line(1, "!! Section body (0x%x+0x%x) lies outside the record (0x%zx bytes)",
                     soff, slen, avail);
            continue;
        }
        if ((size_t)slen > avail - soff) {
            out_line(1, "!! Section body (0x%x+0x%x) exceeds the record (0x%zx bytes);"
                        " decoding the %zu bytes present", soff, slen, avail, avail - soff);
            slen = (uint32_t)(avail - soff);
        }

        out_line(1, "Body");
        cper_decode_section(&type, p + soff, slen, 2, opts->hexdump);
    }
}

void cper_summary(const uint8_t *p, size_t len, char *buf, size_t size)
{
    unsigned count, i, primary = 0;
    size_t avail;
    dr_guid type, notify;
    const section_handler *h;
    const char *nname;
    char gs[40];

    buf[0] = '\0';
    if (!cper_looks_valid(p, len)) {
        snprintf(buf, size, "invalid CPER record");
        return;
    }
    avail = rd32(p, 20) < len ? rd32(p, 20) : len;
    count = rd16(p, 10);
    notify = rdguid(p, 80);
    nname = guid_short_name(&notify);

    snprintf(buf, size, "%-13s %-9s", cper_severity_str(rd32(p, 12)),
             nname ? nname : guid_str(&notify, gs));

    for (i = 0; i < count; i++) {
        size_t doff = CPER_HEADER_SIZE + (size_t)i * CPER_DESCRIPTOR_SIZE;
        if (doff + CPER_DESCRIPTOR_SIZE > avail) {
            break;
        }
        if (rd32(p, doff + 12) & 1) {
            primary = i;
            break;
        }
    }
    if (count == 0 || CPER_HEADER_SIZE + (size_t)(primary + 1) * CPER_DESCRIPTOR_SIZE > avail) {
        str_append(buf, size, " (no sections)");
        return;
    }
    {
        const uint8_t *d = p + CPER_HEADER_SIZE + (size_t)primary * CPER_DESCRIPTOR_SIZE;
        uint32_t soff = rd32(d, 0), slen = rd32(d, 4);
        type = rdguid(d, 16);
        h = find_handler(&type);
        str_append(buf, size, " %s", h ? h->short_name : guid_str(&type, gs));
        if (count > 1) {
            str_append(buf, size, "(+%u)", count - 1);
        }
        if (h && h->summary && (size_t)soff <= avail && (size_t)slen <= avail - soff) {
            char s[200];
            s[0] = '\0';
            h->summary(p + soff, slen, s, sizeof(s));
            if (s[0]) {
                str_append(buf, size, ": %s", s);
            }
        }
    }
}
