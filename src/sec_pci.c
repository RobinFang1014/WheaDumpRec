/*
 * sec_pci.c - PCI/PCI-X Bus Error Section (UEFI N.2.8),
 *             PCI/PCI-X Component Error Section (UEFI N.2.9),
 *             Firmware Error Record Reference (UEFI N.2.10).
 */
#include "cper.h"

#include <inttypes.h>

static const char *const k_pci_bus_err[] = {
    "Unknown or OEM system specific", "Data Parity Error", "System Error",
    "Master Abort", "Bus Timeout or No Device Present (No DEVSEL#)",
    "Master Data Parity Error", "Address Parity Error", "Command Parity Error"
};

/* ------------------------------------------------- PCI/PCI-X bus -- */

void sec_pci_bus(const uint8_t *d, size_t len, int in)
{
    uint64_t v;
    uint16_t et, bus;
    if (sec_too_short(in, len, 72)) {
        return;
    }
    v = rd64(d, 0);
    et = rd16(d, 16);
    bus = rd16(d, 18);
    out_field(in, "Validation Bits", "0x%016" PRIx64, v);
    if (bit(v, 0)) {
        cper_print_error_status(in, "Error Status", rd64(d, 8));
    }
    if (bit(v, 1)) {
        out_field(in, "Error Type", "%s (%u)",
                  str_or_unknown(k_pci_bus_err, DR_COUNTOF(k_pci_bus_err), et), et);
    }
    if (bit(v, 2)) {
        out_field(in, "Segment / Bus", "%04x / %02x", bus >> 8, bus & 0xFF);
    }
    if (bit(v, 3)) {
        out_field(in, "Bus Address", "0x%016" PRIx64, rd64(d, 24));
    }
    if (bit(v, 4)) {
        out_field(in, "Bus Data", "0x%016" PRIx64, rd64(d, 32));
    }
    if (bit(v, 5)) {
        uint64_t cmd = rd64(d, 40);
        out_field(in, "Bus Command", "0x%016" PRIx64 " (%s)", cmd, bit(cmd, 56) ? "PCI-X" : "PCI");
    }
    if (bit(v, 6)) {
        out_field(in, "Requestor ID", "0x%016" PRIx64, rd64(d, 48));
    }
    if (bit(v, 7)) {
        out_field(in, "Completer ID", "0x%016" PRIx64, rd64(d, 56));
    }
    if (bit(v, 8)) {
        out_field(in, "Target ID", "0x%016" PRIx64, rd64(d, 64));
    }
}

void sum_pci_bus(const uint8_t *d, size_t len, char *buf, size_t size)
{
    uint64_t v;
    if (len < 72) {
        return;
    }
    v = rd64(d, 0);
    if (bit(v, 2)) {
        str_append(buf, size, "Seg %04x Bus %02x", rd16(d, 18) >> 8, rd16(d, 18) & 0xFF);
    }
    if (bit(v, 1)) {
        str_append(buf, size, " %s",
                   str_or_unknown(k_pci_bus_err, DR_COUNTOF(k_pci_bus_err), rd16(d, 16)));
    }
}

/* ------------------------------------------- PCI/PCI-X component -- */

void sec_pci_dev(const uint8_t *d, size_t len, int in)
{
    uint64_t v;
    uint32_t nmem, nio, i;
    size_t off;
    if (sec_too_short(in, len, 40)) {
        return;
    }
    v = rd64(d, 0);
    nmem = rd32(d, 32);
    nio = rd32(d, 36);
    out_field(in, "Validation Bits", "0x%016" PRIx64, v);
    if (bit(v, 0)) {
        cper_print_error_status(in, "Error Status", rd64(d, 8));
    }
    if (bit(v, 1)) {
        out_field(in, "Vendor ID / Device ID", "%04x:%04x", rd16(d, 16), rd16(d, 18));
        out_field(in, "Class Code", "%02x%02x%02x", d[22], d[21], d[20]);
        out_field(in, "Segment:Bus:Dev.Func", "%02x:%02x:%02x.%x", d[26], d[25], d[24], d[23]);
    }
    if (bit(v, 2)) {
        out_field(in, "Memory Register Pairs", "%u", nmem);
    }
    if (bit(v, 3)) {
        out_field(in, "I/O Register Pairs", "%u", nio);
    }
    if (bit(v, 4)) {
        off = 40;
        for (i = 0; i < nmem + nio; i++, off += 16) {
            if (off + 16 > len) {
                out_line(in, "!! Register data pairs truncated");
                break;
            }
            out_line(in + 1, "%s[%u] addr 0x%016" PRIx64 " = 0x%016" PRIx64,
                     i < nmem ? "MEM" : "IO ", i < nmem ? i : i - nmem,
                     rd64(d, off), rd64(d, off + 8));
        }
    }
}

void sum_pci_dev(const uint8_t *d, size_t len, char *buf, size_t size)
{
    if (len < 40 || !bit(rd64(d, 0), 1)) {
        return;
    }
    str_append(buf, size, "%02x:%02x:%02x.%x [%04x:%04x]", d[26], d[25], d[24], d[23],
               rd16(d, 16), rd16(d, 18));
}

/* ---------------------------------------------- FW error reference -- */

void sec_fw_err_ref(const uint8_t *d, size_t len, int in)
{
    static const char *const types[] = {
        "IPF SAL Error Record", "SOC Firmware Error Record Type1 (Legacy CrashLog)",
        "SOC Firmware Error Record Type2"
    };
    char gs[40];
    if (sec_too_short(in, len, 16)) {
        return;
    }
    out_field(in, "Firmware Error Record Type", "%s (%u)",
              str_or_unknown(types, DR_COUNTOF(types), d[0]), d[0]);
    out_field(in, "Revision", "%u", d[1]);
    out_field(in, "Record Identifier", "0x%016" PRIx64, rd64(d, 8));
    if (d[1] >= 1 && len >= 32) {
        dr_guid g = rdguid(d, 16);
        out_field(in, "Record Identifier GUID", "%s", guid_str(&g, gs));
    }
}
