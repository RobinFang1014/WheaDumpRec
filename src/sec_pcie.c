/*
 * sec_pcie.c - PCI Express Error Section (UEFI N.2.7) including:
 *   - PCI Express Capability Structure (PCIe Base Spec 7.5.3), 60 bytes
 *   - AER Extended Capability (PCIe Base Spec 7.8.4), 96 bytes
 *   - TLP header log decoding (PCIe Base Spec 2.2)
 *
 * Section layout (208 bytes):
 *   0x00 Validation Bits      0x18 Device ID (16)     0x34 Capability (60)
 *   0x08 Port Type            0x28 Serial Number      0x70 AER Info (96)
 *   0x0C Version              0x30 Bridge Ctl/Status
 *   0x10 Command/Status
 */
#include "cper.h"

#include <inttypes.h>
#include <string.h>

#define PCIE_CAP_OFF    0x34u
#define PCIE_AER_OFF    0x70u

static const char *const k_port_type[] = {
    "PCIe End Point", "Legacy PCI End Point", "Reserved", "Reserved",
    "Root Port", "Upstream Switch Port", "Downstream Switch Port",
    "PCIe to PCI/PCI-X Bridge", "PCI/PCI-X to PCIe Bridge",
    "Root Complex Integrated Endpoint", "Root Complex Event Collector"
};

static const dr_bitname k_pcie_valid[] = {
    { 0, "Port Type" }, { 1, "Version" }, { 2, "Command/Status" }, { 3, "Device ID" },
    { 4, "Serial Number" }, { 5, "Bridge Control/Status" }, { 6, "Capability Structure" },
    { 7, "AER Info" },
};

static const dr_bitname k_pci_cmd[] = {
    { 0, "I/O Space" }, { 1, "Memory Space" }, { 2, "Bus Master" }, { 6, "Parity Error Response" },
    { 8, "SERR# Enable" }, { 10, "Interrupt Disable" },
};
static const dr_bitname k_pci_status[] = {
    { 3, "Interrupt Status" }, { 4, "Capabilities List" }, { 8, "Master Data Parity Error" },
    { 11, "Signaled Target Abort" }, { 12, "Received Target Abort" },
    { 13, "Received Master Abort" }, { 14, "Signaled System Error" },
    { 15, "Detected Parity Error" },
};
static const dr_bitname k_sec_status[] = {
    { 8, "Master Data Parity Error" }, { 11, "Signaled Target Abort" },
    { 12, "Received Target Abort" }, { 13, "Received Master Abort" },
    { 14, "Received System Error" }, { 15, "Detected Parity Error" },
};
static const dr_bitname k_bridge_ctl[] = {
    { 0, "Parity Error Response" }, { 1, "SERR# Enable" }, { 2, "ISA Enable" },
    { 3, "VGA Enable" }, { 4, "VGA 16-bit Decode" }, { 5, "Master Abort Mode" },
    { 6, "Secondary Bus Reset" }, { 7, "Fast Back-to-Back" },
};

/* --------------------------------------------------- AER bit names -- */

static const dr_bitname k_aer_ue[] = {
    { 0, "Undefined (Training Error in PCIe 1.0a)" },
    { 4, "Data Link Protocol Error" },
    { 5, "Surprise Down Error" },
    { 12, "Poisoned TLP Received" },
    { 13, "Flow Control Protocol Error" },
    { 14, "Completion Timeout" },
    { 15, "Completer Abort" },
    { 16, "Unexpected Completion" },
    { 17, "Receiver Overflow" },
    { 18, "Malformed TLP" },
    { 19, "ECRC Error" },
    { 20, "Unsupported Request Error" },
    { 21, "ACS Violation" },
    { 22, "Uncorrectable Internal Error" },
    { 23, "MC Blocked TLP" },
    { 24, "AtomicOp Egress Blocked" },
    { 25, "TLP Prefix Blocked Error" },
    { 26, "Poisoned TLP Egress Blocked" },
    { 27, "DMWr Request Egress Blocked" },
    { 28, "IDE Check Failed" },
    { 29, "Misrouted IDE TLP" },
    { 30, "PCRC Check Failed" },
    { 31, "TLP Translation Egress Blocked" },
};

static const dr_bitname k_aer_ce[] = {
    { 0, "Receiver Error" },
    { 6, "Bad TLP" },
    { 7, "Bad DLLP" },
    { 8, "REPLAY_NUM Rollover" },
    { 12, "Replay Timer Timeout" },
    { 13, "Advisory Non-Fatal Error" },
    { 14, "Corrected Internal Error" },
    { 15, "Header Log Overflow" },
};

static const dr_bitname k_aer_capctl[] = {
    { 5, "ECRC Generation Capable" }, { 6, "ECRC Generation Enable" },
    { 7, "ECRC Check Capable" }, { 8, "ECRC Check Enable" },
    { 9, "Multiple Header Recording Capable" }, { 10, "Multiple Header Recording Enable" },
    { 11, "TLP Prefix Log Present" }, { 12, "Completion Timeout Prefix/Header Log Capable" },
};

static const dr_bitname k_root_cmd[] = {
    { 0, "Correctable Error Reporting Enable" },
    { 1, "Non-Fatal Error Reporting Enable" },
    { 2, "Fatal Error Reporting Enable" },
};

static const dr_bitname k_root_status[] = {
    { 0, "ERR_COR Received" },
    { 1, "Multiple ERR_COR Received" },
    { 2, "ERR_FATAL/NONFATAL Received" },
    { 3, "Multiple ERR_FATAL/NONFATAL Received" },
    { 4, "First Uncorrectable Fatal" },
    { 5, "Non-Fatal Error Messages Received" },
    { 6, "Fatal Error Messages Received" },
};

static const dr_bitname k_dev_ctl[] = {
    { 0, "Correctable Error Reporting" }, { 1, "Non-Fatal Error Reporting" },
    { 2, "Fatal Error Reporting" }, { 3, "Unsupported Request Reporting" },
    { 4, "Relaxed Ordering" }, { 8, "Extended Tag" }, { 9, "Phantom Functions" },
    { 10, "Aux Power PM" }, { 11, "No Snoop" }, { 15, "Bridge Config Retry / Initiate FLR" },
};
static const dr_bitname k_dev_status[] = {
    { 0, "Correctable Error Detected" }, { 1, "Non-Fatal Error Detected" },
    { 2, "Fatal Error Detected" }, { 3, "Unsupported Request Detected" },
    { 4, "AUX Power Detected" }, { 5, "Transactions Pending" },
    { 6, "Emergency Power Reduction Detected" },
};
static const dr_bitname k_link_status[] = {
    { 11, "Link Training" }, { 12, "Slot Clock Configuration" },
    { 13, "Data Link Layer Link Active" }, { 14, "Link Bandwidth Management Status" },
    { 15, "Link Autonomous Bandwidth Status" },
};
static const dr_bitname k_slot_status[] = {
    { 0, "Attention Button Pressed" }, { 1, "Power Fault Detected" },
    { 2, "MRL Sensor Changed" }, { 3, "Presence Detect Changed" },
    { 4, "Command Completed" }, { 5, "MRL Sensor Open" }, { 6, "Card Present" },
    { 7, "Electromechanical Interlock Engaged" }, { 8, "Data Link Layer State Changed" },
};

static const char *aer_name(const dr_bitname *t, size_t n, int b)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (t[i].bit == b) {
            return t[i].name;
        }
    }
    return "Reserved/unknown";
}

static const char *link_speed(unsigned s)
{
    static const char *const sp[] = { "?", "2.5 GT/s (Gen1)", "5.0 GT/s (Gen2)", "8.0 GT/s (Gen3)",
                                      "16.0 GT/s (Gen4)", "32.0 GT/s (Gen5)", "64.0 GT/s (Gen6)" };
    return s < DR_COUNTOF(sp) ? sp[s] : "Reserved";
}

static char *bdf_str(uint16_t id, char *buf, size_t size)
{
    snprintf(buf, size, "%02x:%02x.%x", id >> 8, (id >> 3) & 0x1F, id & 7);
    return buf;
}

/* ------------------------------------------------------ TLP header -- */

static const char *tlp_type_name(unsigned fmt, unsigned type)
{
    int data = (fmt & 2) != 0;
    if (fmt == 4) {
        return "TLP Prefix";
    }
    switch (type) {
    case 0x00: return data ? "MWr (Memory Write)" : "MRd (Memory Read)";
    case 0x01: return data ? "Reserved" : "MRdLk (Memory Read Locked)";
    case 0x02: return data ? "IOWr (I/O Write)" : "IORd (I/O Read)";
    case 0x04: return data ? "CfgWr0 (Config Write Type 0)" : "CfgRd0 (Config Read Type 0)";
    case 0x05: return data ? "CfgWr1 (Config Write Type 1)" : "CfgRd1 (Config Read Type 1)";
    case 0x0A: return data ? "CplD (Completion with Data)" : "Cpl (Completion)";
    case 0x0B: return data ? "CplDLk (Locked Completion with Data)" : "CplLk (Locked Completion)";
    case 0x0C: return data ? "FetchAdd (AtomicOp)" : "Reserved";
    case 0x0D: return data ? "Swap (AtomicOp)" : "Reserved";
    case 0x0E: return data ? "CAS (AtomicOp)" : "Reserved";
    case 0x1B: return data ? "DMWr / TCfgWr" : "TCfgRd (deprecated)";
    default:
        if ((type & 0x18) == 0x10) {
            return data ? "MsgD (Message with Data)" : "Msg (Message)";
        }
        return "Reserved";
    }
}

static const char *cpl_status(unsigned s)
{
    switch (s) {
    case 0: return "SC (Successful Completion)";
    case 1: return "UR (Unsupported Request)";
    case 2: return "CRS (Config Request Retry Status)";
    case 4: return "CA (Completer Abort)";
    default: return "Reserved";
    }
}

static void decode_tlp_header(int in, const uint32_t dw[4])
{
    unsigned fmt = (dw[0] >> 29) & 7;
    unsigned type = (dw[0] >> 24) & 0x1F;
    unsigned len = dw[0] & 0x3FF;
    char b1[16], b2[16];

    out_field(in, "Header Log",  "%08x %08x %08x %08x", dw[0], dw[1], dw[2], dw[3]);
    if (dw[0] == 0 && dw[1] == 0 && dw[2] == 0 && dw[3] == 0) {
        return;
    }
    in++;
    out_field(in, "TLP Type", "%s  (Fmt %u%s, Type 0x%02x)", tlp_type_name(fmt, type), fmt,
              fmt == 4 ? "" : (fmt & 1) ? " 4DW" : " 3DW", type);
    if (fmt == 4) {
        return;
    }
    out_field(in, "TC / Attr / TD / EP", "TC%u, Attr %u%u%u, TD=%u, EP=%u",
              (dw[0] >> 20) & 7, (dw[0] >> 18) & 1, (dw[0] >> 13) & 1, (dw[0] >> 12) & 1,
              (dw[0] >> 15) & 1, (dw[0] >> 14) & 1);
    out_field(in, "Length", "%u DW", len ? len : 1024);

    if (type == 0x0A || type == 0x0B) {
        out_field(in, "Completer ID", "%s", bdf_str((uint16_t)(dw[1] >> 16), b1, sizeof(b1)));
        out_field(in, "Completion Status", "%s", cpl_status((dw[1] >> 13) & 7));
        out_field(in, "Byte Count", "%u%s", dw[1] & 0xFFF, (dw[1] & 0x1000) ? " (BCM)" : "");
        out_field(in, "Requester ID / Tag", "%s / 0x%02x",
                  bdf_str((uint16_t)(dw[2] >> 16), b2, sizeof(b2)), (dw[2] >> 8) & 0xFF);
        out_field(in, "Lower Address", "0x%02x", dw[2] & 0x7F);
        return;
    }

    out_field(in, "Requester ID / Tag", "%s / 0x%02x",
              bdf_str((uint16_t)(dw[1] >> 16), b1, sizeof(b1)), (dw[1] >> 8) & 0xFF);

    if ((type & 0x18) == 0x10) {
        out_field(in, "Message Code / Routing", "0x%02x / %u", dw[1] & 0xFF, type & 7);
        return;
    }
    out_field(in, "Last / First DW BE", "0x%x / 0x%x", (dw[1] >> 4) & 0xF, dw[1] & 0xF);

    if (type == 0x04 || type == 0x05 || type == 0x1B) {
        out_field(in, "Target (Bus:Dev.Fn)", "%02x:%02x.%x", dw[2] >> 24, (dw[2] >> 19) & 0x1F,
                  (dw[2] >> 16) & 7);
        out_field(in, "Register Offset", "0x%03x", dw[2] & 0xFFC);
    } else if (fmt & 1) {
        out_field(in, "Address (64-bit)", "0x%08x%08x", dw[2], dw[3] & ~3u);
    } else {
        out_field(in, "Address (32-bit)", "0x%08x", dw[2] & ~3u);
    }
}

/* -------------------------------------------------------------- AER -- */

static void decode_aer(int in, const uint8_t *a, uint32_t port_type, int port_type_valid)
{
    uint32_t hdr = rd32(a, 0x00);
    uint32_t ue = rd32(a, 0x04), ue_mask = rd32(a, 0x08), ue_sev = rd32(a, 0x0C);
    uint32_t ce = rd32(a, 0x10), ce_mask = rd32(a, 0x14);
    uint32_t capctl = rd32(a, 0x18);
    unsigned fep = capctl & 0x1F;
    uint32_t dw[4];
    char buf[400];
    int b, i;

    out_line(in, "AER Extended Capability");
    in++;
    out_field(in, "Capability Header", "0x%08x (ID 0x%04x, ver %u, next 0x%03x)",
              hdr, hdr & 0xFFFF, (hdr >> 16) & 0xF, hdr >> 20);

    out_field(in, "Uncorrectable Error Status", "0x%08x", ue);
    for (b = 0; b < 32; b++) {
        if (ue & (1u << b)) {
            char line[160];
            snprintf(line, sizeof(line), "[%2d] %-34s %s", b, aer_name(k_aer_ue, DR_COUNTOF(k_aer_ue), b),
                     (ue_sev & (1u << b)) ? "Fatal" : "Non-Fatal");
            if (ue_mask & (1u << b)) {
                str_append(line, sizeof(line), " (masked)");
            }
            if (b == (int)fep) {
                str_append(line, sizeof(line), "  <== First Error Pointer");
            }
            out_line(in + 1, "%s", line);
        }
    }
    out_field(in, "Uncorrectable Error Mask", "0x%08x", ue_mask);
    out_field(in, "Uncorrectable Error Severity", "0x%08x", ue_sev);

    out_field(in, "Correctable Error Status", "0x%08x", ce);
    for (b = 0; b < 32; b++) {
        if (ce & (1u << b)) {
            if (ce_mask & (1u << b)) {
                out_line(in + 1, "[%2d] %-34s (masked)", b, aer_name(k_aer_ce, DR_COUNTOF(k_aer_ce), b));
            } else {
                out_line(in + 1, "[%2d] %s", b, aer_name(k_aer_ce, DR_COUNTOF(k_aer_ce), b));
            }
        }
    }
    out_field(in, "Correctable Error Mask", "0x%08x", ce_mask);

    out_field(in, "Adv. Error Cap & Control", "0x%08x", capctl);
    if (ue == 0) {
        out_field(in + 1, "First Error Pointer", "%u (n/a: no uncorrectable error logged)", fep);
    } else if (ue & (1u << fep)) {
        out_field(in + 1, "First Error Pointer", "%u -> %s", fep,
                  aer_name(k_aer_ue, DR_COUNTOF(k_aer_ue), (int)fep));
    } else {
        out_field(in + 1, "First Error Pointer", "%u (stale: UE status bit %u is not set)", fep, fep);
    }
    out_field(in + 1, "Capabilities", "%s",
              bits_to_str(buf, sizeof(buf), capctl & 0x1FE0u, k_aer_capctl, DR_COUNTOF(k_aer_capctl)));

    for (i = 0; i < 4; i++) {
        dw[i] = rd32(a, 0x1C + (size_t)i * 4);
    }
    decode_tlp_header(in, dw);
    if (ue == 0 && (dw[0] | dw[1] | dw[2] | dw[3])) {
        out_line(in + 1, "(no uncorrectable error logged - header log content may be stale)");
    }

    /* Root Port / Root Complex Event Collector only */
    if (!port_type_valid || port_type == 4 || port_type == 10) {
        uint32_t rcmd = rd32(a, 0x2C), rsts = rd32(a, 0x30), src = rd32(a, 0x34);
        char b1[16], b2[16];
        out_field(in, "Root Error Command", "0x%08x [%s]", rcmd,
                  bits_to_str(buf, sizeof(buf), rcmd, k_root_cmd, DR_COUNTOF(k_root_cmd)));
        out_bits(in, "Root Error Status", rsts & 0x7F, 32, k_root_status, DR_COUNTOF(k_root_status));
        out_line(in + 1, "Adv. Error Interrupt Message Number: %u", rsts >> 27);
        out_field(in, "Error Source ID", "0x%08x", src);
        out_field(in + 1, "ERR_COR Source", "%s", bdf_str((uint16_t)(src & 0xFFFF), b1, sizeof(b1)));
        out_field(in + 1, "ERR_FATAL/NONFATAL Source", "%s", bdf_str((uint16_t)(src >> 16), b2, sizeof(b2)));
    }

    if (capctl & (1u << 11)) {
        out_field(in, "TLP Prefix Log", "%08x %08x %08x %08x",
                  rd32(a, 0x38), rd32(a, 0x3C), rd32(a, 0x40), rd32(a, 0x44));
    }
}

/* ------------------------------------------------ PCIe capability -- */

static const char *cto_range(unsigned v)
{
    switch (v) {
    case 0x0: return "Default (50us-50ms)";
    case 0x1: return "50us-100us";
    case 0x2: return "1ms-10ms";
    case 0x5: return "16ms-55ms";
    case 0x6: return "65ms-210ms";
    case 0x9: return "260ms-900ms";
    case 0xA: return "1s-3.5s";
    case 0xD: return "4s-13s";
    case 0xE: return "17s-64s";
    default: return "Reserved";
    }
}

static void decode_pcie_cap(int in, const uint8_t *c)
{
    uint16_t capreg = rd16(c, 0x02);
    uint32_t devcap = rd32(c, 0x04);
    uint16_t devctl = rd16(c, 0x08), devsts = rd16(c, 0x0A);
    uint32_t lnkcap = rd32(c, 0x0C);
    uint16_t lnkctl = rd16(c, 0x10), lnksts = rd16(c, 0x12);
    uint16_t sltsts = rd16(c, 0x1A);
    uint16_t devctl2 = rd16(c, 0x28);
    char buf[300];

    out_line(in, "PCI Express Capability Structure");
    in++;
    out_field(in, "Capability ID / Next", "0x%02x / 0x%02x", c[0], c[1]);
    out_field(in, "PCIe Capabilities", "0x%04x (version %u, %s%s)", capreg, capreg & 0xF,
              str_or_unknown(k_port_type, DR_COUNTOF(k_port_type), (capreg >> 4) & 0xF),
              (capreg & 0x100) ? ", slot implemented" : "");
    out_field(in, "Device Capabilities", "0x%08x (MPS supported %u bytes)", devcap,
              128u << (devcap & 7));
    out_field(in, "Device Control", "0x%04x (MPS %u, MRRS %u)", devctl,
              128u << ((devctl >> 5) & 7), 128u << ((devctl >> 12) & 7));
    out_line(in + 1, "Enabled: %s",
             bits_to_str(buf, sizeof(buf), devctl & 0x8F1Fu, k_dev_ctl, DR_COUNTOF(k_dev_ctl)));
    out_bits(in, "Device Status", devsts, 16, k_dev_status, DR_COUNTOF(k_dev_status));
    out_field(in, "Link Capabilities", "0x%08x (max %s x%u, port #%u)", lnkcap,
              link_speed(lnkcap & 0xF), (lnkcap >> 4) & 0x3F, lnkcap >> 24);
    out_field(in, "Link Control", "0x%04x (ASPM %u%s)", lnkctl, lnkctl & 3,
              (lnkctl & 0x10) ? ", Link Disable" : "");
    out_field(in, "Link Status", "0x%04x (%s x%u)", lnksts, link_speed(lnksts & 0xF),
              (lnksts >> 4) & 0x3F);
    {
        char tmp[200];
        bits_to_str(tmp, sizeof(tmp), lnksts & 0xF800u, k_link_status, DR_COUNTOF(k_link_status));
        out_line(in + 1, "Flags: %s", tmp);
    }
    if (capreg & 0x100) {
        out_bits(in, "Slot Status", sltsts, 16, k_slot_status, DR_COUNTOF(k_slot_status));
    }
    out_field(in, "Device Control 2", "0x%04x (Completion Timeout %s%s)", devctl2,
              cto_range(devctl2 & 0xF), (devctl2 & 0x10) ? ", DISABLED" : "");
}

/* ------------------------------------------------- Device ID helpers -- */

/*
 * Class Code is 3 bytes: prog-if, sub-class, base class (PCI config 0x09-0x0B).
 * Some producers copy config 0x08-0x0A instead (revision, prog-if, sub-class),
 * which shifts everything by one byte. Flag the well-known cases.
 */
typedef struct {
    uint8_t base, sub, progif;
    const char *name;
} class_sig;

static const class_sig k_shift_sigs[] = {
    { 0x01, 0x08, 0x02, "NVMe controller" },
    { 0x01, 0x06, 0x01, "SATA AHCI controller" },
    { 0x0C, 0x03, 0x30, "USB xHCI controller" },
};

static void print_class_code(int in, const uint8_t *cc)
{
    size_t i;
    out_field(in, "Class Code", "%02x%02x%02x (base/sub/prog-if; bytes %02x %02x %02x)",
              cc[2], cc[1], cc[0], cc[0], cc[1], cc[2]);
    for (i = 0; i < DR_COUNTOF(k_shift_sigs); i++) {
        const class_sig *c = &k_shift_sigs[i];
        if (cc[1] == c->progif && cc[2] == c->sub) {
            out_line(in + 1, "!! looks shifted by one byte (Revision/Prog-IF/Sub-class = config"
                             " 0x08-0x0A); likely %02x%02x%02x %s, revision 0x%02x",
                     c->base, c->sub, c->progif, c->name, cc[0]);
        }
    }
}

static void print_slot(int in, uint16_t raw)
{
    if (raw & 7) {
        out_field(in, "Slot Number", "%u (raw 0x%04x; reserved bits [2:0] = %u, value may be invalid)",
                  raw >> 3, raw, raw & 7);
    } else {
        out_field(in, "Slot Number", "%u (raw 0x%04x)", raw >> 3, raw);
    }
}

/* ---------------------------------------------------------- section -- */

void sec_pcie(const uint8_t *d, size_t len, int in)
{
    uint64_t v;
    uint32_t pt;
    char buf[300];

    if (sec_too_short(in, len, 0x34)) {
        return;
    }
    v = rd64(d, 0);
    pt = rd32(d, 8);

    out_field(in, "Validation Bits", "0x%016" PRIx64 " [%s]", v,
              bits_to_str(buf, sizeof(buf), v, k_pcie_valid, DR_COUNTOF(k_pcie_valid)));
    if (bit(v, 0)) {
        out_field(in, "Port Type", "%s (%u)",
                  str_or_unknown(k_port_type, DR_COUNTOF(k_port_type), pt), pt);
    }
    if (bit(v, 1)) {
        uint32_t ver = rd32(d, 12);
        out_field(in, "Version", "%x.%02x", (ver >> 8) & 0xFF, ver & 0xFF);
    }
    if (bit(v, 3)) {
        out_line(in, "Device ID");
        out_field(in + 1, "Segment:Bus:Dev.Func", "%04x:%02x:%02x.%x",
                  rd16(d, 0x21), d[0x23], d[0x20], d[0x1F]);
        out_field(in + 1, "Vendor ID / Device ID", "%04x:%04x", rd16(d, 0x18), rd16(d, 0x1A));
        print_class_code(in + 1, d + 0x1C);
        out_field(in + 1, "Secondary Bus", "0x%02x", d[0x24]);
        print_slot(in + 1, rd16(d, 0x25));
    }
    if (bit(v, 2)) {
        uint32_t cs = rd32(d, 16);
        out_field(in, "Command", "0x%04x [%s]", cs & 0xFFFF,
                  bits_to_str(buf, sizeof(buf), cs & 0xFFFF, k_pci_cmd, DR_COUNTOF(k_pci_cmd)));
        out_bits(in, "Status", cs >> 16, 16, k_pci_status, DR_COUNTOF(k_pci_status));
    }
    if (bit(v, 4)) {
        out_field(in, "Device Serial Number", "%08x-%08x", rd32(d, 0x2C), rd32(d, 0x28));
    }
    if (bit(v, 5)) {
        uint32_t bcs = rd32(d, 0x30);
        out_bits(in, "Secondary Status", bcs & 0xFFFF, 16, k_sec_status, DR_COUNTOF(k_sec_status));
        out_field(in, "Bridge Control", "0x%04x [%s]", bcs >> 16,
                  bits_to_str(buf, sizeof(buf), bcs >> 16, k_bridge_ctl, DR_COUNTOF(k_bridge_ctl)));
    }
    if (bit(v, 6)) {
        if (len >= PCIE_CAP_OFF + 60) {
            decode_pcie_cap(in, d + PCIE_CAP_OFF);
        } else {
            out_line(in, "!! Capability structure truncated");
        }
    }
    if (bit(v, 7)) {
        if (len >= PCIE_AER_OFF + 0x48) {
            decode_aer(in, d + PCIE_AER_OFF, pt, bit(v, 0));
        } else {
            out_line(in, "!! AER info truncated");
        }
    }
}

void sum_pcie(const uint8_t *d, size_t len, char *buf, size_t size)
{
    uint64_t v;
    if (len < 0x34) {
        return;
    }
    v = rd64(d, 0);
    if (bit(v, 3)) {
        str_append(buf, size, "%04x:%02x:%02x.%x [%04x:%04x]", rd16(d, 0x21), d[0x23],
                   d[0x20], d[0x1F], rd16(d, 0x18), rd16(d, 0x1A));
    }
    if (bit(v, 7) && len >= PCIE_AER_OFF + 0x48) {
        const uint8_t *a = d + PCIE_AER_OFF;
        uint32_t ue = rd32(a, 4), ce = rd32(a, 0x10);
        unsigned fep = rd32(a, 0x18) & 0x1F;
        int b;
        if (ue) {
            int first = (ue & (1u << fep)) ? (int)fep : -1;
            for (b = 0; first < 0 && b < 32; b++) {
                if (ue & (1u << b)) {
                    first = b;
                }
            }
            str_append(buf, size, " UE=0x%x(%s)", ue, aer_name(k_aer_ue, DR_COUNTOF(k_aer_ue), first));
        }
        if (ce) {
            for (b = 0; b < 32 && !(ce & (1u << b)); b++) {
            }
            str_append(buf, size, " CE=0x%x(%s)", ce, aer_name(k_aer_ce, DR_COUNTOF(k_aer_ce), b));
        }
    }
}
