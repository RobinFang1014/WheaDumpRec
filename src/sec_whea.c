/*
 * sec_whea.c - Windows-specific WHEA_XPF_MCA_SECTION
 *              (GUID 8a1e1d01-42f9-4557-9c33-565e5cc3f7e8).
 *
 * Layout follows wheadef.h (byte packed):
 *   0x00 VersionNumber   u32        0x28 Status (MCi_STATUS)  u64
 *   0x04 CpuVendor       u32        0x30 Address (MCi_ADDR)   u64
 *   0x08 Timestamp       u64        0x38 Misc (MCi_MISC)      u64
 *   0x10 ProcessorNumber u32        0x40 ExtendedRegisterCount u32
 *   0x14 GlobalStatus    u64        0x44 ApicId               u32
 *   0x1C InstructionPtr  u64        0x48 ExtendedRegisters[24] / AMD regs
 *   0x24 BankNumber      u32        0x108 GlobalCapability (v2+)
 *                                   0x110 RecoveryInfo (v3+, 20 bytes)
 *
 * MCi_STATUS/MCACOD encoding: Intel SDM Vol.3B ch.16/17 "Machine-Check
 * Architecture"; AMD SMCA bank types: AMD PPR and Linux mce/amd.c.
 */
#include "cper.h"

#include <inttypes.h>
#include <string.h>

#define XPF_EXTREG_OFF   0x48u
#define XPF_EXTREG_MAX   24u
#define XPF_MCGCAP_OFF   0x108u
#define XPF_RECOVERY_OFF 0x110u

static const char *const k_vendor[] = { "Other", "Intel", "AMD" };

/* ------------------------------------------------------ AMD SMCA -- */

typedef struct {
    uint16_t hwid;
    uint16_t mcatype;
    const char *name;
} smca_type;

static const smca_type k_smca[] = {
    { 0x0B0, 0x00, "LS - Load Store Unit" },
    { 0x0B0, 0x10, "LS - Load Store Unit (v2)" },
    { 0x0B0, 0x01, "IF - Instruction Fetch Unit" },
    { 0x0B0, 0x02, "L2 - L2 Cache" },
    { 0x0B0, 0x03, "DE - Decode Unit" },
    { 0x0B0, 0x05, "EX - Execution Unit" },
    { 0x0B0, 0x06, "FP - Floating Point Unit" },
    { 0x0B0, 0x07, "L3 - L3 Cache" },
    { 0x001, 0x00, "SMU - System Management Unit" },
    { 0x001, 0x01, "SMU - System Management Unit (v2)" },
    { 0x001, 0x02, "MP5 - Microprocessor 5 Unit" },
    { 0x001, 0x03, "MPDMA - MPDMA Unit" },
    { 0x005, 0x00, "PB - Parameter Block" },
    { 0x018, 0x00, "NBIO - Northbridge IO Unit" },
    { 0x02E, 0x00, "CS - Coherent Slave" },
    { 0x02E, 0x01, "PIE - Power, Interrupts, etc." },
    { 0x02E, 0x02, "CS - Coherent Slave (v2)" },
    { 0x02E, 0x04, "MA_LLC - Memory Attached Last Level Cache" },
    { 0x046, 0x00, "PCIE - PCI Express Unit" },
    { 0x046, 0x01, "PCIE - PCI Express Unit (v2)" },
    { 0x050, 0x00, "XGMI_PCS - Ext Global Memory Interconnect PCS" },
    { 0x06C, 0x00, "NBIF - NBIF Unit" },
    { 0x080, 0x00, "SHUB - System Hub Unit" },
    { 0x096, 0x00, "UMC - Unified Memory Controller" },
    { 0x096, 0x01, "UMC - Unified Memory Controller (v2)" },
    { 0x0A8, 0x00, "SATA - SATA Unit" },
    { 0x0AA, 0x00, "USB - USB Unit" },
    { 0x0FF, 0x00, "PSP - Platform Security Processor" },
    { 0x0FF, 0x01, "PSP - Platform Security Processor (v2)" },
    { 0x170, 0x00, "USR_DP - Ultra Short Reach Data Plane" },
    { 0x180, 0x00, "USR_CP - Ultra Short Reach Control Plane" },
    { 0x241, 0x00, "GMI_PCS - Global Memory Interconnect PCS" },
    { 0x259, 0x00, "XGMI_PHY - Ext Global Memory Interconnect PHY" },
    { 0x267, 0x00, "WAFL_PHY - WAFL PHY Unit" },
    { 0x269, 0x00, "GMI_PHY - Global Memory Interconnect PHY" },
};

static const char *smca_bank_name(uint64_t ipid)
{
    uint16_t hwid = (uint16_t)bits(ipid, 43, 32);
    uint16_t type = (uint16_t)bits(ipid, 63, 48);
    size_t i;
    for (i = 0; i < DR_COUNTOF(k_smca); i++) {
        if (k_smca[i].hwid == hwid && k_smca[i].mcatype == type) {
            return k_smca[i].name;
        }
    }
    return NULL;
}

/* ------------------------------------------------- MCACOD decode -- */

static const char *const k_ll[] = { "L0", "L1", "L2", "Generic level" };
static const char *const k_tt[] = { "Instruction", "Data", "Generic", "Reserved" };
static const char *const k_rrrr[] = {
    "Generic", "Read", "Write", "Data Read", "Data Write", "Instruction Fetch",
    "Prefetch", "Eviction", "Snoop"
};
static const char *const k_pp[] = { "Source (SRC)", "Responded (RES)", "Observed (OBS)", "Generic" };
static const char *const k_ii[] = { "Memory", "Reserved", "I/O", "Other" };
static const char *const k_mmm[] = {
    "Generic", "Read", "Write", "Address/Command", "Memory Scrubbing"
};

static void mcacod_str(uint16_t mc, char *buf, size_t size)
{
    uint16_t m = (uint16_t)(mc & ~0x1000u);   /* strip correction-report filtering bit */
    buf[0] = '\0';
    switch (mc) {
    case 0x0000: snprintf(buf, size, "No error"); return;
    case 0x0001: snprintf(buf, size, "Unclassified"); return;
    case 0x0002: snprintf(buf, size, "Microcode ROM parity error"); return;
    case 0x0003: snprintf(buf, size, "External error"); return;
    case 0x0004: snprintf(buf, size, "FRC error"); return;
    case 0x0005: snprintf(buf, size, "Internal parity error"); return;
    case 0x0006: snprintf(buf, size, "SMM handler code access violation"); return;
    case 0x0400: snprintf(buf, size, "Internal timer error"); return;
    case 0x0E0B: snprintf(buf, size, "I/O error"); return;
    default: break;
    }
    if ((mc & 0xFC00) == 0x0400) {
        snprintf(buf, size, "Internal unclassified error");
    } else if ((m & 0xFFFC) == 0x000C) {
        snprintf(buf, size, "Generic cache hierarchy error, %s", k_ll[m & 3]);
    } else if ((m & 0xFFF0) == 0x0010) {
        snprintf(buf, size, "TLB error: %s, %s", k_tt[(m >> 2) & 3], k_ll[m & 3]);
    } else if ((m & 0xFF80) == 0x0080) {
        unsigned ch = m & 0xF;
        unsigned op = (m >> 4) & 7;
        snprintf(buf, size, "Memory controller error: %s, channel %s%u",
                 op < DR_COUNTOF(k_mmm) ? k_mmm[op] : "Reserved",
                 ch == 0xF ? "unspecified/" : "", ch);
    } else if ((m & 0xFF00) == 0x0100) {
        unsigned r = (m >> 4) & 0xF;
        snprintf(buf, size, "Cache error: %s, %s, %s",
                 r < DR_COUNTOF(k_rrrr) ? k_rrrr[r] : "Reserved", k_tt[(m >> 2) & 3], k_ll[m & 3]);
    } else if ((m & 0xF800) == 0x0800) {
        unsigned r = (m >> 4) & 0xF;
        snprintf(buf, size, "Bus/interconnect error: %s, %s, %s, %s%s",
                 k_pp[(m >> 9) & 3], r < DR_COUNTOF(k_rrrr) ? k_rrrr[r] : "Reserved",
                 k_ii[(m >> 2) & 3], k_ll[m & 3], (m & 0x100) ? ", timeout" : "");
    } else {
        snprintf(buf, size, "Model specific / unrecognized");
    }
    if (mc & 0x1000) {
        str_append(buf, size, " [F: correction filtered]");
    }
}

/* -------------------------------------------------- MCi_STATUS -- */

static const dr_bitname k_status_common[] = {
    { 57, "PCC (processor context corrupt)" }, { 58, "ADDRV" }, { 59, "MISCV" },
    { 60, "EN" }, { 61, "UC (uncorrected)" }, { 62, "OVER (overflow)" }, { 63, "VAL" },
};
static const dr_bitname k_status_intel[] = {
    { 55, "AR (action required)" }, { 56, "S (signaled via MCE)" },
    { 57, "PCC (processor context corrupt)" }, { 58, "ADDRV" }, { 59, "MISCV" },
    { 60, "EN" }, { 61, "UC (uncorrected)" }, { 62, "OVER (overflow)" }, { 63, "VAL" },
};
static const dr_bitname k_status_amd[] = {
    { 40, "Scrub" }, { 43, "Poison" }, { 44, "Deferred" }, { 45, "UECC" }, { 46, "CECC" },
    { 53, "SyndV" }, { 55, "TCC (task context corrupt)" }, { 56, "ErrCoreIdVal" },
    { 57, "PCC (processor context corrupt)" }, { 58, "AddrV" }, { 59, "MiscV" },
    { 60, "En" }, { 61, "UC (uncorrected)" }, { 62, "Overflow" }, { 63, "Val" },
};

static void decode_mci_status(int in, uint64_t st, uint32_t vendor)
{
    char buf[300], code[160];
    const dr_bitname *names = vendor == 1 ? k_status_intel : vendor == 2 ? k_status_amd : k_status_common;
    size_t n = vendor == 1 ? DR_COUNTOF(k_status_intel) : vendor == 2 ? DR_COUNTOF(k_status_amd)
                                                                       : DR_COUNTOF(k_status_common);
    uint64_t flagmask = vendor == 2 ? 0xFFE0790000000000ull : vendor == 1 ? 0xFF80000000000000ull
                                                                         : 0xFE00000000000000ull;
    out_field(in, "MCi_STATUS", "0x%016" PRIx64, st);
    in++;
    out_field(in, "Flags", "%s", bits_to_str(buf, sizeof(buf), st & flagmask, names, n));
    mcacod_str((uint16_t)(st & 0xFFFF), code, sizeof(code));
    out_field(in, "MCA Error Code", "0x%04x  %s", (unsigned)(st & 0xFFFF), code);
    if (vendor == 2) {
        out_field(in, "ErrorCodeExt", "0x%02x", (unsigned)bits(st, 21, 16));
        if (bit(st, 56)) {
            out_field(in, "ErrCoreId", "%u", (unsigned)bits(st, 37, 32));
        }
        out_line(in, "Severity class: %s",
                 bit(st, 61) ? (bit(st, 57) ? "Uncorrected, context corrupt (fatal)"
                                            : "Uncorrected")
                             : bit(st, 44) ? "Deferred (uncorrected, not yet consumed)"
                                           : "Corrected");
    } else {
        out_field(in, "Model Specific Error Code", "0x%04x", (unsigned)bits(st, 31, 16));
        if (vendor == 1) {
            out_field(in, "Corrected Error Count", "%u", (unsigned)bits(st, 52, 38));
            out_field(in, "Other Info", "0x%02x", (unsigned)bits(st, 37, 32));
            if (bit(st, 61)) {
                out_line(in, "Severity class: %s",
                         bit(st, 57) ? "UC, PCC - fatal" :
                         (bit(st, 56) && bit(st, 55)) ? "SRAR (software recoverable, action required)" :
                         bit(st, 56) ? "SRAO (software recoverable, action optional)" :
                                       "UCNA (uncorrected, no action required)");
            } else {
                out_line(in, "Severity class: Corrected");
            }
        } else {
            out_field(in, "Other Info", "0x%07x", (unsigned)bits(st, 56, 32));
        }
    }
}

/* ------------------------------------------------------ section -- */

void sec_whea_xpf_mca(const uint8_t *d, size_t len, int in)
{
    static const dr_bitname mcg_status[] = {
        { 0, "RIPV" }, { 1, "EIPV" }, { 2, "MCIP" }, { 3, "LMCE_S" },
    };
    uint32_t ver, vendor, bank, extcnt;
    uint64_t st, addr, misc, gs;
    char buf[200];

    if (sec_too_short(in, len, XPF_EXTREG_OFF)) {
        return;
    }
    ver = rd32(d, 0x00);
    vendor = rd32(d, 0x04);
    gs = rd64(d, 0x14);
    bank = rd32(d, 0x24);
    st = rd64(d, 0x28);
    addr = rd64(d, 0x30);
    misc = rd64(d, 0x38);
    extcnt = rd32(d, 0x40);

    out_field(in, "Version", "%u", ver);
    out_field(in, "CPU Vendor", "%s (%u)", str_or_unknown(k_vendor, DR_COUNTOF(k_vendor), vendor), vendor);
    out_field(in, "Timestamp", "0x%016" PRIx64, rd64(d, 0x08));
    out_field(in, "Processor Number", "%u", rd32(d, 0x10));
    out_field(in, "APIC ID", "0x%x", rd32(d, 0x44));
    out_field(in, "MCG_STATUS", "0x%016" PRIx64 " [%s]", gs,
              bits_to_str(buf, sizeof(buf), gs & 0xF, mcg_status, DR_COUNTOF(mcg_status)));
    out_field(in, "Instruction Pointer", "0x%016" PRIx64, rd64(d, 0x1C));
    out_field(in, "MCA Bank", "%u", bank);
    decode_mci_status(in, st, vendor);

    if (bit(st, 58)) {
        if (vendor == 2) {
            out_field(in, "MCA_ADDR", "0x%016" PRIx64 " (ErrorAddr 0x%014" PRIx64 ", LSB %u)",
                      addr, bits(addr, 55, 0), (unsigned)bits(addr, 61, 56));
        } else {
            out_field(in, "MCi_ADDR", "0x%016" PRIx64, addr);
        }
    } else if (addr) {
        out_field(in, "MCi_ADDR (ADDRV=0)", "0x%016" PRIx64, addr);
    }
    if (bit(st, 59) || misc) {
        if (vendor == 1 && bit(st, 59)) {
            static const char *const mode[] = { "Segment offset", "Linear address", "Physical address",
                                                "Memory address", "Reserved", "Reserved", "Reserved",
                                                "Generic" };
            out_field(in, "MCi_MISC", "0x%016" PRIx64 " (addr LSB %u, mode: %s)", misc,
                      (unsigned)(misc & 0x3F), mode[(misc >> 6) & 7]);
        } else {
            out_field(in, bit(st, 59) ? "MCi_MISC" : "MCi_MISC (MISCV=0)", "0x%016" PRIx64, misc);
        }
    }

    out_field(in, "Extended Register Count", "%u", extcnt);
    if (len >= XPF_EXTREG_OFF + XPF_EXTREG_MAX * 8) {
        const uint8_t *x = d + XPF_EXTREG_OFF;
        if (vendor == 2) {
            static const char *const amd_regs[] = {
                "MCA_IPID", "MCA_SYND", "MCA_CONFIG", "MCA_DESTAT", "MCA_DEADDR",
                "MCA_MISC1", "MCA_MISC2", "MCA_MISC3", "MCA_MISC4", "MCA_RASCAP"
            };
            uint64_t ipid = rd64(x, 0);
            unsigned i;
            out_line(in, "AMD Extended Registers (WHEA_AMD_EXTENDED_REGISTERS)");
            for (i = 0; i < DR_COUNTOF(amd_regs); i++) {
                out_field(in + 1, amd_regs[i], "0x%016" PRIx64, rd64(x, (size_t)i * 8));
            }
            if (ipid) {
                const char *bn = smca_bank_name(ipid);
                out_line(in + 1, "IPID decode");
                out_field(in + 2, "Hardware ID / McaType", "0x%03x / 0x%04x",
                          (unsigned)bits(ipid, 43, 32), (unsigned)bits(ipid, 63, 48));
                out_field(in + 2, "Bank Type", "%s", bn ? bn : "unknown");
                out_field(in + 2, "Instance ID", "0x%x%08x", (unsigned)bits(ipid, 47, 44),
                          (unsigned)bits(ipid, 31, 0));
                if (bn && bits(ipid, 43, 32) == 0x096 && bit(st, 58)) {
                    out_line(in + 2, "Note: for UMC banks MCA_ADDR holds the normalized (DRAM)"
                                     " address, not the system physical address.");
                }
            }
            if (bit(st, 53)) {
                uint64_t synd = rd64(x, 8);
                out_field(in + 1, "Syndrome (SYND[63:32])", "0x%08x", (unsigned)(synd >> 32));
            }
        } else {
            unsigned i, n = extcnt < XPF_EXTREG_MAX ? extcnt : XPF_EXTREG_MAX;
            for (i = 0; i < n; i++) {
                out_line(in + 1, "ExtReg[%2u] 0x%016" PRIx64, i, rd64(x, (size_t)i * 8));
            }
        }
    }

    if (ver >= 2 && len >= XPF_MCGCAP_OFF + 8) {
        uint64_t cap = rd64(d, XPF_MCGCAP_OFF);
        static const dr_bitname capbits[] = {
            { 8, "MCG_CTL_P" }, { 9, "MCG_EXT_P" }, { 10, "MCG_CMCI_P" }, { 11, "MCG_TES_P" },
            { 24, "MCG_SER_P" }, { 25, "MCG_EMC_P" }, { 26, "MCG_ELOG_P" }, { 27, "MCG_LMCE_P" },
        };
        out_field(in, "MCG_CAP", "0x%016" PRIx64 " (%u banks) [%s]", cap, (unsigned)(cap & 0xFF),
                  bits_to_str(buf, sizeof(buf), cap & 0x0F000F00ull, capbits, DR_COUNTOF(capbits)));
    }
    if (ver >= 3 && len >= XPF_RECOVERY_OFF + 20) {
        static const dr_bitname fail[] = {
            { 0, "NotSupported" }, { 1, "Overflow" }, { 2, "ContextCorrupt" },
            { 3, "RestartIpErrorIpNotValid" }, { 4, "NoRecoveryContext" },
            { 5, "MiscOrAddrNotValid" }, { 6, "InvalidAddressMode" }, { 7, "HighIrql" },
            { 8, "InterruptsDisabled" }, { 9, "SwapBusy" }, { 10, "StackOverflow" },
        };
        static const dr_bitname act[] = { { 0, "RecoveryAttempted" }, { 1, "HvHandled" } };
        const uint8_t *r = d + XPF_RECOVERY_OFF;
        uint32_t fr = rd32(r, 0), ac = rd32(r, 4);
        out_line(in, "Recovery Info (OS)");
        out_field(in + 1, "Failure Reason", "0x%08x [%s]", fr,
                  bits_to_str(buf, sizeof(buf), fr, fail, DR_COUNTOF(fail)));
        out_field(in + 1, "Action", "0x%08x [%s]", ac,
                  bits_to_str(buf, sizeof(buf), ac, act, DR_COUNTOF(act)));
        out_field(in + 1, "Action Required", "%u", r[8]);
        out_field(in + 1, "Recovery Succeeded", "%u", r[9]);
        out_field(in + 1, "Recovery Kernel", "%u", r[10]);
    }
}

void sum_whea_xpf_mca(const uint8_t *d, size_t len, char *buf, size_t size)
{
    uint32_t vendor;
    uint64_t st;
    char code[160];
    if (len < XPF_EXTREG_OFF) {
        return;
    }
    vendor = rd32(d, 4);
    st = rd64(d, 0x28);
    str_append(buf, size, "CPU %u Bank %u", rd32(d, 0x10), rd32(d, 0x24));
    if (vendor == 2 && len >= XPF_EXTREG_OFF + 8) {
        const char *bn = smca_bank_name(rd64(d, XPF_EXTREG_OFF));
        if (bn) {
            const char *dash = strstr(bn, " - ");
            str_append(buf, size, " (%.*s)", dash ? (int)(dash - bn) : (int)strlen(bn), bn);
        }
    }
    str_append(buf, size, " %s", bit(st, 61) ? "UC" : (vendor == 2 && bit(st, 44)) ? "Deferred" : "CE");
    mcacod_str((uint16_t)(st & 0xFFFF), code, sizeof(code));
    str_append(buf, size, " STATUS=0x%016" PRIx64 " %s", st, code);
}
