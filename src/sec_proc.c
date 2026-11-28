/*
 * sec_proc.c - processor error sections.
 *
 *   Processor Generic        UEFI N.2.4.1
 *   IA32/X64 Processor       UEFI N.2.4.2  (Processor Error Info / Context)
 *   ARM Processor            UEFI N.2.4.4
 */
#include "cper.h"

#include <inttypes.h>
#include <string.h>

/* ========================================================= Generic === */

static const char *const k_proc_type[] = { "IA32/X64", "IA64", "ARM" };
static const char *const k_proc_isa[] = { "IA32", "IA64", "X64", "ARM A32/T32", "ARM A64" };
static const char *const k_proc_op[] = {
    "Unknown or generic", "Data read", "Data write", "Instruction execution"
};
static const dr_bitname k_proc_errtype[] = {
    { 0, "Cache" }, { 1, "TLB" }, { 2, "Bus" }, { 3, "Micro-architectural" },
};
static const dr_bitname k_proc_flags[] = {
    { 0, "Restartable" }, { 1, "Precise IP" }, { 2, "Overflow" }, { 3, "Corrected" },
};

/* CPUID.01h:EAX -> family/model/stepping (x86 encoding). */
static void x86_fms(uint32_t eax, char *buf, size_t size)
{
    unsigned stepping = eax & 0xF;
    unsigned model = (eax >> 4) & 0xF;
    unsigned family = (eax >> 8) & 0xF;
    unsigned ext_model = (eax >> 16) & 0xF;
    unsigned ext_family = (eax >> 20) & 0xFF;
    unsigned dfam = family == 0xF ? family + ext_family : family;
    unsigned dmod = (family == 0x6 || family == 0xF) ? (ext_model << 4) + model : model;
    snprintf(buf, size, "Family 0x%x, Model 0x%x, Stepping 0x%x", dfam, dmod, stepping);
}

void sec_proc_generic(const uint8_t *d, size_t len, int in)
{
    char buf[200];
    uint64_t v;
    if (sec_too_short(in, len, 192)) {
        return;
    }
    v = rd64(d, 0);
    out_field(in, "Validation Bits", "0x%016" PRIx64, v);
    if (bit(v, 0)) {
        out_field(in, "Processor Type", "%s (%u)",
                  str_or_unknown(k_proc_type, DR_COUNTOF(k_proc_type), d[8]), d[8]);
    }
    if (bit(v, 1)) {
        out_field(in, "Instruction Set", "%s (%u)",
                  str_or_unknown(k_proc_isa, DR_COUNTOF(k_proc_isa), d[9]), d[9]);
    }
    if (bit(v, 2)) {
        out_field(in, "Error Type", "0x%02x [%s]", d[10],
                  bits_to_str(buf, sizeof(buf), d[10], k_proc_errtype, DR_COUNTOF(k_proc_errtype)));
    }
    if (bit(v, 3)) {
        out_field(in, "Operation", "%s (%u)",
                  str_or_unknown(k_proc_op, DR_COUNTOF(k_proc_op), d[11]), d[11]);
    }
    if (bit(v, 4)) {
        out_field(in, "Flags", "0x%02x [%s]", d[12],
                  bits_to_str(buf, sizeof(buf), d[12], k_proc_flags, DR_COUNTOF(k_proc_flags)));
    }
    if (bit(v, 5)) {
        out_field(in, "Level", "%u", d[13]);
    }
    if (bit(v, 6)) {
        uint64_t ver = rd64(d, 16);
        if (!bit(v, 0) || d[8] == 0) {
            x86_fms((uint32_t)ver, buf, sizeof(buf));
            out_field(in, "CPU Version", "0x%016" PRIx64 " (%s)", ver, buf);
        } else {
            out_field(in, "CPU Version", "0x%016" PRIx64, ver);
        }
    }
    if (bit(v, 7)) {
        char brand[129];
        size_t i;
        for (i = 0; i < 128 && d[24 + i]; i++) {
            brand[i] = (d[24 + i] >= 0x20 && d[24 + i] < 0x7F) ? (char)d[24 + i] : '.';
        }
        brand[i] = '\0';
        out_field(in, "CPU Brand String", "\"%s\"", brand);
    }
    if (bit(v, 8)) {
        out_field(in, "Processor ID (APIC ID)", "0x%" PRIx64, rd64(d, 152));
    }
    if (bit(v, 9)) {
        out_field(in, "Target Address", "0x%016" PRIx64, rd64(d, 160));
    }
    if (bit(v, 10)) {
        out_field(in, "Requestor ID", "0x%016" PRIx64, rd64(d, 168));
    }
    if (bit(v, 11)) {
        out_field(in, "Responder ID", "0x%016" PRIx64, rd64(d, 176));
    }
    if (bit(v, 12)) {
        out_field(in, "Instruction IP", "0x%016" PRIx64, rd64(d, 184));
    }
}

void sum_proc_generic(const uint8_t *d, size_t len, char *buf, size_t size)
{
    char t[100];
    uint64_t v;
    if (len < 192) {
        return;
    }
    v = rd64(d, 0);
    if (bit(v, 2)) {
        str_append(buf, size, "%s",
                   bits_to_str(t, sizeof(t), d[10], k_proc_errtype, DR_COUNTOF(k_proc_errtype)));
    }
    if (bit(v, 8)) {
        str_append(buf, size, " APIC 0x%" PRIx64, rd64(d, 152));
    }
    if (bit(v, 9)) {
        str_append(buf, size, " Addr 0x%" PRIx64, rd64(d, 160));
    }
}

/* ======================================================== IA32/X64 === */

static const char *const k_ia_tt[] = { "Instruction", "Data Access", "Generic" };
static const char *const k_ia_op[] = {
    "Generic error", "Generic read", "Generic write", "Data read", "Data write",
    "Instruction fetch", "Prefetch", "Eviction", "Snoop"
};
static const char *const k_ia_part[] = {
    "Local processor originated request", "Local processor responded to request",
    "Local processor observed", "Generic"
};
static const char *const k_ia_addrspace[] = { "Memory Access", "Reserved", "I/O", "Other Transaction" };
static const char *const k_ia_ms_type[] = {
    "No Error", "Unclassified", "Microcode ROM Parity Error", "External Error",
    "FRC Error", "Internal Unclassified"
};
static const char *const k_ia_ctx_type[] = {
    "Unclassified Data", "MSR Registers", "32-bit Mode Execution Context",
    "64-bit Mode Execution Context", "FXSAVE Context", "32-bit Debug Registers (DR0-DR7)",
    "64-bit Debug Registers (DR0-DR7)", "Memory Mapped Registers"
};

static void print_flag_if(int in, int valid, const char *label, int value)
{
    if (valid) {
        out_field(in, label, "%s", value ? "Yes" : "No");
    }
}

/* Cache / TLB / Bus check share the low layout (UEFI Table N-18..N-20). */
static void decode_check_ctb(int in, uint64_t c, int kind /*0 cache,1 tlb,2 bus*/)
{
    uint64_t vb = bits(c, 15, 0);
    out_field(in, "Check Information", "0x%016" PRIx64 " (valid 0x%04" PRIx64 ")", c, vb);
    in++;
    if (bit(vb, 0)) {
        out_field(in, "Transaction Type", "%s",
                  str_or_unknown(k_ia_tt, DR_COUNTOF(k_ia_tt), (size_t)bits(c, 17, 16)));
    }
    if (bit(vb, 1)) {
        size_t op = (size_t)bits(c, 21, 18);
        /* TLB and Bus only define 0..6 */
        out_field(in, "Operation", "%s",
                  (kind != 0 && op > 6) ? "Reserved" : str_or_unknown(k_ia_op, DR_COUNTOF(k_ia_op), op));
    }
    if (bit(vb, 2)) {
        out_field(in, "Level", "%u", (unsigned)bits(c, 24, 22));
    }
    print_flag_if(in, bit(vb, 3), "Processor Context Corrupt", bit(c, 25));
    print_flag_if(in, bit(vb, 4), "Uncorrected", bit(c, 26));
    print_flag_if(in, bit(vb, 5), "Precise IP", bit(c, 27));
    print_flag_if(in, bit(vb, 6), "Restartable IP", bit(c, 28));
    print_flag_if(in, bit(vb, 7), "Overflow", bit(c, 29));
    if (kind == 2) {
        if (bit(vb, 8)) {
            out_field(in, "Participation Type", "%s",
                      str_or_unknown(k_ia_part, DR_COUNTOF(k_ia_part), (size_t)bits(c, 31, 30)));
        }
        print_flag_if(in, bit(vb, 9), "Time Out", bit(c, 32));
        if (bit(vb, 10)) {
            out_field(in, "Address Space", "%s",
                      str_or_unknown(k_ia_addrspace, DR_COUNTOF(k_ia_addrspace), (size_t)bits(c, 34, 33)));
        }
    }
}

static void decode_check_ms(int in, uint64_t c)
{
    uint64_t vb = bits(c, 15, 0);
    out_field(in, "Check Information", "0x%016" PRIx64 " (valid 0x%04" PRIx64 ")", c, vb);
    in++;
    if (bit(vb, 0)) {
        out_field(in, "Error Type", "%s",
                  str_or_unknown(k_ia_ms_type, DR_COUNTOF(k_ia_ms_type), (size_t)bits(c, 18, 16)));
    }
    print_flag_if(in, bit(vb, 1), "Processor Context Corrupt", bit(c, 19));
    print_flag_if(in, bit(vb, 2), "Uncorrected", bit(c, 20));
    print_flag_if(in, bit(vb, 3), "Precise IP", bit(c, 21));
    print_flag_if(in, bit(vb, 4), "Restartable IP", bit(c, 22));
    print_flag_if(in, bit(vb, 5), "Overflow", bit(c, 23));
}

void sec_proc_ia32x64(const uint8_t *d, size_t len, int in)
{
    uint64_t v;
    unsigned npei, nctx, i;
    size_t off;
    char buf[100];

    if (sec_too_short(in, len, 64)) {
        return;
    }
    v = rd64(d, 0);
    npei = (unsigned)bits(v, 7, 2);
    nctx = (unsigned)bits(v, 13, 8);
    out_field(in, "Validation Bits", "0x%016" PRIx64, v);
    out_field(in, "Error Info Count", "%u", npei);
    out_field(in, "Context Info Count", "%u", nctx);
    if (bit(v, 0)) {
        out_field(in, "Local APIC ID", "0x%" PRIx64, rd64(d, 8));
    }
    if (bit(v, 1)) {
        uint32_t eax = (uint32_t)rd64(d, 16);
        x86_fms(eax, buf, sizeof(buf));
        out_line(in, "CPUID.01h");
        out_field(in + 1, "EAX", "0x%08x (%s)", eax, buf);
        out_field(in + 1, "EBX", "0x%08x", (uint32_t)rd64(d, 24));
        out_field(in + 1, "ECX", "0x%08x", (uint32_t)rd64(d, 32));
        out_field(in + 1, "EDX", "0x%08x", (uint32_t)rd64(d, 40));
    }

    off = 64;
    for (i = 0; i < npei; i++, off += 64) {
        dr_guid t;
        const char *tn;
        uint64_t pv, check;
        char gs[40];

        if (off + 64 > len) {
            out_line(in, "!! Processor Error Info %u truncated", i);
            return;
        }
        t = rdguid(d, off);
        tn = guid_name(&t);
        pv = rd64(d, off + 16);
        check = rd64(d, off + 24);
        out_line(in, "Processor Error Info %u: %s", i, tn ? tn : guid_str(&t, gs));
        out_field(in + 1, "Validation Bits", "0x%016" PRIx64, pv);
        if (bit(pv, 0)) {
            if (guid_eq(&t, &GUID_IA32_CACHE_CHECK)) {
                decode_check_ctb(in + 1, check, 0);
            } else if (guid_eq(&t, &GUID_IA32_TLB_CHECK)) {
                decode_check_ctb(in + 1, check, 1);
            } else if (guid_eq(&t, &GUID_IA32_BUS_CHECK)) {
                decode_check_ctb(in + 1, check, 2);
            } else if (guid_eq(&t, &GUID_IA32_MS_CHECK)) {
                decode_check_ms(in + 1, check);
            } else {
                out_field(in + 1, "Check Information", "0x%016" PRIx64, check);
            }
        }
        if (bit(pv, 1)) {
            out_field(in + 1, "Target Address", "0x%016" PRIx64, rd64(d, off + 32));
        }
        if (bit(pv, 2)) {
            out_field(in + 1, "Requestor ID", "0x%016" PRIx64, rd64(d, off + 40));
        }
        if (bit(pv, 3)) {
            out_field(in + 1, "Responder ID", "0x%016" PRIx64, rd64(d, off + 48));
        }
        if (bit(pv, 4)) {
            out_field(in + 1, "Instruction Pointer", "0x%016" PRIx64, rd64(d, off + 56));
        }
    }

    for (i = 0; i < nctx; i++) {
        uint16_t type, size;
        if (off + 16 > len) {
            out_line(in, "!! Processor Context Info %u truncated", i);
            return;
        }
        type = rd16(d, off);
        size = rd16(d, off + 2);
        out_line(in, "Processor Context Info %u: %s", i,
                 str_or_unknown(k_ia_ctx_type, DR_COUNTOF(k_ia_ctx_type), type));
        out_field(in + 1, "Register Array Size", "%u bytes", size);
        if (type == 1) {
            out_field(in + 1, "MSR Address", "0x%08x", rd32(d, off + 4));
        }
        if (type == 7) {
            out_field(in + 1, "MM Register Address", "0x%016" PRIx64, rd64(d, off + 8));
        }
        off += 16;
        if (off + size > len) {
            out_line(in + 1, "!! Register array truncated");
            return;
        }
        if (type == 1 || type == 7) {
            unsigned r;
            for (r = 0; r + 8 <= size; r += 8) {
                out_line(in + 2, "[+0x%02x] 0x%016" PRIx64, r, rd64(d, off + r));
            }
        } else {
            out_hexdump(in + 2, d + off, size, 0);
        }
        off += size;
    }
}

void sum_proc_ia32x64(const uint8_t *d, size_t len, char *buf, size_t size)
{
    uint64_t v;
    if (len < 64) {
        return;
    }
    v = rd64(d, 0);
    if (bit(v, 0)) {
        str_append(buf, size, "APIC 0x%" PRIx64, rd64(d, 8));
    }
    if (bits(v, 7, 2) > 0 && len >= 128) {
        dr_guid t = rdguid(d, 64);
        const char *tn = guid_name(&t);
        uint64_t pv = rd64(d, 80);
        str_append(buf, size, " %s", tn ? tn : "check?");
        if (bit(pv, 0)) {
            uint64_t c = rd64(d, 88);
            int is_ms = guid_eq(&t, &GUID_IA32_MS_CHECK);
            int uc = is_ms ? bit(c, 20) : bit(c, 26);
            str_append(buf, size, " %s", uc ? "UC" : "CE");
        }
        if (bit(pv, 1)) {
            str_append(buf, size, " Addr 0x%" PRIx64, rd64(d, 96));
        }
    }
}

/* ============================================================= ARM === */

static const char *const k_arm_errtype[] = { "Cache", "TLB", "Bus", "Micro-architectural/Vendor" };
static const char *const k_arm_cache_op[] = {
    "Generic error", "Generic read", "Generic write", "Data read", "Data write",
    "Instruction fetch", "Prefetch", "Eviction", "Snooping", "Snooped", "Management"
};
static const char *const k_arm_tlb_op[] = {
    "Generic error", "Generic read", "Generic write", "Data read", "Data write",
    "Instruction fetch", "Prefetch", "Local management operation",
    "External management operation"
};
static const char *const k_arm_bus_op[] = {
    "Generic error", "Generic read", "Generic write", "Data read", "Data write",
    "Instruction fetch", "Prefetch"
};
static const char *const k_arm_ctx[] = {
    "AArch32 GPRs", "AArch32 EL1 context", "AArch32 EL2 context", "AArch32 secure context",
    "AArch64 GPRs", "AArch64 EL1 context", "AArch64 EL2 context", "AArch64 EL3 context",
    "Misc. system register structure"
};
static const dr_bitname k_arm_flags[] = {
    { 0, "First error captured" }, { 1, "Last error captured" }, { 2, "Propagated" }, { 3, "Overflow" },
};

static void decode_arm_errinfo(int in, unsigned type, uint64_t e)
{
    uint64_t vb = bits(e, 15, 0);
    out_field(in, "Error Information", "0x%016" PRIx64, e);
    in++;
    if (type > 2) {
        return;
    }
    if (bit(vb, 0)) {
        out_field(in, "Transaction Type", "%s",
                  str_or_unknown(k_ia_tt, DR_COUNTOF(k_ia_tt), (size_t)bits(e, 17, 16)));
    }
    if (bit(vb, 1)) {
        size_t op = (size_t)bits(e, 21, 18);
        const char *s = type == 0 ? str_or_unknown(k_arm_cache_op, DR_COUNTOF(k_arm_cache_op), op)
                      : type == 1 ? str_or_unknown(k_arm_tlb_op, DR_COUNTOF(k_arm_tlb_op), op)
                                  : str_or_unknown(k_arm_bus_op, DR_COUNTOF(k_arm_bus_op), op);
        out_field(in, "Operation", "%s", s);
    }
    if (bit(vb, 2)) {
        out_field(in, "Level", "%u", (unsigned)bits(e, 24, 22));
    }
    print_flag_if(in, bit(vb, 3), "Processor Context Corrupt", bit(e, 25));
    print_flag_if(in, bit(vb, 4), "Corrected", bit(e, 26));
    print_flag_if(in, bit(vb, 5), "Precise PC", bit(e, 27));
    print_flag_if(in, bit(vb, 6), "Restartable PC", bit(e, 28));
    if (type == 2) {
        if (bit(vb, 7)) {
            out_field(in, "Participation Type", "%s",
                      str_or_unknown(k_ia_part, DR_COUNTOF(k_ia_part), (size_t)bits(e, 30, 29)));
        }
        print_flag_if(in, bit(vb, 8), "Time Out", bit(e, 31));
        if (bit(vb, 9)) {
            static const char *const as[] = { "External Memory Access", "Reserved", "Reserved",
                                              "Internal Memory Access" };
            out_field(in, "Address Space", "%s", as[bits(e, 33, 32)]);
        }
        if (bit(vb, 10)) {
            out_field(in, "Memory Attributes", "0x%03x", (unsigned)bits(e, 42, 34));
        }
        if (bit(vb, 11)) {
            out_field(in, "Access Mode", "%s", bit(e, 43) ? "Normal" : "Secure");
        }
    }
}

void sec_proc_arm(const uint8_t *d, size_t len, int in)
{
    uint32_t v;
    unsigned nerr, nctx, i;
    size_t off;
    char buf[160];

    if (sec_too_short(in, len, 40)) {
        return;
    }
    v = rd32(d, 0);
    nerr = rd16(d, 4);
    nctx = rd16(d, 6);
    out_field(in, "Validation Bits", "0x%08x", v);
    out_field(in, "Error Info Count", "%u", nerr);
    out_field(in, "Context Info Count", "%u", nctx);
    out_field(in, "Section Length", "%u", rd32(d, 8));
    if (bit(v, 1)) {
        out_field(in, "Error Affinity Level", "%u", d[12]);
    }
    if (bit(v, 0)) {
        out_field(in, "MPIDR_EL1", "0x%016" PRIx64, rd64(d, 16));
    }
    out_field(in, "MIDR_EL1", "0x%016" PRIx64, rd64(d, 24));
    if (bit(v, 2)) {
        uint32_t rs = rd32(d, 32);
        out_field(in, "Running State", "0x%08x (%s)", rs, (rs & 1) ? "running" : "not running");
        if (!(rs & 1)) {
            out_field(in, "PSCI State", "0x%08x", rd32(d, 36));
        }
    }

    off = 40;
    for (i = 0; i < nerr; i++, off += 32) {
        uint16_t ev;
        unsigned type;
        if (off + 32 > len) {
            out_line(in, "!! Error Info %u truncated", i);
            return;
        }
        ev = rd16(d, off + 2);
        type = d[off + 4];
        out_line(in, "Error Info %u: %s (version %u, length %u)", i,
                 str_or_unknown(k_arm_errtype, DR_COUNTOF(k_arm_errtype), type),
                 d[off], d[off + 1]);
        out_field(in + 1, "Validation Bits", "0x%04x", ev);
        if (bit(ev, 0)) {
            uint16_t m = rd16(d, off + 5);
            out_field(in + 1, "Multiple Error", "%u (%s)", m,
                      m == 0 ? "single error" : m == 1 ? "multiple errors, count lost" : "error count");
        }
        if (bit(ev, 1)) {
            out_field(in + 1, "Flags", "0x%02x [%s]", d[off + 7],
                      bits_to_str(buf, sizeof(buf), d[off + 7], k_arm_flags, DR_COUNTOF(k_arm_flags)));
        }
        if (bit(ev, 2)) {
            decode_arm_errinfo(in + 1, type, rd64(d, off + 8));
        }
        if (bit(ev, 3)) {
            out_field(in + 1, "Virtual Fault Address", "0x%016" PRIx64, rd64(d, off + 16));
        }
        if (bit(ev, 4)) {
            out_field(in + 1, "Physical Fault Address", "0x%016" PRIx64, rd64(d, off + 24));
        }
    }

    for (i = 0; i < nctx; i++) {
        uint16_t type;
        uint32_t size;
        if (off + 8 > len) {
            out_line(in, "!! Context Info %u truncated", i);
            return;
        }
        type = rd16(d, off + 2);
        size = rd32(d, off + 4);
        out_line(in, "Context Info %u: %s (version %u, %u bytes)", i,
                 str_or_unknown(k_arm_ctx, DR_COUNTOF(k_arm_ctx), type), rd16(d, off), size);
        off += 8;
        if (size > len - off) {
            out_line(in + 1, "!! Register array truncated");
            return;
        }
        out_hexdump(in + 1, d + off, size, 0);
        off += size;
    }

    if (bit(v, 3) && off < len) {
        out_line(in, "Vendor Specific Error Info (%zu bytes)", len - off);
        out_hexdump(in + 1, d + off, len - off, 0);
    }
}

void sum_proc_arm(const uint8_t *d, size_t len, char *buf, size_t size)
{
    if (len < 40) {
        return;
    }
    if (bit(rd32(d, 0), 0)) {
        str_append(buf, size, "MPIDR 0x%" PRIx64, rd64(d, 16));
    }
    if (rd16(d, 4) > 0 && len >= 72) {
        str_append(buf, size, " %s",
                   str_or_unknown(k_arm_errtype, DR_COUNTOF(k_arm_errtype), d[44]));
        if (bit(rd16(d, 42), 4)) {
            str_append(buf, size, " PA 0x%" PRIx64, rd64(d, 64));
        }
    }
}
