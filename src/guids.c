/*
 * guids.c - well-known CPER / WHEA GUIDs.
 *
 * UEFI values: UEFI Spec Appendix N, EDK2 MdePkg/Include/Guid/Cper.h.
 * Windows values: cperguid.h (Windows SDK / WDK).
 */
#include "cper.h"

#include <stdio.h>
#include <string.h>

#define G(n, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    const dr_guid n = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

/* ---- Section types (UEFI) ---- */
G(GUID_SEC_PROC_GENERIC, 0x9876CCAD, 0x47B4, 0x4BDB, 0xB6, 0x5E, 0x16, 0xF1, 0x93, 0xC4, 0xF3, 0xDB);
G(GUID_SEC_PROC_IA32X64, 0xDC3EA0B0, 0xA144, 0x4797, 0xB9, 0x5B, 0x53, 0xFA, 0x24, 0x2B, 0x6E, 0x1D);
G(GUID_SEC_PROC_IPF,     0xE429FAF1, 0x3CB7, 0x11D4, 0xBC, 0xA7, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81);
G(GUID_SEC_PROC_ARM,     0xE19E3D16, 0xBC11, 0x11E4, 0x9C, 0xAA, 0xC2, 0x05, 0x1D, 0x5D, 0x46, 0xB0);
G(GUID_SEC_MEMORY,       0xA5BC1114, 0x6F64, 0x4EDE, 0xB8, 0x63, 0x3E, 0x83, 0xED, 0x7C, 0x83, 0xB1);
G(GUID_SEC_MEMORY2,      0x61EC04FC, 0x48E6, 0xD813, 0x25, 0xC9, 0x8D, 0xAA, 0x44, 0x75, 0x0B, 0x12);
G(GUID_SEC_PCIE,         0xD995E954, 0xBBC1, 0x430F, 0xAD, 0x91, 0xB4, 0x4D, 0xCB, 0x3C, 0x6F, 0x35);
G(GUID_SEC_PCI_BUS,      0xC5753963, 0x3B84, 0x4095, 0xBF, 0x78, 0xED, 0xDA, 0xD3, 0xF9, 0xC9, 0xDD);
G(GUID_SEC_PCI_DEV,      0xEB5E4685, 0xCA66, 0x4769, 0xB6, 0xA2, 0x26, 0x06, 0x8B, 0x00, 0x13, 0x26);
G(GUID_SEC_FW_ERR_REF,   0x81212A96, 0x09ED, 0x4996, 0x94, 0x71, 0x8D, 0x72, 0x9C, 0x8E, 0x69, 0xED);
static G(GUID_SEC_DMAR_GENERIC, 0x5B51FEF7, 0xC79D, 0x4434, 0x8F, 0x1B, 0xAA, 0x62, 0xDE, 0x3E, 0x2C, 0x64);
static G(GUID_SEC_DMAR_VTD,     0x71761D37, 0x32B2, 0x45CD, 0xA7, 0xD0, 0xB0, 0xFE, 0xDD, 0x93, 0xE8, 0xCF);
static G(GUID_SEC_DMAR_IOMMU,   0x036F84E1, 0x7F37, 0x428C, 0xA7, 0x9E, 0x57, 0x5F, 0xDF, 0xAA, 0x84, 0xEC);
static G(GUID_SEC_CCIX_PER,     0x91335EF6, 0xEBFB, 0x4478, 0xA6, 0xA6, 0x88, 0xB7, 0x28, 0xCF, 0x75, 0xD7);
static G(GUID_SEC_CXL_PROTOCOL, 0x80B9EFB4, 0x52B5, 0x4DE3, 0xA7, 0x77, 0x68, 0x78, 0x4B, 0x77, 0x10, 0x48);
static G(GUID_SEC_CXL_GENMEDIA, 0xFBCD0A77, 0xC260, 0x417F, 0x85, 0xA9, 0x08, 0x8B, 0x16, 0x21, 0xEB, 0xA6);
static G(GUID_SEC_CXL_DRAM,     0x601DCBB3, 0x9C06, 0x4EAB, 0xB8, 0xAF, 0x4E, 0x9B, 0xFB, 0x5C, 0x96, 0x24);
static G(GUID_SEC_CXL_MEMMOD,   0xFE927475, 0xDD59, 0x4339, 0xA5, 0x86, 0x79, 0xBA, 0xB1, 0x13, 0xB7, 0x74);

/* ---- Section types (Windows, cperguid.h) ---- */
G(GUID_SEC_WHEA_XPF_MCA,        0x8A1E1D01, 0x42F9, 0x4557, 0x9C, 0x33, 0x56, 0x5E, 0x5C, 0xC3, 0xF7, 0xE8);
static G(GUID_SEC_WHEA_NMI,     0xE71254E7, 0xC1B9, 0x4940, 0xAB, 0x76, 0x90, 0x97, 0x03, 0xA4, 0x32, 0x0F);
static G(GUID_SEC_WHEA_GENERIC, 0xE71254E8, 0xC1B9, 0x4940, 0xAB, 0x76, 0x90, 0x97, 0x03, 0xA4, 0x32, 0x0F);
static G(GUID_SEC_WHEA_PACKET,  0xE71254E9, 0xC1B9, 0x4940, 0xAB, 0x76, 0x90, 0x97, 0x03, 0xA4, 0x32, 0x0F);
static G(GUID_SEC_WHEA_IPF_SAL, 0x6F3380D1, 0x6EB0, 0x497F, 0xA5, 0x78, 0x4D, 0x4C, 0x65, 0xA7, 0x16, 0x17);

/* ---- Notification types (UEFI) ---- */
static G(GUID_NOTIFY_CMC,  0x2DCE8BB1, 0xBDD7, 0x450E, 0xB9, 0xAD, 0x9C, 0xF4, 0xEB, 0xD4, 0xF8, 0x90);
static G(GUID_NOTIFY_CPE,  0x4E292F96, 0xD843, 0x4A55, 0xA8, 0xC2, 0xD4, 0x81, 0xF2, 0x7E, 0xBE, 0xEE);
static G(GUID_NOTIFY_MCE,  0xE8F56FFE, 0x919C, 0x4CC5, 0xBA, 0x88, 0x65, 0xAB, 0xE1, 0x49, 0x13, 0xBB);
static G(GUID_NOTIFY_PCIE, 0xCF93C01F, 0x1A16, 0x4DFC, 0xB8, 0xBC, 0x9C, 0x4D, 0xAF, 0x67, 0xC1, 0x04);
static G(GUID_NOTIFY_INIT, 0xCC5263E8, 0x9308, 0x454A, 0x89, 0xD0, 0x34, 0x0B, 0xD3, 0x9B, 0xC9, 0x8E);
static G(GUID_NOTIFY_NMI,  0x5BAD89FF, 0xB7E6, 0x42C9, 0x81, 0x4A, 0xCF, 0x24, 0x85, 0xD6, 0xE9, 0x8A);
static G(GUID_NOTIFY_BOOT, 0x3D61A466, 0xAB40, 0x409A, 0xA6, 0x98, 0xF3, 0x62, 0xD4, 0x64, 0xB3, 0x8F);
static G(GUID_NOTIFY_DMAR, 0x667DD791, 0xC6B3, 0x4C27, 0x8A, 0x6B, 0x0F, 0x8E, 0x72, 0x2D, 0xEB, 0x41);
static G(GUID_NOTIFY_SEA,  0x9A78788A, 0xBBE8, 0x11E4, 0x80, 0x9E, 0x67, 0x61, 0x1E, 0x5D, 0x46, 0xB0);
static G(GUID_NOTIFY_SEI,  0x5C284C81, 0xB0AE, 0x4E87, 0xA3, 0x22, 0xB0, 0x4C, 0x85, 0x62, 0x43, 0x23);
static G(GUID_NOTIFY_PEI,  0x09A9D5AC, 0x5204, 0x4214, 0x96, 0xE5, 0x94, 0x99, 0x2E, 0x75, 0x2B, 0xCD);
static G(GUID_NOTIFY_CXL,  0x69293BC9, 0x41DF, 0x49A3, 0xB4, 0xBD, 0x4F, 0xB0, 0xDB, 0x30, 0x41, 0xF6);
/* Windows */
static G(GUID_NOTIFY_WHEA_GENERIC, 0x3E62A467, 0xAB40, 0x409A, 0xA6, 0x98, 0xF3, 0x62, 0xD4, 0x64, 0xB3, 0x8F);

/* ---- Creator IDs (Windows) ---- */
static G(GUID_CREATOR_WHEA,   0xCF07C4BD, 0xB789, 0x4E18, 0xB3, 0xC4, 0x1F, 0x73, 0x2C, 0xB5, 0x71, 0x31);
static G(GUID_CREATOR_DRIVER, 0x57217C8D, 0x5E66, 0x44FB, 0x80, 0x33, 0x9B, 0x74, 0xCA, 0xCE, 0xDF, 0x5B);

/* ---- IA32/X64 Processor Error Information structure types ---- */
G(GUID_IA32_CACHE_CHECK, 0xA55701F5, 0xE3EF, 0x43DE, 0xAC, 0x72, 0x24, 0x9B, 0x57, 0x3F, 0xAD, 0x2C);
G(GUID_IA32_TLB_CHECK,   0xFC06B535, 0x5E1F, 0x4562, 0x9F, 0x25, 0x0A, 0x3B, 0x9A, 0xDB, 0x63, 0xC3);
G(GUID_IA32_BUS_CHECK,   0x1CF3F8B3, 0xC5B1, 0x49A2, 0xAA, 0x59, 0x5E, 0xEF, 0x92, 0xFF, 0xA6, 0x3C);
G(GUID_IA32_MS_CHECK,    0x48AB7F57, 0xDC34, 0x4F6C, 0xA7, 0xD3, 0xB0, 0xB5, 0xB0, 0xA7, 0x43, 0x14);

typedef struct {
    const dr_guid *guid;
    const char *name;
    const char *short_name;
} guid_entry;

static const guid_entry k_guid_names[] = {
    { &GUID_SEC_PROC_GENERIC, "Processor Generic Error Section", NULL },
    { &GUID_SEC_PROC_IA32X64, "IA32/X64 Processor Error Section", NULL },
    { &GUID_SEC_PROC_IPF, "IPF (Itanium) Processor Error Section", NULL },
    { &GUID_SEC_PROC_ARM, "ARM Processor Error Section", NULL },
    { &GUID_SEC_MEMORY, "Platform Memory Error Section", NULL },
    { &GUID_SEC_MEMORY2, "Platform Memory Error Section 2", NULL },
    { &GUID_SEC_PCIE, "PCI Express Error Section", NULL },
    { &GUID_SEC_PCI_BUS, "PCI/PCI-X Bus Error Section", NULL },
    { &GUID_SEC_PCI_DEV, "PCI/PCI-X Component Error Section", NULL },
    { &GUID_SEC_FW_ERR_REF, "Firmware Error Record Reference Section", NULL },
    { &GUID_SEC_DMAR_GENERIC, "DMAr Generic Error Section", NULL },
    { &GUID_SEC_DMAR_VTD, "Intel VT-d DMAr Error Section", NULL },
    { &GUID_SEC_DMAR_IOMMU, "IOMMU DMAr Error Section", NULL },
    { &GUID_SEC_CCIX_PER, "CCIX PER Log Error Section", NULL },
    { &GUID_SEC_CXL_PROTOCOL, "CXL Protocol Error Section", NULL },
    { &GUID_SEC_CXL_GENMEDIA, "CXL General Media Event Section", NULL },
    { &GUID_SEC_CXL_DRAM, "CXL DRAM Event Section", NULL },
    { &GUID_SEC_CXL_MEMMOD, "CXL Memory Module Event Section", NULL },
    { &GUID_SEC_WHEA_XPF_MCA, "WHEA XPF MCA Section (x86/x64 Machine Check)", NULL },
    { &GUID_SEC_WHEA_NMI, "WHEA NMI Section", NULL },
    { &GUID_SEC_WHEA_GENERIC, "WHEA Generic Section", NULL },
    { &GUID_SEC_WHEA_PACKET, "WHEA Error Packet Section", NULL },
    { &GUID_SEC_WHEA_IPF_SAL, "WHEA IPF SAL Record Section", NULL },

    { &GUID_NOTIFY_CMC, "Corrected Machine Check (CMC)", "CMC" },
    { &GUID_NOTIFY_CPE, "Corrected Platform Error (CPE)", "CPE" },
    { &GUID_NOTIFY_MCE, "Machine Check Exception (MCE)", "MCE" },
    { &GUID_NOTIFY_PCIE, "PCI Express Error (AER)", "PCIe/AER" },
    { &GUID_NOTIFY_INIT, "INIT Record", "INIT" },
    { &GUID_NOTIFY_NMI, "Non-Maskable Interrupt (NMI)", "NMI" },
    { &GUID_NOTIFY_BOOT, "Boot Error Record", "Boot" },
    { &GUID_NOTIFY_DMAR, "DMA Remapping Error", "DMAr" },
    { &GUID_NOTIFY_SEA, "ARM Synchronous External Abort (SEA)", "ARM-SEA" },
    { &GUID_NOTIFY_SEI, "ARM SError Interrupt (SEI)", "ARM-SEI" },
    { &GUID_NOTIFY_PEI, "ARM Platform Error Interrupt (PEI)", "ARM-PEI" },
    { &GUID_NOTIFY_CXL, "CXL Component Event", "CXL" },
    { &GUID_NOTIFY_WHEA_GENERIC, "Generic Error Source (Windows)", "Generic" },

    { &GUID_CREATOR_WHEA, "Windows Hardware Error Architecture", NULL },
    { &GUID_CREATOR_DRIVER, "Windows Device Driver", NULL },

    { &GUID_IA32_CACHE_CHECK, "Cache Check", NULL },
    { &GUID_IA32_TLB_CHECK, "TLB Check", NULL },
    { &GUID_IA32_BUS_CHECK, "Bus Check", NULL },
    { &GUID_IA32_MS_CHECK, "Micro-Architecture Specific Check", NULL },
};

dr_guid rdguid(const uint8_t *p, size_t o)
{
    dr_guid g;
    g.d1 = rd32(p, o);
    g.d2 = rd16(p, o + 4);
    g.d3 = rd16(p, o + 6);
    memcpy(g.d4, p + o + 8, 8);
    return g;
}

int guid_eq(const dr_guid *a, const dr_guid *b)
{
    return a->d1 == b->d1 && a->d2 == b->d2 && a->d3 == b->d3 &&
           memcmp(a->d4, b->d4, 8) == 0;
}

int guid_is_zero(const dr_guid *g)
{
    static const dr_guid zero = { 0, 0, 0, { 0 } };
    return guid_eq(g, &zero);
}

char *guid_str(const dr_guid *g, char buf[40])
{
    snprintf(buf, 40, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             (unsigned)g->d1, g->d2, g->d3, g->d4[0], g->d4[1], g->d4[2],
             g->d4[3], g->d4[4], g->d4[5], g->d4[6], g->d4[7]);
    return buf;
}

const char *guid_short_name(const dr_guid *g)
{
    size_t i;
    for (i = 0; i < DR_COUNTOF(k_guid_names); i++) {
        if (guid_eq(g, k_guid_names[i].guid)) {
            return k_guid_names[i].short_name ? k_guid_names[i].short_name : k_guid_names[i].name;
        }
    }
    return NULL;
}

const char *guid_name(const dr_guid *g)
{
    size_t i;
    for (i = 0; i < DR_COUNTOF(k_guid_names); i++) {
        if (guid_eq(g, k_guid_names[i].guid)) {
            return k_guid_names[i].name;
        }
    }
    return NULL;
}
