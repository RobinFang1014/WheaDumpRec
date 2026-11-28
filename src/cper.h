/*
 * cper.h - UEFI Common Platform Error Record (CPER) decoding.
 *
 * References
 *   - UEFI Specification, Appendix N "Common Platform Error Record"
 *   - Microsoft Learn: WHEA "Error Records" (WHEA_ERROR_RECORD and sections)
 *   - EDK2 MdePkg/Include/Guid/Cper.h
 *   - PCI Express Base Specification, 7.8.4 Advanced Error Reporting Capability
 *
 * The decoder reads every field with explicit little-endian byte accessors and
 * bounds checks, so it does not depend on wheadef.h packing and can be built
 * and unit-tested on any platform.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "out.h"

/* ---------------------------------------------------------------- bytes -- */

static inline uint8_t rd8(const uint8_t *p, size_t o) { return p[o]; }

static inline uint16_t rd16(const uint8_t *p, size_t o)
{
    return (uint16_t)(p[o] | (p[o + 1] << 8));
}

static inline uint32_t rd32(const uint8_t *p, size_t o)
{
    return (uint32_t)p[o] | ((uint32_t)p[o + 1] << 8) |
           ((uint32_t)p[o + 2] << 16) | ((uint32_t)p[o + 3] << 24);
}

static inline uint64_t rd64(const uint8_t *p, size_t o)
{
    return (uint64_t)rd32(p, o) | ((uint64_t)rd32(p, o + 4) << 32);
}

/* Extract bits [hi:lo] */
static inline uint64_t bits(uint64_t v, int hi, int lo)
{
    uint64_t mask = (hi - lo >= 63) ? ~(uint64_t)0 : (((uint64_t)1 << (hi - lo + 1)) - 1);
    return (v >> lo) & mask;
}

static inline int bit(uint64_t v, int n) { return (int)((v >> n) & 1); }

/* ----------------------------------------------------------------- GUID -- */

typedef struct {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t d4[8];
} dr_guid;

dr_guid rdguid(const uint8_t *p, size_t o);
int guid_eq(const dr_guid *a, const dr_guid *b);
int guid_is_zero(const dr_guid *g);
char *guid_str(const dr_guid *g, char buf[40]);

/* Friendly name for well-known GUIDs (notify types, section types, creators,
 * IA32/X64 check structures). NULL if unknown. */
const char *guid_name(const dr_guid *g);
/* Compact name for tables (falls back to guid_name). */
const char *guid_short_name(const dr_guid *g);

/* Well-known GUID values used by the decoders (defined in guids.c). */
extern const dr_guid GUID_SEC_PROC_GENERIC;
extern const dr_guid GUID_SEC_PROC_IA32X64;
extern const dr_guid GUID_SEC_PROC_IPF;
extern const dr_guid GUID_SEC_PROC_ARM;
extern const dr_guid GUID_SEC_MEMORY;
extern const dr_guid GUID_SEC_MEMORY2;
extern const dr_guid GUID_SEC_PCIE;
extern const dr_guid GUID_SEC_PCI_BUS;
extern const dr_guid GUID_SEC_PCI_DEV;
extern const dr_guid GUID_SEC_FW_ERR_REF;
extern const dr_guid GUID_SEC_WHEA_XPF_MCA;
extern const dr_guid GUID_IA32_CACHE_CHECK;
extern const dr_guid GUID_IA32_TLB_CHECK;
extern const dr_guid GUID_IA32_BUS_CHECK;
extern const dr_guid GUID_IA32_MS_CHECK;

/* ------------------------------------------------------------ constants -- */

#define CPER_HEADER_SIZE          128u
#define CPER_DESCRIPTOR_SIZE      72u
#define CPER_SIGNATURE_START      0x52455043u   /* "CPER" */
#define CPER_SIGNATURE_END        0xFFFFFFFFu

/* ------------------------------------------------------------- decoding -- */

typedef struct {
    int hexdump;        /* also hex-dump every section body */
} dr_decode_opts;

/* Section body decoder: data/len is exactly the section body. */
typedef void (*dr_section_fn)(const uint8_t *data, size_t len, int indent);
/* One-line summary of a section, for /l mode. */
typedef void (*dr_summary_fn)(const uint8_t *data, size_t len, char *buf, size_t size);

/* Quick sanity check. Returns 1 if p looks like a CPER record header. */
int cper_looks_valid(const uint8_t *p, size_t len);

/* Decode and print a full record. len = bytes available. */
void cper_decode_record(const uint8_t *p, size_t len, const dr_decode_opts *opts);

/* One-line summary: "<severity> | <notify> | <primary section>: <details>" */
void cper_summary(const uint8_t *p, size_t len, char *buf, size_t size);

/* Header timestamp as "YYYY-MM-DD hh:mm:ss" (empty if not valid). */
void cper_timestamp_str(const uint8_t *p, size_t len, char *buf, size_t size);

const char *cper_severity_str(uint32_t sev);

/* Shared helpers (also used by the Generic Error Status Block decoder). */
int cper_format_timestamp(const uint8_t *t, char *buf, size_t size, int *was_bcd);
void cper_print_guid(int indent, const char *label, const uint8_t *p, size_t off);
void cper_print_fru_text(int indent, const uint8_t *text20);
char *cper_section_flags_str(uint32_t flags, char *buf, size_t size);
/* Decode a section body by type (hex dump if unknown or hexdump != 0). */
void cper_decode_section(const dr_guid *type, const uint8_t *data, size_t len, int indent,
                         int hexdump);
/* Append "<short name>: <details>" for a section. */
void cper_section_summary(const dr_guid *type, const uint8_t *data, size_t len, char *buf,
                          size_t size);

void cper_print_error_status(int indent, const char *label, uint64_t status);
const char *cper_error_status_type(unsigned type);

/* --------------------------------------------------- section decoders -- */

void sec_proc_generic(const uint8_t *d, size_t len, int indent);
void sec_proc_ia32x64(const uint8_t *d, size_t len, int indent);
void sec_proc_arm(const uint8_t *d, size_t len, int indent);
void sec_memory(const uint8_t *d, size_t len, int indent);
void sec_memory2(const uint8_t *d, size_t len, int indent);
void sec_pcie(const uint8_t *d, size_t len, int indent);
void sec_pci_bus(const uint8_t *d, size_t len, int indent);
void sec_pci_dev(const uint8_t *d, size_t len, int indent);
void sec_fw_err_ref(const uint8_t *d, size_t len, int indent);
void sec_whea_xpf_mca(const uint8_t *d, size_t len, int indent);

void sum_proc_generic(const uint8_t *d, size_t len, char *buf, size_t size);
void sum_proc_ia32x64(const uint8_t *d, size_t len, char *buf, size_t size);
void sum_proc_arm(const uint8_t *d, size_t len, char *buf, size_t size);
void sum_memory(const uint8_t *d, size_t len, char *buf, size_t size);
void sum_memory2(const uint8_t *d, size_t len, char *buf, size_t size);
void sum_pcie(const uint8_t *d, size_t len, char *buf, size_t size);
void sum_pci_bus(const uint8_t *d, size_t len, char *buf, size_t size);
void sum_pci_dev(const uint8_t *d, size_t len, char *buf, size_t size);
void sum_whea_xpf_mca(const uint8_t *d, size_t len, char *buf, size_t size);

/* Print "Section body truncated: have N bytes, need M" and return 1 if short. */
int sec_too_short(int indent, size_t have, size_t need);
