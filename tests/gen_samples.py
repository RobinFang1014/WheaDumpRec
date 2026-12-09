#!/usr/bin/env python3
"""
Generate CPER test records for the dumprec regression tests.

Every record is built field by field from the UEFI spec (Appendix N), the
PCIe Base Spec (AER) and wheadef.h (WHEA_XPF_MCA_SECTION), then written in
one of the input formats dumprec accepts (binary, hex text, hexdump, Event
Viewer XML, Event Viewer "In Words", UTF-16 PowerShell output).

    python3 tests/gen_samples.py          # rewrites tests/samples/*
"""
import os
import struct
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "samples")


def guid(s):
    return uuid.UUID(s).bytes_le


# Section types
SEC_PROC_GENERIC = "9876ccad-47b4-4bdb-b65e-16f193c4f3db"
SEC_IA32X64 = "dc3ea0b0-a144-4797-b95b-53fa242b6e1d"
SEC_ARM = "e19e3d16-bc11-11e4-9caa-c2051d5d46b0"
SEC_MEMORY = "a5bc1114-6f64-4ede-b863-3e83ed7c83b1"
SEC_MEMORY2 = "61ec04fc-48e6-d813-25c9-8daa44750b12"
SEC_PCIE = "d995e954-bbc1-430f-ad91-b44dcb3c6f35"
SEC_PCI_BUS = "c5753963-3b84-4095-bf78-eddad3f9c9dd"
SEC_FW_REF = "81212a96-09ed-4996-9471-8d729c8e69ed"
SEC_XPF_MCA = "8a1e1d01-42f9-4557-9c33-565e5cc3f7e8"
SEC_UNKNOWN = "11223344-5566-7788-99aa-bbccddeeff00"
# Notify types
N_CMC = "2dce8bb1-bdd7-450e-b9ad-9cf4ebd4f890"
N_MCE = "e8f56ffe-919c-4cc5-ba88-65abe14913bb"
N_PCIE = "cf93c01f-1a16-4dfc-b8bc-9c4daf67c104"
N_CPE = "4e292f96-d843-4a55-a8c2-d481f27ebeee"
N_SEA = "9a78788a-bbe8-11e4-809e-67611e5d46b0"
N_BOOT = "3d61a466-ab40-409a-a698-f362d464b38f"
CREATOR_WHEA = "cf07c4bd-b789-4e18-b3c4-1f732cb57131"
CACHE_CHECK = "a55701f5-e3ef-43de-ac72-249b573fad2c"
BUS_CHECK = "1cf3f8b3-c5b1-49a2-aa59-5eef92ffa63c"

SEV_RECOVERABLE, SEV_FATAL, SEV_CORRECTED, SEV_INFO = 0, 1, 2, 3


def ts_binary(y, mo, d, h, mi, s, precise=True):
    return bytes([s, mi, h, 1 if precise else 0, d, mo, y % 100, y // 100])


def ts_bcd(y, mo, d, h, mi, s):
    b = lambda v: ((v // 10) << 4) | (v % 10)
    return bytes([b(s), b(mi), b(h), 0, b(d), b(mo), b(y % 100), b(y // 100)])


def record(sections, severity, notify, timestamp, record_id=0x01DB5A1E00000001, flags=0,
           platform=None):
    """sections: list of (type_guid_str, body_bytes, flags, severity, fru_text)"""
    n = len(sections)
    off = 128 + 72 * n
    descs = b""
    bodies = b""
    for typ, body, sflags, ssev, fru in sections:
        valid = 0
        fru_id = b"\0" * 16
        fru_txt = b"\0" * 20
        if fru:
            valid |= 2
            fru_txt = fru.encode()[:20].ljust(20, b"\0")
        descs += struct.pack("<IIHBBI16s16sI20s", off + len(bodies), len(body), 0x0300, valid, 0,
                             sflags, guid(typ), fru_id, ssev, fru_txt)
        bodies += body
    total = off + len(bodies)
    valid = 0x2 | (0x1 if platform else 0)
    hdr = b"CPER" + struct.pack("<HIHIII", 0x0210, 0xFFFFFFFF, n, severity, valid, total)
    hdr += timestamp
    hdr += guid(platform) if platform else b"\0" * 16
    hdr += b"\0" * 16                       # partition
    hdr += guid(CREATOR_WHEA)
    hdr += guid(notify)
    hdr += struct.pack("<QIQ", record_id, flags, 0)
    hdr += b"\0" * 12
    assert len(hdr) == 128
    rec = hdr + descs + bodies
    assert len(rec) == total
    return rec


# ---------------------------------------------------------------- sections

def pcie_section(seg, bus, dev, fn, vid, did, port_type, ue=0, ue_mask=0, ue_sev=0, ce=0,
                 fep=0, hdrlog=(0, 0, 0, 0), root_status=0, src_id=0, lnksts=0x2105,
                 devsts=0, devctl2=0, class_bytes=bytes([0x00, 0x04, 0x06]), slot_raw=3 << 3,
                 ce_mask=0x0000_2000):
    valid = 0xFF & ~0x10  # no serial number
    v = struct.pack("<QII", valid, port_type, 0x0400)   # version 4.00 (BCD major.minor)
    v += struct.pack("<I", 0x0010_0547)                 # status: cap list; cmd: io/mem/bm/serr
    v += struct.pack("<I", 0)
    # Device ID
    v += struct.pack("<HH3sBBHBBHB", vid, did, class_bytes, fn, dev, seg, bus,
                     bus + 1, slot_raw, 0)
    v += struct.pack("<II", 0, 0)                       # serial
    v += struct.pack("<I", 0x0003_0000)                 # bridge ctl: parity resp + SERR#
    # PCIe capability (60 bytes)
    cap = bytearray(60)
    struct.pack_into("<BBH", cap, 0, 0x10, 0x00, 0x0142 if port_type == 4 else 0x0002)
    struct.pack_into("<I", cap, 4, 0x0000_8002)         # MPS 512
    struct.pack_into("<HH", cap, 8, 0x2937, devsts)     # devctl: CE/NF/F/UR, MPS 256, MRRS 512
    struct.pack_into("<I", cap, 12, 0x1000_0105 | (16 << 4))  # Gen5 x16, port 16
    struct.pack_into("<HH", cap, 16, 0x0040, lnksts)
    struct.pack_into("<H", cap, 0x1A, 0x0040)           # slot status: card present
    struct.pack_into("<H", cap, 0x28, devctl2)
    v += bytes(cap)
    # AER (96 bytes)
    aer = bytearray(96)
    struct.pack_into("<IIIIII", aer, 0, 0x1481_0001, ue, ue_mask, ue_sev, ce, ce_mask)
    struct.pack_into("<I", aer, 0x18, fep | 0x1A0)      # ECRC gen/check capable + MHR cap
    struct.pack_into("<IIII", aer, 0x1C, *hdrlog)
    struct.pack_into("<III", aer, 0x2C, 0x7, root_status, src_id)
    v += bytes(aer)
    assert len(v) == 208, len(v)
    return v


def proc_generic(apic, errtype, op, flags, addr, cpu_eax, brand):
    valid = 0x1FFF & ~(1 << 10) & ~(1 << 11) & ~(1 << 12)
    b = struct.pack("<QBBBBBBH", valid, 0, 2, errtype, op, flags, 2, 0)
    b += struct.pack("<Q", cpu_eax)
    b += brand.encode().ljust(128, b"\0")
    b += struct.pack("<QQQQQ", apic, addr, 0, 0, 0)
    assert len(b) == 192
    return b


def memory_section(pa, node, card, module, bank_group, bank_addr, device, row, col, rank,
                   etype, card_h, mod_h, row_ext=0, chip=0):
    valid = (1 | 2 | 4 | 8 | 0x10 | 0x20 | 0x80 | 0x100 | 0x200 | 0x4000 | 0x8000 | 0x10000 |
             0x20000 | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21))
    err_status = (0x04 << 8) | (1 << 18)         # ERR_MEM, Data
    ext = (row_ext & 3) | ((chip & 7) << 5)
    b = struct.pack("<QQQQ", valid, err_status, pa, 0xFFFFFFFFFFFFFFC0)
    b += struct.pack("<HHHHHHHH", node, card, module, (bank_group << 8) | bank_addr, device,
                     row & 0xFFFF, col, 0)
    b += struct.pack("<QQQ", 0, 0, 0)
    b += struct.pack("<BBHHH", etype, ext, rank, card_h, mod_h)
    assert len(b) == 80
    return b


def memory2_section(pa, node, module, rank, device, row, col, etype, mod_h):
    valid = (1 | 2 | 8 | 0x20 | 0x80 | 0x100 | 0x200 | 0x400 | 0x2000 | (1 << 19))
    b = struct.pack("<QQQQ", valid, (0x04 << 8) | (1 << 21), pa, 0)
    b += struct.pack("<HHHH", node, 0, module, 0)
    b += struct.pack("<IIIII", device, row, col, rank, 0)
    b += struct.pack("<BBBB", 0, etype, 0, 0)
    b += struct.pack("<QQQII", 0, 0, 0, 0, mod_h)
    assert len(b) == 96
    return b


def xpf_mca_amd(cpu, apic, bank, status, addr, misc, ipid, synd, version=3):
    b = struct.pack("<IIQI", version, 2, 0x0000_1234_5678_9ABC, cpu)
    b += struct.pack("<QQI", 0x5, 0xFFFFF80012345678, bank)   # MCG_STATUS RIPV|MCIP
    b += struct.pack("<QQQII", status, addr, misc, 10, apic)
    regs = [ipid, synd, 0x0000_0001_0000_01E5, 0, 0, 0xD010_0000_0100_0000, 0, 0, 0, 0x3]
    regs += [0] * (24 - len(regs))
    b += struct.pack("<24Q", *regs)
    b += struct.pack("<Q", 0x0000_0000_0F00_0C1C)              # MCG_CAP: 28 banks, CMCI/SER...
    b += struct.pack("<IIBBBBHHI", 0, 0, 0, 0, 0, 0, 0, 0, 0)  # recovery info
    assert len(b) == 0x124, hex(len(b))
    return b


def xpf_mca_intel(cpu, apic, bank, status, addr, misc):
    b = struct.pack("<IIQI", 2, 1, 0x0000_0042_0000_0001, cpu)
    b += struct.pack("<QQI", 0x7, 0xFFFFF80087654321, bank)
    b += struct.pack("<QQQII", status, addr, misc, 0, apic)
    b += b"\0" * (24 * 8)
    b += struct.pack("<Q", 0x0000_0000_0100_0C16)
    return b


def ia32x64_section(apic, eax, peis, ctxs):
    valid = 1 | 2 | (len(peis) << 2) | (len(ctxs) << 8)
    b = struct.pack("<QQ", valid, apic)
    b += struct.pack("<QQQQQQ", eax, 0x00200800, 0x7FFAF3BF, 0xBFEBFBFF, 0, 0)
    for typ, check, target, ip in peis:
        b += guid(typ) + struct.pack("<QQQQQQ", 0x13, check, target, 0, 0, ip)
    for ctype, msr, regs in ctxs:
        arr = struct.pack("<%dQ" % len(regs), *regs)
        b += struct.pack("<HHIQ", ctype, len(arr), msr, 0) + arr
    return b


def arm_section():
    b = struct.pack("<IHHIB3sQQII", 0x7, 2, 1, 0, 1, b"\0\0\0", 0x81000100, 0x410FD4F1, 1, 0)
    # error info 0: cache, data read, L1, corrected, PA valid
    cache_info = (0x7 | 0x10) | (1 << 16) | (3 << 18) | (1 << 22) | (1 << 26)
    b += struct.pack("<BBHBHBQQQ", 0, 32, 0x17, 0, 0, 0x1, cache_info, 0, 0x8_0000_1040)
    # error info 1: bus, time out, external memory access
    bus_info = (0x1 | 0x2 | 0x100 | 0x200) | (2 << 16) | (1 << 18) | (1 << 31)
    b += struct.pack("<BBHBHBQQQ", 0, 32, 0x14, 2, 0, 0x2, bus_info, 0, 0x4000_0000)
    # context: AArch64 EL1, 16 bytes
    b += struct.pack("<HHI", 0, 5, 16) + struct.pack("<QQ", 0xFFFF800010001000, 0x3C5)
    b = b[:8] + struct.pack("<I", len(b)) + b[12:]
    return b


def pci_bus_section():
    return struct.pack("<QQHHIQQQQQQ", 0x1FF, (0x16 << 8) | (1 << 16), 6, (0x00 << 8) | 0x40, 0,
                       0xFED00000, 0xDEADBEEF, 1 << 56, 0x4000, 0x4100, 0)


# ------------------------------------- ACPI Generic Error Status Block

def gesb_entry(typ, body, esev, rev=0x0300, valid=None, flags=1, fru=None, ts=None,
               elen=None):
    """Generic Error Data Entry (ACPI Table 18.12)."""
    if valid is None:
        valid = (4 if (rev >> 8) >= 3 and ts else 0) | (2 if fru else 0)
    fru_txt = (fru or "").encode()[:20].ljust(20, b"\0")
    e = struct.pack("<16sIHBBI16s20s", guid(typ), esev, rev, valid, flags,
                    len(body) if elen is None else elen, b"\0" * 16, fru_txt)
    if (rev >> 8) >= 3:
        e += ts or b"\0" * 8
    return e + body


def gesb(entries, sev, status=None, raw=b"", raw_off=None, dlen=None, pad_to=0):
    """Generic Error Status Block (ACPI Table 18.11)."""
    data = b"".join(entries)
    if status is None:
        status = (1 if sev in (SEV_RECOVERABLE, SEV_FATAL) else 2) | (len(entries) << 4)
    off = 20 + len(data) if raw_off is None else raw_off
    hdr = struct.pack("<IIIII", status, off if raw else 0, len(raw),
                      len(data) if dlen is None else dlen, sev)
    blk = bytearray(hdr + data)
    if raw:
        if off + len(raw) > len(blk):
            blk += b"\0" * (off + len(raw) - len(blk))
        blk[off:off + len(raw)] = raw
    if pad_to > len(blk):
        blk += b"\0" * (pad_to - len(blk))
    return bytes(blk)


def acpi_bert_table(region_len, region_addr):
    t = bytearray(b"BERT" + struct.pack("<IB", 48, 1) + b"\0" + b"OEMID " + b"TABLEID " +
                  struct.pack("<I4sI", 1, b"TEST", 1) + struct.pack("<IQ", region_len, region_addr))
    t[9] = (-sum(t)) & 0xFF
    return bytes(t)


def dmem_dump(b, base):
    out = ["Memory Address %016X %X Bytes" % (base, len(b))]
    for o in range(0, len(b), 16):
        c = b[o:o + 16]
        h = " ".join("%02X" % x for x in c[:8])
        if len(c) > 8:
            h += "-" + " ".join("%02X" % x for x in c[8:])
        a = "".join(chr(x) if 0x20 <= x < 0x7f else "." for x in c)
        out.append("  %08X: %-47s  *%s*" % (base + o, h, a))
    return "\r\n".join(out) + "\r\n"


# ------------------------------------------------------------- writers

def hexstr(b):
    return b.hex().upper()


def hexdump_c(b):
    lines = []
    for o in range(0, len(b), 16):
        chunk = b[o:o + 16]
        h = " ".join("%02x" % x for x in chunk[:8])
        h2 = " ".join("%02x" % x for x in chunk[8:])
        asc = "".join(chr(x) if 0x20 <= x < 0x7f else "." for x in chunk)
        lines.append("%08x  %-23s  %-23s  |%s|" % (o, h, h2, asc))
    return "\n".join(lines) + "\n"


def format_hex_ps(b):
    lines = ["", "           Path: C:\\temp\\whea.bin", "",
             "           00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F", ""]
    for o in range(0, len(b), 16):
        chunk = b[o:o + 16]
        h = " ".join("%02X" % x for x in chunk)
        asc = "".join(chr(x) if 0x20 <= x < 0x7f else "." for x in chunk)
        lines.append("%08X   %-47s  %s" % (o, h, asc))
    return "\r\n".join(lines) + "\r\n"


def words_view(b):
    b = b + b"\0" * (-len(b) % 4)
    lines = []
    for o in range(0, len(b), 32):
        words = [struct.unpack_from("<I", b, o + i)[0] for i in range(0, min(32, len(b) - o), 4)]
        lines.append("%04x: " % o + " ".join("%08x" % w for w in words))
    return "Binary data:\n\nIn Words\n\n" + "\n".join(lines) + "\n"


def event_xml(event_id, recno, raw):
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Microsoft-Windows-WHEA-Logger' Guid='{c26c4f3c-3f66-4e99-8f8a-39405cfed220}'/>"
            "<EventID>%d</EventID><Version>0</Version><Level>3</Level><Task>0</Task>"
            "<Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-11-20T02:22:33.1234567Z'/>"
            "<EventRecordID>%d</EventRecordID><Channel>System</Channel><Computer>BRH-SUT01</Computer>"
            "</System><EventData><Data Name='ErrorSource'>4</Data><Data Name='ApicId'>0</Data>"
            "<Data Name='Length'>%d</Data><Data Name='RawData'>%s</Data></EventData></Event>"
            % (event_id, recno, len(raw), hexstr(raw)))


def write(name, data, mode="wb"):
    path = os.path.join(OUT, name)
    with open(path, mode) as f:
        f.write(data)
    print("wrote", path, len(data))


def main():
    os.makedirs(OUT, exist_ok=True)
    T = ts_binary(2026, 11, 20, 2, 22, 33)

    # 1. PCIe AER uncorrectable: Completion Timeout at a root port, MRd 64-bit header log
    pcie_ue = record([(SEC_PCIE, pcie_section(
        0, 0x3A, 0x01, 0x1, 0x1022, 0x14AB, 4,
        ue=(1 << 14) | (1 << 20), ue_mask=0x0040_0000, ue_sev=0x0046_2030, fep=14,
        hdrlog=(0x2000_0001, 0x3A09_00FF, 0x0000_0080, 0xF000_1000),
        root_status=0x0800_0004 | 0x20, src_id=0x3A09_0000, devsts=0x000A,
        devctl2=0x0006), 1, SEV_RECOVERABLE, None)],
        SEV_RECOVERABLE, N_PCIE, T, record_id=0x01DB5A1E00000010)
    write("pcie_aer_ue.bin", pcie_ue)

    # 2. PCIe AER correctable: Receiver Error + Bad TLP at an endpoint, as plain hex text
    pcie_ce = record([(SEC_PCIE, pcie_section(
        0, 0x41, 0x00, 0x0, 0x15B3, 0x1021, 0, ce=(1 << 0) | (1 << 6),
        devsts=0x0001, lnksts=0x2084), 1, SEV_CORRECTED, None)],
        SEV_CORRECTED, N_PCIE, T, record_id=0x01DB5A1E00000011)
    write("pcie_aer_ce.txt", (hexstr(pcie_ce) + "\n").encode())

    # 3. Event Viewer XML with two WHEA-Logger events: corrected memory + PCIe CE
    mem = record([(SEC_MEMORY, memory_section(0x0000_0040_1234_5000, 1, 3, 7, 2, 1, 4,
                                              0x1A2B3, 0x3F8, 1, 2, 0x0010, 0x0027, row_ext=1,
                                              chip=2),
                   1, SEV_CORRECTED, "DIMM_P1_C3")],
                 SEV_CORRECTED, N_CMC, ts_binary(2026, 11, 21, 8, 0, 5),
                 record_id=0x01DB5A1E00000020)
    xml = ("<?xml version='1.0' encoding='utf-8'?>\n<Events>\n" + event_xml(47, 1201, mem) + "\n" +
           event_xml(17, 1202, pcie_ce) + "\n</Events>\n")
    write("eventviewer_two_events.xml", xml.encode())

    # 4. AMD MCE: Processor Generic + XPF MCA (UMC bank, UC) + Memory, binary
    st = ((1 << 63) | (1 << 61) | (1 << 60) | (1 << 59) | (1 << 58) | (1 << 57) | (1 << 53) |
          (1 << 45) | (0x08 << 16) | 0x009F)
    mce = record([
        (SEC_PROC_GENERIC, proc_generic(0x40, 0x04, 1, 0x0, 0x0000_0010_ABCD_E000,
                                         0x00B00F21, "AMD EPYC 9965 192-Core Processor"),
         0, SEV_FATAL, None),
        (SEC_XPF_MCA, xpf_mca_amd(64, 0x40, 17, st, 0x0000_0001_2345_6780 | (6 << 56),
                                  0xD01A_0FFF_0100_0000, (0x0096 << 32) | (0x0000 << 48) | 0x0015_0000,
                                  0x0000_ABCD_0000_0000), 1, SEV_FATAL, None),
        (SEC_MEMORY, memory_section(0x0000_0010_ABCD_E000, 0, 5, 0, 1, 2, 6, 0x0BEEF, 0x120, 0, 3,
                                    0x0011, 0x0031), 0, SEV_FATAL, "DIMM_P0_F0"),
    ], SEV_FATAL, N_MCE, ts_binary(2026, 11, 22, 13, 45, 0, precise=False),
        record_id=0x01DB5A1E00000030, platform="aabbccdd-1122-3344-5566-778899aabbcc")
    write("amd_mce_umc.bin", mce)

    # 5. IA32/X64 section with a cache check + bus check + MSR context, as hexdump -C
    ia = record([(SEC_IA32X64, ia32x64_section(
        0x22, 0x000806F8,
        [(CACHE_CHECK, (0xFF) | (2 << 16) | (3 << 18) | (2 << 22) | (1 << 26), 0x7_FFF0_0040,
          0xFFFFF801_2233_4455),
         (BUS_CHECK, 0x7FF | (1 << 16) | (3 << 18) | (3 << 22) | (1 << 30) | (1 << 32),
          0xFED4_0000, 0)],
        [(1, 0x401, [0xBE00_0000_0080_0400, 0x0000_0007_FFF0_0040, 0x86])]),
        1, SEV_RECOVERABLE, None)], SEV_RECOVERABLE, N_MCE, T, record_id=0x01DB5A1E00000040)
    write("intel_ia32x64_hexdump.txt", hexdump_c(ia).encode())

    # 6. Intel XPF MCA SRAR (data load), PowerShell Format-Hex output
    st_i = ((1 << 63) | (1 << 61) | (1 << 60) | (1 << 59) | (1 << 58) | (1 << 56) | (1 << 55) |
            (0x0010 << 16) | 0x0134)
    intel = record([(SEC_XPF_MCA, xpf_mca_intel(3, 0x6, 1, st_i, 0x0000_0002_3456_7000, 0x86),
                     1, SEV_RECOVERABLE, None)], SEV_RECOVERABLE, N_MCE, T,
                   record_id=0x01DB5A1E00000041)
    write("intel_mca_srar_formathex.txt", format_hex_ps(intel).encode())

    # 7. ARM processor error (SEA), binary
    arm = record([(SEC_ARM, arm_section(), 1, SEV_RECOVERABLE, None)], SEV_RECOVERABLE, N_SEA,
                 T, record_id=0x01DB5A1E00000050)
    write("arm_processor.bin", arm)

    # 8. Memory 2 section, BCD timestamp (Linux-style firmware), CPE
    m2 = record([(SEC_MEMORY2, memory2_section(0x0000_0008_8000_0000, 1, 9, 3, 12, 0x2_0001,
                                               0x7F, 13, 0x0045), 1, SEV_CORRECTED, None)],
                SEV_CORRECTED, N_CPE, ts_bcd(2026, 11, 23, 23, 59, 58),
                record_id=0x01DB5A1E00000060)
    write("memory2_bcd_time.bin", m2)

    # 9. Event Viewer "Binary data - In Words" view of a PCI bus error
    pb = record([(SEC_PCI_BUS, pci_bus_section(), 1, SEV_RECOVERABLE, None)], SEV_RECOVERABLE,
                N_CPE, T, record_id=0x01DB5A1E00000070)
    write("pci_bus_inwords.txt", words_view(pb).encode())

    # 10. Two records concatenated with junk around them + unknown section type
    unk = record([(SEC_UNKNOWN, bytes(range(40)), 1, SEV_INFO, None),
                  (SEC_FW_REF, struct.pack("<BB6sQ16s", 2, 1, b"\0" * 6, 0x1122334455667788,
                                           guid("01234567-89ab-cdef-0123-456789abcdef")),
                   0, SEV_INFO, None)],
                 SEV_INFO, N_BOOT, T, record_id=0x01DB5A1E00000080, flags=0x4)
    write("concat_two_records.bin", b"JUNK\x00\x01" + unk + b"\xff" * 7 + m2 + b"TAIL")

    # 11. PowerShell (UTF-16LE) output: Get-WinEvent ... | % { $_.Properties[..].Value hex }
    ps = "PS C:\\> $raw | Format-Hex\r\n" + hexstr(pcie_ue) + "\r\n"
    write("powershell_utf16.txt", b"\xff\xfe" + ps.encode("utf-16-le"))

    # 12. Truncated record (only first 300 bytes of the MCE)
    write("truncated_record.bin", mce[:300])

    # 13. UEFI Shell dmem dump of a CPER record (for /b)
    write("uefi_dmem_cper.txt", dmem_dump(pcie_ue, 0x67D7E000).encode())

    # 13b. Endpoint correctable error with a one-byte-shifted Class Code (NVMe 010802
    #      stored as rev/prog-if/sub-class) and a Slot Number with reserved bits set
    nv = record([(SEC_PCIE, pcie_section(
        0, 0x22, 0x00, 0x0, 0x1C5C, 0x2069, 0, ce=(1 << 6) | (1 << 13), devsts=0x0009,
        lnksts=0x1045, class_bytes=bytes([0x00, 0x02, 0x08]), slot_raw=0x99BE),
        1, SEV_CORRECTED, None)], SEV_CORRECTED, N_PCIE, T, record_id=0x01DB5A1E00000012)
    write("pcie_ce_shifted_classcode.bin", nv)

    # ---- Generic Error Status Blocks (decoded with /g) ----
    # 14. BERT Boot Error Region: fatal Surprise Down at a root port, revision 3.0 entry
    #     with timestamp, region padded to 1 KiB with zeros
    sd = pcie_section(0, 0x3A, 0x01, 0x1, 0x1022, 0x14AB, 4, ue=1 << 5, ue_sev=0x0046_2030,
                      fep=5, root_status=0x0000_0054, src_id=0x3A09_0000, lnksts=0x0105,
                      devsts=0x0004)
    write("gesb_bert_pcie_fatal.bin",
          gesb([gesb_entry(SEC_PCIE, sd, SEV_FATAL, ts=ts_binary(2026, 11, 27, 22, 10, 3))],
               SEV_FATAL, pad_to=1024))

    # 15. GHES status block as printed by UEFI Shell dmem: corrected memory error,
    #     revision 2.1 entry (64-byte header, no timestamp) + 16 bytes of raw data
    m = memory_section(0x0000_0021_8765_4000, 0, 2, 3, 1, 0, 9, 0x1234, 0x80, 0, 2, 0x0012, 0x0033)
    g = gesb([gesb_entry(SEC_MEMORY, m, SEV_CORRECTED, rev=0x0201, fru="DIMM_P0_C2")],
             SEV_CORRECTED, raw=bytes(range(0xA0, 0xB0)))
    write("gesb_ghes_mem_dmem.txt", dmem_dump(g, 0x7F8A5018).encode())

    # 16. Malformed block - typical firmware mistakes:
    #     entry count 2 but one entry, Error Data Length 16 bytes too long,
    #     Timestamp Valid on a rev 2.1 entry, Raw Data overlapping the entries
    bad = gesb([gesb_entry(SEC_MEMORY, m, SEV_CORRECTED, rev=0x0201, valid=0x4, elen=len(m) + 16)],
               SEV_CORRECTED, status=0x2 | (2 << 4), raw=b"\xEE" * 16, raw_off=100,
               dlen=64 + len(m))
    write("gesb_bad_lengths.bin", bad)

    # 17. Empty BERT region (no error since last boot)
    write("gesb_empty_region.bin", b"\0" * 256)

    # 18. The ACPI BERT table itself (points at the region)
    write("bert_table.bin", acpi_bert_table(0x1000, 0x67D7E000))


if __name__ == "__main__":
    main()
