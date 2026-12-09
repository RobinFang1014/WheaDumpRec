# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning: [Semantic Versioning](https://semver.org/) (see README "版本管理").

## [Unreleased]

## [1.1.1] - 2026-12-09

### Fixed
- AER First Error Pointer: shows `n/a: no uncorrectable error logged` when
  the Uncorrectable Error Status is 0 (was the misleading
  "0 (status bit not set)"), and `stale` when it points at a cleared bit.
  A non-zero Header Log without any UE is noted as possibly stale.
- `/b` and `/g` accept a hex argument with trailing CR/LF or tabs.
- MSVC warning C4132 in guids.c.

### Changed
- PCIe Device ID: Class Code also prints the raw bytes and flags values that
  look shifted by one byte (Revision/Prog-IF/Sub-class copied from config
  0x08-0x0A instead of 0x09-0x0B) for NVMe, AHCI and xHCI, with the likely
  real class code.
- PCIe Device ID: Slot Number prints the raw 16-bit value and warns when the
  reserved bits [2:0] are set.

## [1.1.0] - 2026-11-28

### Added
- `/g <file|hex|->`: decode an ACPI Generic Error Status Block - the format of
  the BERT Boot Error Region and GHES error status blocks, i.e. the data as
  firmware wrote it before Windows converts it to CPER. Section bodies use
  the existing CPER section decoders.
- `/g` consistency checks: entry count vs. Block Status, UE/CE valid bits,
  reserved bits, Data Length vs. entries, Error Data Length overflow, entry
  revision and Timestamp Valid on rev 2.x headers, severity values, Raw Data
  bounds/overlap. Problems are listed at the end; exit code 3.
- `/g` on an ACPI BERT table prints the Boot Error Region address/length and
  the UEFI Shell `dmem` command to dump it.
- `/l` works with `/g`.
- `/b` prints a hint to use `/g` when the input looks like a status block or
  a BERT table; `/g` points to `/b` when given a CPER record.
- Exit codes documented (0 ok, 1 error, 2 usage, 3 /g problems).

### Fixed
- UEFI Shell `dmem` dumps (`... 07-08 ...` separator) lost the second half of
  every line.

## [1.0.1] - 2026-11-28

### Fixed
- Release binaries reported `-dirty` in `dumprec /v`: the original
  Microsoft files (CRLF) were renormalized on Windows checkouts.
  `upstream/**` is now kept byte-exact via `.gitattributes`.

## [1.0.0] - 2026-11-28

First versioned release, rewritten from the Microsoft DumpRec sample
(baseline: tag `upstream-434f600`).

### Added
- Version information: `dumprec /v`, banner on every run, VERSIONINFO
  resource (Explorer > Properties > Details), git describe/commit embedded at
  build time, `-dirty` marking for builds from a modified tree.
- Raw data mode `/b <file|->`: binary CPER, hex text, `hexdump -C`/`xxd`,
  PowerShell `Format-Hex`, Event Viewer XML (`RawData`), Event Viewer
  "In Words" view, UTF-16 text; multiple records per input.
- `/x <hex>`: decode hex given on the command line.
- Default mode reads both `System` (Microsoft-Windows-WHEA-Logger) and
  `Microsoft-Windows-Kernel-WHEA/Errors`, de-duplicates identical records and
  sorts by event time.
- `/l` one-line summary, `/d` section hex dump, `/n <N>` newest N, `/r`
  newest first, `/o <dir>` save records as .bin, `/q`, `/verbose`.
- Section decoders: Processor Generic, IA32/X64 (cache/TLB/bus/MS check,
  context), ARM, Platform Memory, Memory 2, PCI Express (Capability
  structure, full AER incl. severity/mask per bit, First Error Pointer, TLP
  header log decode, Root Error Status/Source ID), PCI/PCI-X bus and
  component, Firmware Error Record Reference, WHEA XPF MCA (Intel/AMD
  MCi_STATUS, MCACOD compound decode, AMD SMCA IPID bank type, MCG_CAP,
  OS recovery info). Unknown sections are hex-dumped.
- Portable decoder core (explicit little-endian parsing, bounds-checked)
  that also builds on Linux for offline analysis and CI.
- CMake build, GitHub Actions (Windows x64/ARM64, Linux, ASan/UBSan),
  golden-output regression tests; bumping VERSION on `main` automatically
  tags the commit and publishes a GitHub Release (manual `v*` tags also work).

### Fixed (relative to the upstream sample)
- Record validation compared `RequiredLength < Length` (inverted) and was
  never called; section bounds check rejected sections ending exactly at the
  record end (`>=` instead of `>`).
- Instruction Set range check tested `ProcessorType` instead of
  `InstructionSet`.
- Severity string lookup compared the severity value with a resource ID, so
  out-of-range severities loaded unrelated strings.
- PCIe, PCI/PCI-X, IA32/X64, IPF, firmware reference, NMI and generic
  sections were recognized but printed nothing.

## [0.0.0-upstream]

- Original sample from microsoft/Windows-classic-samples
  `Samples/Win7Samples/winbase/WHEA/DumpRec` at commit `434f6002`
  (kept unmodified in `upstream/DumpRec`).
