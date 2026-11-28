# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning: [Semantic Versioning](https://semver.org/) (see README "版本管理").

## [Unreleased]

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
