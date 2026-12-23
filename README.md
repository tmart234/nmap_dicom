# nmap_dicom
PR work for nmap dicom

## Upstream rebase (Nmap 7.992+)

Nmap 7.992 shipped rewritten `nselib/dicom.lua` (a full
DIMSE toolkit) and eight new DICOM scripts (`dicom-info`, `dicom-cfind-ls`,
`dicom-cmove`, `dicom-get`, `dicom-store-fuzzer`, `dicom-store-inject`,
`dicom-slowloris`, `dicom-web-enum`). For the release this repo is **rebased
onto that `dicom.lua`** rather than replacing it: the upstream file is taken
verbatim as the base, and our negotiation engine (`associate_extended` and its
PACS-safety machinery), implementation identification (`resolve_vendor_info`),
and private-tag helpers (`parse_tag_spec`, `extract_private_tags`) are added
cleanly on top. Nothing upstream is removed, so all shipped scripts keep
running unchanged against the merged library.

Rather than introducing a duplicate capability enumerator alongside Nmap's
shipped `dicom-info.nse`, this repo **revises `dicom-info.nse` in place** —
replacing its 18+ sequential associations and C-ECHO probe with a
**single-association, zero-DIMSE, PACS-safe** negotiation engine while keeping
full compatibility with `dicom-info.*` script arguments.

## Overview
### Vendor & Version Fingerprinting
The script extracts two fields from the User Information item of the A-ASSOCIATE-AC PDU:

Implementation Class UID (item type 0x52) — a mandatory OID registered to the organization that built the software. Can be looked up in public OID registries (e.g., oid-base.com).
Implementation Version Name (item type 0x55) — an optional 16-character string that often identifies the actual toolkit or product and its version.

#### Toolkit-first resolution:
In practice, device manufacturers (GE, Philips, Siemens) often ship commercial toolkits (DCMTK, MergeCOM3, dcm4che) without overriding the default 0x55 string. Since a pentester cares about the code actually listening on the wire — that's where the CVEs and parser bugs live — the script prioritizes the toolkit identity from 0x55 as the primary vendor. When 0x52 maps to a different organization (e.g., a Philips OID root but DCMTK in the version name), the device manufacturer is surfaced as device_vendor so asset managers can still identify the hardware.

A built-in OID lookup table resolves known vendor roots from 0x52 without requiring network calls to an OID registry. The raw impl_class_uid is printed when verbose is enabled (-v) or when the vendor cannot be identified, as a fallback for manual lookup.

### Native Nmap SSL/TLS Support
The library hooks into Nmap's port.version.service_tunnel property to automatically upgrade connections to SSL/TLS when Nmap's service detection identifies a TLS tunnel. Handles mutual TLS (mTLS) rejection gracefully with an informative hint. Distinguishes dicom vs dicom-tls service names. Includes a heuristic for port 2762 (IANA-registered DICOM TLS) when run without -sV.

### Testing
- Orthanc (dcmtk; PACS), 
- dcm4che-tools (SCP),  
- pynetdicom (SCP), 
- conquest,
- Orthanc with DICOM TLS (stunnel)

## dicom-info

`dicom-info.nse` proposes a curated set of presentation contexts (Verification, Storage SOP classes, Modality Worklist FIND, Patient/Study Root Q/R, Storage Commitment, MPPS, UPS, and Print) in **one A-ASSOCIATE request** (two for the `full` probe; see [Safe on production PACS](#safe-on-production-pacs)) and parses the per-PC result map returned in the A-ASSOCIATE-AC PDU (PS3.8 section 9.3.3.2). Default (`-sC`) output uses compact Title Case fields (`Implementation`, `Max PDU`, `Services`, `Accepted SOP Classes`, `Transfer Syntaxes`, and a deduplicated `Security` summary) keeping default output to ~10-12 lines; `-v` expands full accepted SOP class and transfer syntax lists, raw UIDs, `Probe` details, and `TLS Certificate` metadata, and `-d` lists rejected SOP classes. When an SCP enforces an AE-title allowlist only on Query/Retrieve + Modality Worklist (rejecting a combined association while accepting Verification and Storage), `dicom-info` automatically re-probes without Q/R + MWL so the non-Q/R surface is still enumerated and `Query/Retrieve` is reported as `gated`.

This script upgrades upstream `dicom-info.nse` to the single-association engine while folding in a rich SOP catalogue, DICOM-over-TLS certificate inspection, and a security assessment. Its negotiation engine and identification helpers live in `nselib/dicom.lua` (see [Upstream rebase](#upstream-rebase-nmap-7992)); `dicom-ping` in this repo consumes the same `associate_extended` / `resolve_vendor_info` API and keeps default `-sC` output to 2-4 concise lines (`dicom`, `config`, and single-line `implementation`).

### Ubiquity (old and new devices)

Every presentation context includes **Implicit VR Little Endian** — the one transfer syntax every conformant SCP must support (PS3.5 section 10.1) — so even the oldest modality negotiates at least one context, and fragile legacy SCPs that abort, reset, or reject multi-kilobyte proposals automatically step down to an internal `fragile` profile (36 core SOP classes, Explicit + Implicit VR only) in 4 KB / 16-context batches. The breadth/PDU-size trade-off is controlled by `--script-args dicom-info.probe` (use `--script=+dicom-info` to force against non-standard ports):

| Depth | SOP classes | Storage transfer syntaxes | A-ASSOCIATE-RQ | Use for |
|-------|-------------|---------------------------|----------------|---------|
| `basic` | 1 (`Verification` only) | Implicit + Explicit VR only | ~250 B (1 association) | minimal whisper-quiet fingerprint (matches upstream 7.992 `basic`) |
| `standard` *(default)* | 36 core + 8 single-syntax codec contexts | commonly-negotiated set (Implicit/Explicit, Deflate, JPEG Baseline/Lossless, JPEG2000 lossless+lossy, RLE) | ~7.5 KB (1 association) | everyday scanning + codec enumeration |
| `full` | 81 (36 core **+ 45 long tail**) + 16 single-syntax codec contexts (Multi-frame SC, RT, extended SR, 3D X-Ray/CBCT, spatial registration, UPS, ophthalmic, waveform/ECG/hemodynamic, segmentation, parametric map, whole-slide, legacy retired US/Q-R, ...) | the complete 16-codec matrix incl. JPEG Extended, JPEG-LS (lossless+near-lossless), Explicit VR BE, HTJ2K | ~31 KB, split into two sequential associations (~16 KB + ~15 KB) | exhaustive codec/SOP fingerprinting of modern & legacy devices |

Under `-v` (or whenever a scan is partial or auto-downgraded), `Probe` records the depth, proposed contexts, and associations used.

### Transport & security

Transport adapts to Nmap's `-sV` SSL/TLS detection, port 2762 / `dicom-tls`, or explicit `--script-args dicom.tls=true|false` (with auto-TLS fallback restricted to TLS alert/handshake responses to avoid multi-connection cascades against non-DICOM ports). A deduplicated `Security` block flags terse factual findings derived **purely from the single association** — no DIMSE commands or patient data are ever sent: plaintext vs DICOM-over-TLS transport (no mutual TLS), weak/expired/self-signed TLS certificates, open AE-title access, and unauthenticated Query/Retrieve or Storage acceptance.

The library advertises the Implementation Class UID (`1.2.276.0.7230010.3.0.3.6.7`) and Implementation Version Name (`OFFIS_DCMTK_367`) inherited from upstream Nmap `dicom.lua`, and closes accepted associations cleanly with `A-RELEASE-RQ` so SCPs do not log the scan as an abort. User-facing library script arguments are pruned to `dicom.called_aet`, `dicom.calling_aet`, and `dicom.tls`; internal tuning knobs (`timeout_ms`, `retries`, `backoff_ms`, `max_pcs`, `max_rq_bytes`) are internal defaults overridable via the Lua `opts` table in `associate_extended()`.

### Safe on production PACS

A PACS's association pool (often 10-50 slots) is shared with modalities and workstations, so the library (and therefore `dicom-ping`, `dicom-info`, and `dicom-cfind-ls`) keeps its footprint to one slot per host:

- **One association per host at a time.** `dicom.with_host_lock` (reentrant per coroutine, wrapped across full batches in `dicom.associate_extended`) serializes associations per host IP via an `nmap.mutex` shared across `dicom-ping`, `dicom-info`, and `dicom-cfind-ls`, and caches `associate_extended()` outcomes in `host.registry.dicom` so `dicom-ping` reuses `dicom-info`'s result in `-sC` without a second connection. Upstream `dicom-brute` and `dicom-slowloris` continue to use the preserved upstream `dicom.associate()` / `dicom.do_associate()` APIs verbatim.
- **Back off when the SCP is busy.** An A-ASSOCIATE-RJ with *temporary-congestion* or *local-limit-exceeded* is retried with exponential backoff (2 retries, 2000 ms base backoff). The host lock is held through the backoff, so the wait is real quiet time on the wire. If the SCP stays busy, the scripts report "SCP busy" rather than misreading it as an AE-title check.
- **Bounded A-ASSOCIATE-RQ size.** PS3.8 allows 128 presentation contexts per request, but some older DCMTK builds, GE and embedded modality stacks reject much smaller requests. Larger proposals are split across sequential associations of at most 64 contexts and 16384 bytes by default. Each follow-up association also proposes Verification, because SCPs such as pynetdicom abort a request in which no context is acceptable. If a follow-up association fails, the remaining ones are skipped and `dicom-info` reports `Warning: results are partial`.
- **A-ABORT on every error path.** Once the A-ASSOCIATE-RQ is out, a timeout, an unexpected PDU, a missing A-RELEASE-RP, or a Lua error mid-association sends A-ABORT before the socket closes, so the SCP frees the slot immediately instead of waiting out its ARTIM/idle timer. A-ASSOCIATE-RJ and A-ABORT from the SCP are the exceptions, because the SCP has already ended the association.

Capability-only: `dicom-info` does **not** brute-force AETs or send DIMSE commands. `dicom-info` and `dicom-cfind-ls` declare `dependencies = {"dicom-brute"}`, and `dicom-ping` declares `dependencies = {"dicom-brute", "dicom-info"}`. If the target enforces an AET allowlist, run `dicom-brute` first to learn a valid pair, then pass it via `--script-args dicom.called_aet=<X> dicom.calling_aet=<Y>`.

## dicom-cfind-ls

`dicom-cfind-ls.nse` enumerates studies, series, and instances via DIMSE `C-FIND` (and optionally downloads instances via `C-GET` when `dicom-cfind-ls.save` is set), hardened for production clinical PACS and legacy SCPs:

- **Bounded fan-out & compact output:** Defaults to `level=SERIES` (requesting `StudyDate`/`ModalitiesInStudy`/`StudyDescription` at `STUDY` level and `(0020,1209) NumberOfSeriesRelatedInstances` at `SERIES` level), `max_results=25`, a per-run sub-query cap (50 default, 500 under `-v`), and 40-line listing truncation unless `-v` is set. Automatically switches to `level=IMAGE` when `save` or `private_tags` is set.
- **Single reusable association & sticky fallback:** Runs under `dicom.with_host_lock`, reuses one association across drill-down queries, preserves user `study_date`/`modality` match filters across minimal-tag fallback, remembers rejected private/extended tags to prevent `A-ABORT` storms, retries busy rejects with exponential backoff, caps `C-CANCEL-RQ` drain, and sends `A-ABORT` on error/timeout.
- **PS3.4 Patient Root & automatic fallback:** When `info_model=patient`, queries `PATIENT` level first and supplies `PatientID (0010,0020)` for `STUDY`/`SERIES`/`IMAGE` drill-down; when `info_model` is not pinned and Study Root is rejected, automatically falls back to Patient Root.
- **Legacy & modern dataset parsing:** Handles undefined-length sequences (`0xFFFFFFFF`, including PS3.5 section 6.2.2 `UN` sequences with Implicit-VR items) in both Implicit VR and Explicit VR Little Endian, supports Explicit VR Big Endian (`1.2.840.10008.1.2.2`), reassembles multi-PDU fragmented DIMSE command/data sets in linear time (respecting `max_pdu=0` unlimited), and safely formats binary private tags.
- **Magic-only embedded payload inspection:** Supports `--script-args dicom-cfind-ls.private_tags=true` (common GE/Siemens/Philips/Canon private creator/data blocks at `IMAGE` level) and custom `dicom-cfind-ls.private_tags="00091001:LO;00291010:OB"` specs with Private Creator (`gggg,0010-00FF`) auto-reservation. Inspects private elements and `EncapsulatedDocument` `(0042,0011)` values during both C-FIND and C-GET (`save`) to flag embedded `MZ`/PE executables, ELF, Mach-O, ZIP/JAR, PDF-in-private-tag, shebang scripts (`#!`), and unexpected non-PDF/CDA/STL encapsulated payloads without false positives on large benign clinical binary blobs.
- **Safe `C-GET` downloads:** Negotiates SCP/SCU role selection with uncompressed and compressed transfer syntaxes (JPEG, JPEG2000, JPEG-LS, RLE, HTJ2K, Deflate), writes valid DICOM Part 10 (`.dcm`) files, and creates output directories with Nmap's built-in `lfs.mkdir` rather than spawning a shell.

## DICOM Web script
Detect DICOM-related HTTP endpoints
### Testing
- orthanc
- ohif viewer
