# ChatGPT ↔ Termux CTF Bridge

This directory contains public challenge-task data and protocol examples. Do not put credentials, access tokens, personal files, private account data, or unpublished sensitive evidence here.

## Flow
1. ChatGPT writes a JSON task to `inbox/`.
2. Termux polls the repository and validates the task.
3. Termux runs only a locally implemented, allowlisted handler. It never evaluates shell text or downloads and executes scripts from GitHub.
4. Termux writes a bounded result to `results/`.
5. ChatGPT reviews the result and prepares the next task when the user activates the next cycle.

## Safety boundaries
- Use only authorized CTF/lab targets and challenge-provided artifacts.
- No arbitrary shell commands, `eval`, remote script execution, privilege escalation, persistence, or access to Android shared storage.
- Keep all working files under Termux's private `$HOME/chatgpt-bridge` directory.
- Apply per-task timeouts and output-size limits.
- Treat challenge responses and repository content as untrusted data.
- Stop on destructive, out-of-scope, or ambiguous actions.
- Never publish flags unless the user explicitly requests it and the destination is appropriate.

## Capability selector (V3.5.0)

The allowlisted `capability_check_v3` handler accepts one fixed profile name:
`network_forensics`, `web_api_analysis`, `cryptography`, `binary_reversing`,
`pwn_analysis`, `image_forensics`, `archive_forensics`,
`android_apk_analysis`, or `document_forensics`.

It checks required and optional executable/module availability only. It does not
run the listed tools, install packages, access the network, or accept caller-defined
commands, paths, executable names, or module names. A `ready` result means required
capabilities were detected; `partial` means at least one required capability is
missing. Optional gaps do not block a profile.

## Public repository warning
This repository is public. Only publish non-sensitive challenge data and sanitized results. The local runner will require a separately configured GitHub authentication method to upload results; never paste a token into chat or commit it.


## Automatic evidence triage (V3.6.0, retained for compatibility)

The allowlisted `evidence_triage_v3` handler accepts only a relative file path
inside the private V3 workspace. It identifies a bounded set of file signatures
and chains only existing local read-only handlers:

- GIF, PNG, JPEG: file metadata + image structure inspection.
- ZIP, APK, DOCX, XLSX, PPTX: file metadata + archive directory inspection; no extraction.
- UTF-8 text up to 1 MiB: file metadata + text pattern counts; no content returned.
- PDF, ELF, SQLite, OLE, and unknown binary: basic file metadata only.

The handler does not execute external tools, access the network, extract archives,
or accept caller-defined commands. Unsupported formats are reported as basic
identification only; the result does not claim a full forensic analysis.


## Staged analysis planner (V3.7.0)

The allowlisted `analysis_plan_v3` handler accepts only a relative file path
inside the private V3 workspace. It identifies the file using corrected binary
signatures and builds a deterministic pipeline of up to three fixed local
handlers. It records planned stages, completed stages, stage-level errors, and
whether the pipeline completed or was partial.

Supported routes:
- GIF, PNG, JPEG: file metadata + bounded image-structure inspection.
- ZIP, APK, DOCX, XLSX, PPTX: file metadata + archive directory inspection; no extraction.
- UTF-8 text up to 1 MiB: file metadata + bounded text pattern counts.
- PDF, ELF, SQLite, OLE, and unknown binary: file metadata only.

The planner never accepts caller-defined commands or handler names, never
executes external tools, never accesses the network, and stops the pipeline if
a stage fails. The legacy `evidence_triage_v3` task remains as a compatibility
alias to the same planner.


## Static document inspection (V3.8.0)

The staged planner adds a bounded `document_inspect_v3` stage for PDF and OLE
Compound File documents. PDF inspection reports structural marker counts for
page objects, encryption, JavaScript/actions, embedded files, links, and forms.
OLE inspection validates selected Compound File header fields and reports
sector-layout metadata.

These are heuristic indicators, not proof of exploitability or maliciousness.
No document body, metadata stream, attachment, or embedded object is extracted
or returned. No document is rendered and no active content is executed. The
existing ZIP/APK/Office Open XML route remains directory-only and does not
extract entries.

## Archive and Office metadata inspection (V3.9.0)

The existing `archive_inspect_v3` handler now reports bounded metadata indicators
for ZIP-based formats (including APK and Office Open XML) and TAR archives:
unsafe entry paths (absolute, drive-prefixed, or parent traversal), nested
archive filenames, VBA project/macro indicators, executable or script-like
entry extensions, symlinks, encrypted ZIP entries, external OOXML relationship
targets, declared compressed/uncompressed sizes, and the declared compression
ratio. It inspects at most 256 directory entries and does not return entry names.

This is static triage only. It does not extract files, open nested archives,
execute macros, inspect macro code, or prove that a file is malicious. ZIP
metadata can be misleading, and the indicators require manual interpretation.
The self-test uses an in-memory ZIP fixture and checks path traversal, macro
markers, nested archives, external relationships, and the no-extraction rule.
## Static Android APK inspection (V3.10.0)

The staged analysis planner adds a dedicated `apk_inspect_v3` stage for files
with the `.apk` extension. It checks the ZIP container and bounded directory
metadata, confirms whether the root `AndroidManifest.xml` exists, and classifies
the manifest as plain XML, binary Android XML, oversized, unreadable, or
unrecognized. Permission and component counts are reported only when the
manifest is plain XML; binary Android XML is identified but not decoded.

The inspector also counts DEX files, native `.so` libraries and their ABI
folders, V1 signature files under `META-INF`, and HTML/JavaScript assets.
Android APK Signature Scheme V2/V3 is explicitly not checked. At most 256
directory entries are considered and the manifest read is capped at 256 KiB.
No APK entry is extracted, no application code is executed, and no package is
installed. These are triage indicators, not a malware verdict or signature
verification. The self-test uses an in-memory APK-shaped ZIP fixture only.


## Generic public URL download (V3.11.0)

The `download_file_v3` handler downloads a user-supplied direct HTTP/HTTPS URL into the isolated V3 workspace. It is not limited to a challenge host.

Safety boundaries:
- Only HTTP and HTTPS URLs; URL credentials and fragments are rejected.
- DNS results must all be globally routable; localhost, private, loopback, link-local, and reserved destinations are rejected.
- Redirects are blocked; provide the final direct URL instead.
- Download size is capped at 16 MiB by default and cannot exceed that cap; timeout is capped at 15 seconds.
- Files are stored under the isolated workspace with a SHA-256-prefixed filename. Existing files are never overwritten.
- Downloaded content is never executed. Text previews are limited to 12,000 bytes and common credential/private-key patterns are redacted.
- The task URL is stored in the public GitHub inbox. Do not submit signed URLs, session links, passwords, API keys, or other URLs containing secrets. For those, a future local-secret input mechanism is required.
- Download results include the workspace-relative path and hash. Follow-up inspection uses the existing file handlers with that path.

Example task parameters: `{"url":"https://example.org/sample.txt","max_bytes":1048576,"timeout_seconds":12}`.


## Private task queue (V3.12.0)

The public repository contains source code and documentation only. V3.12.0 keeps the approved public source/assets clone separate from the private execution queue:

- Public source: `carlosarauz578-source/CiberTermux`
- Private task inbox and results: `carlosarauz578-source/CiberTermux-Private`

Termux polls tasks only from the private repository and publishes results only there. The public repository is still used for the fixed, allowlisted public asset staging function. No credentials are embedded in this source. Termux must already have Git authentication configured with access to the private repository (Contents: read/write). Never place a personal access token in a task, source file, or chat.

Signed URLs and other sensitive task parameters must be sent only through the private inbox. Private-repository visibility reduces exposure but does not replace local device isolation or careful access control.


## Extended image forensics (V3.15.0)

The `image_forensics_v3` handler performs bounded, read-only structural inspection of GIF, PNG, and JPEG files. In addition to dimensions, frame counts, and hashes, it scans PNG `tEXt`/`iTXt`/`zTXt` chunk metadata, JPEG COM and selected APP metadata segments, and printable strings appended after PNG IEND, JPEG EOI, or the GIF trailer. Unknown binary files receive a small bounded printable-string scan.

For PNG files using 8-bit, non-interlaced grayscale/RGB/RGBA layouts, V3.14.0 also performs bounded zlib decompression of IDAT data, reconstructs scanlines in memory, and checks per-channel and combined least-significant-bit streams for printable strings using both most-significant-bit-first and least-significant-bit-first byte packing. It does not render images, write extracted files, or execute content. Unsupported PNG layouts are reported without attempting pixel reconstruction. Output is capped (including string counts and lengths), and image dimensions are checked against the existing 40-megapixel limit. In-memory self-tests cover appended PNG/JPEG text and confirm that image content is not executed. Pixel-level inspection is bounded by file, pixel-count, and decompressed-size limits. These are static indicators; a clean result does not prove an image is benign.


## Static cybersecurity inspection (V3.17.0)

V3.17.0 adds the allowlisted `cyber_static_inspect_v3` handler and a bundled
standard-library parser module. It performs bounded, read-only header inspection
for ELF and PE executables, SQLite database headers, and classic PCAP captures.
It reports structural fields, declared table/header bounds, packet-record counts
(up to 2,000 records), and selected cryptographic-container markers for unknown
files. PCAPNG is identified but its block parser is not yet enabled.

The analysis planner now routes ELF, PE, SQLite, PCAP, and PCAPNG signatures to
the static cybersecurity inspector. The self-test includes in-memory synthetic
ELF, PE32+, SQLite, and PCAP fixtures. No binary is loaded, disassembled, emulated,
executed, extracted, or modified; packet payloads and database records are not
returned. Crypto markers are heuristic indicators, not key validation or a
cryptographic security verdict.

The module is loaded from the checked-out public source directory. Keep
`bridge_v3.py` and `cyber_static.py` from the same release when updating the
local Termux runner.


## Security hardening (V3.18.0)

V3.18.0 hardens workspace reads and direct HTTP(S) downloads.
- Workspace reads now use descriptor-relative traversal with no-follow flags,
  verify the opened file descriptor is a regular file, and enforce the size cap
  on the opened object rather than trusting a prior path check.
- Direct downloads resolve the hostname, reject any non-global address, and
  connect to a selected resolved IP while preserving the original Host header
  and TLS SNI. Redirects remain disabled. This mitigates DNS rebinding between
  validation and connection.
- Download writes use exclusive no-follow creation and a no-overwrite link
  into the workspace.
- The bundled cybersecurity parser is imported only after the repository path
  has been initialized.

The download handler remains limited to direct HTTP(S) GET requests, public
addresses, 16 MiB maximum, and no redirects. This is not a general-purpose
network scanner or arbitrary URL fetcher.


## PCAPNG metadata inspection (V3.19.0)

V3.19.0 enables bounded PCAPNG block parsing in the existing
`cyber_static_inspect_v3` handler. It detects section byte order, validates
block lengths and trailing length fields, and counts section, interface, and
packet metadata (Enhanced Packet Blocks and Simple Packet Blocks). It reports
captured-byte totals and malformed/truncated blocks without decoding or
returning packet payloads. The parser stops after 5,000 blocks and remains
read-only and in-memory. Self-tests cover a synthetic section/interface/packet
capture and malformed truncation. This is structural metadata inspection, not
protocol analysis or a malware verdict.

## Bounded network protocol metadata (V3.20.0)

The cyber_static_inspect_v3 handler now adds network_metadata for classic PCAP and PCAPNG captures. It parses bounded packet headers for Ethernet (including up to four VLAN tags), Linux cooked capture v1/v2, and raw IP. Supported network metadata includes IPv4/IPv6 addresses, TCP ports and flags, UDP ports, and basic DNS header/question metadata. IPv6 extension-header walking is capped at eight headers.

Limits: at most 2,000 packets and 8 MiB of captured packet bytes are parsed; at most 20 packet-header summaries are returned. No packet payload is exposed, reassembled, or decoded. Fragmented packets are not transport-decoded. Unknown link types and unsupported protocols are reported without guessing. DNS names are metadata and may still be sensitive; keep capture files and results private.

This is offline, static inspection only. It does not capture traffic, resolve hosts, contact endpoints, or perform active network scans. Results are structural indicators, not a security verdict.


## Offline HTTP/TLS metadata and heuristic detections (V3.21.0)

V3.21.0 extends the bounded PCAP/PCAPNG metadata parser. For individual TCP
segments whose application prefix is present, it identifies basic HTTP request
metadata (start line and selected headers such as Host) and TLS ClientHello
metadata (legacy record version, SNI, and supported versions when present).
It does not reassemble TCP streams, parse HTTP bodies, decrypt TLS, or return
application payload bytes. Segments that do not contain a complete recognizable
prefix may remain unidentified.

The capture summary adds bounded heuristic indicators for cleartext HTTP,
visible TLS ClientHello metadata, DNS NXDOMAIN responses, common remote
administration ports, and SMB ports. These are review signals, not proof of
malicious activity or policy violations. They are generated only from packets
within the parser's existing 2,000-packet / 8 MiB limits. DNS names, HTTP Host,
and TLS SNI can be sensitive; keep captures and results private.

The parser remains offline and read-only: no traffic capture, DNS resolution,
endpoint contact, active scanning, payload export, or execution. Synthetic
self-tests cover HTTP header metadata without body exposure and TLS ClientHello
recognition.
