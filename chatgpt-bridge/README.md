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
