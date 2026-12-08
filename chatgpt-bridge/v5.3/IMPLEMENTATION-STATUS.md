# V5.3 implementation status and deployment gate

V5.3 is a development branch. Its executor and secure-intake modules are prototypes under review; they are **not yet wired into the V5 worker, transport, Android receiver, or installer**. Do not install these files manually or point the live V5.1/V5.2 worker at them.

## Completed in this branch

- Disk-backed stdout/stderr executor prototype: output is streamed to files, SHA-256 hashed, and represented by bounded previews. It avoids holding multi-megabyte console output in RAM.
- Explicit execution ceiling raised from 600 seconds to 3600 seconds. It is intentionally not infinite: Android process lifetime, device resources, task lease renewal, and transport health still impose practical limits.
- HTTPS intake prototype connects to the exact IP it validated while using the hostname for TLS SNI and certificate verification. Every redirect is revalidated and pinned again. It bypasses environment proxies to avoid an unvalidated proxy destination.
- A configurable host allowlist is available via `CTF_BRIDGE_ALLOWED_DOWNLOAD_HOSTS`. If unset, any globally routable HTTPS host is eligible; local/private/reserved addresses are blocked. For CTF-only operation, set the allowlist to the challenge platform host(s).
- ClamAV outcomes remain distinct; no detection is not a guarantee of safety.
- Read-only Android receiver audit script is provided. It reports file type, permissions, hash, and current target without modifying it.

## Still required before activation

1. Integrate executor artifact files with the worker: publish stdout/stderr as TXT attachments, then Markdown report, then JSON manifest last.
2. Ensure task lease renewals continue while commands run; worker must not mark complete until artifacts are uploaded and checksums re-verified.
3. Add schema validation, unique task IDs, idempotent publication, resumable chunk transfer, retry/backoff for 401/403/404/409/422/429/5xx and network failures.
4. Run unit tests on a supported Python environment, including large output, timeout, process-group termination, DNS rebinding, redirect abuse, TLS hostname mismatch, oversized body, and hash mismatch.
5. Implement an isolated V5.3 service with independent config, DB, workspace, quarantine, reports, logs, and PID.
6. Audit the live Termux receiver through the V5.2 bridge. Only after the user reviews the exact current file should a merge/replace be proposed. Any change must first create a timestamped backup, install atomically, preserve permissions, and provide rollback.
7. Fix all README install URLs to pin the correct reviewed branch/tag and commit. Do not modify live V5.1/V5.2 installation instructions in place until migration is approved.

## Output contract

- Small control/status data: JSON.
- Complete console output: TXT attachments on disk and in remote results.
- Narrative findings: Markdown.
- Tables: CSV.
- Original evidence: byte-for-byte file with SHA-256.
- Large files: ordered chunks plus manifest with full-file hash and byte length.

## Android share receiver

The installer must never silently replace `~/.termux/termux-url-opener`. First run the read-only audit. If it exists, compare its exact contents and referenced handler. If it belongs to another integration, preserve it and provide a wrapper/dispatch merge that calls both handlers safely, with per-handler error isolation. Back up the original and test the merged receiver with harmless HTTPS URLs before using signed CTF links. Never print signed URL query strings to logs.

## New work in this revision

- Added `artifact_chunks.py`: deterministic Base64 chunk preparation (384 KiB raw chunks by default), per-chunk SHA-256 and byte lengths, whole-artifact SHA-256, and an ordered JSON manifest.
- Added atomic reassembly with validation of chunk count, order, expected filenames, encoded data, byte lengths, per-chunk hashes, and final whole-file hash.
- Added unit tests for binary/empty-file round trips, missing chunks, corruption, path traversal, and invalid chunk sizes.
- Added `ARTIFACT-TRANSPORT.md` documenting the handoff boundary.

**Verification status:** files were committed to the isolated V5.3 branch. The new tests have not yet been executed. This module prepares and verifies chunks locally; it does not upload them, download them from GitHub, renew worker leases, or publish the final result manifest. V5.3 remains inactive.

## CI verification

- GitHub Actions workflow: `.github/workflows/v53-tests.yml`.
- Latest verified run: `47978163153`.
- Result: **success**; pytest reported **8 passed in 1.09s**.
- Scope: executor unit tests and local artifact chunk prepare/reassembly tests on GitHub-hosted Ubuntu/Python 3.12.
- This does not constitute Termux-device validation, DNS rebinding integration testing, remote GitHub artifact round-trip testing, or worker/lease integration.
