# CTF Bridge V5.3 — reliability and evidence protocol

**Status: specification and migration plan only. Not an installer.** V5.1 and V5.2 remain the active Termux services. This directory does not change either worker, database, workspace, watcher, token, or Android share receiver.

## Goals

V5.3 is intended to make the bridge dependable for multi-step CTF work and forensic evidence handling:

1. Keep a durable task lifecycle with explicit queued/running/completed/failed/rejected states.
2. Separate machine-readable control data from human-readable reports and original evidence.
3. Transfer large outputs in verified chunks without silently truncating them.
4. Preserve source evidence; work on copies and never execute or extract untrusted files automatically.
5. Make retries idempotent, distinguish transient transport failures from task failures, and acknowledge inbox tasks only after all outputs are durable.
6. Return enough diagnostics to tell whether a task was received, executed, published, and verified.

## Formats: use the right format for the job

| Purpose | Format |
|---|---|
| Task envelope, status, checksums, metadata | JSON |
| Findings, explanation, timeline, conclusions | Markdown (.md) |
| Raw command output / tool logs | TXT (.txt) |
| Tabular indicators, packet summaries, inventories | CSV (.csv) |
| Original evidence (PCAP, PCAPNG, ZIP, PDF, images, binaries) | Original bytes; never convert or rewrite |
| Large artifact transport | Numbered binary chunks + SHA-256 manifest |

JSON remains the control plane; it is not the only result format. A completed task should normally publish a JSON result manifest and, where useful, a Markdown report plus TXT/CSV attachments. Files should be retrieved individually and validated against byte length and SHA-256.

## Backward compatibility and isolation

- Existing V5.1 envelope schema_version 1 remains accepted during migration.
- V5.1 paths and service are frozen: `chatgpt-bridge/v5/inbox`, `chatgpt-bridge/v5/results`.
- V5.2 remains an independent sidecar: `chatgpt-bridge/v5.2/inbox`, `chatgpt-bridge/v5.2/results`.
- V5.3 must use its own inbox/results folders, database, workspace, logs, PID file, and configuration namespace.
- No in-place upgrade, shared database, shared inbox, token rotation, or service restart is allowed as part of installation.
- Migration is opt-in and must include preflight, backup, canary self-test, rollback, and post-install verification.

## Task lifecycle

1. ChatGPT writes one small JSON envelope to the private inbox.
2. Termux validates schema, task ID, type, limits, and allowed parameters before queueing.
3. A durable local queue records receipt and an idempotency key.
4. A worker leases the task and periodically renews its lease.
5. The handler writes outputs to a private temporary directory, computes hashes, and atomically finalizes them.
6. Transport uploads artifacts first, then the Markdown report, then the JSON result manifest last.
7. Termux deletes/acknowledges the inbox item only after every referenced output has been uploaded and verified.
8. ChatGPT reads the manifest, fetches report/attachments, verifies SHA-256 and byte counts, then summarizes the evidence.

A missing result file is **pending/unknown**, not a failed task. A transport timeout is not proof that the remote write failed; retries must first check whether the exact object already exists.

## Result contract

See `RESULT-FORMAT.md`. Required fields include task ID, state, task type, timestamps, attempt count, exit code where applicable, elapsed time, artifact list, and safe error classification. Never include access tokens, cookies, passwords, signed URLs, or full authorization headers.

## Evidence safety

- Keep quarantine separate from analysis workspace and final exports.
- Preserve original filename, size, SHA-256, detected MIME, and file signature.
- Do not run, source, import, mount read-write, or auto-extract untrusted evidence.
- PCAP analysis is read-only. Prefer capinfos/tshark metadata and bounded exports.
- ClamAV status must distinguish `no_detection`, `infected`, `scan_error`, `scan_timeout`, and `unavailable`. A clean scan is not a guarantee that a file is safe.
- Network intake must reject non-HTTPS, credentials in URLs, nonstandard ports, private/reserved IPs, unsafe redirects, oversized files, and DNS rebinding. DNS validation must apply to the actual connected IP, not only a preliminary lookup.
- Signed URLs are secrets: never write them to GitHub, task JSON, command history, logs, or reports.

## Reliability requirements before activation

- Unit tests for schema validation, idempotency, interrupted uploads, retry-after-timeout, chunk ordering, hash mismatch, path traversal, symlinks, oversized inputs, and secret redaction.
- Integration tests against a disposable private repository.
- Simulated GitHub 401/403/404/409/422/429/5xx and network timeouts with bounded exponential backoff and jitter.
- Health diagnostics must report process identity, DB path, inbox/results paths, last successful poll, last successful publication, last transport error class, queue depth, and disk space; never reveal tokens.
- Installer must perform a no-destructive preflight and preserve existing Termux URL opener unless user explicitly chooses replacement/merge.
- Do not activate V5.3 until a canary task and artifact round-trip both pass.

## Current limitation

ChatGPT cannot detect that a URL was pasted into a separate chat field and automatically trigger Android Termux. Android Share → Termux remains a user-initiated handoff. V5.3 can make that handoff more reliable and improve the report/artifact return path, but cannot remove the Android permission boundary.

## Current implementation snapshot

The branch now includes a local artifact chunk preparation/reassembly module
(`artifact_chunks.py`) with per-chunk and whole-file SHA-256 verification,
plus isolated unit tests. GitHub Actions runs the V5.3 test suite on changes to
this branch. The workflow's current result must be checked before treating the
suite as passing.

The chunk module is not yet a GitHub network uploader. Worker-side idempotent
upload/download, retry/backoff, lease renewal, and final-manifest publication
remain deployment blockers. See `ARTIFACT-TRANSPORT.md` and
`IMPLEMENTATION-STATUS.md`.
