# CTF Bridge V5.3 — isolated worker and evidence transport

**Status: implemented prototype, device-tested, installed as an isolated candidate. Not active.** V5.1 and V5.2 remain unchanged and continue to use their existing paths, databases, processes, tokens, workspaces, and Android receiver.

## What is included

- Durable SQLite task journal with task idempotency and heartbeat.
- Independent GitHub inbox poller and immutable results publisher.
- Disk-backed stdout/stderr capture and SHA-256 metadata.
- Small artifact uploads with remote readback verification.
- Large artifact transfer using ordered 384 KiB chunks, per-chunk SHA-256, whole-file SHA-256, and manifest-last publication.
- Secure HTTPS intake prototype with DNS/IP pinning and redirect validation.
- Termux launcher that requires a dedicated GitHub token and keeps shell disabled by default; hidden-input token configuration helper stores it locally with mode 600.
- Independent state, workspace, inbox, and results paths.

## Task lifecycle

1. Worker polls `chatgpt-bridge/v5.3/inbox/`.
2. It validates the filename, task ID, schema, parameters, and encoded content.
3. It records the task in `~/.local/share/ctf-bridge-v5.3/state.sqlite3`.
4. It claims the task and refreshes its heartbeat while processing.
5. It publishes and verifies artifacts, chunk manifests where needed, and the result JSON last.
6. It retains the inbox task as an audit record; duplicate polling is idempotent.

Supported handlers: `selftest`, `environment_inventory`, `github_download`, and `command`.

## Security

Shell commands execute as the Termux app user and are not sandboxed. Shell is disabled unless `CTF_BRIDGE_ALLOW_SHELL=1` is explicitly configured. Never put tokens, passwords, cookies, or signed URLs in task JSON or logs. Use a dedicated fine-grained GitHub token limited to Contents read/write on the private `CiberTermux-Private` repository; do not reuse V5.1/V5.2 tokens.

## Verified so far

- GitHub Actions suite: 24 tests passed.
- Termux Android 12 / ARM64 / Python 3.13.13 suite: 24 tests passed.
- Candidate cloned to `~/ctf-bridge-v5.3`; compileall, tests, launcher syntax, and worker help succeeded.
- The worker has **not** been started because a dedicated V5.3 token is not configured. The launcher refuses to start without that token. The token helper was tested on-device and rejects malformed input without writing a config file.
- Live GitHub round-trip, large-file remote reassembly, and real-network DNS rebinding tests are still pending. Small artifact, large chunked artifact, Markdown report, and final JSON manifest publication are implemented and covered by mocked tests.

A `selftest` canary is already queued in the private V5.3 inbox, ready for execution once the dedicated token is configured.\n\nSee `WORKER-OPERATIONS.md`, `IMPLEMENTATION-STATUS.md`, and `TERMUX-ENVIRONMENT.md`.

## Backward compatibility

V5.3 does not use the V5.1 or V5.2 inbox, database, workspace, worker, or URL receiver. Do not point an existing worker at V5.3 paths. Do not activate V5.3 as a replacement until canary tasks and artifact round-trip tests pass and a separate cutover is approved.
