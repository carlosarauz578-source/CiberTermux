# V5.3 implementation status and deployment gate

**Current state:** V5.3 worker code is implemented, CI-tested, device-tested, and installed as an isolated candidate on Termux. It is **not running as a service** and has not been connected to the private GitHub inbox because a dedicated V5.3 token has not been configured. V5.1 and V5.2 remain unchanged.

## Implemented

- Disk-backed command executor with bounded previews, complete stdout/stderr artifacts, SHA-256, process-group timeout handling, graceful Ctrl+C/SIGTERM cleanup, and a one-hour maximum.
- Secure HTTPS intake prototype with DNS/IP validation, IP-pinned connection, TLS hostname verification, redirect revalidation, size limits, quarantine, and optional ClamAV.
- Resumable artifact chunk preparation and reassembly (384 KiB raw chunks), per-chunk hashes, whole-file hash, ordered manifest, and strict verification.
- Immutable GitHub Contents API publisher: bounded retries, remote read-before-write, no overwrite of different bytes, and readback byte verification.
- Independent worker `v53_worker.py`: polls a separate private inbox, validates task IDs/envelopes/Base64, persists tasks in a separate SQLite database, prevents duplicate worker instances, renews task heartbeat, and publishes result JSON last.
- Worker artifact transport: small outputs are uploaded directly; large outputs are chunked, each chunk verified, then chunk manifest and task result are published. A concise Markdown report is uploaded before the final JSON result manifest.
- Supported task handlers: `selftest`, `environment_inventory`, `github_download`, and `command`.
- Shell execution is disabled by default and requires explicit `CTF_BRIDGE_ALLOW_SHELL=1`; it executes as the Termux app user and is not a sandbox.
- Launcher `run-worker-termux.sh` requires a configured GitHub token and defaults shell execution to disabled. `configure-github-token.sh` accepts the token through hidden input and stores it locally with owner-only permissions.
- Private queue folders created: `chatgpt-bridge/v5.3/inbox/` and `chatgpt-bridge/v5.3/results/`.

## Verification

- GitHub Actions V5.3 isolated test run: **success**, 21 tests in the current suite.
- Separate Termux Android 12 / ARM64 / Python 3.13.13 validation: **24 passed in 5.04s** on the installed Termux candidate and **24 passed in 3.11s** on the separate validation checkout, including the final graceful-shutdown change.
- Termux candidate installation at `~/ctf-bridge-v5.3`: clone, Python compilation, pytest, launcher syntax, and worker help all passed.
- Separate validation checkout remains at `~/ctf-bridge-v5.3-device-validation`.
- The isolated candidate has its own workspace `~/ctf-bridge-v5.3/workspace` and state directory `~/.local/share/ctf-bridge-v5.3`.

## Not yet verified / activation blockers

1. A dedicated fine-grained GitHub token for the private repository is not configured. The local hidden-input configuration helper has passed Termux validation; the user must create the token in GitHub and enter it locally. Do not reuse V5.1/V5.2 credentials. Required permission: Contents read/write on `CiberTermux-Private`.
2. No live private GitHub poll/upload/readback round-trip has been performed. The launcher was tested on-device and correctly refuses to start when the dedicated token is absent.
3. No large real artifact has been transported through GitHub and reconstructed on the other side yet; local chunk tests pass.
4. Secure-intake real-network DNS rebinding and redirect integration tests remain outstanding.
5. Stale running tasks are reported by the state database but are not automatically requeued, to avoid duplicate execution if a prior shell child is still alive. Manual recovery procedure still needs implementation.
6. Android share receiver has not been changed or integrated.
7. V5.3 worker has not been started as a background service and has not replaced V5.1/V5.2.

## Isolation guarantees

V5.3 uses only:
- `~/.local/share/ctf-bridge-v5.3/state.sqlite3`
- `~/ctf-bridge-v5.3/workspace`
- `chatgpt-bridge/v5.3/inbox/`
- `chatgpt-bridge/v5.3/results/`

No V5.1/V5.2 database, workspace, process, token, or URL receiver was intentionally modified. No full Termux system upgrade was run.

## Next required steps

1. Configure a dedicated GitHub fine-grained token locally in Termux without pasting it into ChatGPT or task JSON.
2. Run the already queued V5.3 `selftest` canary through the new inbox after configuring the token.
3. Run a small TXT artifact upload and readback verification.
4. Run a binary test artifact larger than 700 KiB through chunk upload and independent reassembly/hash verification.
5. Audit the current Android URL receiver and design a separate, reversible integration only if the user requests it.
6. Keep V5.3 in parallel until the user explicitly approves any service cutover.

## Result formats

- JSON: task state, metadata, hashes, manifests.
- Markdown: human-readable findings and reports.
- TXT: complete raw stdout/stderr.
- CSV: tabular indicators and inventories.
- Original evidence: byte-for-byte, never auto-executed or extracted.
- Large files: verified chunks and full-file manifest.
