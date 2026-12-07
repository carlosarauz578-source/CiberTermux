# CTF Bridge V5 (development)

Independent V5 implementation. V4 and the default branch are not modified. This branch adds bounded custom command execution for the owner's Termux device.

## Milestone 2

- SQLite task journal with WAL, bounded payloads, audit events, explicit lifecycle.
- Idempotency keys reject reuse with different payloads; submissions without a key are unique.
- Lease fencing tokens prevent stale workers from completing tasks after lease expiry/recovery.
- Custom shell commands are supported through `/bin/sh`, with a 1–120 second timeout, 8,000-character command limit, 48 KiB output cap, workspace-bound working directory, and filtered bridge secrets.
- Optional GitHub Contents API inbox/results transport for Termux polling.
- Local MCP stdio interface for compatible MCP clients.

## ChatGPT Free transport

ChatGPT Free cannot attach directly to this custom MCP stdio server. The supported bridge is a **private GitHub repository**:
1. ChatGPT (through its connected GitHub integration) writes one JSON task to `chatgpt-bridge/v5/inbox/<task_id>.json`.
2. Termux polls that directory using a fine-grained GitHub token stored only in the Termux environment.
3. The worker validates the envelope, runs a selected inspection handler or custom shell command as the normal Termux app user, publishes `chatgpt-bridge/v5/results/<task_id>.json`, then deletes the inbox item only after publication succeeds.
4. ChatGPT reads the result JSON from the private repository.

The V5.1 transport uses dedicated `chatgpt-bridge/v5/inbox` and `chatgpt-bridge/v5/results` folders in the existing private repository, leaving V4 folders untouched. Do not configure this transport against the public CiberTermux repository. Task results may contain challenge evidence and would become public. Use a private repository and a fine-grained token restricted to **Contents: Read and write** for that repository. Never put the token, cookies, challenge credentials, or private files into task JSON. Do not commit secrets.

### Task envelope

```json
{
  "schema_version": 1,
  "task_id": "case-0001-inspect",
  "type": "file_info",
  "params": {"path": "sample.bin"}
}
```

Supported types: `environment_inventory`, `file_info`, `text_inspect`, `binary_strings`, `selftest`, and `command`. A command task uses `{"command":"pwd && python --version","cwd":".","timeout_seconds":30}`. Commands execute with the permissions of the normal Termux user, so they can access that user's files and network; this is not a sandbox. The working directory is confined to the workspace, timeout is 1–120 seconds, output is capped at 48 KiB, and bridge token/secret/password environment variables are filtered from child processes. Never use a public repository: anyone with write access to its inbox can request execution.

### Termux configuration

Set these variables locally (never commit them):

- `CTF_BRIDGE_GITHUB_REPO=carlosarauz578-source/CiberTermux-Private`
- `CTF_BRIDGE_GITHUB_TOKEN=<fine-grained token>`
- `CTF_BRIDGE_GITHUB_BRANCH=main` (or the private repo's selected branch)

Start the worker with:

```sh
python -m ctf_bridge_v5.worker --github --github-poll-seconds 15 \
  --db "$HOME/ctf-bridge-v5-isolated/data/state.sqlite3" \
  --workspace "$HOME/ctf-bridge-v5-isolated/workspace"
```

The token is read from the process environment and is never printed or forwarded to command child processes. The worker uses HTTPS with certificate verification and a 20-second request timeout. Inbox files are only deleted after the corresponding result is durably published. If publication fails, the task remains in the inbox and is safe to retry.

## Local MCP

```sh
python -m ctf_bridge_v5.mcp_server --db "$HOME/.local/share/ctf-bridge-v5/state.sqlite3"
```

MCP uses stdio. Configure a compatible local MCP client to launch it; do not expose it on a public interface.

## Security boundary

This is not an OS sandbox. Keep the database, workspace, and transport repository private (directory mode 0700 where supported). Use a dedicated Termux workspace. Never run untrusted binaries. The GitHub transport is an optional queue adapter, not a remote shell.
