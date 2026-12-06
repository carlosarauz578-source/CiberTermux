# CTF Bridge V5 (development)

Independent V5 implementation. The V4 runner and its directories are not modified.

## Scope of this first milestone

- Durable SQLite task journal (WAL, transactions, idempotency keys).
- Explicit task lifecycle and bounded task payloads.
- Allowlisted local handlers only; tasks are data, never Python or shell code.
- MCP server over stdio for compatible MCP clients.
- Local worker that leases and executes registered handlers.
- Tests for persistence, validation, idempotency, lifecycle, and handler safety.

## Important transport boundary

ChatGPT Free cannot attach directly to this custom MCP server. The GitHub inbox/results bridge remains the intended ChatGPT Free transport. This milestone establishes the local engine and MCP interface; GitHub synchronization is a separate milestone and is not claimed to work yet.

## Requirements

- Python 3.11+
- `pip install -e ".[dev]"`

## Run locally

```sh
python -m ctf_bridge_v5.worker --db "$HOME/.local/share/ctf-bridge-v5/state.sqlite3"
```

In another terminal, run the MCP server:

```sh
python -m ctf_bridge_v5.mcp_server --db "$HOME/.local/share/ctf-bridge-v5/state.sqlite3"
```

The MCP server uses stdio. Configure a compatible local MCP client to launch this command. Do not expose the server on a public interface.

## Supported task types in milestone 1

- `environment_inventory`
- `file_info`
- `text_inspect`
- `binary_strings`
- `selftest`

All file paths are relative to the configured workspace. No arbitrary shell, network requests, downloads, exploit execution, Android accessibility, or root operations are provided.

## State machine

`queued -> leased -> running -> completed`

Failures become `retry_wait` only when classified as transient; deterministic validation errors become `quarantined`. Expired leases return to the queue on worker startup. Result publication is not implemented in this milestone.

## V4 compatibility

V4 remains a separate runtime. No V4 file is imported, overwritten, or moved by V5. Handler parity will be added only through reviewed adapters and regression tests.

## Security notes

- Keep the database and workspace private (directory mode 0700 where supported).
- Do not put tokens, cookies, credentials, or private challenge data in GitHub task JSON.
- Treat every task field and inspected file as untrusted input.
- This is not an OS sandbox. Use a dedicated Termux workspace and do not run untrusted binaries.
