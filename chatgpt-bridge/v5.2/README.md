# CTF Bridge V5.2 — optional sidecar mode

V5.2 is an **optional parallel mode**. It reuses the already-installed, reviewed V5.1 worker package without editing V5.1 source, database, workspace, watcher, or process.

## Isolation guarantees

- V5.1 continues using `chatgpt-bridge/v5/inbox`, `chatgpt-bridge/v5/results`, its current database and workspace.
- V5.2 uses `chatgpt-bridge/v5.2/inbox`, `chatgpt-bridge/v5.2/results`, `~/.local/share/ctf-bridge-v5.2/state.sqlite3`, and `~/ctf-bridge-v5.2/workspace`.
- Both workers use the same installed V5.1 Python package but independent queues and state.
- V5.2 does not change V5.1 configuration or stop its worker.
- V5.2 can be stopped independently with `~/.local/bin/ctf-bridge-v5.2-stop`.

This is a parallel worker, not a sandbox. Shell tasks execute with the Termux app user's permissions. Keep the inbox repository private and limit write access.

## Install

From Termux, run:

```sh
curl -fsSL https://raw.githubusercontent.com/carlosarauz578-source/CiberTermux/ctf-bridge-v5.1/chatgpt-bridge/v5.2/install-v52.sh | bash
```

The installer:
1. Checks that the existing V5.1 package and private config exist.
2. Creates only V5.2-specific directories and launchers.
3. Installs an Android share receiver only if `~/.termux/termux-url-opener` does not already exist.
4. Starts V5.2 with its own database/workspace and private GitHub inbox/results paths.

It does not reinstall dependencies, rotate tokens, edit V5.1 files, or restart V5.1.

## Use V5.2 for tasks

Write task JSON to the private repository path `chatgpt-bridge/v5.2/inbox/<task_id>.json`, then read its result from `chatgpt-bridge/v5.2/results/<task_id>.json`. The envelope is the same schema as V5.1:

```json
{
  "schema_version": 1,
  "task_id": "v52-inventory-001",
  "type": "environment_inventory",
  "params": {}
}
```

Supported task types are the handlers already installed in V5.1: `command`, `github_download`, `environment_inventory`, `selftest`, `file_info`, `text_inspect`, and `binary_strings`.

## Share signed CTF file links from Android

On Android, long-press a supported CTF file link in ChatGPT, choose **Share**, then choose **Termux**. The installed `termux-url-opener` validates HTTPS, the exact CTF host, and the `/files/` path before handing the URL to Android DownloadManager via `termux-download`.

- The URL is handled locally; it is not written to GitHub, task JSON, logs, or shell output.
- Only `https://ctf.tropicalhunters.com/files/...` URLs are accepted.
- The existing V5.1 PCAP watcher continues to ingest valid PCAP/PCAPNG downloads.
- This requires the Android share sheet to offer Termux. ChatGPT cannot invoke Android's share sheet or read the phone's local clipboard itself; a user tap is still required.

If a URL opener already exists, the installer preserves it and does not overwrite it. In that case the V5.2 worker still installs; URL-share integration must be merged manually.

## Operations

```sh
~/.local/bin/ctf-bridge-v5.2-status
~/.local/bin/ctf-bridge-v5.2-stop
~/.local/bin/ctf-bridge-v5.2-start
```

V5.2 writes logs to `~/.local/share/ctf-bridge-v5.2/worker.log`. No secret values are printed by the launcher.
