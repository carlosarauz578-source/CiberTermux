# V5.3 Worker Operations

## Isolation

The installed candidate uses only:
- `~/.local/share/ctf-bridge-v5.3/state.sqlite3`
- `~/ctf-bridge-v5.3/workspace`
- GitHub paths `chatgpt-bridge/v5.3/inbox/` and `chatgpt-bridge/v5.3/results/`

It does not import, stop, migrate, or modify V5.1/V5.2 processes, databases, workspaces, URL receivers, or credentials.

## GitHub configuration

Use a dedicated fine-grained token for the private repository, with Contents read/write only. Configure it locally in Termux; never paste it into ChatGPT, task JSON, source code, or logs. The helper prompts with hidden input and stores the token in an owner-only file:\n\n`bash ~/ctf-bridge-v5.3/chatgpt-bridge/v5.3/configure-github-token.sh`\n\nThen start the canary with the launcher below.
- `CTF_BRIDGE_GITHUB_TOKEN`
- `CTF_BRIDGE_GITHUB_OWNER` (default `carlosarauz578-source`)
- `CTF_BRIDGE_GITHUB_REPO` (default `CiberTermux-Private`)
- `CTF_BRIDGE_GITHUB_BRANCH` (default `main`)
- `CTF_BRIDGE_GITHUB_INBOX` (default `chatgpt-bridge/v5.3/inbox`)
- `CTF_BRIDGE_GITHUB_RESULTS` (default `chatgpt-bridge/v5.3/results`)

Do not reuse the V5.1/V5.2 token. The worker needs permission to read inbox files and create result/artifact files.

## Shell execution

Shell commands execute as the Termux app user and are not sandboxed. Shell is disabled by default. Enable only after reviewing the task source and accepting that commands have the same permissions as Termux:
`export CTF_BRIDGE_ALLOW_SHELL=1`

Supported task types:
- `selftest`
- `environment_inventory`
- `github_download` (relative repository path to a relative workspace destination)
- `command` (only when shell explicitly enabled)

## Start

The candidate is installed under `~/ctf-bridge-v5.3`. From Termux, configure the dedicated token in the local shell, then run:
`bash ~/ctf-bridge-v5.3/chatgpt-bridge/v5.3/run-worker-termux.sh --once`

For continuous polling:
`bash ~/ctf-bridge-v5.3/chatgpt-bridge/v5.3/run-worker-termux.sh --poll-seconds 15`

The worker holds a singleton lock. Do not run multiple copies. It does not delete inbox tasks. The SQLite journal prevents duplicate execution of already imported task IDs. A stale running task is surfaced for manual review rather than automatically replayed, to avoid repeating a command that may still have a child process running.

## Artifact publication

Small files are uploaded as immutable objects and read back by the publisher. Larger files are chunked (384 KiB raw per chunk); each chunk is uploaded and verified, then its chunk manifest is published. A concise Markdown report is uploaded next, and the task result JSON is published last. Existing identical bytes are idempotent; different bytes at an existing path cause a hard conflict.

## Deployment gate

The worker is installed as an isolated candidate but has not been started. A `selftest` canary task is already queued in the private V5.3 inbox. Live private-repository polling/upload/readback and large-file remote reconstruction remain untested because no dedicated V5.3 token has been configured. Do not replace V5.1/V5.2 or modify the Android share receiver until the canary and artifact round-trip pass and a separate cutover is approved.
