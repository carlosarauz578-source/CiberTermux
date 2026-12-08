# V5.3 Worker Operations

## Isolation
The V5.3 worker uses only:
- `~/.local/share/ctf-bridge-v5.3/state.sqlite3`
- `~/ctf-bridge-v5.3/workspace`
- GitHub paths `chatgpt-bridge/v5.3/inbox/` and `chatgpt-bridge/v5.3/results/`

It does not import, stop, migrate, or modify V5.1/V5.2 processes, databases, workspaces, URL receivers, or credentials.

## GitHub configuration
Use a dedicated fine-grained token for the private repository, with Contents read/write only. Set it in the Termux environment, never in task JSON or command output:
- `CTF_BRIDGE_GITHUB_TOKEN`
- `CTF_BRIDGE_GITHUB_OWNER` (default `carlosarauz578-source`)
- `CTF_BRIDGE_GITHUB_REPO` (default `CiberTermux-Private`)
- `CTF_BRIDGE_GITHUB_BRANCH` (default `main`)
- `CTF_BRIDGE_GITHUB_INBOX` (default `chatgpt-bridge/v5.3/inbox`)
- `CTF_BRIDGE_GITHUB_RESULTS` (default `chatgpt-bridge/v5.3/results`)

The worker requires token permissions to read inbox files and publish immutable results/artifacts. It does not delete inbox tasks.

## Shell execution
Shell commands execute as the Termux app user and are not sandboxed. Shell is disabled by default. Enable it only after reviewing each task source and accepting that commands have the same permissions as Termux:
`CTF_BRIDGE_ALLOW_SHELL=1`

Use task types:
- `selftest`
- `environment_inventory`
- `github_download` (relative repository path to a relative workspace destination)
- `command` (only when shell explicitly enabled)

Task envelope: schema_version 1, task_id, type, params. Task IDs are restricted to 1-80 safe filename characters.

## Artifact publication
Small files are uploaded as immutable objects and read back by the publisher. Larger files are chunked (384 KiB raw per chunk), each chunk is uploaded and verified, then its chunk manifest is published. The task result JSON is published last. Existing identical bytes are idempotent; different bytes at an existing path cause a hard conflict. Inbox JSON is retained for audit.

## Run modes
After installing V5.3 into its own directory and creating its own token environment:
`python v53_worker.py --once`
`python v53_worker.py --poll-seconds 15`

Do not configure the worker as an Android boot service or replace existing workers until end-to-end tests and a separate cutover approval are complete. The worker is a prototype and has not yet been live-tested against the user's private GitHub repository.
