# CTF Bridge V5.1 (development)

Independent V5.1 development branch. V4 and the default branch are not modified. V5.1 provides an arbitrary non-interactive shell on the owner's Termux device through a private GitHub inbox.

## What command mode does

- Executes arbitrary shell command strings using the Termux `sh` executable.
- Uses the current Termux app user's OS permissions and home directory by default.
- Accepts an optional working directory, including paths outside the bridge workspace.
- Enforces a maximum command timeout of 600 seconds and captures up to 512 KiB each of stdout and stderr before marking any excess as truncated. Large serialized results are split into numbered GitHub chunks.
- The GitHub inbox task envelope is limited to 600 KiB; GitHub API responses are accepted up to 1 MB so those task files can be read.
- Renews the task lease while a long-running command is active.
- Filters bridge token/secret/password variables from the child process environment.
- Supports long result transfer by splitting large serialized results into numbered GitHub result chunks.

This is a remote shell, **not a sandbox**. A task can read, modify, or delete anything accessible to the Termux app user, install packages, use the network, and run scripts. Only use a private repository whose write access is limited to you. Never point the transport at the public CiberTermux repository.

These executor and transport limits do not make hardware or transport infinite. The 600 KiB task-envelope ceiling is a transport constraint, not a shell execution limit. Android can terminate processes, available RAM/storage are finite, and GitHub Contents API imposes per-file and request limits. Large results are split into chunks, but the bridge still depends on GitHub availability, API quotas, and the device remaining online. Interactive terminal programs that require a live TTY are not supported; use non-interactive commands and scripts.

## ChatGPT Free transport

ChatGPT Free cannot attach directly to this custom MCP stdio server. The bridge uses a **private GitHub repository**:
1. ChatGPT, through its connected GitHub integration, writes one JSON task to `chatgpt-bridge/v5/inbox/<task_id>.json`.
2. Termux polls that directory using a fine-grained GitHub token stored only in the Termux environment.
3. The worker executes the task on the phone and publishes `chatgpt-bridge/v5/results/<task_id>.json`.
4. For a large result, the JSON file is a manifest that points to numbered `.partNNNNNN.json` chunk files. Each chunk contains base64 data from the serialized result JSON. Reassemble the chunks in numerical order, base64-decode each `data_base64`, concatenate the bytes, and verify the manifest SHA-256.
5. The worker deletes the inbox task only after the result or result manifest has been published successfully.

The V5.1 transport uses dedicated `chatgpt-bridge/v5/inbox` and `chatgpt-bridge/v5/results` folders in the existing private repository, leaving V4 folders untouched. Use a fine-grained token restricted to **Contents: Read and write** for that private repository. Never put the token, cookies, challenge credentials, or private files into task JSON. Never commit secrets.

### Authenticated GitHub file downloads (no child token)

For a file already stored in the configured private repository, submit a task with
`type: "github_download"` and `params: {"remote_path":"path/in/repository","destination":"relative/path/in/workspace"}`.
The worker downloads it through its existing authenticated GitHub transport and writes it
inside the workspace. The GitHub token remains in the worker process and is never passed
to shell commands, task JSON, logs, or result data. The source and destination paths reject
absolute paths, traversal components, and destination symlinks. Downloads use the existing
600 KiB file-read limit. This is the supported replacement for shell commands that tried
to call the GitHub API directly and failed with "token no configurado".

### Task envelope

```json
{
  "schema_version": 1,
  "task_id": "case-0001-command",
  "type": "command",
  "params": {
    "command": "pwd && python --version && ls -la",
    "cwd": "/data/data/com.termux/files/home"
  }
}
```

The `cwd` field is optional; it defaults to the Termux home directory. The command string is passed to `sh -c`. Do not send an interactive command that waits for terminal input.

Other task types remain available: `environment_inventory`, `file_info`, `text_inspect`, `binary_strings`, and `selftest`.

### One-time Termux installation

After the V5.1 pull request is reviewed and you are ready to install, run this once in Termux:

```sh
pkg install -y curl
curl -fsSL https://raw.githubusercontent.com/carlosarauz578-source/CiberTermux/ctf-bridge-v5.1/chatgpt-bridge/v5/scripts/install-termux.sh | bash
```

The installer clones the public code branch, installs Python dependencies, asks for the private-repository token with terminal echo disabled, saves it under `~/.config/ctf-bridge-v5.1/worker.env` with mode 600, and starts the worker in a dedicated tmux session. Do not paste the token into ChatGPT. The token must be a fine-grained token with Contents read/write access to the private repository.

### Termux configuration

Set these variables locally (never commit them):

- `CTF_BRIDGE_GITHUB_REPO=carlosarauz578-source/CiberTermux-Private`
- `CTF_BRIDGE_GITHUB_TOKEN=<fine-grained token>`
- `CTF_BRIDGE_GITHUB_BRANCH=main` (or the private repo's selected branch)

Start the worker with:

```sh
python -m ctf_bridge_v5.worker --github --github-poll-seconds 15 \
  --db "$HOME/.local/share/ctf-bridge-v5.1/state.sqlite3" \
  --workspace "$HOME/ctf-bridge-v5.1/workspace"
```

The token is read from the process environment and is never printed or forwarded to command child processes. The worker uses HTTPS with certificate verification. Inbox files are only deleted after the corresponding result has been durably published. If publication fails, the task remains in the inbox and is safe to retry.

Use V5.1-specific database/workspace paths if V5 is running too; do not let two workers consume the same inbox.

## Local MCP

```sh
python -m ctf_bridge_v5.mcp_server --db "$HOME/.local/share/ctf-bridge-v5.1/state.sqlite3"
```

MCP uses stdio. Configure a compatible local MCP client to launch it; do not expose it on a public interface. ChatGPT Free uses the GitHub transport above, not a direct MCP connection.

## Security boundary

This is not an OS sandbox and not a safe endpoint for a public or shared inbox. Keep the repository private and restrict write access to your own account. The bridge token stays in Termux. Commands run as the Termux app user, not as Android root unless Termux itself has been granted that access.

## Fast activation (already installed V5.1)

After pulling this branch once on the Termux device, daily activation does not reinstall,
reset, or update anything. Run:

```sh
bash "$HOME/CiberTermux-V5.1/chatgpt-bridge/v5/scripts/bridge-v51.sh" start
```

The helper checks the private GitHub repository without printing the token, verifies that
the V5.1 Python package is importable, starts at most one worker in the existing tmux
session, enables the Android wake lock when available, and polls GitHub every 5 seconds.
It writes diagnostics to
`$HOME/.local/share/ctf-bridge-v5.1/worker.log`.

Other commands:

```sh
bash "$HOME/CiberTermux-V5.1/chatgpt-bridge/v5/scripts/bridge-v51.sh" status
bash "$HOME/CiberTermux-V5.1/chatgpt-bridge/v5/scripts/bridge-v51.sh" stop
```

This helper does not run the installer, change the token, reset the repository, or touch
V4, V5.2, SentinelAudit, or challenge files. The first pull that installs this helper is a
one-time preparation step; subsequent daily starts use the single command above.
