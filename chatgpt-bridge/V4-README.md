# CTF Bridge V4 — Managed Agent Runtime

Version: **4.0.0**. V4 is a separate, side-by-side runtime derived from the validated V3 handler set. It does not overwrite or stop V2/V3.

## Installation (Samsung / Termux)

V4 uses a separate root and clone:
- V2: `~/ctf-bridge-isolated`
- V3: `~/ctf-bridge-v3-isolated`
- V4: `~/ctf-bridge-v4-isolated`

Download and syntax-check:

```sh
mkdir -p "$HOME/ctf-bridge-v4-isolated"
curl -fsSL "https://raw.githubusercontent.com/carlosarauz578-source/CiberTermux/main/chatgpt-bridge/bridge_v4.py" -o "$HOME/ctf-bridge-v4-isolated/bridge_v4.py" &&
python -c 'from pathlib import Path; p=Path.home()/"ctf-bridge-v4-isolated/bridge_v4.py"; compile(p.read_text(encoding="utf-8"), str(p), "exec"); print("V4_SYNTAX_OK")'
```

Start in Termux:

```sh
python "$HOME/ctf-bridge-v4-isolated/bridge_v4.py"
```

V4 clones the public and private bridge repositories into its own root. It preserves V3 and V2. Git authentication must already be configured for private result publication. Never paste tokens or credentials into tasks.

## V4 capabilities

- ChatGPT-to-Termux structured task queue through GitHub.
- Inherits V3 bounded, allowlisted handlers and private domain allowlist.
- Fixed managed tool profiles only; no caller-supplied executable, shell string, or arbitrary arguments.
- Managed process sessions with bounded runtime/output, session read/status/stop handlers.
- New `agent_status_v4` task reports runtime version, active sessions, managed profiles, handler inventory, and explicit capability boundaries.
- Heartbeat, conflict-safe fast-forward synchronization, quarantine of malformed tasks, and private result publication are inherited.

## Explicit boundaries in 4.0.0

- **No arbitrary shell or arbitrary code execution.** Inbox files are untrusted data, not executable instructions.
- Downloaded artifacts are data and are not executed.
- HTTP(S) remains bounded GET-only and restricted by the private administrator-managed allowlist, public-IP DNS pinning, and redirect validation.
- Managed sessions are process-local and **do not survive a V4 runner restart** in this release.
- No tmux persistence, package installation, privileged operations, or unattended destructive actions are enabled.
- This is not an OS sandbox. Keep the isolated workspace free of personal files.

## First verification task

After V4 is started, submit a task named `agent-status-v4-001` with type `agent_status_v4` and empty params. Completion requires the matching private result file and a fresh V4 heartbeat. The task is not proof that V4 is running until Termux actually processes it.

V3 remains available for rollback. To stop V4, use Ctrl+C in the Termux session running V4.
