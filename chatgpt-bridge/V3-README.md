# CTF Bridge V3 — Installation

Current runner target: **V3.35.0**. V3 supports bounded, read-only HTTP/HTTPS GET requests only to domains listed in the private administrator-managed `chatgpt-bridge/config/allowed-domains.json` allowlist. Listed domains and their subdomains are accepted on all valid TCP ports. Missing or invalid allowlist configuration fails closed. DNS results must resolve exclusively to public IP addresses; connections are pinned to a resolved public IP to mitigate rebinding. Up to four redirects are followed only after validating each destination against the private allowlist, resolving public DNS, and pinning the selected IP. HTTPS-to-HTTP downgrade is blocked. Requests never attach browser cookies or caller-supplied authorization headers; downloaded files are stored as data and are never executed.

V3 runs beside V2. It uses a separate root and a separate Git clone:
- V2: ~/ctf-bridge-isolated
- V3: ~/ctf-bridge-v3-isolated
- V3 analysis workspace: ~/ctf-bridge-v3-isolated/workspace

Do not stop V2 to install V3. First download and syntax-check V3:

```bash
mkdir -p "$HOME/ctf-bridge-v3-isolated"
curl -fsSL "https://raw.githubusercontent.com/carlosarauz578-source/CiberTermux/main/chatgpt-bridge/bridge_v3.py" -o "$HOME/ctf-bridge-v3-isolated/bridge_v3.py" &&
python -c 'from pathlib import Path; p=Path.home()/"ctf-bridge-v3-isolated/bridge_v3.py"; compile(p.read_text(encoding="utf-8"), str(p), "exec"); print("V3_SYNTAX_OK")'
```

Only after the syntax check succeeds, start V3 in a separate Termux session:

```bash
python "$HOME/ctf-bridge-v3-isolated/bridge_v3.py"
```

The first run creates the isolated workspace and clones the repository into the V3 root. Existing local commits are preserved. Git synchronization classifies ahead/behind state; divergent histories are never rebased, reset, or force-pushed automatically. Temporary network/Git failures receive bounded retries. Git must already be authenticated for push access. Never paste credentials into task JSON or logs.


## Managing authorized domains

The allowlist lives in the **private** repository `CiberTermux-Private/chatgpt-bridge/config/allowed-domains.json`. Add only domains you are authorized to test or use. Add each base domain to the `allowed_domains` array; subdomains and all valid TCP ports are enabled by the two explicit boolean settings. The runner reads this private file during URL validation, so changes take effect after the private repository syncs; no runner code edit is needed for each new domain. If the file is missing, malformed, oversized, contains an IP address, or has invalid fields, network access fails closed. Do not put wildcard strings, URL schemes, paths, ports, credentials, or IP addresses in the domain list.

Example entry:

```json
{
  "schema_version": 1,
  "allowed_domains": ["tropicalhunters.com", "example.org"],
  "allow_subdomains": true,
  "allow_all_ports": true
}
```

## Supported task types

All tasks use schema_version 1, a unique task_id, a type, and an optional params object.

- `selftest_v3`: runner health.
- `environment_inventory_v3`: observational inventory of selected binaries, Python modules, platform, CPU count, and workspace disk capacity; no discovered tool is executed and no environment variables are disclosed.
- `tool_catalog_v3`: runs only fixed, bounded `--version` probes for a small allowlist, reads installed Python distribution versions without importing packages, and optionally lists at most 100 Termux packages through `dpkg-query`. It performs no network access or installation; commands and output are bounded.
- `repo_asset_stage_v3`: copies only the fixed, allowlisted repository artifact `retos/th2/arbol.gif` into `workspace/arbol.gif`; no caller-supplied paths and no raw content in the result.
- `file_info_v3`: SHA-256, file size, extension, signature.
- `image_forensics_v3`: PNG/GIF/JPEG identification; GIF frame count.
- `archive_inspect_v3`: bounded ZIP or uncompressed TAR listing metadata; never extracts.
- `text_inspect_v3`: counts and pattern indicators; never returns file contents.
- `http_inspect_v3`: bounded, read-only GET inspection only on `tropicalhunters.com` and its subdomains, using any valid TCP port; redirects are blocked. Response body text is omitted by default; set include_body=true only when you intentionally accept publishing the sanitized excerpt to this public repository.

For file tasks, place the artifact manually inside the V3 workspace and refer to it by a relative path, e.g. `{"path":"evidence.gif"}`. Absolute paths, parent traversal, and symlinks are rejected. The approved `arbol.gif` repository artifact can instead be staged by `repo_asset_stage_v3`, then inspected with `image_forensics_v3` using `{"path":"arbol.gif"}`.

## Public repository warning

This repository is public. Task files and result files are publicly readable. Use only authorized CTF material and non-sensitive evidence. The runner does not upload raw local file contents for file analysis, but hashes, names, metadata, and task parameters are published. Do not place personal files in the workspace.

## Rollback

V2 remains independent and unchanged. To stop V3, use Ctrl+C in the Termux session running V3. Do not remove either root until any needed results have been reviewed.

## Adaptive execution and verification

ChatGPT-assisted operations follow the [Adaptive Operating Protocol](ADAPTIVE-OPERATING-PROTOCOL.md). It defines objective-first workflows, evidence-based validation, bounded recovery paths, and explicit completion criteria. It does not change the runner's runtime behavior by itself; runtime controls must be implemented and regression-tested in a separate runner release.

## V3.33 runtime safeguards

- Runner heartbeat is published to the private repository at `chatgpt-bridge/status/runner.json` every five minutes, with runner version, last update, sync state, and handler count. It contains no environment variables or credentials.
- Transient Git and handler/network errors receive bounded retries; deterministic validation failures are not retried.
- Git synchronization fetches and compares ahead/behind counts. Divergence blocks the affected repository path without reset, force-push, or automatic rebase. Public-repository local commits are preserved and are not auto-pushed.
- Result publication is idempotent: a matching existing result can be pushed again after a transient publication failure; a different result with the same ID is rejected.
- Invalid task metadata is quarantined privately using filename, size, SHA-256, and bounded error text; raw task content is not copied to quarantine.
- Regression tests run in GitHub Actions for runner compilation, task schema validation, atomic file writes, and Git recovery decisions.

A heartbeat is evidence that the runner last published status; it is not proof that a specific task completed. A task is complete only after its result is present and validated. Cryptographic task signatures and OS-level sandboxing remain separate hardening work: they require secure key provisioning and platform controls not available through a repository-only update. Do not treat the workspace as an OS sandbox.

V3 can update itself after a verified fast-forward sync: it compiles the canonical runner from the public repository, checks that its semantic version is newer, atomically replaces the installed script, and restarts. This only occurs when the public clone exactly matches the remote main branch. If the local clone has unpushed commits or divergence, the update is skipped and local work is preserved.
