# V5.1 / V5.2 audit findings

Audit source: repository files on branch `ctf-bridge-v5.1`. This is a source review only; it does not prove the live Termux installation has identical files.

## Confirmed inconsistencies

| Area | Documentation claim | Source behavior | Required correction |
|---|---|---|---|
| V5.1 command output | README says complete stdout/stderr, no truncation cap | `command_executor.py` limits each stream to 256 KiB and appends a truncation notice | Make output limits explicit; spill full output to TXT artifacts and return a bounded preview |
| V5.1 command duration | README says no executor timeout | `command_executor.py` defaults to 120 seconds and caps at 600 seconds | Document actual limit or implement an explicitly approved long-job model with cancellation/heartbeat |
| V5.1 task size | README mentions practical 600 KiB transport ceiling | `github_transport.py` imports `MAX_TASK_BYTES`; inspect its actual configured value before publishing a precise limit | One authoritative limit, shared by code, tests, and docs |
| V5.1 installer | README install URL points to branch `ctf-bridge-v5` | Active development branch is `ctf-bridge-v5.1` | Fix install instructions and pin a reviewed commit/tag |
| V5.2 URL intake | README says only Tropical Hunters file URLs are accepted | `secure-intake.py` accepts any credential-free HTTPS URL with a globally routable DNS result | Either enforce an explicit host allowlist or accurately document broad HTTPS intake; user must choose scope |
| V5.2 DNS protection | Preliminary DNS addresses are checked | HTTP client may perform a fresh DNS lookup at connection time | Pin/validate the actual connected destination IP to close DNS-rebinding gap |
| V5.2 URL receiver | Installer preserves an existing `termux-url-opener` | If one already exists, it may still point to an older handler | Add a safe diagnostic and explicit merge/backup workflow; never overwrite silently |
| V5.2 AV status | ClamAV scan is optional | No-detection, infected, scan-error, timeout, and unavailable are distinct outcomes | Preserve all distinctions; never label unavailable/error as clean |

## Important operational notes

- A successful GitHub HTTP 200 from `api.github.com` proves reachability, not that the private repository token has the required permissions.
- A completed canary task proves the worker successfully polled, executed, and published that task at that time. It does not prove every later poll will succeed.
- A missing result immediately after submission may be a propagation/polling delay. Re-fetch before declaring failure.
- The existing V5.1 command handler executes with the full Termux app-user permissions. It is not a sandbox.
- The V5.2 intake currently quarantines downloaded content and does not automatically promote it into the V5.1 PCAP watcher.

## Remediation order

1. Align docs with actual behavior and add tests for every published limit.
2. Add report/artifact output (Markdown/TXT/CSV + original binary) with SHA-256 manifests.
3. Harden URL intake against DNS rebinding and make host scope explicit.
4. Add health diagnostics for process, queue, poll, publication, rate limit, disk, and DB.
5. Build isolated V5.3 runtime and test in parallel; do not cut over until canary artifact round-trip passes.
