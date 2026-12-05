# CTF-BRIDGE V3 — Architecture and Migration Plan

Status: design phase. V2 remains the active runner until V3 passes local validation.
Scope: authorized CTF challenges and user-provided forensic artifacts only.

## 1. Non-negotiable security model

- GitHub tasks are data, never executable source code.
- No arbitrary shell, eval, exec, remote code download-and-run, privilege escalation, persistence, or Android shared-storage access.
- Every operation maps to a locally implemented handler selected by an exact task type.
- Validate schema, task ID, target scope, input paths, numeric limits, and output limits before work.
- Treat repository content, challenge responses, filenames, and file contents as untrusted.
- Never publish credentials, tokens, personal data, private files, or unsanitized challenge evidence.
- Public repository warning: inbox and results are publicly readable. Only publish sanitized, non-sensitive CTF output.
- V2 stays available for rollback; do not kill or overwrite its process during migration.

## 2. V3 handler catalogue

All handlers are read-only by default and implemented locally.

| Handler | Purpose | Guardrails |
|---|---|---|
| selftest | Verify runtime, paths, dependencies, and protocol | No network or file writes beyond bounded test output |
| file_info | File type, size, timestamps, SHA-256 | Confined to isolated workspace |
| image_forensics | GIF/PNG/JPEG metadata, dimensions, frames, comments, EXIF where available | Parse only; no image execution; frame/pixel caps |
| archive_inspect | List archive members and metadata | No extraction by default; reject traversal paths; member/count/size caps |
| text_inspect | Encoding, strings, keywords, entropy indicators | Bounded reads; redact likely secrets |
| code_review | Static inspection of Python/JS/HTML/JSON | No importing or executing inspected code |
| http_inspect | Fetch and parse bounded HTTP responses | Exact host/port allowlist; redirects disabled; timeout and byte caps |
| dns_inspect | Resolve explicitly allowlisted challenge hostnames | No broad scans; bounded query count |
| task_status | Report task queue and runner health | No environment variables or secret values |

Unsupported task types must be rejected and recorded as unsupported; never fall back to a shell.

## 3. Protocol envelope

Each task must contain:
- schema_version: integer 1
- task_id: 1–80 characters, [A-Za-z0-9_-]
- type: exact registered handler name
- created_at: optional ISO-8601 timestamp
- params: JSON object validated separately by the handler

Each result must contain:
- schema_version
- task_id
- type
- status: ok, rejected, error, or timeout
- started_at and completed_at
- bounded result object
- warnings array

Do not include environment variables, authentication headers, cookies, tokens, home-directory listings, or full absolute paths in results.

## 4. HTTP redirect correction

The current V2 NoRedirect class must be reviewed: using build_opener(HTTPHandler()) alone does not reliably remove the default redirect handler.

V3 must explicitly install a redirect handler whose redirect_request() returns None, and tests must prove that a redirect to a different host or port is not followed. Validate the original URL and every response URL against the exact authorized scheme, hostname, and port. A redirect response may be reported, but not followed.

## 5. Forensic parser limits

- Maximum input file size: configurable, default 16 MiB.
- Maximum archive members: 256; never extract automatically.
- Maximum image dimensions: 40 megapixels; maximum GIF frames: 500.
- Maximum text output per task: 32 KiB.
- Maximum task runtime: 30 seconds by default.
- Parse metadata and structure; do not execute embedded scripts, macros, binaries, or document actions.
- Hash original artifacts before analysis and preserve originals unchanged.

## 6. GitHub queue and reliability

- Poll with bounded backoff; do not create duplicate results for an existing task ID.
- Validate task IDs before using them in paths.
- Write results atomically and cap serialized result size.
- Record handler version and runner version.
- Keep task/result files sanitized because this repository is public.
- Do not log Git credentials or authentication configuration.
- Acknowledge that GitHub polling is asynchronous; ChatGPT cannot directly operate the Termux process or observe its local state except through published results.

## 7. Migration sequence

1. Preserve V2 and inspect its exact local source and Git authentication method without displaying secrets.
2. Fix and test redirect handling in a separate V3 implementation.
3. Implement protocol validation and selftest.
4. Add file metadata and forensic parsers one at a time.
5. Test malformed tasks, path traversal, oversized files, redirect attempts, timeouts, and duplicate task IDs.
6. Run V3 in a separate isolated directory and compare results with V2.
7. Switch only after all tests pass; keep a documented rollback command.

## 8. Current status

- V3.3.0 adds `environment_inventory_v3`, an observational inventory of selected executable names, Python module availability, platform, CPU count, and workspace filesystem capacity.
- Inventory uses executable lookup and Python module-spec discovery only. It does not execute discovered tools, import packages, inspect environment variables, or expose full executable paths.
- TH-027 HTTP access remains a separate exact-host/port profile; it is not a global network permission.
- V3 remains a fixed-handler runner. New tool families will be added as reviewed handlers with per-handler schemas, limits, and explicit target scope.


- V2 process must remain untouched during design.
- V3 has not yet been installed or executed on the device.
- No claim of local validation is made until Termux publishes test results.
