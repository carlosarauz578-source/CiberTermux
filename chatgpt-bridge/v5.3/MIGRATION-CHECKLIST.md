# V5.3 migration checklist

This checklist is mandatory before writing an installer or changing the Termux device.

## Phase A — preflight (read-only)

- [ ] Confirm V5.1 process, DB, workspace, inbox/results, and last successful poll.
- [ ] Confirm V5.2 process, DB, workspace, inbox/results, and last successful poll.
- [ ] Confirm private repository permissions and API access without printing credentials.
- [ ] Record available storage and Python/package versions.
- [ ] Confirm the existing Android URL opener and its target; do not overwrite it.
- [ ] Confirm ClamAV database timestamps and scan exit-code handling.
- [ ] Back up configuration metadata and DB files without copying token contents into logs.

## Phase B — isolated deployment

- [ ] New V5.3 DB, workspace, quarantine, reports, inbox/results, logs, and PID paths.
- [ ] New config namespace; do not modify V5.1 config or token.
- [ ] Dedicated V5.3 process and stop/start/status commands.
- [ ] Bounded worker concurrency (default one) and durable lease renewal.
- [ ] No automatic deletion of source evidence.
- [ ] Installer is idempotent and supports dry-run/preflight.

## Phase C — canary tests

- [ ] Self-test envelope round-trip.
- [ ] Large Markdown report round-trip.
- [ ] TXT and CSV attachments round-trip.
- [ ] Binary artifact chunk round-trip and SHA-256 verification.
- [ ] Interrupted publication and retry without duplicate artifacts.
- [ ] GitHub rate-limit and transient-network recovery.
- [ ] Signed URL redaction test.
- [ ] Path traversal, symlink, file-size, and MIME spoof tests.
- [ ] PCAP metadata inspection without modifying original evidence.

## Phase D — cutover and rollback

- [ ] Keep V5.1 and V5.2 running during canary.
- [ ] User explicitly approves cutover only after test results are reviewed.
- [ ] Never share an inbox between worker versions.
- [ ] Rollback stops only V5.3 and leaves V5.1/V5.2 untouched.
- [ ] Preserve V5.3 diagnostic logs and failed artifacts for investigation.
- [ ] Verify all three service states after rollback or cutover.

## Stop conditions

Abort deployment if any existing service would need to be stopped, if a DB migration is destructive, if secrets would be exposed, if an artifact checksum fails, or if the current Termux URL opener cannot be preserved.
