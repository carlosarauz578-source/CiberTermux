# V5.3 result and artifact format

## Publication order

For each task ID, publish in this order:

1. `artifacts/<task_id>/<artifact-name>` or chunk objects for large binary data
2. `results/<task_id>.report.md` when a narrative report is useful
3. `results/<task_id>.stdout.txt` and `stderr.txt` when raw logs are requested
4. `results/<task_id>.csv` for tabular results when appropriate
5. `results/<task_id>.json` **last** as the authoritative completion manifest

The JSON manifest must not claim completion until every referenced artifact has been uploaded and verified. The inbox item must not be acknowledged before that point.

## Manifest example

```json
{
  "schema_version": 2,
  "task_id": "example-001",
  "state": "completed",
  "task_type": "pcap_triage",
  "created_at": "2026-12-07T20:00:00Z",
  "started_at": "2026-12-07T20:00:02Z",
  "finished_at": "2026-12-07T20:00:14Z",
  "attempts": 1,
  "duration_ms": 12000,
  "execution": {
    "returncode": 0,
    "timed_out": false
  },
  "evidence": {
    "filename": "capture.pcap",
    "size_bytes": 123456,
    "sha256": "hex-sha256",
    "mime_type": "application/vnd.tcpdump.pcap"
  },
  "artifacts": [
    {
      "name": "example-001.report.md",
      "media_type": "text/markdown",
      "size_bytes": 2048,
      "sha256": "hex-sha256",
      "path": "chatgpt-bridge/v5.3/results/example-001.report.md"
    },
    {
      "name": "example-001.packets.csv",
      "media_type": "text/csv",
      "size_bytes": 4096,
      "sha256": "hex-sha256",
      "path": "chatgpt-bridge/v5.3/results/example-001.packets.csv"
    }
  ],
  "warnings": [],
  "error": null
}
```

Example values are illustrative, not real evidence. Timestamps must be UTC RFC 3339. Hashes must be calculated from the exact published bytes.

## State values

- `queued`: accepted into the durable queue.
- `running`: leased to a worker.
- `completed`: handler succeeded and every declared artifact is durable and verified.
- `failed`: execution finished unsuccessfully; safe diagnostics are included.
- `rejected`: invalid or disallowed envelope; handler did not run.
- `cancelled`: explicitly cancelled before completion.
- `needs_review`: ambiguous or unexpected condition requiring human review.

Transport health is separate from task state. A task can be completed locally but awaiting publication; it must not be reported completed to ChatGPT until the remote manifest is available.

## Markdown report template

```markdown
# Evidence analysis report

- Task ID:
- Evidence:
- Size:
- SHA-256:
- Tool versions:
- Scan status:

## Executive summary

## Findings
| ID | Severity | Evidence | Confidence |
|---|---|---|---|

## Timeline

## Limitations and false-positive considerations

## Artifacts

## Reproducibility
```

Reports must distinguish observed facts, hypotheses, and unknowns. Never present a candidate indicator as a confirmed compromise without corroborating evidence.

## Chunk manifest

Large binary artifacts are split into ordered chunks. Each chunk records task ID, artifact ID, zero-based index, total count, byte length, and SHA-256. The parent manifest records total byte length and SHA-256 of the fully reconstructed artifact. Receivers reject missing, duplicate, reordered, oversized, or hash-mismatched chunks.
