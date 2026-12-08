# V5.3 artifact chunk transport module

`artifact_chunks.py` prepares Base64-encoded chunk objects with a default raw
chunk size of 384 KiB. Base64 output stays comfortably below GitHub's 1 MiB
Contents API per-file limit. The module records per-chunk and whole-file SHA-256,
byte lengths, sequence numbers, and a manifest. Reassembly rejects missing,
reordered, renamed, malformed, or corrupted chunks and atomically replaces the
destination only after full-file verification.

This is the transfer-format layer, not the network publisher. It does not claim
that files have been uploaded to GitHub. The worker integration must still:
- upload chunk objects idempotently (check existing remote bytes before retry);
- retry transient GitHub/network failures with bounded exponential backoff;
- download or read back each remote chunk and verify its hash;
- publish Markdown/TXT/CSV outputs after chunks;
- publish the authoritative JSON result manifest last;
- renew the task lease throughout execution and publication;
- acknowledge the inbox task only after the final manifest is verified.

Run tests with:
`python -m unittest discover -s chatgpt-bridge/v5.3/tests -v`
