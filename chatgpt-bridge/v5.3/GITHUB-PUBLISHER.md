# GitHub artifact publisher prototype

`github_contents_publisher.py` adds an HTTPS-only GitHub Contents API publisher.
It reads a token from `CTF_BRIDGE_GITHUB_TOKEN` by default (or receives it via
constructor injection), never logs it, validates remote paths, enforces a 700 KiB
per-object cap, checks remote state before every write, treats byte-identical
existing objects as idempotent success, refuses to overwrite differing bytes,
and reads back a successful upload to verify the exact content. Retries are
bounded and a retry checks remote state first to handle ambiguous PUT timeouts.

`publish_bundle` uploads all listed artifact objects first and publishes the
manifest only after all artifact uploads have been verified.

This remains a library prototype. It is not yet called by a worker, does not
renew task leases, and does not acknowledge inbox tasks. It must be tested
against a disposable private repository and Termux's actual GitHub auth/config
before worker integration. Use a dedicated V5.3 token with only the required
private-repository Contents permissions; never reuse or expose V5.1/V5.2
secrets in logs or test fixtures.
