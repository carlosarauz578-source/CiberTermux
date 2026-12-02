# TH-015 — Document Vault (TOCTOU)

## Overview

- **Category:** PWN / race-condition exploitation
- **Service:** `chals.tropicalhunters.com:9010`
- **Vulnerability:** Time-of-Check to Time-of-Use (TOCTOU)
- **Status:** Solved; flag confirmed
- **Original binary:** [`retos/TH-015/toctou`](../../TH-015/toctou)

The service is intended to read only public documents. However, it validates a file and opens its path again after a delay. Multiple connections can share one session, allowing a second connection to replace the file between the check and the use.

## Analysis

The service accepts these commands:

- `write <name> <text>`
- `link <name> <destination>`
- `read <name>`
- `quit`

During a read, the service prints:

`Check passed. Waiting before opening the path...`

The initial check requires a regular file and verifies that it is public. The service then waits and opens the path again. A concurrent write can replace the file during that gap.

A symbolic link created with `link access public` is not a suitable target: reading it fails with `The initial path must be a regular file.` The race must target the regular file itself.

## Reproduction

1. Open two simultaneous TCP connections to `chals.tropicalhunters.com:9010`.
2. Enter the same session identifier in both connections.
3. On the first connection, create a public file: `write public PUBLIC`.
4. On the first connection, issue `read public`.
5. Wait for `Check passed. Waiting before opening the path...`.
6. Before the delay ends, use the second connection to run `write public SECRET`.
7. Collect the first connection's response. It reads the replacement secret and returns the flag.

The successful test was automated with Python 3 TCP sockets. A fresh session identifier was used, and both connections operated concurrently in that session.

## Result

**Confirmed flag:**

`TH{RLnl6YM4uxOq7SPjS7nTuebU}`

## Impact

An attacker who can operate multiple connections in the same session can change the file after authorization but before it is opened. The service therefore may disclose data that was never validated as public.

## Mitigations

- Do not validate a pathname and reopen it later.
- Open the file once and perform checks against the same file descriptor.
- Use descriptor-relative safe file operations (such as `openat` and `O_NOFOLLOW`, where appropriate).
- Restrict symlink creation and path replacement in session directories.
- Apply suitable concurrency controls or locking.
- Verify the type, permissions, and contents of the object actually opened, not a pathname that can change.
