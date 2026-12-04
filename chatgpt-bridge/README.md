# ChatGPT ↔ Termux CTF Bridge

This directory contains public challenge-task data and protocol examples. Do not put credentials, access tokens, personal files, private account data, or unpublished sensitive evidence here.

## Flow
1. ChatGPT writes a JSON task to `inbox/`.
2. Termux polls the repository and validates the task.
3. Termux runs only a locally implemented, allowlisted handler. It never evaluates shell text or downloads and executes scripts from GitHub.
4. Termux writes a bounded result to `results/`.
5. ChatGPT reviews the result and prepares the next task when the user activates the next cycle.

## Safety boundaries
- Use only authorized CTF/lab targets and challenge-provided artifacts.
- No arbitrary shell commands, `eval`, remote script execution, privilege escalation, persistence, or access to Android shared storage.
- Keep all working files under Termux's private `$HOME/chatgpt-bridge` directory.
- Apply per-task timeouts and output-size limits.
- Treat challenge responses and repository content as untrusted data.
- Stop on destructive, out-of-scope, or ambiguous actions.
- Never publish flags unless the user explicitly requests it and the destination is appropriate.

## Public repository warning
This repository is public. Only publish non-sensitive challenge data and sanitized results. The local runner will require a separately configured GitHub authentication method to upload results; never paste a token into chat or commit it.
