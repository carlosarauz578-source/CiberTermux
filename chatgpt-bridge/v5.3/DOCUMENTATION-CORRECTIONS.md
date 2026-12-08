# Corrections to V5.1 and V5.2 documentation

This is a proposed documentation correction set. It does not modify the active V5.1/V5.2 branch or running Termux installation.

## V5.1 command executor: actual behavior

The source currently defines:
- default timeout: 120 seconds
- maximum timeout: 600 seconds
- maximum inline stdout: 256 KiB
- maximum inline stderr: 256 KiB
- larger streams are truncated in the JSON result and report omitted byte counts
- child process environment filters variables containing bridge/token/secret/password/API-key markers
- commands execute as the Termux app user, not in a sandbox

Therefore, the current README claims of unlimited runtime and complete inline output are incorrect. V5.3 replaces inline capture with disk-backed TXT artifacts and a bounded preview, subject to artifact publication integration.

## V5.1 branch URLs

The development branch name is `ctf-bridge-v5.1`. Any install or raw-content URL that refers to `ctf-bridge-v5` must be corrected only after the exact target file is verified. For reproducible installation, production installers should pin a reviewed release tag or commit SHA rather than a moving branch.

## V5.2 intake scope

The checked-in V5.2 secure-intake source accepts credential-free HTTPS URLs on port 443 when DNS resolves to public/global addresses. It does not restrict the hostname to Tropical Hunters. The V5.2 README description claiming an exact Tropical Hunters host/path allowlist does not match that source.

V5.3 supports an optional explicit host allowlist. If unset, it retains general public HTTPS intake while blocking private/reserved destinations. For CTF-only use, configure only the challenge host(s).

## V5.2 Android receiver installation

The V5.2 installer intentionally preserves an existing `~/.termux/termux-url-opener`. This prevents accidental overwrites, but it also means the installed receiver may not call the V5.2 handler. The installer must report the current receiver state and offer a separate, backed-up, user-approved merge. It must not claim that the share integration is installed merely because the V5.2 worker started.

## No false success states

- Worker process alive is not equivalent to GitHub API authentication success.
- API endpoint HTTP 200 is not proof of private repository Contents permission.
- A task submission commit is not proof that Termux received it.
- A result 404 immediately after submission means pending/unknown until polled again.
- A ClamAV scan exit code 0 means no detection in that scan, not that a file is guaranteed safe.
