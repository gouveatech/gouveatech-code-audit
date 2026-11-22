# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Report them privately through **GitHub Security Advisories**: on the repository page, open the "Security" tab and choose "Report a vulnerability".

Please include the version, the operating system and Python version, and a minimal synthetic file that reproduces the problem. Do not send real code or secrets.

We aim to acknowledge reports within 5 business days.

## Scope

Of special interest:

- **False negatives:** a dangerous invisible or bidirectional character that is not reported.
- **Unsafe fixes:** `fix --apply` changing anything beyond the characters it shows.
- **Unexpected writes:** any write performed by `scan`.
- **Unexpected execution:** the tool running external programs other than `git` (read-only commands) and `php` (token comparison).

The tool does not detect statistical AI watermarks. That is a documented limitation, not a vulnerability.
