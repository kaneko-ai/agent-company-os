# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| 1.1.x | Yes |
| < 1.1 | No |

## Reporting a Vulnerability

Do not open public GitHub issues for suspected security vulnerabilities.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting (Security Advisories):

https://github.com/kaneko-ai/agent-company-os/security/advisories/new

Include the following details in your report:

- Affected subcommand or module and package version (`agent-company-os --version`).
- Minimal reproduction steps using synthetic inputs only (do not attach real secrets, tokens, or private data).
- Observed behavior versus expected behavior, including exit code if applicable.
- Potential impact and any suggested mitigation, if known.

## Triage and Disclosure

Reports are triaged by maintainers on a best-effort basis; there is no guaranteed response SLA. When a report is confirmed, maintainers will coordinate the fix and public disclosure timeline with the reporter through the private advisory before publishing a release.

## Security Scope

### In Scope

- Workspace path traversal or symlink escapes in gate checks, role checks, verdict loading, or review bundle generation.
- Unredacted OPSEC leaks matching built-in patterns in generated review bundles.
- Unsafe subprocess execution (such as shell injection or unintended command execution).
- Unhandled crashes or hangs on malformed workspace inputs (for example, corrupt JSON or UTF-8, non-regular files such as FIFOs, or oversized files).

### Out of Scope

- OS-level, container, or virtual machine sandboxing, filesystem permissions, network egress controls, or dedicated secrets management.
- Detection gaps for custom, non-default secret formats or organization-specific regex rules outside the built-in pattern set.
- Downstream LLM model behavior, prompt adherence, or review quality outside deterministic checks.

`agent-company-os` provides local, deterministic workflow guardrails that complement OS isolation and CI checks. Run untrusted code or third-party repositories only inside an appropriate isolation boundary, and run `agent-company-os` only against repositories you own or have explicit authorization to inspect.
