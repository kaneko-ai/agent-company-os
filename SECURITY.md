# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| 1.1.x | Yes |

## Reporting a Vulnerability

Do not open public GitHub issues for suspected security vulnerabilities.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting
(Security Advisories):

https://github.com/kaneko-ai/agent-company-os/security/advisories/new

Include the following details in your report:

- Affected module and version (`agent-company-os --version`).
- Reproduction steps using synthetic inputs (do not attach real secrets or private data).
- Observed behavior versus expected behavior.

## Security Scope and Boundaries

`agent-company-os` provides local, deterministic workflow guardrails (policy checks,
regex-based secret and path hygiene scans, swap and budget limits, and minimal review
bundles).

It does not replace OS-level sandboxing, container or virtual machine isolation,
filesystem permissions, network egress controls, or dedicated secrets management
systems. Run untrusted code or third-party repositories only inside an appropriate
isolation boundary, and run `agent-company-os` only against repositories you own or
have explicit authorization to inspect.
