# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-21

Initial public open-source release packaged from a local v1.1 multi-agent guardrail
workflow after removing private operational logs, local paths, and environment-specific
rules.

### Added

- Standard `src/` Python package (`agent_company_os`) with zero external runtime
  dependencies (Python 3.11+ standard library only).
- Unified `agent-company-os` CLI (`cli.py`) supporting `gate`, `guard`, and `bundle`
  subcommands, `--format text|json`, unified exit codes (`0`, `1`, `2`), and strict
  configuration precedence (`CLI flag > environment variable > config file > default`).
- Cross-platform Swap and Memory Guard (`cfo_guard.py`) supporting macOS (`sysctl -n
  vm.swapusage`) and Linux (`/proc/meminfo`), structured `disabled`/`unknown` statuses,
  injectable probe and termination callbacks, and deterministic task/retry/round/two-strike
  enforcement.
- Deterministic Gate (`deterministic_gate.py`) implementing six checks:
  `agents_policy_budget`, `role_separation_frontmatter`, `workspace_opsec_hygiene`,
  `inspector_verdict_schema`, `guardrail_self_verification`, and `state_store_integrity`,
  with binary/non-UTF-8 file skipping and non-following symlink handling.
- Minimal-Context Review Bundle generator (`inspector_bundle.py`) producing SHA-256
  indexed, bounded, OPSEC-redacted review bundles decoupled from builder chat logs.
- File-locked Always-On Event Queue primitives (`event_queue.py`) for `inbox`, `timers`,
  `memory`, `permissions`, and `outbox`.
- Runnable demo workspaces (`examples/minimal-demo/passing-repo` and
  `examples/minimal-demo/failing-repo`), unit test suite (`tests/`), and GitHub Actions
  CI matrix across `ubuntu-latest` and `macos-latest` on Python 3.11 and 3.12.
