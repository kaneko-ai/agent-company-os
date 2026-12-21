# agent-company-os

Local-first Python CLI and standard-library toolkit for multi-agent coding guardrails: swap limits, deterministic policy checks, and minimal review bundles.

[![CI](https://github.com/kaneko-ai/agent-company-os/actions/workflows/ci.yml/badge.svg)](https://github.com/kaneko-ai/agent-company-os/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kaneko-ai/agent-company-os)](https://github.com/kaneko-ai/agent-company-os/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/kaneko-ai/agent-company-os/blob/main/LICENSE)

## 30-Second Quickstart

Install locally in an isolated virtual environment (Python 3.11+, zero third-party runtime dependencies):

```bash
git clone https://github.com/kaneko-ai/agent-company-os.git
cd agent-company-os
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
```

Run the passing demo workspace (exits `0`):

```bash
agent-company-os gate --workspace examples/minimal-demo/passing-repo
agent-company-os bundle --workspace examples/minimal-demo/passing-repo
```

Captured output from the commands above:

```text
Deterministic Gate: PASS (workspace=passing-repo)
  [PASS] agents_policy_budget
  [PASS] role_separation_frontmatter
  [PASS] workspace_opsec_hygiene
  [PASS] inspector_verdict_schema
  [PASS] guardrail_self_verification
  [PASS] state_store_integrity
```

```text
Minimal-Context Review Bundle: passing-repo
  gate_status: PASS (errors=0)
  included_files: 11 (excerpt_bytes=2630, redactions=0)
  skipped: binary=0, symlinks=0
  bundle_sha256: e3f7b8a6c0418afc16b261f868362259f6cbdb27aac28acde1cffd87149709ee
```

Run the intentional failing demo workspace (exits `1`):

```bash
agent-company-os gate --workspace examples/minimal-demo/failing-repo --format json
```

Captured JSON output (exit code `1`):

```json
{
  "gate_passed": false,
  "workspace_name": "failing-repo",
  "checks": {
    "agents_policy_budget": {
      "ok": false,
      "metrics": {
        "line_count": 5,
        "byte_count": 221,
        "mistakes_line_count": 0,
        "mistakes_max_chars": 0
      },
      "errors": [
        "AGENTS.md missing gate reference (deterministic_gate or agent-company-os gate)",
        "AGENTS.md missing required section '## Mistakes we already made'"
      ]
    },
    "role_separation_frontmatter": {
      "ok": false,
      "metrics": {
        "roles_checked": {
          "chief.md": [
            "allowed_write_paths",
            "forbidden_actions",
            "isolation",
            "model_tier",
            "name",
            "role"
          ],
          "researcher.md": [
            "allowed_write_paths",
            "forbidden_actions",
            "isolation",
            "model_tier",
            "name",
            "role"
          ],
          "builder.md": [
            "allowed_write_paths",
            "forbidden_actions",
            "isolation",
            "model_tier",
            "name",
            "role"
          ],
          "inspector.md": [
            "allowed_write_paths",
            "forbidden_actions",
            "model_tier",
            "name",
            "role"
          ]
        }
      },
      "errors": [
        ".agents/agents/inspector.md missing YAML keys: ['isolation']",
        "builder.md and inspector.md share allowed_write_paths: ['reviews/inspector_verdict.json']"
      ]
    },
    "workspace_opsec_hygiene": {
      "ok": true,
      "metrics": {
        "scanned_files": 10,
        "skipped_binary_files": 0,
        "skipped_symlinks": 0,
        "pyc_files": 0,
        "hits": 0
      },
      "errors": []
    },
    "inspector_verdict_schema": {
      "ok": false,
      "metrics": {
        "checked": true,
        "path": "reviews/inspector_verdict.json",
        "verdict": "PASS",
        "issue_count": 1
      },
      "errors": [
        "issues[1].numeric_fix must contain concrete numeric/line guidance",
        "verdict cannot be PASS when deterministic_gate_exit_code != 0",
        "verdict cannot be PASS when any P0 issue is present"
      ]
    },
    "guardrail_self_verification": {
      "ok": true,
      "metrics": {
        "cfo_selftest_passed": true,
        "gate_negative_tests_passed": true
      },
      "errors": []
    },
    "state_store_integrity": {
      "ok": true,
      "metrics": {
        "memory": {
          "files": {
            "instructions.md": 99,
            "index.md": 76,
            "reported.md": 79
          },
          "total_bytes": 254,
          "limit_bytes": 8000
        },
        "live_store_counts": {
          "inbox_events": 0,
          "timers": 0,
          "outbox_messages": 0
        },
        "event_queue_selftest_passed": true
      },
      "errors": []
    }
  },
  "errors": [
    "AGENTS.md missing gate reference (deterministic_gate or agent-company-os gate)",
    "AGENTS.md missing required section '## Mistakes we already made'",
    ".agents/agents/inspector.md missing YAML keys: ['isolation']",
    "builder.md and inspector.md share allowed_write_paths: ['reviews/inspector_verdict.json']",
    "issues[1].numeric_fix must contain concrete numeric/line guidance",
    "verdict cannot be PASS when deterministic_gate_exit_code != 0",
    "verdict cannot be PASS when any P0 issue is present"
  ]
}
```

## Architecture

```mermaid
flowchart LR
    chief["Chief Role (coordinator)"] --> guard["Swap and Memory Guard (cfo_guard.py)"]
    guard --> queue["File-Locked Event Queue (event_queue.py)"]
    queue --> researcher["Researcher Role (read-only)"]
    queue --> builder["Builder Role (sandbox writes)"]
    builder --> gate["Deterministic Gate (deterministic_gate.py)"]
    gate -->|Exit 0 PASS| bundle["Minimal-Context Review Bundle (inspector_bundle.py)"]
    gate -->|Exit 1 FAIL| builder
    bundle --> inspector["Inspector Role (independent review)"]
    inspector --> verdict["reviews/inspector_verdict.json"]
    verdict --> gate
```

## Why This Matters and 4-Role Separation

Local multi-agent coding sessions commonly fail in three repeatable ways:

1. **Self-grading bias**: When an agent edits files and evaluates its own work in the same conversation context, it tends to accept incomplete changes. Separating write permissions across four roles (`chief`, `researcher`, `builder`, `inspector`) and feeding the reviewer only a **Minimal-Context Review Bundle (`inspector_bundle.py`)** (also referred to as a zero-context inspector workflow) removes builder chat history from the inspection input.
2. **Host memory and swap exhaustion**: Spawning parallel coding agents or test runners on a memory-constrained workstation can push host swap past safe limits. The **Swap and Memory Guard (`cfo_guard.py`)** (internally called the CFO Swap Guard) probes host swap usage before execution, drops allowed lanes to serial mode (`effective_max_lanes = 1`), enforces task/retry/round/wall-clock caps, and flags two consecutive `FAIL` rounds for session reset.
3. **Unreproducible prompt-only rules**: Long prompt files drift and are easy for models to ignore. The **Deterministic Gate (`deterministic_gate.py`)** enforces structural budgets, YAML frontmatter role separation, secret and path hygiene, and verdict schema constraints in pure Python before an LLM reviewer is invoked.

## Module Reference and Deterministic Gate Checks

### Package Modules (`src/agent_company_os/`)

| Module | Purpose |
| :--- | :--- |
| `cli.py` | Unified `agent-company-os` CLI (`gate`, `guard`, `bundle`), `--format text|json`, exit codes `0/1/2`, config precedence |
| `deterministic_gate.py` | Six deterministic workspace checks (`run_gate`), dynamic OPSEC regex scanning and redaction |
| `cfo_guard.py` | Swap and Memory Guard (`inspect_swap`, `CFOGuard`), macOS/Linux OS branching, budget and two-strike caps |
| `inspector_bundle.py` | Minimal-Context Review Bundle (`build_review_bundle`) with SHA-256 digests, bounded excerpts, and OPSEC redaction |
| `event_queue.py` | File-locked Always-On primitives (`inbox`, `timers`, `memory`, `permissions`, `outbox`) using POSIX `fcntl` |

### Deterministic Gate Checks

| Check ID | Name | Inspection Target | Fail Condition (Exit Code 1) |
| :--- | :--- | :--- | :--- |
| `agents_policy_budget` | AGENTS.md Policy Budget | `<workspace>/AGENTS.md` | Missing or symlinked file, >100 lines, >4,000 UTF-8 bytes, missing gate reference, missing `## Mistakes we already made`, >7 lines in Mistakes, or any Mistakes line >120 chars |
| `role_separation_frontmatter` | 4-Role Frontmatter Contract | `<workspace>/.agents/agents/{chief,researcher,builder,inspector}.md` | Missing or symlinked role file, missing any required YAML frontmatter key (`name`, `role`, `model_tier`, `allowed_write_paths`, `forbidden_actions`, `isolation`), or overlapping `allowed_write_paths` between `builder.md` and `inspector.md` |
| `workspace_opsec_hygiene` | Workspace OPSEC and Bytecode Hygiene | Recursive walk of `<workspace>` (non-following symlinks, skipping binary/non-UTF-8 files) | Presence of `__pycache__`, `.pyc`/`.pyo`, `.pem`/`.key`, or any text line matching generic local home path, API token prefix, private key header, or non-placeholder email patterns |
| `inspector_verdict_schema` | Inspector Verdict Schema and Anti-Cheat | `reviews/inspector_verdict.json` (or configured `verdict_path`) | Corrupt JSON, symlinked verdict, missing required file when `--require-verdict` is set, invalid `verdict`, `issues` > 5, missing `evidence` or digit-bearing `numeric_fix`, `PASS` paired with `P0` or non-zero `deterministic_gate_exit_code`, or `FAIL` with 0 issues |
| `guardrail_self_verification` | Guardrail Boundary Self-Verification | Isolated temporary sandbox (`cfo_guard.run_abnormal_selftest` and in-memory negative gate checks) | Failure of any built-in budget cap, round-4 stop, two-strike flag, teardown cleanup, or negative gate rejection assertion |
| `state_store_integrity` | Always-On State Store Integrity | `memory/{instructions,index,reported}.md`, `inbox/events.jsonl`, `timers/timers.json`, `outbox/messages.jsonl`, and isolated `event_queue` self-test | Missing/empty/oversized (>8,000 bytes total) required memory files, invalid JSON/JSONL syntax, missing `dedup_id` or `timer_id`, or failure in isolated queue self-test |

### CLI Contract, Exit Codes, and Configuration Precedence

All subcommands support `--format text|json`, `--workspace <path>`, and `--config <path>`:

- **Exit Code `0`**: Check passed (`gate` passed, `guard` within swap limit or `disabled`/`unknown` without `--fail-on-unknown`, `bundle` generated).
- **Exit Code `1`**: Policy or gate failure (`gate` found violations, `guard` detected `used_mb > swap_limit_mb`, `bundle --require-gate-pass` saw a failing gate).
- **Exit Code `2`**: Argument, configuration, or input error (invalid CLI flags, missing/non-directory/symlink `--workspace`, invalid `--config` JSON, non-positive or non-numeric `--swap-limit-mb`, or empty/corrupt `--manifest`).

Configuration precedence is fixed as **CLI argument > Environment variable > Config file > Default**:

| Setting | CLI Flag | Environment Variable | Default |
| :--- | :--- | :--- | :--- |
| Target workspace | `--workspace` | `AGENT_COMPANY_WORKSPACE` | `.` |
| Swap threshold (MB) | `--swap-limit-mb` | `AGENT_COMPANY_SWAP_LIMIT_MB` | `4096` |

## Adoption Guide

Run `agent-company-os` only against repositories that you own or have explicit authorization to inspect.

To evaluate an existing repository without modifying its source layout immediately, create a local configuration file such as `agent-company.json`:

```json
{
  "swap_limit_mb": 4096,
  "require_memory_store": false,
  "verdict_path": "reviews/inspector_verdict.json"
}
```

Then run the CLI against your repository:

```bash
agent-company-os guard --workspace /path/to/your-repo --config agent-company.json --format json
agent-company-os gate --workspace /path/to/your-repo --config agent-company.json --format text
agent-company-os bundle --workspace /path/to/your-repo --config agent-company.json --output review-bundle.json
```

For full 4-role adoption, copy the root [AGENTS.md](AGENTS.md) template and `.agents/agents/` role definitions from `examples/minimal-demo/passing-repo/` into your target repository and customize `allowed_write_paths` for your directory structure.

## Status, Platform Notes, and Limitations

- **Release status**: Early public release (`v1.1.0`). Runtime code depends only on the Python 3.11+ standard library (`dependencies = []`).
- **macOS swap probing**: Calls `sysctl -n vm.swapusage` with `shell=False` and parses `B`, `K`, `M`, `G`, and `T` units.
- **Linux swap probing**: Reads `/proc/meminfo` (`SwapTotal`, `SwapFree`, `MemAvailable`) with UTF-8 decoding.
- **Swap disabled / unknown hosts**: When `SwapTotal == 0`, `guard` reports `status: "disabled"` and exits `0`. On unsupported platforms (such as Windows) or when host metrics cannot be parsed, `guard` reports `status: "unknown"`, sets `effective_max_lanes: 1`, and exits `0` unless `--fail-on-unknown` is passed.
- **POSIX file locking**: `event_queue.py` relies on `fcntl.flock` and targets macOS and Linux.
- **Non-goals**: `agent-company-os` is not an OS sandbox, container runtime, secrets manager, or LLM execution framework. It provides deterministic local guardrails that complement OS isolation and CI checks.

## Disclaimer

agent-company-os is an independent open-source project and is not affiliated with, endorsed by, or sponsored by OpenAI. "OpenAI", "ChatGPT", and "Codex" are trademarks of their respective owners.
