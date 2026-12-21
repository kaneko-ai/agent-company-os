# Contributing to agent-company-os

Thank you for contributing to `agent-company-os`.

## Repository Layout

| Path | Description |
| :--- | :--- |
| `src/agent_company_os/__init__.py` | Package version metadata (`__version__`) |
| `src/agent_company_os/cli.py` | Unified `agent-company-os` CLI (`gate`, `guard`, `bundle`), output formatting, config precedence, and exit codes |
| `src/agent_company_os/deterministic_gate.py` | Six deterministic workspace checks (`run_gate`), OPSEC pattern scanning and redaction |
| `src/agent_company_os/cfo_guard.py` | Swap and memory guard (`inspect_swap`, `CFOGuard`), macOS/Linux probing, budget and two-strike caps |
| `src/agent_company_os/inspector_bundle.py` | Minimal-context review bundle builder (`build_review_bundle`) with SHA-256 digests, bounded excerpts, and OPSEC redaction |
| `src/agent_company_os/event_queue.py` | File-locked queue and state store primitives (`inbox`, `timers`, `memory`, `permissions`, `outbox`) using POSIX `fcntl` |
| `tests/` | Unit and regression tests (`test_cfo_guard.py`, `test_deterministic_gate.py`, `test_event_queue.py`, `test_inspector_bundle.py`, `test_opsec_patterns.py`) |
| `examples/minimal-demo/` | Reference `passing-repo` and `failing-repo` demo workspaces verified in CI |

## Local Development Setup

Create an isolated virtual environment using Python 3.11 or newer:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Local Verification

Run the same checks executed by `.github/workflows/ci.yml` before opening a pull request:

```bash
ruff check .
ruff format --check .
pytest -v
```

Verify the `passing-repo` demo workspace (each command must exit with code `0`):

```bash
agent-company-os gate --workspace examples/minimal-demo/passing-repo
agent-company-os guard --workspace examples/minimal-demo/passing-repo
agent-company-os bundle --workspace examples/minimal-demo/passing-repo
```

Verify the `failing-repo` demo workspace (must exit with code `1`):

```bash
set +e
agent-company-os gate --workspace examples/minimal-demo/failing-repo
rc=$?
set -e
if [ "$rc" -ne 1 ]; then
  echo "Expected exit code 1 for failing-repo, got $rc"
  exit 1
fi
```

## CLI Exit Code Contract

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success: `gate` passed, `guard` is within the swap limit (or `disabled`/`unknown` without `--fail-on-unknown`), or `bundle` completed. |
| `1` | Policy or limit failure: `gate` reported violations, `guard` reported `over_limit` (or `unknown` with `--fail-on-unknown`), or `bundle --require-gate-pass` saw a failing gate. |
| `2` | Argument, configuration, or input error: invalid CLI flags, missing/non-directory/symlinked `--workspace`, invalid `--config`, non-positive or non-numeric `--swap-limit-mb`, invalid `--manifest`, or unwritable `--output`. |

## Code Style and Pull Request Guidelines

- Keep changes focused on a single bug fix, check refinement, or documentation update.
- Preserve zero external runtime dependencies (`dependencies = []` in `pyproject.toml`). Runtime code under `src/agent_company_os/` must use only the Python standard library.
- Follow the Ruff configuration in `pyproject.toml`: `target-version = "py311"` and `line-length = 100`.
- Keep file and subprocess operations deterministic and safe: pass `encoding="utf-8"` explicitly, keep `shell=False` for subprocess calls, handle binary or non-UTF-8 files safely, and do not follow symlinks outside the target workspace.
- Write unit tests using `pytest`'s `tmp_path` fixture and mocks or dependency injection. Do not spawn or terminate real OS processes and do not require network access.

## OPSEC and Test Authoring

- Use a GitHub noreply email address (for example, `<id>+<username>@users.noreply.github.com`) for git commits.
- Never commit personal names, real email addresses, local absolute paths, credentials, tokens, or private repository data in code, tests, fixtures, or commit messages.
- When writing tests for OPSEC detection or redaction, construct synthetic patterns dynamically at runtime (for example, by concatenating prefix and value substrings, as in `tests/test_opsec_patterns.py`) so test files do not self-trigger `workspace_opsec_hygiene`.

## Licensing (Inbound = Outbound)

By submitting a pull request, issue patch, or other contribution to this repository, you agree that your contribution is licensed under the project's MIT License as stated in [LICENSE](LICENSE).
