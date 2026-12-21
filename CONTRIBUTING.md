# Contributing to agent-company-os

Thank you for your interest in contributing to `agent-company-os`.

## Local Development Setup

Create an isolated virtual environment using Python 3.11 or newer:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
```

Run linting, formatting checks, and tests before opening a pull request:

```bash
ruff check .
ruff format --check .
pytest -v
```

Verify both demo workspaces:

```bash
agent-company-os gate --workspace examples/minimal-demo/passing-repo
agent-company-os bundle --workspace examples/minimal-demo/passing-repo
agent-company-os gate --workspace examples/minimal-demo/failing-repo
```

The first two commands must exit with code `0`, and the `failing-repo` gate command
must exit with code `1`.

## Pull Request Guidelines

- Keep changes focused on a single bug fix, check refinement, or documentation update.
- Preserve zero external runtime dependencies (`dependencies = []` in `pyproject.toml`).
  Runtime code under `src/agent_company_os/` must use only the Python standard library.
- Keep file operations deterministic and safe: pass `encoding="utf-8"` explicitly, avoid
  `shell=True`, skip binary/non-UTF-8 files where appropriate, and do not follow symlinks
  outside the target workspace.
- Write unit tests using `pytest`'s `tmp_path` fixture and dependency injection. Do not
  spawn or terminate real OS processes, do not require network access, and never include
  personal paths, credentials, or private project names in tests or fixtures.

## Licensing (Inbound = Outbound)

By submitting a pull request, issue patch, or other contribution to this repository, you
agree that your contribution is licensed under the project's MIT License as stated in
[LICENSE](LICENSE).
