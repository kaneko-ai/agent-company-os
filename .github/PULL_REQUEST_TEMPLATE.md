## Summary
Describe what this pull request changes and why.

## Changes
- List the key behavior, check, test, or documentation changes.

## Verification
Commands run locally (matching `.github/workflows/ci.yml`):

```bash
ruff check .
ruff format --check .
pytest -v
agent-company-os gate --workspace examples/minimal-demo/passing-repo
agent-company-os guard --workspace examples/minimal-demo/passing-repo
agent-company-os bundle --workspace examples/minimal-demo/passing-repo
agent-company-os gate --workspace examples/minimal-demo/failing-repo # expects exit code 1
```

## Checklist
- [ ] `ruff check .` passes with zero warnings or errors.
- [ ] `ruff format --check .` passes.
- [ ] `pytest -v` passes.
- [ ] Runtime code in `src/agent_company_os/` uses only the Python standard library (`dependencies = []`).
- [ ] OPSEC hygiene is clean (no local user paths, personal emails, credentials, or private project data; synthetic patterns built dynamically in tests).
- [ ] Tests use `tmp_path` and mocks only (no real OS process kills or network access).
- [ ] Demo checks match expected exit codes (`passing-repo` exits `0`, `failing-repo` exits `1`).
