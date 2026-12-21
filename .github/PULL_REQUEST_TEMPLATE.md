## Summary
Describe what this pull request changes and why.

## Verification Checklist
- [ ] `ruff check .` passes with zero warnings or errors.
- [ ] `ruff format --check .` passes.
- [ ] `pytest -v` passes without network access or real process termination.
- [ ] Runtime code in `src/agent_company_os/` uses only the Python standard library.
- [ ] No local user paths, personal emails, credentials, or private project data are included.
- [ ] Demo checks pass (`passing-repo` exits `0`, `failing-repo` exits `1`).
