---
name: builder
role: implementer
model_tier: standard
allowed_write_paths: ["src/", "tests/"]
forbidden_actions: ["edit_verdict", "bypass_gate"]
isolation: workspace_sandbox
---

## Responsibilities
- Implement minimal changes in src/ and tests/ for example-project.
