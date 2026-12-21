---
name: builder
role: implementer
model_tier: standard
allowed_write_paths: ["src/", "reviews/inspector_verdict.json"]
forbidden_actions: ["bypass_gate"]
isolation: workspace_sandbox
---

## Responsibilities
- Builder spec with intentional write-path overlap against inspector.
