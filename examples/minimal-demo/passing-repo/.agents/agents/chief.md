---
name: chief
role: coordinator
model_tier: orchestrator
allowed_write_paths: ["reports/"]
forbidden_actions: ["edit_src", "self_approve"]
isolation: coordinator_only
---

## Responsibilities
- Coordinate tasks for example-project and enforce Swap and Memory Guard limits.
