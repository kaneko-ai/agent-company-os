# example-project Operating Policy (AGENTS.md)

## Scope
Minimal passing demo workspace for example-project (2026-01-01T00:00:00Z).

## Deterministic Gate First
- Run `agent-company-os gate` before independent inspection.
- Keep builder and inspector write paths disjoint.

## Mistakes we already made
- Enforce policy budgets in deterministic_gate rather than expanding prose.
- Validate inspector verdict schemas before accepting a PASS result.
