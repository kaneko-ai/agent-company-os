# Agent Operating Policy (AGENTS.md)

## Scope
This template defines a deterministic 4-role workflow for local multi-agent coding tasks.
All runtime enforcement uses Python standard library tooling with zero external dependencies.

## Workspace Layout
- `AGENTS.md`: Policy file (max 100 lines, max 4,000 bytes, max 7 lines in Mistakes).
- `.agents/agents/`: Role specs (`chief.md`, `researcher.md`, `builder.md`, `inspector.md`).
- `memory/`: Lightweight always-loaded state (`instructions.md`, `index.md`, `reported.md`).
- `inbox/`, `timers/`, `outbox/`: File-locked JSONL/JSON coordination stores.
- `reviews/`: Independent inspector verdict JSON outputs.

## Guardrails and Hygiene
- Operate only inside the authorized `--workspace` directory.
- Do not modify files outside each role's `allowed_write_paths`.
- Do not commit secrets, private keys, personal emails, or local absolute user paths.
- Keep instruction rules objective and verifiable; enforce rules in code instead of prose.

## Deterministic Gate First
- Run `agent-company-os gate` (`deterministic_gate.py`) before any LLM review pass.
- Code checks take precedence over subjective agent self-reports.
- Promote recurring failure modes into deterministic gate checks rather than growing prose.
- Enforce Swap and Memory Guard (`cfo_guard.py`) limits before launching parallel workers.

## Mistakes we already made
- Move repeatable failure checks into `deterministic_gate.py` instead of lengthening this file.
- Skip non-UTF-8 binaries and never follow symlinks during workspace policy scans.
- Build secret-detection regex patterns dynamically so source files do not self-trigger scans.
- Inspect objective review bundles instead of trusting builder chat transcripts.
