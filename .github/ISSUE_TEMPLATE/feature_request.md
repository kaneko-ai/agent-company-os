---
name: Feature request
about: Propose a deterministic guardrail, CLI option, or platform improvement
title: "[feat] "
labels: enhancement
---

## Problem Statement
Describe the multi-agent workflow failure mode or operational gap this addresses.

## Proposed Design
Describe the CLI interface, configuration key (if any), and expected exit codes (`0`, `1`, `2`).

## Compatibility & Dependency Check
- Confirm runtime code remains Python standard library only (`dependencies = []`).
- Note expected behavior on both macOS and Linux (including unsupported or degraded cases).

## Verification Plan
Describe unit tests using `tmp_path` and mocks (with zero real process kills or network access).
