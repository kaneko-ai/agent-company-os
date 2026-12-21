"""Deterministic policy, role-separation, OPSEC hygiene, and schema gate.

Uses only the Python standard library (pathlib, re, json, os) with explicit UTF-8
decoding, binary/non-UTF-8 file skipping, and non-following symlink traversal.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from . import cfo_guard, event_queue

REQUIRED_ROLES = ("chief.md", "researcher.md", "builder.md", "inspector.md")
REQUIRED_ROLE_KEYS = (
    "name",
    "role",
    "model_tier",
    "allowed_write_paths",
    "forbidden_actions",
    "isolation",
)
IGNORED_DIR_NAMES = frozenset(
    {
        ".git",
        ".venv",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "node_modules",
    }
)
ALLOWED_EMAIL_DOMAINS = (
    "@example.com",
    "@example.org",
    "@example.net",
    "@users.noreply.github.com",
)
DEFAULT_VERDICT_CANDIDATES = (
    "reviews/inspector_verdict.json",
    "inspector_verdict.json",
)


class WorkspaceError(ValueError):
    """Raised when the target workspace path is missing, not a directory, or a symlink."""


def validate_workspace(workspace: Path) -> Path:
    """Validate that workspace exists, is a directory, and is not a symlink."""
    ws = Path(workspace)
    if ws.is_symlink():
        raise WorkspaceError(f"Workspace path must not be a symlink: {ws}")
    if not ws.exists():
        raise WorkspaceError(f"Workspace path does not exist: {ws}")
    if not ws.is_dir():
        raise WorkspaceError(f"Workspace path is not a directory: {ws}")
    return ws.resolve()


def _build_opsec_rules() -> list[tuple[str, re.Pattern[str]]]:
    """Build generic OPSEC detection patterns dynamically to avoid self-matching."""
    return [
        ("macos_home_path", re.compile("/" + "Users/")),
        ("linux_home_path", re.compile("/" + "home/")),
        ("shell_home_ref", re.compile(r"\$" + "HOME/")),
        ("working_dir_path", re.compile("/" + "working_dir/")),
        ("windows_home_path", re.compile(r"[A-Za-z]:\\" + "Users" + r"\\")),
        ("openai_key_prefix", re.compile("sk" + "-" + r"[A-Za-z0-9_-]{12,}")),
        ("github_classic_pat", re.compile("ghp" + "_" + r"[A-Za-z0-9]{16,}")),
        ("github_oauth_token", re.compile("gho" + "_" + r"[A-Za-z0-9]{16,}")),
        ("github_fine_pat", re.compile("github_pat" + "_" + r"[A-Za-z0-9_]{16,}")),
        ("google_api_key", re.compile("AI" + "za" + r"[0-9A-Za-z_-]{20,}")),
        ("aws_access_key", re.compile("AK" + "IA" + r"[0-9A-Z]{12,}")),
        ("bearer_token", re.compile("Bearer" + " " + r"[A-Za-z0-9._~+/=-]{12,}")),
        (
            "private_key_header",
            re.compile("-----" + "BEGIN " + r"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        ),
        (
            "email_address",
            re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
        ),
    ]


def scan_opsec_text(rel_label: str, text: str) -> list[str]:
    """Scan UTF-8 text line-by-line and return generic OPSEC pattern violations."""
    hits: list[str] = []
    rules = _build_opsec_rules()
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in rules:
            for match in pattern.finditer(line):
                token = match.group(0)
                if rule_name == "email_address" and token.lower().endswith(ALLOWED_EMAIL_DOMAINS):
                    continue
                hits.append(f"{rel_label}:L{line_no} matched {rule_name}")
                break
    return hits


def redact_opsec_text(text: str) -> tuple[str, int]:
    """Replace generic OPSEC pattern matches with redaction markers."""
    rules = _build_opsec_rules()
    redactions = 0
    out_lines: list[str] = []
    for line in text.splitlines():
        current = line
        for rule_name, pattern in rules:

            def _replace(match: re.Match[str], rname: str = rule_name) -> str:
                nonlocal redactions
                token = match.group(0)
                if rname == "email_address" and token.lower().endswith(ALLOWED_EMAIL_DOMAINS):
                    return token
                redactions += 1
                return f"[REDACTED:{rname}]"

            current = pattern.sub(_replace, current)
        out_lines.append(current)
    return "\n".join(out_lines), redactions


def parse_yaml_frontmatter(text: str) -> dict[str, str]:
    """Parse top-level keys from leading YAML frontmatter using stdlib only."""
    lines = text.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        return {}
    end_idx = -1
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx == -1:
        return {}
    parsed: dict[str, str] = {}
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        parsed[key.strip()] = val.strip()
    return parsed


def _parse_frontmatter_list(raw_value: str) -> list[str]:
    """Parse a JSON-style inline list or comma-separated list from frontmatter."""
    cleaned = raw_value.strip()
    if not cleaned:
        return []
    try:
        loaded = json.loads(cleaned)
        if isinstance(loaded, list):
            return [str(item).strip() for item in loaded if str(item).strip()]
    except json.JSONDecodeError:
        pass
    inner = cleaned.strip("[]")
    return [part.strip().strip("'\"") for part in inner.split(",") if part.strip().strip("'\"")]


def check_agents_md_text(text: str) -> tuple[bool, list[str], dict[str, Any]]:
    """Validate AGENTS.md line budget, byte budget, gate reference, and Mistakes section."""
    errors: list[str] = []
    lines = text.splitlines()
    line_count = len(lines)
    byte_count = len(text.encode("utf-8"))

    if line_count > 100:
        errors.append(f"AGENTS.md line_count={line_count} exceeds 100")
    if byte_count > 4000:
        errors.append(f"AGENTS.md byte_count={byte_count} exceeds 4000")
    if "deterministic_gate" not in text and "agent-company-os gate" not in text:
        errors.append(
            "AGENTS.md missing gate reference (deterministic_gate or agent-company-os gate)"
        )

    heading = "## Mistakes we already made"
    heading_idx = -1
    for idx, line in enumerate(lines):
        if line.strip() == heading:
            heading_idx = idx
            break

    mistakes_lines: list[str] = []
    if heading_idx == -1:
        errors.append(f"AGENTS.md missing required section '{heading}'")
    else:
        for line in lines[heading_idx + 1 :]:
            if line.startswith("## "):
                break
            mistakes_lines.append(line)
        if len(mistakes_lines) > 7:
            errors.append(f"Mistakes section has {len(mistakes_lines)} lines (max 7)")
        for m_idx, m_line in enumerate(mistakes_lines, start=1):
            if len(m_line) > 120:
                errors.append(f"Mistakes line {m_idx} length={len(m_line)} exceeds 120 chars")

    metrics = {
        "line_count": line_count,
        "byte_count": byte_count,
        "mistakes_line_count": len(mistakes_lines),
        "mistakes_max_chars": max((len(x) for x in mistakes_lines), default=0),
    }
    return (len(errors) == 0), errors, metrics


def check_role_files(base_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Validate the four role files, required YAML keys, and builder/inspector separation."""
    errors: list[str] = []
    role_dir = base_dir / ".agents" / "agents"
    checked: dict[str, list[str]] = {}
    write_paths_by_role: dict[str, set[str]] = {}

    for fname in REQUIRED_ROLES:
        fpath = role_dir / fname
        if fpath.is_symlink():
            errors.append(f"Symlink not allowed for role file: .agents/agents/{fname}")
            continue
        if not fpath.is_file():
            errors.append(f"Missing role file: .agents/agents/{fname}")
            continue
        try:
            text = fpath.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"Role file is not valid UTF-8: .agents/agents/{fname}")
            continue
        fm = parse_yaml_frontmatter(text)
        missing = [k for k in REQUIRED_ROLE_KEYS if not fm.get(k)]
        checked[fname] = sorted(fm.keys())
        if missing:
            errors.append(f".agents/agents/{fname} missing YAML keys: {missing}")
        write_paths_by_role[fname] = set(_parse_frontmatter_list(fm.get("allowed_write_paths", "")))

    overlap = sorted(
        write_paths_by_role.get("builder.md", set())
        & write_paths_by_role.get("inspector.md", set())
    )
    if overlap:
        errors.append(f"builder.md and inspector.md share allowed_write_paths: {overlap}")

    return (len(errors) == 0), errors, {"roles_checked": checked}


def _is_binary_bytes(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def check_opsec_tree(base_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Scan workspace text files for OPSEC hygiene without following symlinks or crashing on binaries."""
    errors: list[str] = []
    scanned_files = 0
    skipped_binary_files = 0
    skipped_symlinks = 0
    pyc_files = 0

    for root, dirs, files in os.walk(base_dir, topdown=True, followlinks=False):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for dname in sorted(dirs):
            dpath = root_path / dname
            if dpath.is_symlink():
                skipped_symlinks += 1
                continue
            if dname in IGNORED_DIR_NAMES:
                continue
            if dname == "__pycache__":
                rel_dir = str(dpath.relative_to(base_dir))
                errors.append(f"Forbidden __pycache__ directory present: {rel_dir}")
                continue
            kept_dirs.append(dname)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            fpath = root_path / fname
            if fpath.is_symlink():
                skipped_symlinks += 1
                continue
            rel = str(fpath.relative_to(base_dir))
            if fpath.suffix in (".pyc", ".pyo"):
                pyc_files += 1
                errors.append(f"Forbidden bytecode file present: {rel}")
                continue
            if fpath.suffix in (".pem", ".key"):
                errors.append(f"Forbidden private key file present: {rel}")
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                skipped_binary_files += 1
                continue
            if _is_binary_bytes(raw):
                skipped_binary_files += 1
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                skipped_binary_files += 1
                continue
            scanned_files += 1
            errors.extend(scan_opsec_text(rel, text))

    return (
        len(errors) == 0,
        errors,
        {
            "scanned_files": scanned_files,
            "skipped_binary_files": skipped_binary_files,
            "skipped_symlinks": skipped_symlinks,
            "pyc_files": pyc_files,
            "hits": len(errors),
        },
    )


def validate_inspector_verdict(payload: Any) -> tuple[bool, list[str]]:
    """Validate Inspector verdict JSON schema and anti-cheat constraints."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return False, ["Inspector JSON root must be an object"]

    verdict = payload.get("verdict")
    if verdict not in ("PASS", "FAIL"):
        errors.append("verdict must be 'PASS' or 'FAIL'")

    issues = payload.get("issues")
    if not isinstance(issues, list):
        errors.append("issues must be a list")
        return False, errors

    if len(issues) > 5:
        errors.append(f"issues count={len(issues)} exceeds maximum of 5")

    has_p0 = False
    for idx, item in enumerate(issues, start=1):
        if not isinstance(item, dict):
            errors.append(f"issues[{idx}] must be an object")
            continue
        sev = item.get("severity")
        if sev not in ("P0", "P1", "P2"):
            errors.append(f"issues[{idx}].severity must be P0, P1, or P2")
        if sev == "P0":
            has_p0 = True
        ev = item.get("evidence")
        if not isinstance(ev, str) or not ev.strip():
            errors.append(f"issues[{idx}].evidence must be a non-empty string")
        nfix = item.get("numeric_fix")
        if not isinstance(nfix, str) or not nfix.strip():
            errors.append(f"issues[{idx}].numeric_fix must be a non-empty string")
        elif not re.search(r"\d", nfix):
            errors.append(f"issues[{idx}].numeric_fix must contain concrete numeric/line guidance")

    gate_exit = payload.get("deterministic_gate_exit_code")
    if gate_exit is not None and gate_exit != 0 and verdict == "PASS":
        errors.append("verdict cannot be PASS when deterministic_gate_exit_code != 0")
    if has_p0 and verdict == "PASS":
        errors.append("verdict cannot be PASS when any P0 issue is present")
    if verdict == "FAIL" and len(issues) == 0:
        errors.append("verdict=FAIL requires at least 1 actionable issue")

    return (len(errors) == 0), errors


def _locate_verdict_file(base_dir: Path, configured_path: str | None) -> Path | None:
    if configured_path:
        return base_dir / configured_path
    for rel in DEFAULT_VERDICT_CANDIDATES:
        candidate = base_dir / rel
        if candidate.exists() or candidate.is_symlink():
            return candidate
    return None


def check_inspector_file(
    base_dir: Path,
    *,
    require_exists: bool = False,
    verdict_rel_path: str | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Validate the inspector verdict JSON file if present or required."""
    target = _locate_verdict_file(base_dir, verdict_rel_path)
    if target is None or (not target.exists() and not target.is_symlink()):
        if require_exists:
            label = verdict_rel_path or DEFAULT_VERDICT_CANDIDATES[0]
            return False, [f"Missing required inspector verdict file: {label}"], {"checked": False}
        return True, [], {"checked": False, "note": "verdict_file_not_present"}

    rel_label = (
        str(target.relative_to(base_dir)) if target.is_relative_to(base_dir) else str(target)
    )
    if target.is_symlink():
        return False, [f"Symlink not allowed for inspector verdict: {rel_label}"], {"checked": True}

    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, [f"Invalid JSON in {rel_label}: {exc}"], {"checked": True}

    ok, errs = validate_inspector_verdict(payload)
    issue_count = (
        len(payload.get("issues", []))
        if isinstance(payload, dict) and isinstance(payload.get("issues"), list)
        else -1
    )
    return (
        ok,
        errs,
        {
            "checked": True,
            "path": rel_label,
            "verdict": payload.get("verdict") if isinstance(payload, dict) else None,
            "issue_count": issue_count,
        },
    )


def run_gate_negative_tests() -> dict[str, bool]:
    """Run in-memory negative tests verifying gate rejection behavior."""
    long_agents = "\n".join(f"line {i}" for i in range(101))
    ok_long, _, _ = check_agents_md_text(long_agents)

    many_mistakes = "# AGENTS\nagent-company-os gate\n## Mistakes we already made\n" + "\n".join(
        f"- item {i}" for i in range(8)
    )
    ok_mistakes, _, _ = check_agents_md_text(many_mistakes)

    bad_samples = [
        "/" + "Users/demo/secret.txt",
        "key=" + "sk" + "-" + "1234567890abcd",
        "tok=" + "ghp" + "_" + "abcdef1234567890",
        "g=" + "AI" + "za" + "SyDemoKey1234567890abcd",
        "auth=" + "Bearer" + " " + "secretvalue123456",
        "-----" + "BEGIN RSA PRIVATE KEY-----",
    ]
    opsec_catches_all = all(len(scan_opsec_text("mem", s)) > 0 for s in bad_samples)

    too_many_issues = {
        "verdict": "FAIL",
        "issues": [{"severity": "P2", "evidence": "e", "numeric_fix": "fix 1"} for _ in range(6)],
    }
    p0_pass = {
        "verdict": "PASS",
        "issues": [{"severity": "P0", "evidence": "e", "numeric_fix": "fix L10"}],
    }
    no_digit_fix = {
        "verdict": "FAIL",
        "issues": [{"severity": "P1", "evidence": "e", "numeric_fix": "improve copy"}],
    }
    valid_pass = {
        "verdict": "PASS",
        "deterministic_gate_exit_code": 0,
        "issues": [],
    }
    ok_too_many, _ = validate_inspector_verdict(too_many_issues)
    ok_p0_pass, _ = validate_inspector_verdict(p0_pass)
    ok_no_digit, _ = validate_inspector_verdict(no_digit_fix)
    ok_valid_pass, _ = validate_inspector_verdict(valid_pass)

    return {
        "rejects_agents_over_100_lines": not ok_long,
        "rejects_mistakes_over_7_lines": not ok_mistakes,
        "catches_opsec_samples": opsec_catches_all,
        "rejects_inspector_over_5_issues": not ok_too_many,
        "rejects_inspector_p0_with_pass": not ok_p0_pass,
        "rejects_inspector_non_numeric_fix": not ok_no_digit,
        "accepts_valid_inspector_pass": ok_valid_pass,
    }


def run_gate(
    workspace: Path,
    *,
    config: dict[str, Any] | None = None,
    require_verdict: bool = False,
) -> dict[str, Any]:
    """Execute all six deterministic checks against a validated workspace."""
    base_dir = validate_workspace(workspace)
    cfg = config if config is not None else {}
    all_errors: list[str] = []

    # Check 1: agents_policy_budget
    agents_path = base_dir / "AGENTS.md"
    if agents_path.is_symlink():
        c1_ok, c1_errs, c1_meta = False, ["Symlink not allowed for AGENTS.md"], {}
    elif not agents_path.is_file():
        c1_ok, c1_errs, c1_meta = False, ["Missing AGENTS.md"], {}
    else:
        try:
            c1_ok, c1_errs, c1_meta = check_agents_md_text(agents_path.read_text(encoding="utf-8"))
        except UnicodeDecodeError:
            c1_ok, c1_errs, c1_meta = False, ["AGENTS.md is not valid UTF-8"], {}
    all_errors.extend(c1_errs)

    # Check 2: role_separation_frontmatter
    c2_ok, c2_errs, c2_meta = check_role_files(base_dir)
    all_errors.extend(c2_errs)

    # Check 3: workspace_opsec_hygiene
    c3_ok, c3_errs, c3_meta = check_opsec_tree(base_dir)
    all_errors.extend(c3_errs)

    # Check 4: inspector_verdict_schema
    req_verdict = require_verdict or bool(cfg.get("require_verdict", False))
    verdict_rel = cfg.get("verdict_path")
    c4_ok, c4_errs, c4_meta = check_inspector_file(
        base_dir,
        require_exists=req_verdict,
        verdict_rel_path=str(verdict_rel) if verdict_rel else None,
    )
    all_errors.extend(c4_errs)

    # Check 5: guardrail_self_verification
    cfo_tests = cfo_guard.run_abnormal_selftest()
    neg_tests = run_gate_negative_tests()
    c5_ok = bool(cfo_tests.get("all_passed")) and all(neg_tests.values())
    c5_errs: list[str] = []
    if not c5_ok:
        msg = f"Guardrail self-verification failed: cfo={cfo_tests}, gate_neg={neg_tests}"
        c5_errs.append(msg)
        all_errors.append(msg)

    # Check 6: state_store_integrity
    require_memory = bool(cfg.get("require_memory_store", True))
    if require_memory or (base_dir / "memory").exists():
        mem_ok, mem_errs, mem_meta = event_queue.check_memory_store(base_dir)
    else:
        mem_ok, mem_errs, mem_meta = True, [], {"skipped": True, "reason": "memory_not_required"}
    stores_ok, store_errs, store_counts = event_queue.check_live_stores(base_dir)
    eq_tests = event_queue.run_selftest()
    c6_ok = mem_ok and stores_ok and bool(eq_tests.get("all_passed"))
    c6_errs = list(mem_errs) + list(store_errs)
    if not eq_tests.get("all_passed"):
        c6_errs.append(f"Always-on event_queue self-test failed: {eq_tests}")
    all_errors.extend(c6_errs)

    return {
        "gate_passed": len(all_errors) == 0,
        "workspace_name": base_dir.name,
        "checks": {
            "agents_policy_budget": {"ok": c1_ok, "metrics": c1_meta, "errors": c1_errs},
            "role_separation_frontmatter": {"ok": c2_ok, "metrics": c2_meta, "errors": c2_errs},
            "workspace_opsec_hygiene": {"ok": c3_ok, "metrics": c3_meta, "errors": c3_errs},
            "inspector_verdict_schema": {"ok": c4_ok, "metrics": c4_meta, "errors": c4_errs},
            "guardrail_self_verification": {
                "ok": c5_ok,
                "metrics": {
                    "cfo_selftest_passed": bool(cfo_tests.get("all_passed")),
                    "gate_negative_tests_passed": all(neg_tests.values()),
                },
                "errors": c5_errs,
            },
            "state_store_integrity": {
                "ok": c6_ok,
                "metrics": {
                    "memory": mem_meta,
                    "live_store_counts": store_counts,
                    "event_queue_selftest_passed": bool(eq_tests.get("all_passed")),
                },
                "errors": c6_errs,
            },
        },
        "errors": all_errors,
    }
