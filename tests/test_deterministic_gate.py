"""Unit tests for Deterministic Gate (deterministic_gate.py) and CLI behavior."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from agent_company_os import cli, deterministic_gate

REPO_ROOT = Path(__file__).resolve().parent.parent


def _populate_valid_workspace(root: Path) -> None:
    (root / "AGENTS.md").write_text(
        "# Policy\nRun `agent-company-os gate` first.\n\n"
        "## Mistakes we already made\n- Keep checks in deterministic_gate.\n",
        encoding="utf-8",
    )
    role_dir = root / ".agents" / "agents"
    role_dir.mkdir(parents=True, exist_ok=True)
    roles = {
        "chief.md": '["reports/"]',
        "researcher.md": '["notes/"]',
        "builder.md": '["src/", "tests/"]',
        "inspector.md": '["reviews/inspector_verdict.json"]',
    }
    for fname, write_paths in roles.items():
        (role_dir / fname).write_text(
            f"---\n"
            f"name: {fname[:-3]}\n"
            f"role: role_{fname[:-3]}\n"
            f"model_tier: standard\n"
            f"allowed_write_paths: {write_paths}\n"
            f'forbidden_actions: ["bypass_gate"]\n'
            f"isolation: strict\n"
            f"---\n\nDetails.\n",
            encoding="utf-8",
        )
    mem_dir = root / "memory"
    mem_dir.mkdir(parents=True, exist_ok=True)
    for mfile in ("instructions.md", "index.md", "reported.md"):
        (mem_dir / mfile).write_text(f"# {mfile}\nBaseline entry.\n", encoding="utf-8")
    (root / "timers").mkdir(parents=True, exist_ok=True)
    (root / "timers" / "timers.json").write_text("[]\n", encoding="utf-8")
    (root / "reviews").mkdir(parents=True, exist_ok=True)
    (root / "reviews" / "inspector_verdict.json").write_text(
        json.dumps(
            {
                "verdict": "PASS",
                "deterministic_gate_exit_code": 0,
                "issues": [],
                "inspected_at": "2026-01-01T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )


def test_demo_workspaces_exit_codes(capsys: Any) -> None:
    passing_ws = REPO_ROOT / "examples" / "minimal-demo" / "passing-repo"
    failing_ws = REPO_ROOT / "examples" / "minimal-demo" / "failing-repo"

    rc_pass = cli.main(["gate", "--workspace", str(passing_ws), "--format", "json"])
    out_pass = json.loads(capsys.readouterr().out)
    assert rc_pass == 0
    assert out_pass["gate_passed"] is True

    rc_fail = cli.main(["gate", "--workspace", str(failing_ws), "--format", "json"])
    out_fail = json.loads(capsys.readouterr().out)
    assert rc_fail == 1
    assert out_fail["gate_passed"] is False
    assert out_fail["checks"]["agents_policy_budget"]["ok"] is False
    assert out_fail["checks"]["role_separation_frontmatter"]["ok"] is False
    assert out_fail["checks"]["inspector_verdict_schema"]["ok"] is False


def test_agents_md_boundaries() -> None:
    ok_100 = (
        ["# AGENTS", "agent-company-os gate"]
        + ["note"] * 96
        + ["## Mistakes we already made", "- item"]
    )
    assert len(ok_100) == 100
    passed, errs, _ = deterministic_gate.check_agents_md_text("\n".join(ok_100))
    assert passed is True
    assert errs == []

    fail_101 = ["extra", *ok_100]
    passed_101, errs_101, _ = deterministic_gate.check_agents_md_text("\n".join(fail_101))
    assert passed_101 is False
    assert any("exceeds 100" in e for e in errs_101)

    prefix = "# AGENTS\nagent-company-os gate\n## Mistakes we already made\n- ok\n## Body\n"
    exact_4000 = prefix + ("a" * (4000 - len(prefix)))
    passed_4k, errs_4k, _ = deterministic_gate.check_agents_md_text(exact_4000)
    assert passed_4k is True
    assert errs_4k == []

    over_4000 = exact_4000 + "b"
    passed_over4k, errs_over4k, _ = deterministic_gate.check_agents_md_text(over_4000)
    assert passed_over4k is False
    assert any("exceeds 4000" in e for e in errs_over4k)

    fail_7_plus = "# AGENTS\nagent-company-os gate\n## Mistakes we already made\n" + "\n".join(
        f"- line {i}" for i in range(8)
    )
    passed_m, errs_m, _ = deterministic_gate.check_agents_md_text(fail_7_plus)
    assert passed_m is False
    assert any("max 7" in e for e in errs_m)

    long_line = "# AGENTS\nagent-company-os gate\n## Mistakes we already made\n" + ("x" * 121)
    passed_len, errs_len, _ = deterministic_gate.check_agents_md_text(long_line)
    assert passed_len is False
    assert any("exceeds 120" in e for e in errs_len)


def test_binary_and_symlink_skipped_while_pyc_fails(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    _populate_valid_workspace(ws)

    # Write non-UTF-8 binary payload; gate must skip cleanly without crashing.
    (ws / "diagram.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\xff\xfe\xfd")

    # Create an external file containing a synthetic secret and symlink to it.
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("token=" + "ghp" + "_" + "A" * 24 + "\n", encoding="utf-8")
    (ws / "link_outside.txt").symlink_to(outside)

    report = deterministic_gate.run_gate(ws)
    assert report["gate_passed"] is True
    hygiene = report["checks"]["workspace_opsec_hygiene"]["metrics"]
    assert hygiene["skipped_binary_files"] >= 1
    assert hygiene["skipped_symlinks"] >= 1

    # Adding a .pyc file triggers a deterministic gate FAIL (Exit Code 1).
    (ws / "stale.pyc").write_bytes(b"\x00\x01\x02")
    rc = cli.main(["gate", "--workspace", str(ws)])
    assert rc == 1


def test_corrupt_inspector_verdict_returns_exit_1(tmp_path: Path) -> None:
    ws = tmp_path / "ws_corrupt"
    ws.mkdir()
    _populate_valid_workspace(ws)
    (ws / "reviews" / "inspector_verdict.json").write_text("{broken json", encoding="utf-8")

    rc = cli.main(["gate", "--workspace", str(ws), "--format", "json"])
    assert rc == 1


def test_invalid_workspace_and_config_return_exit_2(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    assert cli.main(["gate", "--workspace", str(missing)]) == 2

    regular_file = tmp_path / "not_a_dir.txt"
    regular_file.write_text("hello", encoding="utf-8")
    assert cli.main(["gate", "--workspace", str(regular_file)]) == 2

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    assert cli.main(["gate", "--workspace", str(sym_dir)]) == 2

    bad_cfg = tmp_path / "bad_config.json"
    bad_cfg.write_text("{not valid json", encoding="utf-8")
    assert cli.main(["gate", "--workspace", str(real_dir), "--config", str(bad_cfg)]) == 2
    assert (
        cli.main(["gate", "--workspace", str(real_dir), "--config", str(tmp_path / "no.json")]) == 2
    )


def test_config_and_env_precedence(tmp_path: Path, capsys: Any) -> None:
    ws_cfg = tmp_path / "ws_cfg"
    ws_env = tmp_path / "ws_env"
    ws_cli = tmp_path / "ws_cli"
    for ws in (ws_cfg, ws_env, ws_cli):
        ws.mkdir()
        _populate_valid_workspace(ws)

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps({"workspace": str(ws_cfg), "swap_limit_mb": 2048.0}),
        encoding="utf-8",
    )

    # Top-level --format before subcommand also works.
    rc = cli.main(
        ["--format", "json", "gate", "--config", str(cfg_path)],
        env={"AGENT_COMPANY_WORKSPACE": str(ws_env)},
    )
    data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert data["workspace_name"] == "ws_env"

    # Explicit CLI --workspace overrides AGENT_COMPANY_WORKSPACE.
    rc2 = cli.main(
        ["gate", "--workspace", str(ws_cli), "--config", str(cfg_path), "--format", "json"],
        env={"AGENT_COMPANY_WORKSPACE": str(ws_env)},
    )
    data2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0
    assert data2["workspace_name"] == "ws_cli"

    # Swap limit precedence: CLI > ENV > config > default.
    seen_limits: list[float] = []

    def _capture_probe(limit_mb: float) -> dict[str, Any]:
        seen_limits.append(limit_mb)
        return {
            "status": "ok",
            "platform": "mock",
            "total_mb": 8192.0,
            "used_mb": 100.0,
            "free_mb": 8092.0,
            "mem_available_mb": 4096.0,
            "limit_mb": limit_mb,
            "over_limit": False,
            "parallel_allowed": True,
            "effective_max_lanes": 2,
            "warning": "",
            "reason": "within_limit",
        }

    assert (
        cli.main(
            ["guard", "--workspace", str(ws_cli), "--config", str(cfg_path)],
            env={},
            swap_probe_fn=_capture_probe,
        )
        == 0
    )
    assert (
        cli.main(
            ["guard", "--workspace", str(ws_cli), "--config", str(cfg_path)],
            env={"AGENT_COMPANY_SWAP_LIMIT_MB": "3072"},
            swap_probe_fn=_capture_probe,
        )
        == 0
    )
    assert (
        cli.main(
            [
                "guard",
                "--workspace",
                str(ws_cli),
                "--config",
                str(cfg_path),
                "--swap-limit-mb",
                "5120",
            ],
            env={"AGENT_COMPANY_SWAP_LIMIT_MB": "3072"},
            swap_probe_fn=_capture_probe,
        )
        == 0
    )
    assert seen_limits == [2048.0, 3072.0, 5120.0]

    # Invalid AGENT_COMPANY_SWAP_LIMIT_MB exits with code 2.
    assert (
        cli.main(
            ["guard", "--workspace", str(ws_cli)],
            env={"AGENT_COMPANY_SWAP_LIMIT_MB": "not-a-number"},
            swap_probe_fn=_capture_probe,
        )
        == 2
    )


def test_corrupt_utf8_and_nul_past_8k_skipped(tmp_path: Path) -> None:
    ws = tmp_path / "ws_bin"
    ws.mkdir()
    _populate_valid_workspace(ws)

    # Corrupt UTF-8 at start, past 8 KiB, and truncated multi-byte sequence at EOF.
    (ws / "bad_start.txt").write_bytes(b"\xff\xfehello")
    (ws / "bad_late.txt").write_bytes(b"a" * 9000 + b"\xff\xfe")
    (ws / "bad_eof.txt").write_bytes(b"hello\n" + b"\xe3\x81")
    # NUL byte strictly past 8 KiB, with a synthetic OPSEC line before it.
    secret = "sk" + "-" + "1234567890abcdef"
    (ws / "nul_late.txt").write_bytes(f"k={secret}\n".encode() + b"a" * 9000 + b"\x00")

    ok, errs, meta = deterministic_gate.check_opsec_tree(ws)
    assert ok is True
    assert errs == []
    assert meta["skipped_binary_files"] == 4


def test_dangling_symlinks_symlinked_dirs_and_fifo(tmp_path: Path) -> None:
    ws = tmp_path / "ws_links"
    ws.mkdir()
    _populate_valid_workspace(ws)

    # Dangling symlink and symlinked subdir inside workspace.
    (ws / "dangling.txt").symlink_to(tmp_path / "never_existed.txt")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "leak.txt").write_text("k=" + "sk" + "-" + "1234567890abcdef\n")
    (ws / "sub_link").symlink_to(outside_dir)

    if hasattr(os, "mkfifo"):
        os.mkfifo(ws / "pipe.fifo")

    ok, errs, meta = deterministic_gate.check_opsec_tree(ws)
    assert ok is True
    assert errs == []
    assert meta["skipped_symlinks"] == 2
    if hasattr(os, "mkfifo"):
        assert meta["skipped_binary_files"] == 1

    # Symlinked .agents directory must fail without following.
    ws_agents_sym = tmp_path / "ws_agents_sym"
    ws_agents_sym.mkdir()
    real_agents = tmp_path / "real_agents"
    real_agents.mkdir()
    (ws_agents_sym / ".agents").symlink_to(real_agents)
    ok_a, errs_a, _ = deterministic_gate.check_role_files(ws_agents_sym)
    assert ok_a is False
    assert any("Symlink not allowed for role directory: .agents" in e for e in errs_a)

    # Symlinked .agents/agents directory must fail without following.
    ws_role_sym = tmp_path / "ws_role_sym"
    (ws_role_sym / ".agents").mkdir(parents=True)
    real_role_dir = tmp_path / "real_role_dir"
    real_role_dir.mkdir()
    (ws_role_sym / ".agents" / "agents").symlink_to(real_role_dir)
    ok_r, errs_r, _ = deterministic_gate.check_role_files(ws_role_sym)
    assert ok_r is False
    assert any("Symlink not allowed for role directory: .agents/agents" in e for e in errs_r)

    # Symlinked reviews directory (even when empty) must fail verdict check.
    ws_rev_sym = tmp_path / "ws_rev_sym"
    ws_rev_sym.mkdir()
    empty_reviews = tmp_path / "empty_reviews"
    empty_reviews.mkdir()
    (ws_rev_sym / "reviews").symlink_to(empty_reviews)
    ok_v, errs_v, _ = deterministic_gate.check_inspector_file(ws_rev_sym, require_exists=False)
    assert ok_v is False
    assert any("Symlink not allowed for inspector verdict" in e for e in errs_v)

    # Dangling symlink and directory/FIFO at verdict path must fail cleanly.
    ws_bad_v = tmp_path / "ws_bad_v"
    (ws_bad_v / "reviews").mkdir(parents=True)
    (ws_bad_v / "reviews" / "inspector_verdict.json").symlink_to(tmp_path / "missing.json")
    ok_d, errs_d, _ = deterministic_gate.check_inspector_file(ws_bad_v)
    assert ok_d is False
    assert any("Symlink not allowed" in e for e in errs_d)

    (ws_bad_v / "reviews" / "inspector_verdict.json").unlink()
    (ws_bad_v / "reviews" / "inspector_verdict.json").mkdir()
    ok_dir, errs_dir, _ = deterministic_gate.check_inspector_file(ws_bad_v)
    assert ok_dir is False
    assert any("not a regular file" in e for e in errs_dir)

    if hasattr(os, "mkfifo"):
        (ws_bad_v / "reviews" / "inspector_verdict.json").rmdir()
        os.mkfifo(ws_bad_v / "reviews" / "inspector_verdict.json")
        ok_f, errs_f, _ = deterministic_gate.check_inspector_file(ws_bad_v)
        assert ok_f is False
        assert any("not a regular file" in e for e in errs_f)


@pytest.mark.parametrize(
    "builder_paths",
    [
        '["reviews/"]',
        '["./reviews/inspector_verdict.json"]',
        '["."]',
    ],
)
def test_role_write_path_prefix_overlap_rejected(tmp_path: Path, builder_paths: str) -> None:
    ws = tmp_path / "ws_overlap"
    ws.mkdir()
    _populate_valid_workspace(ws)
    builder_md = ws / ".agents" / "agents" / "builder.md"
    builder_md.write_text(
        builder_md.read_text(encoding="utf-8").replace('["src/", "tests/"]', builder_paths),
        encoding="utf-8",
    )
    ok, errs, _ = deterministic_gate.check_role_files(ws)
    assert ok is False
    assert any("overlapping allowed_write_paths" in e for e in errs)


def test_role_write_path_traversal_and_safe_siblings(tmp_path: Path) -> None:
    ws = tmp_path / "ws_role_paths"
    ws.mkdir()
    _populate_valid_workspace(ws)
    builder_md = ws / ".agents" / "agents" / "builder.md"
    base_text = builder_md.read_text(encoding="utf-8")

    abs_entry = "/" + "abs"
    builder_md.write_text(
        base_text.replace(
            '["src/", "tests/"]',
            json.dumps(["../escape", abs_entry, "src/../reviews/inspector_verdict.json"]),
        ),
        encoding="utf-8",
    )
    ok, errs, _ = deterministic_gate.check_role_files(ws)
    assert ok is False
    assert sum("unsafe allowed_write_paths entry" in e for e in errs) == 3

    # Distinct sibling prefixes must not trigger false-positive overlap.
    builder_md.write_text(
        base_text.replace(
            '["src/", "tests/"]',
            json.dumps(["src/", "reviews/inspector_verdict.json.bak"]),
        ),
        encoding="utf-8",
    )
    ok_safe, errs_safe, _ = deterministic_gate.check_role_files(ws)
    assert ok_safe is True
    assert errs_safe == []


def test_verdict_path_traversal_rejected(tmp_path: Path) -> None:
    ws = tmp_path / "ws_trav"
    ws.mkdir()
    _populate_valid_workspace(ws)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"verdict": "PASS", "issues": []}), encoding="utf-8")

    for bad_path in ("../outside.json", str(outside), ""):
        ok, errs, _ = deterministic_gate.check_inspector_file(ws, verdict_rel_path=bad_path)
        assert ok is False
        assert any("escapes workspace" in e for e in errs)

    report = deterministic_gate.run_gate(ws, config={"verdict_path": "../outside.json"})
    assert report["gate_passed"] is False
    assert report["checks"]["inspector_verdict_schema"]["ok"] is False


def test_huge_files_streamed_accurately(tmp_path: Path) -> None:
    ws = tmp_path / "ws_huge"
    ws.mkdir()
    _populate_valid_workspace(ws)

    # Clean file > 2 MiB.
    clean_lines = "clean line payload\n" * 120_000
    assert len(clean_lines.encode("utf-8")) > deterministic_gate.MAX_INLINE_READ_BYTES
    (ws / "huge_clean.txt").write_text(clean_lines, encoding="utf-8")

    # File > 2 MiB with synthetic OPSEC token near EOF.
    token = "ghp" + "_" + "Z" * 20
    (ws / "huge_leak.txt").write_text(clean_lines + f"tok={token}\n", encoding="utf-8")

    # File > 2 MiB with NUL byte near EOF and invalid UTF-8 near EOF.
    (ws / "huge_nul.txt").write_bytes(clean_lines.encode("utf-8") + b"\x00")
    (ws / "huge_bad_utf8.txt").write_bytes(clean_lines.encode("utf-8") + b"\xff")

    ok, errs, meta = deterministic_gate.check_opsec_tree(ws)
    assert ok is False
    assert meta["skipped_binary_files"] == 2
    assert errs == ["huge_leak.txt:L120001 matched github_classic_pat"]


def test_streaming_chunk_boundary_crlf_and_token(tmp_path: Path) -> None:
    ws = tmp_path / "ws_boundary"
    ws.mkdir()
    _populate_valid_workspace(ws)

    # Place CRLF and synthetic token right across the 64 KiB chunk boundary.
    pad = "x" * (deterministic_gate.READ_CHUNK_BYTES - 1)
    token = "sk" + "-" + "9876543210abcdef"
    (ws / "crlf_split.txt").write_bytes(f"{pad}\r\n{token}\n".encode())

    ok, errs, _ = deterministic_gate.check_opsec_tree(ws)
    assert ok is False
    assert errs == ["crlf_split.txt:L2 matched openai_key_prefix"]


def test_empty_repo_gate_modes(tmp_path: Path) -> None:
    ws = tmp_path / "ws_empty"
    ws.mkdir()

    r_relaxed = deterministic_gate.run_gate(
        ws, config={"require_memory_store": False}, require_verdict=False
    )
    assert r_relaxed["gate_passed"] is False
    assert r_relaxed["checks"]["agents_policy_budget"]["ok"] is False
    assert r_relaxed["checks"]["role_separation_frontmatter"]["ok"] is False
    assert r_relaxed["checks"]["inspector_verdict_schema"]["ok"] is True
    assert r_relaxed["checks"]["state_store_integrity"]["ok"] is True

    r_strict = deterministic_gate.run_gate(
        ws, config={"require_memory_store": True}, require_verdict=True
    )
    assert r_strict["gate_passed"] is False
    assert r_strict["checks"]["inspector_verdict_schema"]["ok"] is False
    assert r_strict["checks"]["state_store_integrity"]["ok"] is False


@pytest.mark.parametrize(
    "payload",
    [
        [],
        "not-an-object",
        123,
        {"unrelated": True},
        {"verdict": "PASS", "deterministic_gate_exit_code": False, "issues": []},
        {"verdict": "PASS", "deterministic_gate_exit_code": True, "issues": []},
        {"verdict": "PASS", "deterministic_gate_exit_code": "0", "issues": []},
        {"verdict": "PASS", "deterministic_gate_exit_code": 1.5, "issues": []},
        {"verdict": "FAIL", "issues": ["not-a-dict"]},
        {
            "verdict": "FAIL",
            "issues": [{"severity": "P2", "evidence": "e", "numeric_fix": "fix 1"}] * 6,
        },
        {
            "verdict": "FAIL",
            "issues": [{"severity": "P1", "evidence": "e", "numeric_fix": "   "}],
        },
    ],
)
def test_validate_inspector_verdict_rejects_malformed_and_type_confusion(payload: Any) -> None:
    ok, errs = deterministic_gate.validate_inspector_verdict(payload)
    assert ok is False
    assert len(errs) >= 1


def test_validate_inspector_verdict_allows_optional_metadata() -> None:
    ok, errs = deterministic_gate.validate_inspector_verdict(
        {
            "verdict": "PASS",
            "deterministic_gate_exit_code": 0,
            "issues": [],
            "project": "demo",
            "round": 2,
            "inspected_at": "2026-01-01T00:00:00Z",
            "checked_files": ["src/app.py"],
            "summary": "All checks passed.",
        }
    )
    assert ok is True
    assert errs == []
