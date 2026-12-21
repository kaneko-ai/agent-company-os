"""Unit tests for Minimal-Context Review Bundle (inspector_bundle.py)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_company_os import cli, inspector_bundle

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_bundle_generation_on_passing_demo(tmp_path: Path, capsys: Any) -> None:
    passing_ws = REPO_ROOT / "examples" / "minimal-demo" / "passing-repo"
    out_file = tmp_path / "bundle.json"

    rc = cli.main(
        [
            "bundle",
            "--workspace",
            str(passing_ws),
            "--format",
            "json",
            "--output",
            str(out_file),
            "--require-gate-pass",
        ]
    )
    stdout_data = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert stdout_data["gate_summary"]["gate_passed"] is True
    assert stdout_data["stats"]["included_files"] >= 1
    assert len(stdout_data["bundle_sha256"]) == 64
    assert out_file.is_file()
    assert (
        json.loads(out_file.read_text(encoding="utf-8"))["bundle_sha256"]
        == stdout_data["bundle_sha256"]
    )


def test_bundle_require_gate_pass_returns_1_on_failing_demo() -> None:
    failing_ws = REPO_ROOT / "examples" / "minimal-demo" / "failing-repo"
    rc = cli.main(["bundle", "--workspace", str(failing_ws), "--require-gate-pass"])
    assert rc == 1


def test_bundle_empty_and_corrupt_manifest_inputs(tmp_path: Path) -> None:
    passing_ws = REPO_ROOT / "examples" / "minimal-demo" / "passing-repo"

    empty_manifest = tmp_path / "empty.json"
    empty_manifest.write_text("   \n", encoding="utf-8")
    with pytest.raises(inspector_bundle.BundleInputError):
        inspector_bundle.build_review_bundle(passing_ws, manifest_path=empty_manifest)
    assert (
        cli.main(["bundle", "--workspace", str(passing_ws), "--manifest", str(empty_manifest)]) == 2
    )

    corrupt_manifest = tmp_path / "corrupt.json"
    corrupt_manifest.write_text("{broken", encoding="utf-8")
    assert (
        cli.main(["bundle", "--workspace", str(passing_ws), "--manifest", str(corrupt_manifest)])
        == 2
    )

    list_manifest = tmp_path / "list.json"
    list_manifest.write_text("[1, 2, 3]", encoding="utf-8")
    assert (
        cli.main(["bundle", "--workspace", str(passing_ws), "--manifest", str(list_manifest)]) == 2
    )

    missing_manifest = tmp_path / "missing.json"
    assert (
        cli.main(["bundle", "--workspace", str(passing_ws), "--manifest", str(missing_manifest)])
        == 2
    )


def test_bundle_redacts_dynamic_opsec_and_skips_binary_and_symlinks(tmp_path: Path) -> None:
    ws = tmp_path / "ws_redact"
    ws.mkdir()
    sample = ws / "notes.txt"
    sample.write_text(
        "path=" + "/" + "Users/demo/project\nkey=" + "sk" + "-" + "1234567890abcdef\n",
        encoding="utf-8",
    )
    (ws / "raw.bin").write_bytes(b"\x00\xff\xfe\x00binary")
    outside = tmp_path / "outside.txt"
    outside.write_text("external", encoding="utf-8")
    (ws / "ext_link.txt").symlink_to(outside)

    bundle = inspector_bundle.build_review_bundle(ws)
    assert bundle["stats"]["skipped_binary_files"] == 1
    assert bundle["stats"]["skipped_symlinks"] == 1
    assert bundle["stats"]["total_redactions"] == 2
    notes_entry = next(item for item in bundle["artifacts"] if item["path"] == "notes.txt")
    assert "[REDACTED:macos_home_path]" in notes_entry["excerpt"]
    assert "[REDACTED:openai_key_prefix]" in notes_entry["excerpt"]
