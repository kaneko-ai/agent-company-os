"""Unit tests for Minimal-Context Review Bundle (inspector_bundle.py)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from agent_company_os import cli, deterministic_gate, inspector_bundle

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


def test_bundle_binary_utf8_past_8k_dangling_symlink_and_fifo(tmp_path: Path) -> None:
    ws = tmp_path / "ws_special"
    ws.mkdir()
    (ws / "ok.txt").write_text("hello\n", encoding="utf-8")
    (ws / "nul_late.bin").write_bytes(b"a" * 9000 + b"\x00")
    (ws / "bad_utf8_start.txt").write_bytes(b"\xff\xfeabc")
    (ws / "bad_utf8_late.txt").write_bytes(b"a" * 9000 + b"\xff\xfe")
    (ws / "dangling.txt").symlink_to(tmp_path / "missing_target.txt")
    outside_dir = tmp_path / "ext_dir"
    outside_dir.mkdir()
    (outside_dir / "hidden.txt").write_text("should_not_appear", encoding="utf-8")
    (ws / "dir_link").symlink_to(outside_dir)

    if hasattr(os, "mkfifo"):
        os.mkfifo(ws / "stream.fifo")

    bundle = inspector_bundle.build_review_bundle(ws)
    assert [a["path"] for a in bundle["artifacts"]] == ["ok.txt"]
    assert bundle["stats"]["skipped_symlinks"] == 2
    expected_skipped = 4 if hasattr(os, "mkfifo") else 3
    assert bundle["stats"]["skipped_binary_files"] == expected_skipped


@pytest.mark.parametrize(
    ("max_files", "max_bytes_per_file", "max_total_bytes"),
    [
        (-1, 4096, 32768),
        (25, -1, 32768),
        (25, 4096, -1),
    ],
)
def test_bundle_negative_limits_raise(
    tmp_path: Path,
    max_files: int,
    max_bytes_per_file: int,
    max_total_bytes: int,
) -> None:
    ws = tmp_path / "ws_neg"
    ws.mkdir()
    with pytest.raises(inspector_bundle.BundleInputError):
        inspector_bundle.build_review_bundle(
            ws,
            max_files=max_files,
            max_bytes_per_file=max_bytes_per_file,
            max_total_bytes=max_total_bytes,
        )


def test_bundle_oversized_and_malformed_manifests(tmp_path: Path) -> None:
    ws = tmp_path / "ws_manifest"
    ws.mkdir()

    huge_manifest = tmp_path / "huge.json"
    huge_payload = json.dumps({"pad": "a" * (inspector_bundle.MAX_MANIFEST_BYTES + 100)})
    huge_manifest.write_text(huge_payload, encoding="utf-8")
    with pytest.raises(inspector_bundle.BundleInputError):
        inspector_bundle.build_review_bundle(ws, manifest_path=huge_manifest)
    assert cli.main(["bundle", "--workspace", str(ws), "--manifest", str(huge_manifest)]) == 2

    sym_manifest = tmp_path / "sym.json"
    real_manifest = tmp_path / "real.json"
    real_manifest.write_text('{"task": "demo"}', encoding="utf-8")
    sym_manifest.symlink_to(real_manifest)
    with pytest.raises(inspector_bundle.BundleInputError):
        inspector_bundle.build_review_bundle(ws, manifest_path=sym_manifest)

    for raw_payload in ('"string"', "42", "null", "true"):
        bad = tmp_path / "bad_root.json"
        bad.write_text(raw_payload, encoding="utf-8")
        with pytest.raises(inspector_bundle.BundleInputError):
            inspector_bundle.build_review_bundle(ws, manifest_path=bad)

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe{}")
    with pytest.raises(inspector_bundle.BundleInputError):
        inspector_bundle.build_review_bundle(ws, manifest_path=bad_utf8)

    if hasattr(os, "mkfifo"):
        fifo_manifest = tmp_path / "manifest.fifo"
        os.mkfifo(fifo_manifest)
        with pytest.raises(inspector_bundle.BundleInputError):
            inspector_bundle.build_review_bundle(ws, manifest_path=fifo_manifest)


def test_bundle_huge_files_and_max_limits(tmp_path: Path) -> None:
    ws = tmp_path / "ws_huge_bundle"
    ws.mkdir()

    # Multi-megabyte clean file > 2 MiB: full SHA-256 and exact size_bytes, bounded excerpt.
    huge_bytes = ("clean payload line\n" * 120_000).encode("utf-8")
    assert len(huge_bytes) > deterministic_gate.MAX_INLINE_READ_BYTES
    (ws / "huge.txt").write_bytes(huge_bytes)
    (ws / "huge_nul.txt").write_bytes(huge_bytes + b"\x00")
    (ws / "huge_bad_utf8.txt").write_bytes(huge_bytes + b"\xff")

    bundle = inspector_bundle.build_review_bundle(ws, max_bytes_per_file=256)
    assert bundle["stats"]["skipped_binary_files"] == 2
    assert len(bundle["artifacts"]) == 1
    entry = bundle["artifacts"][0]
    assert entry["path"] == "huge.txt"
    assert entry["size_bytes"] == len(huge_bytes)
    assert entry["sha256"] == hashlib.sha256(huge_bytes).hexdigest()
    assert entry["truncated"] is True
    assert len(entry["excerpt"].encode("utf-8")) <= 256

    # > 25 files hitting max_files and max_total_bytes.
    ws_many = tmp_path / "ws_many"
    ws_many.mkdir()
    for idx in range(30):
        (ws_many / f"f{idx:02d}.txt").write_text("x" * 200, encoding="utf-8")

    b_many = inspector_bundle.build_review_bundle(
        ws_many, max_files=25, max_bytes_per_file=200, max_total_bytes=1000
    )
    assert b_many["stats"]["included_files"] == 25
    assert b_many["stats"]["truncated_file_count"] == 5
    assert b_many["stats"]["total_excerpt_bytes"] == 1000
    assert any(item["truncated"] for item in b_many["artifacts"])


def test_bundle_truncation_boundaries_multibyte_and_secret(tmp_path: Path) -> None:
    ws = tmp_path / "ws_trunc"
    ws.mkdir()

    # 3-byte UTF-8 character straddling max_bytes_per_file=12 (10 ASCII + first 2 bytes of char).
    (ws / "utf8.txt").write_text("a" * 10 + "\u3042" + "tail", encoding="utf-8")
    # Synthetic token straddling max_bytes_per_file=15.
    secret = "sk" + "-" + "1234567890abcdef"
    (ws / "secret.txt").write_text("a" * 10 + secret + "\n", encoding="utf-8")

    bundle_u = inspector_bundle.build_review_bundle(ws, max_bytes_per_file=12)
    utf8_entry = next(item for item in bundle_u["artifacts"] if item["path"] == "utf8.txt")
    assert utf8_entry["truncated"] is True
    assert utf8_entry["excerpt"] == "a" * 10
    assert len(utf8_entry["excerpt"].encode("utf-8")) <= 12

    bundle_s = inspector_bundle.build_review_bundle(ws, max_bytes_per_file=15)
    sec_entry = next(item for item in bundle_s["artifacts"] if item["path"] == "secret.txt")
    assert sec_entry["truncated"] is True
    assert sec_entry["redaction_count"] == 1
    assert "sk" + "-" not in sec_entry["excerpt"]
    assert "12345" not in sec_entry["excerpt"]
    assert len(sec_entry["excerpt"].encode("utf-8")) <= 15


def test_bundle_empty_repo_deterministic(tmp_path: Path) -> None:
    ws = tmp_path / "ws_empty"
    ws.mkdir()

    b1 = inspector_bundle.build_review_bundle(ws)
    b2 = inspector_bundle.build_review_bundle(ws)
    assert b1["stats"]["included_files"] == 0
    assert b1["artifacts"] == []
    assert b1["bundle_sha256"] == b2["bundle_sha256"]
    assert len(b1["bundle_sha256"]) == 64
