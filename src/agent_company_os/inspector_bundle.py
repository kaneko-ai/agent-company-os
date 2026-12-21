"""Minimal-Context Review Bundle generator for independent artifact inspection.

Builds a deterministic, self-contained bundle of objective workspace files, SHA-256
digests, bounded redacted excerpts, and deterministic gate results without builder
conversation logs or self-reported commentary.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from . import __version__
from .deterministic_gate import (
    IGNORED_DIR_NAMES,
    redact_opsec_text,
    run_gate,
    validate_workspace,
)


class BundleInputError(ValueError):
    """Raised when an explicit review manifest or bundle input is missing, empty, or corrupt."""


def _load_manifest(manifest_path: Path) -> dict[str, Any]:
    """Validate and load an optional JSON task manifest for the review bundle."""
    path = Path(manifest_path)
    if path.is_symlink():
        raise BundleInputError(f"Manifest path must not be a symlink: {path}")
    if not path.is_file():
        raise BundleInputError(f"Manifest file does not exist: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BundleInputError(f"Manifest file cannot be read as UTF-8: {exc}") from exc
    if not raw.strip():
        raise BundleInputError(f"Manifest file is empty: {path}")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BundleInputError(f"Manifest file contains invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise BundleInputError("Manifest JSON root must be an object")
    return parsed


def _is_binary_bytes(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def build_review_bundle(
    workspace: Path,
    *,
    manifest_path: Path | None = None,
    config: dict[str, Any] | None = None,
    max_files: int = 25,
    max_bytes_per_file: int = 4096,
    max_total_bytes: int = 32768,
) -> dict[str, Any]:
    """Create a minimal-context review bundle for independent inspection."""
    base_dir = validate_workspace(workspace)
    manifest: dict[str, Any] | None = None
    if manifest_path is not None:
        manifest = _load_manifest(manifest_path)

    gate_report = run_gate(base_dir, config=config)
    gate_summary = {
        "gate_passed": gate_report["gate_passed"],
        "checks": {name: bool(data["ok"]) for name, data in gate_report["checks"].items()},
        "error_count": len(gate_report["errors"]),
        "errors": list(gate_report["errors"]),
    }

    artifacts: list[dict[str, Any]] = []
    total_excerpt_bytes = 0
    skipped_binary = 0
    skipped_symlinks = 0
    truncated_file_count = 0
    total_redactions = 0

    for root, dirs, files in os.walk(base_dir, topdown=True, followlinks=False):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for dname in sorted(dirs):
            dpath = root_path / dname
            if dpath.is_symlink():
                skipped_symlinks += 1
                continue
            if dname in IGNORED_DIR_NAMES or dname == "__pycache__":
                continue
            kept_dirs.append(dname)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            fpath = root_path / fname
            if fpath.is_symlink():
                skipped_symlinks += 1
                continue
            if fpath.suffix in (".pyc", ".pyo", ".pem", ".key"):
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                skipped_binary += 1
                continue
            if _is_binary_bytes(raw):
                skipped_binary += 1
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                skipped_binary += 1
                continue

            if len(artifacts) >= max_files:
                truncated_file_count += 1
                continue

            rel_path = str(fpath.relative_to(base_dir))
            sha256 = hashlib.sha256(raw).hexdigest()
            redacted_text, redactions = redact_opsec_text(text)
            total_redactions += redactions

            remaining_budget = max(0, max_total_bytes - total_excerpt_bytes)
            allowed_bytes = min(max_bytes_per_file, remaining_budget)
            encoded_redacted = redacted_text.encode("utf-8")
            excerpt_truncated = len(encoded_redacted) > allowed_bytes
            excerpt_bytes = encoded_redacted[:allowed_bytes]
            excerpt = excerpt_bytes.decode("utf-8", errors="ignore")
            total_excerpt_bytes += len(excerpt.encode("utf-8"))

            artifacts.append(
                {
                    "path": rel_path,
                    "size_bytes": len(raw),
                    "sha256": sha256,
                    "truncated": excerpt_truncated,
                    "redaction_count": redactions,
                    "excerpt": excerpt,
                }
            )

    canonical_artifacts = json.dumps(artifacts, ensure_ascii=True, sort_keys=True)
    bundle_sha256 = hashlib.sha256(canonical_artifacts.encode("utf-8")).hexdigest()

    return {
        "schema_version": "1.1.0",
        "generator_version": __version__,
        "workspace_name": base_dir.name,
        "manifest": manifest,
        "gate_summary": gate_summary,
        "stats": {
            "included_files": len(artifacts),
            "truncated_file_count": truncated_file_count,
            "skipped_binary_files": skipped_binary,
            "skipped_symlinks": skipped_symlinks,
            "total_excerpt_bytes": total_excerpt_bytes,
            "total_redactions": total_redactions,
        },
        "bundle_sha256": bundle_sha256,
        "artifacts": artifacts,
    }
