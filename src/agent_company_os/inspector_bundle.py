"""Minimal-Context Review Bundle generator for independent artifact inspection.

Builds a deterministic, self-contained bundle of objective workspace files, SHA-256
digests, bounded redacted excerpts, and deterministic gate results without builder
conversation logs or self-reported commentary.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__
from .deterministic_gate import (
    IGNORED_DIR_NAMES,
    MAX_INLINE_READ_BYTES,
    READ_CHUNK_BYTES,
    _open_regular_file_no_follow,
    redact_opsec_text,
    run_gate,
    validate_workspace,
)

MAX_MANIFEST_BYTES = 1_048_576


class BundleInputError(ValueError):
    """Raised when an explicit review manifest or bundle input is missing, empty, or corrupt."""


def _read_bounded_bytes(fh: BinaryIO, max_bytes: int) -> bytes | None:
    """Read up to max_bytes from fh, returning None if the stream exceeds the limit."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = fh.read(READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _load_manifest(manifest_path: Path) -> dict[str, Any]:
    """Validate and load an optional JSON task manifest for the review bundle."""
    path = Path(manifest_path)
    try:
        st = path.lstat()
    except OSError as exc:
        raise BundleInputError(f"Manifest file does not exist: {path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise BundleInputError(f"Manifest path must not be a symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise BundleInputError(f"Manifest file does not exist: {path}")
    if st.st_size > MAX_MANIFEST_BYTES:
        raise BundleInputError(
            f"Manifest file exceeds maximum size ({MAX_MANIFEST_BYTES} bytes): {path}"
        )

    fh, status = _open_regular_file_no_follow(path)
    if status == "symlink":
        raise BundleInputError(f"Manifest path must not be a symlink: {path}")
    if status != "ok" or fh is None:
        raise BundleInputError(f"Manifest file cannot be read as UTF-8: {path}")

    try:
        with fh:
            fst = os.fstat(fh.fileno())
            if fst.st_size > MAX_MANIFEST_BYTES:
                raise BundleInputError(
                    f"Manifest file exceeds maximum size ({MAX_MANIFEST_BYTES} bytes): {path}"
                )
            raw_bytes = _read_bounded_bytes(fh, MAX_MANIFEST_BYTES)
    except OSError as exc:
        raise BundleInputError(f"Manifest file cannot be read as UTF-8: {exc}") from exc

    if raw_bytes is None:
        raise BundleInputError(
            f"Manifest file exceeds maximum size ({MAX_MANIFEST_BYTES} bytes): {path}"
        )
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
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
    return b"\x00" in raw


def _stream_artifact_file(
    fpath: Path,
    *,
    buffer_text: bool,
    max_prefix_bytes: int,
) -> tuple[str, int, str, str, bool]:
    """Stream-validate a regular UTF-8 file, compute full SHA-256, and buffer a bounded prefix."""
    fh, status = _open_regular_file_no_follow(fpath)
    if status == "symlink":
        return "symlink", 0, "", "", False
    if status != "ok" or fh is None:
        return "binary", 0, "", "", False

    hasher = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    size_bytes = 0
    prefix_parts: list[str] = []
    buffered_bytes = 0
    prefix_truncated = False

    try:
        with fh:
            while True:
                chunk = fh.read(READ_CHUNK_BYTES)
                if not chunk:
                    break
                if _is_binary_bytes(chunk):
                    return "binary", 0, "", "", False
                if buffer_text:
                    hasher.update(chunk)
                size_bytes += len(chunk)
                try:
                    decoded = decoder.decode(chunk, final=False)
                except UnicodeDecodeError:
                    return "binary", 0, "", "", False
                if buffer_text and decoded and not prefix_truncated:
                    remaining = max_prefix_bytes - buffered_bytes
                    decoded_bytes = len(decoded.encode("utf-8"))
                    if remaining > 0:
                        prefix_parts.append(decoded)
                        buffered_bytes += decoded_bytes
                        if decoded_bytes > remaining:
                            prefix_truncated = True
                    else:
                        prefix_truncated = True
            try:
                tail = decoder.decode(b"", final=True)
            except UnicodeDecodeError:
                return "binary", 0, "", "", False
            if buffer_text and tail and not prefix_truncated:
                remaining = max_prefix_bytes - buffered_bytes
                decoded_bytes = len(tail.encode("utf-8"))
                if remaining > 0:
                    prefix_parts.append(tail)
                    buffered_bytes += decoded_bytes
                    if decoded_bytes > remaining:
                        prefix_truncated = True
                else:
                    prefix_truncated = True
    except OSError:
        return "binary", 0, "", "", False

    sha256 = hasher.hexdigest() if buffer_text else ""
    prefix_text = "".join(prefix_parts) if buffer_text else ""
    return "ok", size_bytes, sha256, prefix_text, prefix_truncated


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
    if max_files < 0 or max_bytes_per_file < 0 or max_total_bytes < 0:
        raise BundleInputError("Bundle limits must be non-negative integers")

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
            if not fpath.is_file():
                skipped_binary += 1
                continue
            if fpath.suffix in (".pyc", ".pyo", ".pem", ".key"):
                continue

            include_file = len(artifacts) < max_files
            status, size_bytes, sha256, prefix_text, prefix_truncated = _stream_artifact_file(
                fpath,
                buffer_text=include_file,
                max_prefix_bytes=MAX_INLINE_READ_BYTES,
            )
            if status == "symlink":
                skipped_symlinks += 1
                continue
            if status != "ok":
                skipped_binary += 1
                continue

            if not include_file:
                truncated_file_count += 1
                continue

            remaining_budget = max(0, max_total_bytes - total_excerpt_bytes)
            allowed_bytes = min(max_bytes_per_file, remaining_budget)
            if prefix_truncated:
                nl_idx = prefix_text.rfind("\n")
                if nl_idx != -1:
                    candidate = prefix_text[: nl_idx + 1]
                    if len(candidate.encode("utf-8")) >= allowed_bytes:
                        prefix_text = candidate

            rel_path = str(fpath.relative_to(base_dir))
            redacted_text, redactions = redact_opsec_text(prefix_text)
            total_redactions += redactions

            encoded_redacted = redacted_text.encode("utf-8")
            excerpt_truncated = prefix_truncated or (len(encoded_redacted) > allowed_bytes)
            excerpt_bytes = encoded_redacted[:allowed_bytes]
            excerpt = excerpt_bytes.decode("utf-8", errors="ignore")
            total_excerpt_bytes += len(excerpt.encode("utf-8"))

            artifacts.append(
                {
                    "path": rel_path,
                    "size_bytes": size_bytes,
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
