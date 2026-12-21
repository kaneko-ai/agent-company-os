"""Unified CLI entrypoint for agent-company-os.

Subcommands:
  gate   - Run deterministic policy, role-separation, OPSEC, and store checks.
  guard  - Inspect host swap/memory status against a configured MB threshold.
  bundle - Generate a minimal-context review bundle for independent inspection.

Configuration precedence: CLI argument > Environment variable > Config file > Default.
Unified exit codes: 0 = PASS, 1 = GATE/POLICY FAIL, 2 = argument/config/execution error.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__, cfo_guard
from .deterministic_gate import WorkspaceError, run_gate, validate_workspace
from .inspector_bundle import BundleInputError, build_review_bundle

ENV_WORKSPACE = "AGENT_COMPANY_WORKSPACE"
ENV_SWAP_LIMIT_MB = "AGENT_COMPANY_SWAP_LIMIT_MB"


class ConfigError(ValueError):
    """Raised when configuration file or environment values are invalid."""


def _load_config_file(config_path: str | None) -> dict[str, Any]:
    if not config_path:
        return {}
    path = Path(config_path)
    if path.is_symlink():
        raise ConfigError(f"Config path must not be a symlink: {path}")
    if not path.is_file():
        raise ConfigError(f"Config file does not exist: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Unable to read config file as UTF-8: {exc}") from exc
    if not raw.strip():
        raise ConfigError(f"Config file is empty: {path}")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Config file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("Config JSON root must be an object")
    return data


def _resolve_workspace(
    cli_workspace: str | None,
    config: dict[str, Any],
    env: dict[str, str],
) -> Path:
    if cli_workspace is not None:
        return Path(cli_workspace)
    env_val = env.get(ENV_WORKSPACE, "").strip()
    if env_val:
        return Path(env_val)
    cfg_val = config.get("workspace")
    if isinstance(cfg_val, str) and cfg_val.strip():
        return Path(cfg_val.strip())
    return Path(".")


def _resolve_swap_limit_mb(
    cli_limit: float | None,
    config: dict[str, Any],
    env: dict[str, str],
) -> float:
    raw_val: Any
    source: str
    if cli_limit is not None:
        raw_val = cli_limit
        source = "--swap-limit-mb"
    elif env.get(ENV_SWAP_LIMIT_MB, "").strip():
        raw_val = env[ENV_SWAP_LIMIT_MB].strip()
        source = ENV_SWAP_LIMIT_MB
    elif "swap_limit_mb" in config:
        raw_val = config["swap_limit_mb"]
        source = "config.swap_limit_mb"
    else:
        return cfo_guard.DEFAULT_SWAP_LIMIT_MB

    try:
        parsed = float(raw_val)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid numeric value for {source}: {raw_val}") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise ConfigError(f"{source} must be a finite positive number, got: {raw_val}")
    return parsed


def _format_gate_text(report: dict[str, Any]) -> str:
    status = "PASS" if report["gate_passed"] else "FAIL"
    lines = [
        f"Deterministic Gate: {status} (workspace={report['workspace_name']})",
    ]
    for check_id, info in report["checks"].items():
        badge = "PASS" if info["ok"] else "FAIL"
        lines.append(f"  [{badge}] {check_id}")
        for err in info.get("errors", []):
            lines.append(f"    - {err}")
    return "\n".join(lines)


def _format_guard_text(snapshot: dict[str, Any]) -> str:
    used = snapshot["used_mb"]
    total = snapshot["total_mb"]
    used_str = "unknown" if used is None else f"{used:.2f} MB"
    total_str = "unknown" if total is None else f"{total:.2f} MB"
    lines = [
        f"Swap and Memory Guard: {snapshot['status'].upper()} (platform={snapshot['platform']})",
        f"  swap_used: {used_str} / swap_total: {total_str} (limit: {snapshot['limit_mb']:.2f} MB)",
        (
            f"  parallel_allowed: {snapshot['parallel_allowed']} "
            f"(effective_max_lanes={snapshot['effective_max_lanes']})"
        ),
    ]
    if snapshot.get("warning"):
        lines.append(f"  warning: {snapshot['warning']}")
    return "\n".join(lines)


def _format_bundle_text(bundle: dict[str, Any]) -> str:
    gate_status = "PASS" if bundle["gate_summary"]["gate_passed"] else "FAIL"
    stats = bundle["stats"]
    lines = [
        f"Minimal-Context Review Bundle: {bundle['workspace_name']}",
        f"  gate_status: {gate_status} (errors={bundle['gate_summary']['error_count']})",
        (
            f"  included_files: {stats['included_files']} "
            f"(excerpt_bytes={stats['total_excerpt_bytes']}, redactions={stats['total_redactions']})"
        ),
        f"  skipped: binary={stats['skipped_binary_files']}, symlinks={stats['skipped_symlinks']}",
        f"  bundle_sha256: {bundle['bundle_sha256']}",
    ]
    return "\n".join(lines)


def _add_common_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--workspace",
        default=None,
        help="Target workspace directory (precedence: CLI > AGENT_COMPANY_WORKSPACE > config > .)",
    )
    subparser.add_argument(
        "--config",
        default=None,
        help="Optional path to a JSON configuration file",
    )
    subparser.add_argument(
        "--format",
        dest="sub_format",
        choices=("text", "json"),
        default=None,
        help="Output format (text or json)",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-company-os",
        description="Local-first guardrails for multi-agent coding workflows.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--format",
        dest="top_format",
        choices=("text", "json"),
        default=None,
        help="Output format (text or json)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gate = sub.add_parser("gate", help="Run deterministic workspace checks")
    _add_common_args(p_gate)
    p_gate.add_argument(
        "--require-verdict",
        action="store_true",
        help="Fail if no inspector verdict JSON file is present",
    )

    p_guard = sub.add_parser("guard", help="Check host swap and memory guardrails")
    _add_common_args(p_guard)
    p_guard.add_argument(
        "--swap-limit-mb",
        type=float,
        default=None,
        help=("Swap limit in MB (precedence: CLI > AGENT_COMPANY_SWAP_LIMIT_MB > config > 4096)"),
    )
    p_guard.add_argument(
        "--fail-on-unknown",
        action="store_true",
        help="Exit with code 1 when swap metrics cannot be determined",
    )

    p_bundle = sub.add_parser("bundle", help="Build a minimal-context review bundle")
    _add_common_args(p_bundle)
    p_bundle.add_argument(
        "--manifest",
        default=None,
        help="Optional JSON task manifest file to embed in the review bundle",
    )
    p_bundle.add_argument(
        "--output",
        default=None,
        help="Optional output path to write the rendered bundle",
    )
    p_bundle.add_argument(
        "--require-gate-pass",
        action="store_true",
        help="Exit with code 1 if the embedded deterministic gate check fails",
    )

    return parser


def main(
    argv: list[str] | None = None,
    *,
    env: dict[str, str] | None = None,
    swap_probe_fn: Callable[[float], dict[str, Any]] | None = None,
) -> int:
    """Run the CLI and return exit code 0 (PASS), 1 (POLICY FAIL), or 2 (ERROR)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    active_env = env if env is not None else dict(os.environ)
    output_format = args.sub_format or args.top_format or "text"

    try:
        config = _load_config_file(args.config)
        workspace = _resolve_workspace(args.workspace, config, active_env)

        if args.command == "gate":
            report = run_gate(
                workspace,
                config=config,
                require_verdict=bool(args.require_verdict),
            )
            rendered = (
                json.dumps(report, ensure_ascii=True, indent=2)
                if output_format == "json"
                else _format_gate_text(report)
            )
            print(rendered)
            return 0 if report["gate_passed"] else 1

        if args.command == "guard":
            validate_workspace(workspace)
            limit_mb = _resolve_swap_limit_mb(args.swap_limit_mb, config, active_env)
            probe = swap_probe_fn if swap_probe_fn is not None else cfo_guard.inspect_swap
            snapshot = probe(limit_mb)
            rendered = (
                json.dumps(snapshot, ensure_ascii=True, indent=2)
                if output_format == "json"
                else _format_guard_text(snapshot)
            )
            print(rendered)
            if snapshot["status"] == "over_limit":
                return 1
            if args.fail_on_unknown and snapshot["status"] == "unknown":
                return 1
            return 0

        if args.command == "bundle":
            manifest_path = Path(args.manifest) if args.manifest else None
            bundle = build_review_bundle(
                workspace,
                manifest_path=manifest_path,
                config=config,
            )
            rendered = (
                json.dumps(bundle, ensure_ascii=True, indent=2)
                if output_format == "json"
                else _format_bundle_text(bundle)
            )
            if args.output:
                out_path = Path(args.output)
                try:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_text(rendered + "\n", encoding="utf-8")
                except OSError as exc:
                    print(f"Error: unable to write output file: {exc}", file=sys.stderr)
                    return 2
            print(rendered)
            if args.require_gate_pass and not bundle["gate_summary"]["gate_passed"]:
                return 1
            return 0

        print(f"Error: unknown command {args.command}", file=sys.stderr)
        return 2
    except (WorkspaceError, ConfigError, BundleInputError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
