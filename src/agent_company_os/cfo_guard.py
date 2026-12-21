"""Swap and Memory Guard plus deterministic budget and round enforcement.

Uses only the Python standard library to probe host swap usage on macOS and Linux,
enforce concurrency limits when swap exceeds the configured threshold, and cap tasks,
retries, rounds, wall-clock duration, and consecutive audit failures.
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Self

# Hard budget constants enforced by CFOGuard.
MAX_TASKS = 12
MAX_RETRIES = 2
MAX_ROUNDS = 3
MAX_LANES = 2
MAX_WALL_SEC = 3600
DEFAULT_SWAP_LIMIT_MB = 4096.0


class CFOLimitExceeded(RuntimeError):
    """Raised when a deterministic budget, round, lane, or wall-time limit is exceeded."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def now_utc_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with trailing Z."""
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _unknown_swap_result(
    platform_name: str,
    swap_limit_mb: float,
    reason: str,
) -> dict[str, Any]:
    """Return a structured fail-safe snapshot when swap metrics cannot be obtained."""
    return {
        "status": "unknown",
        "platform": platform_name,
        "total_mb": None,
        "used_mb": None,
        "free_mb": None,
        "mem_available_mb": None,
        "limit_mb": round(float(swap_limit_mb), 2),
        "over_limit": False,
        "parallel_allowed": False,
        "effective_max_lanes": 1,
        "warning": "SWAP_UNAVAILABLE_SERIAL_ENFORCED",
        "reason": reason,
    }


def _evaluate_swap_metrics(
    platform_name: str,
    total_mb: float,
    used_mb: float,
    free_mb: float,
    swap_limit_mb: float,
    mem_available_mb: float | None = None,
) -> dict[str, Any]:
    """Classify parsed swap measurements against the configured MB limit."""
    total_r = round(max(0.0, total_mb), 2)
    used_r = round(max(0.0, used_mb), 2)
    free_r = round(max(0.0, free_mb), 2)
    limit_r = round(float(swap_limit_mb), 2)
    mem_avail_r = round(mem_available_mb, 2) if mem_available_mb is not None else None

    if total_mb <= 0.0:
        return {
            "status": "disabled",
            "platform": platform_name,
            "total_mb": 0.0,
            "used_mb": 0.0,
            "free_mb": 0.0,
            "mem_available_mb": mem_avail_r,
            "limit_mb": limit_r,
            "over_limit": False,
            "parallel_allowed": True,
            "effective_max_lanes": MAX_LANES,
            "warning": "",
            "reason": "swap_total_is_zero",
        }

    over_limit = used_r > limit_r
    return {
        "status": "over_limit" if over_limit else "ok",
        "platform": platform_name,
        "total_mb": total_r,
        "used_mb": used_r,
        "free_mb": free_r,
        "mem_available_mb": mem_avail_r,
        "limit_mb": limit_r,
        "over_limit": over_limit,
        "parallel_allowed": not over_limit,
        "effective_max_lanes": 1 if over_limit else MAX_LANES,
        "warning": "SWAP_OVER_LIMIT_PARALLEL_DISABLED" if over_limit else "",
        "reason": "swap_exceeds_limit" if over_limit else "within_limit",
    }


def _parse_darwin_swapusage(raw: str) -> tuple[float, float, float] | None:
    """Parse output from `sysctl -n vm.swapusage` into (total_mb, used_mb, free_mb)."""
    values: dict[str, float] = {}
    for label in ("total", "used", "free"):
        match = re.search(
            rf"\b{label}\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]B?|B)\b", raw, re.IGNORECASE
        )
        if not match:
            return None
        amount = float(match.group(1))
        unit = match.group(2).upper()
        if unit == "B":
            mb = amount / 1048576.0
        elif unit in ("K", "KB"):
            mb = amount / 1024.0
        elif unit in ("M", "MB"):
            mb = amount
        elif unit in ("G", "GB"):
            mb = amount * 1024.0
        elif unit in ("T", "TB"):
            mb = amount * 1048576.0
        else:
            return None
        if not math.isfinite(mb):
            return None
        values[label] = mb
    return values["total"], values["used"], values["free"]


def _parse_linux_meminfo(raw: str) -> tuple[float, float, float, float | None] | None:
    """Parse SwapTotal, SwapFree, and MemAvailable (in MB) from Linux /proc/meminfo."""
    kb_values: dict[str, float] = {}
    for line in raw.splitlines():
        match = re.match(r"^(SwapTotal|SwapFree|MemAvailable):\s*([0-9]+)\s*kB\b", line.strip())
        if match:
            kb_values[match.group(1)] = float(match.group(2))

    if "SwapTotal" not in kb_values or "SwapFree" not in kb_values:
        return None

    total_mb = kb_values["SwapTotal"] / 1024.0
    free_mb = kb_values["SwapFree"] / 1024.0
    used_mb = max(0.0, total_mb - free_mb)
    mem_avail_mb = kb_values["MemAvailable"] / 1024.0 if "MemAvailable" in kb_values else None
    return total_mb, used_mb, free_mb, mem_avail_mb


def _default_sysctl_runner(cmd: list[str]) -> str:
    """Execute a command with shell=False and return UTF-8 stdout."""
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=True,
        shell=False,
    )
    return completed.stdout


def inspect_swap(
    swap_limit_mb: float = DEFAULT_SWAP_LIMIT_MB,
    *,
    platform_name: str | None = None,
    runner: Callable[[list[str]], str] | None = None,
    meminfo_path: Path | None = None,
) -> dict[str, Any]:
    """Probe host swap and memory metrics without crashing on unsupported systems.

    Args:
        swap_limit_mb: Threshold in MB above which parallel execution is disabled.
        platform_name: Optional override for `sys.platform` (useful for testing).
        runner: Optional callable replacing `subprocess.run` on macOS.
        meminfo_path: Optional path replacing `/proc/meminfo` on Linux.
    """
    if not math.isfinite(swap_limit_mb) or swap_limit_mb <= 0:
        raise ValueError("swap_limit_mb must be a finite positive number")

    sys_platform = (platform_name if platform_name is not None else sys.platform).lower()

    if sys_platform.startswith("darwin"):
        exec_fn = runner if runner is not None else _default_sysctl_runner
        try:
            raw = exec_fn(["sysctl", "-n", "vm.swapusage"])
        except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
            return _unknown_swap_result(
                sys_platform, swap_limit_mb, f"sysctl_error:{type(exc).__name__}"
            )
        parsed = _parse_darwin_swapusage(raw)
        if parsed is None:
            return _unknown_swap_result(sys_platform, swap_limit_mb, "darwin_parse_failed")
        total_mb, used_mb, free_mb = parsed
        return _evaluate_swap_metrics(sys_platform, total_mb, used_mb, free_mb, swap_limit_mb)

    if sys_platform.startswith("linux"):
        target = meminfo_path if meminfo_path is not None else Path("/proc/meminfo")
        try:
            raw = target.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return _unknown_swap_result(
                sys_platform, swap_limit_mb, f"meminfo_error:{type(exc).__name__}"
            )
        parsed_linux = _parse_linux_meminfo(raw)
        if parsed_linux is None:
            return _unknown_swap_result(sys_platform, swap_limit_mb, "linux_parse_failed")
        total_mb, used_mb, free_mb, mem_avail_mb = parsed_linux
        return _evaluate_swap_metrics(
            sys_platform,
            total_mb,
            used_mb,
            free_mb,
            swap_limit_mb,
            mem_available_mb=mem_avail_mb,
        )

    return _unknown_swap_result(sys_platform, swap_limit_mb, "unsupported_platform")


def _reap_if_child(pid: int) -> None:
    """Reap a direct child process if already exited."""
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass


def _is_pid_alive(pid: int) -> bool:
    """Return True if a process with the given PID exists."""
    if pid <= 0 or pid == os.getpid():
        return False
    _reap_if_child(pid)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_pid(pid: int, wait_sec: float = 2.0) -> bool:
    """Stop a tracked child PID via SIGTERM and fallback SIGKILL."""
    if not _is_pid_alive(pid):
        return True
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False

    deadline = time.monotonic() + wait_sec
    while time.monotonic() < deadline:
        if not _is_pid_alive(pid):
            return True
        time.sleep(0.05)

    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False

    deadline_kill = time.monotonic() + 1.0
    while time.monotonic() < deadline_kill:
        if not _is_pid_alive(pid):
            return True
        time.sleep(0.05)
    return not _is_pid_alive(pid)


class CFOGuard:
    """Deterministic resource, budget, two-strike, and teardown guard."""

    def __init__(
        self,
        base_dir: Path,
        state_path: Path | None = None,
        tmp_dir: Path | None = None,
        swap_limit_mb: float = DEFAULT_SWAP_LIMIT_MB,
        mock_wall_elapsed: float | None = None,
        probe_fn: Callable[[float], dict[str, Any]] | None = None,
        terminate_fn: Callable[[int], bool] | None = None,
    ) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.state_path = (
            Path(state_path).resolve()
            if state_path is not None
            else (self.base_dir / "reports" / "cfo_state.json")
        )
        self.tmp_dir = Path(tmp_dir).resolve() if tmp_dir is not None else (self.base_dir / "_tmp")
        self.pid_dir = self.tmp_dir / "pids"
        self.swap_limit_mb = float(swap_limit_mb)
        self.mock_wall_elapsed = mock_wall_elapsed
        self._probe_fn = probe_fn if probe_fn is not None else inspect_swap
        self._terminate_fn = terminate_fn if terminate_fn is not None else _terminate_pid
        self.state: dict[str, Any] = self._load_or_create_state()

    def _is_state_inside_tmp(self) -> bool:
        try:
            self.state_path.relative_to(self.tmp_dir)
            return True
        except ValueError:
            return False

    def _default_state(self) -> dict[str, Any]:
        swap_before = self._probe_fn(self.swap_limit_mb)
        warnings: list[str] = []
        if swap_before.get("warning"):
            warnings.append(str(swap_before["warning"]))
        return {
            "status": "RUNNING",
            "started_at": now_utc_iso(),
            "started_epoch": time.time(),
            "limits": {
                "MAX_TASKS": MAX_TASKS,
                "MAX_RETRIES": MAX_RETRIES,
                "MAX_ROUNDS": MAX_ROUNDS,
                "MAX_LANES": MAX_LANES,
                "MAX_WALL_SEC": MAX_WALL_SEC,
                "SWAP_LIMIT_MB": self.swap_limit_mb,
            },
            "effective_max_lanes": swap_before["effective_max_lanes"],
            "parallel_allowed": swap_before["parallel_allowed"],
            "swap_before": swap_before,
            "swap_after": None,
            "warnings": warnings,
            "tasks_executed": 0,
            "tasks_log": [],
            "current_round": 0,
            "consecutive_fails": 0,
            "session_switch_required": False,
            "mistake_candidates": [],
            "round_history": [],
            "block_reason": "",
            "teardown": None,
        }

    def _load_or_create_state(self) -> dict[str, Any]:
        if self.state_path.exists():
            try:
                loaded = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    return loaded
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                pass
            state = self._default_state()
            state.setdefault("warnings", []).append("CORRUPT_STATE_RESET")
            return state
        return self._default_state()

    def save_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(
            json.dumps(self.state, ensure_ascii=True, indent=2) + "\n",
            encoding="utf-8",
        )

    def init_run(self) -> dict[str, Any]:
        self.state = self._default_state()
        self.pid_dir.mkdir(parents=True, exist_ok=True)
        self.save_state()
        return self.state

    def elapsed_wall_sec(self) -> float:
        if self.mock_wall_elapsed is not None:
            return float(self.mock_wall_elapsed)
        return max(0.0, time.time() - float(self.state.get("started_epoch", time.time())))

    def _block_and_raise(self, code: str, message: str) -> None:
        self.state["status"] = "BLOCKED"
        self.state["block_reason"] = f"{code}: {message}"
        self.save_state()
        raise CFOLimitExceeded(code, message)

    def check_wall_time(self) -> float:
        elapsed = self.elapsed_wall_sec()
        if elapsed > MAX_WALL_SEC:
            self._block_and_raise(
                "WALL_TIME_EXCEEDED",
                f"Elapsed {elapsed:.1f}s exceeds MAX_WALL_SEC={MAX_WALL_SEC}",
            )
        return elapsed

    def check_lanes(self, requested_lanes: int) -> int:
        eff = int(self.state.get("effective_max_lanes", 1))
        if requested_lanes < 1 or requested_lanes > MAX_LANES or requested_lanes > eff:
            self._block_and_raise(
                "LANES_LIMIT_EXCEEDED",
                (
                    f"Requested lanes={requested_lanes} exceeds "
                    f"effective_max_lanes={eff} (MAX_LANES={MAX_LANES})"
                ),
            )
        return requested_lanes

    def register_task(self, task_name: str, retries: int = 0) -> dict[str, Any]:
        self.check_wall_time()
        if self.state.get("status") == "BLOCKED":
            self._block_and_raise("ALREADY_BLOCKED", self.state.get("block_reason", "BLOCKED"))
        if retries > MAX_RETRIES:
            self._block_and_raise(
                "MAX_RETRIES_EXCEEDED",
                f"Task '{task_name}' retries={retries} exceeds MAX_RETRIES={MAX_RETRIES}",
            )
        next_count = int(self.state.get("tasks_executed", 0)) + 1
        if next_count > MAX_TASKS:
            self._block_and_raise(
                "MAX_TASKS_EXCEEDED",
                f"Task count {next_count} exceeds MAX_TASKS={MAX_TASKS}",
            )
        self.state["tasks_executed"] = next_count
        entry = {
            "seq": next_count,
            "name": task_name,
            "retries": retries,
            "recorded_at": now_utc_iso(),
        }
        self.state["tasks_log"].append(entry)
        self.save_state()
        return entry

    def start_round(self, round_num: int) -> int:
        self.check_wall_time()
        if self.state.get("status") == "BLOCKED":
            self._block_and_raise("ALREADY_BLOCKED", self.state.get("block_reason", "BLOCKED"))
        if round_num < 1 or round_num > MAX_ROUNDS:
            self._block_and_raise(
                "MAX_ROUNDS_EXCEEDED",
                f"Round {round_num} exceeds MAX_ROUNDS={MAX_ROUNDS}",
            )
        self.state["current_round"] = round_num
        self.save_state()
        return round_num

    def record_round_verdict(
        self,
        round_num: int,
        verdict: str,
        summary: str = "",
        issues: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self.check_wall_time()
        if round_num < 1 or round_num > MAX_ROUNDS:
            self._block_and_raise(
                "MAX_ROUNDS_EXCEEDED",
                f"Round {round_num} exceeds MAX_ROUNDS={MAX_ROUNDS}",
            )
        norm_verdict = verdict.strip().upper()
        if norm_verdict not in ("PASS", "FAIL"):
            raise ValueError(f"Invalid verdict: {verdict}")

        self.state["current_round"] = round_num
        issue_list = issues if issues is not None else []
        strike_triggered = False

        if norm_verdict == "FAIL":
            self.state["consecutive_fails"] = int(self.state.get("consecutive_fails", 0)) + 1
            if self.state["consecutive_fails"] >= 2:
                self.state["session_switch_required"] = True
                strike_triggered = True
                candidate = {
                    "recorded_at": now_utc_iso(),
                    "round": round_num,
                    "consecutive_fails": self.state["consecutive_fails"],
                    "action": "SWITCH_SESSION_AND_PROMOTE_TO_DETERMINISTIC_GATE",
                    "summary": summary or "Consecutive FAIL reached Strike 2",
                    "issue_count": len(issue_list),
                }
                self.state["mistake_candidates"].append(candidate)
            if round_num >= MAX_ROUNDS:
                self.state["status"] = "BLOCKED"
                self.state["block_reason"] = (
                    f"ROUND_LIMIT_FAIL: Round {round_num}/{MAX_ROUNDS} ended in FAIL"
                )
        else:
            self.state["consecutive_fails"] = 0
            self.state["session_switch_required"] = False
            self.state["status"] = "PASS"

        record = {
            "round": round_num,
            "verdict": norm_verdict,
            "recorded_at": now_utc_iso(),
            "consecutive_fails": self.state["consecutive_fails"],
            "session_switch_required": self.state["session_switch_required"],
            "strike2_triggered": strike_triggered,
            "summary": summary,
            "issues": issue_list,
        }
        self.state["round_history"].append(record)
        self.save_state()
        return record

    def register_pid(self, pid: int, label: str = "worker") -> Path:
        self.pid_dir.mkdir(parents=True, exist_ok=True)
        pid_file = self.pid_dir / f"{pid}.pid"
        payload = {"pid": pid, "label": label, "registered_at": now_utc_iso()}
        pid_file.write_text(json.dumps(payload, ensure_ascii=True) + "\n", encoding="utf-8")
        return pid_file

    def teardown(self) -> dict[str, Any]:
        terminated_pids: list[int] = []
        remaining_pids: list[int] = []

        if self.pid_dir.exists():
            for pid_file in sorted(self.pid_dir.glob("*.pid")):
                try:
                    data = json.loads(pid_file.read_text(encoding="utf-8"))
                    pid = int(data.get("pid", 0))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                    try:
                        pid = int(pid_file.stem)
                    except ValueError:
                        pid = 0
                if pid > 0:
                    if self._terminate_fn(pid):
                        terminated_pids.append(pid)
                    else:
                        remaining_pids.append(pid)

        if self.tmp_dir.exists():
            shutil.rmtree(self.tmp_dir)

        swap_after = self._probe_fn(self.swap_limit_mb)
        result = {
            "completed_at": now_utc_iso(),
            "terminated_pids": terminated_pids,
            "remaining_child_pids": len(remaining_pids),
            "tmp_exists": self.tmp_dir.exists(),
            "swap_before_used_mb": self.state.get("swap_before", {}).get("used_mb"),
            "swap_after_used_mb": swap_after.get("used_mb"),
            "swap_after": swap_after,
        }
        self.state["swap_after"] = swap_after
        self.state["teardown"] = result

        if not self._is_state_inside_tmp():
            self.save_state()
        return result

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> bool:
        self.teardown()
        return False


def run_abnormal_selftest() -> dict[str, Any]:
    """Run isolated CFO guard boundary and exception-teardown self-tests.

    Executes inside a temporary directory with mocked swap probing and mocked PID
    termination so no workspace files are mutated and no OS processes are killed.
    """
    results: dict[str, Any] = {}

    def _mock_probe(limit_mb: float) -> dict[str, Any]:
        return _evaluate_swap_metrics("mock", 8192.0, 512.0, 7680.0, limit_mb)

    stopped_pids: list[int] = []

    def _mock_terminate(pid: int) -> bool:
        stopped_pids.append(pid)
        return True

    with tempfile.TemporaryDirectory(prefix="agent_company_cfo_") as tmp_name:
        sandbox_root = Path(tmp_name)

        # Case 1: Round 4 forced stop.
        s1 = sandbox_root / "case_round4"
        g1 = CFOGuard(
            base_dir=s1,
            state_path=s1 / "state.json",
            tmp_dir=s1 / "_tmp",
            probe_fn=_mock_probe,
            terminate_fn=_mock_terminate,
        )
        g1.init_run()
        round4_blocked = False
        try:
            g1.start_round(4)
        except CFOLimitExceeded as exc:
            round4_blocked = exc.code == "MAX_ROUNDS_EXCEEDED" and g1.state["status"] == "BLOCKED"
        results["round4_forced_stop"] = round4_blocked

        # Case 2: Strike 2 consecutive FAIL and Round 3 BLOCKED.
        s2 = sandbox_root / "case_strike2"
        g2 = CFOGuard(
            base_dir=s2,
            state_path=s2 / "state.json",
            tmp_dir=s2 / "_tmp",
            probe_fn=_mock_probe,
            terminate_fn=_mock_terminate,
        )
        g2.init_run()
        r1 = g2.record_round_verdict(1, "FAIL", "Round 1 issue")
        r2 = g2.record_round_verdict(2, "FAIL", "Round 2 consecutive issue")
        r3 = g2.record_round_verdict(3, "FAIL", "Round 3 final fail")
        results["strike2_and_round3_blocked"] = (
            r1["strike2_triggered"] is False
            and r2["strike2_triggered"] is True
            and g2.state["session_switch_required"] is True
            and len(g2.state["mistake_candidates"]) >= 1
            and r3["round"] == 3
            and g2.state["status"] == "BLOCKED"
        )

        # Case 3: Task, retry, and wall-time hard limits.
        s3 = sandbox_root / "case_limits"
        g3 = CFOGuard(
            base_dir=s3,
            state_path=s3 / "state.json",
            tmp_dir=s3 / "_tmp",
            probe_fn=_mock_probe,
            terminate_fn=_mock_terminate,
        )
        g3.init_run()
        for idx in range(1, MAX_TASKS + 1):
            g3.register_task(f"unit_work_{idx}", retries=0)
        task_limit_blocked = False
        try:
            g3.register_task("unit_work_13", retries=0)
        except CFOLimitExceeded as exc:
            task_limit_blocked = (
                exc.code == "MAX_TASKS_EXCEEDED" and g3.state["status"] == "BLOCKED"
            )

        s3b = sandbox_root / "case_retry"
        g3b = CFOGuard(
            base_dir=s3b,
            state_path=s3b / "state.json",
            tmp_dir=s3b / "_tmp",
            probe_fn=_mock_probe,
            terminate_fn=_mock_terminate,
        )
        g3b.init_run()
        retry_limit_blocked = False
        try:
            g3b.register_task("retry_overflow", retries=MAX_RETRIES + 1)
        except CFOLimitExceeded as exc:
            retry_limit_blocked = exc.code == "MAX_RETRIES_EXCEEDED"

        s3c = sandbox_root / "case_wall"
        g3c = CFOGuard(
            base_dir=s3c,
            state_path=s3c / "state.json",
            tmp_dir=s3c / "_tmp",
            mock_wall_elapsed=float(MAX_WALL_SEC + 1),
            probe_fn=_mock_probe,
            terminate_fn=_mock_terminate,
        )
        g3c.init_run()
        wall_limit_blocked = False
        try:
            g3c.check_wall_time()
        except CFOLimitExceeded as exc:
            wall_limit_blocked = exc.code == "WALL_TIME_EXCEEDED"

        results["budget_and_limits_stop"] = (
            task_limit_blocked and retry_limit_blocked and wall_limit_blocked
        )

        # Case 4: Context-manager teardown on exception (mock PID termination, _tmp removal).
        s4 = sandbox_root / "case_exception_teardown"
        test_tmp = s4 / "_tmp"
        g4 = CFOGuard(
            base_dir=s4,
            state_path=s4 / "state.json",
            tmp_dir=test_tmp,
            probe_fn=_mock_probe,
            terminate_fn=_mock_terminate,
        )
        g4.init_run()
        g4.register_pid(999999, label="mock_worker")
        (test_tmp / "ephemeral.txt").write_text("ephemeral", encoding="utf-8")

        caught_exception = False
        try:
            with g4:
                raise RuntimeError("Simulated worker failure")
        except RuntimeError:
            caught_exception = True

        results["exception_teardown_cleanup"] = (
            caught_exception
            and (not test_tmp.exists())
            and (999999 in stopped_pids)
            and (g4.state.get("teardown", {}).get("remaining_child_pids") == 0)
        )

    results["all_passed"] = all(bool(v) for k, v in results.items() if k != "all_passed")
    return results
