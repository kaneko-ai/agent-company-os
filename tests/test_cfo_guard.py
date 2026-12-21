"""Unit tests for Swap and Memory Guard (cfo_guard.py)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agent_company_os import cfo_guard, cli


def _darwin_line(total_mb: float, used_mb: float, free_mb: float) -> str:
    return f"total = {total_mb:.2f}M  used = {used_mb:.2f}M  free = {free_mb:.2f}M  (encrypted)"


def _linux_meminfo(total_mb: int, free_mb: int, mem_avail_mb: int = 4096) -> str:
    return (
        f"MemTotal:       16384000 kB\n"
        f"MemAvailable:   {mem_avail_mb * 1024} kB\n"
        f"SwapTotal:      {total_mb * 1024} kB\n"
        f"SwapFree:       {free_mb * 1024} kB\n"
    )


@pytest.mark.parametrize(
    ("used_mb", "expected_status", "expected_over", "expected_lanes", "expected_exit"),
    [
        (4095.0, "ok", False, 2, 0),
        (4096.0, "ok", False, 2, 0),
        (4097.0, "over_limit", True, 1, 1),
    ],
)
def test_darwin_swap_boundaries(
    tmp_path: Path,
    used_mb: float,
    expected_status: str,
    expected_over: bool,
    expected_lanes: int,
    expected_exit: int,
) -> None:
    limit = 4096.0
    raw = _darwin_line(8192.0, used_mb, 8192.0 - used_mb)
    snap = cfo_guard.inspect_swap(
        swap_limit_mb=limit,
        platform_name="darwin",
        runner=lambda _cmd: raw,
    )
    assert snap["status"] == expected_status
    assert snap["over_limit"] is expected_over
    assert snap["effective_max_lanes"] == expected_lanes
    assert snap["parallel_allowed"] is (not expected_over)

    rc = cli.main(
        ["guard", "--workspace", str(tmp_path), "--swap-limit-mb", str(limit), "--format", "json"],
        swap_probe_fn=lambda lim: cfo_guard.inspect_swap(
            lim, platform_name="darwin", runner=lambda _cmd: raw
        ),
    )
    assert rc == expected_exit


@pytest.mark.parametrize(
    ("used_mb", "expected_status", "expected_over"),
    [
        (4095, "ok", False),
        (4096, "ok", False),
        (4097, "over_limit", True),
    ],
)
def test_linux_swap_boundaries(
    tmp_path: Path,
    used_mb: int,
    expected_status: str,
    expected_over: bool,
) -> None:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(_linux_meminfo(8192, 8192 - used_mb, 6000), encoding="utf-8")
    snap = cfo_guard.inspect_swap(
        swap_limit_mb=4096.0,
        platform_name="linux",
        meminfo_path=meminfo,
    )
    assert snap["status"] == expected_status
    assert snap["over_limit"] is expected_over
    assert snap["used_mb"] == float(used_mb)
    assert snap["mem_available_mb"] == 6000.0


def test_swap_total_zero_returns_disabled_on_darwin_and_linux(tmp_path: Path) -> None:
    darwin_snap = cfo_guard.inspect_swap(
        4096.0,
        platform_name="darwin",
        runner=lambda _cmd: _darwin_line(0.0, 0.0, 0.0),
    )
    assert darwin_snap["status"] == "disabled"
    assert darwin_snap["over_limit"] is False
    assert darwin_snap["parallel_allowed"] is True
    assert darwin_snap["effective_max_lanes"] == cfo_guard.MAX_LANES

    meminfo = tmp_path / "meminfo_zero"
    meminfo.write_text(_linux_meminfo(0, 0, 8192), encoding="utf-8")
    linux_snap = cfo_guard.inspect_swap(
        4096.0,
        platform_name="linux",
        meminfo_path=meminfo,
    )
    assert linux_snap["status"] == "disabled"
    assert linux_snap["over_limit"] is False
    assert linux_snap["effective_max_lanes"] == cfo_guard.MAX_LANES


def test_darwin_gigabyte_unit_conversion() -> None:
    raw = "total = 8.00G  used = 4.50G  free = 3.50G  (encrypted)"
    snap = cfo_guard.inspect_swap(4096.0, platform_name="darwin", runner=lambda _cmd: raw)
    assert snap["total_mb"] == 8192.0
    assert snap["used_mb"] == 4608.0
    assert snap["free_mb"] == 3584.0
    assert snap["status"] == "over_limit"


def test_malformed_and_unsupported_platform_return_unknown_without_crashing(
    tmp_path: Path,
) -> None:
    malformed = cfo_guard.inspect_swap(
        4096.0,
        platform_name="darwin",
        runner=lambda _cmd: "unparseable output",
    )
    assert malformed["status"] == "unknown"
    assert malformed["effective_max_lanes"] == 1
    assert malformed["parallel_allowed"] is False

    def _boom(_cmd: list[str]) -> str:
        raise subprocess.SubprocessError("sysctl unavailable")

    errored = cfo_guard.inspect_swap(4096.0, platform_name="darwin", runner=_boom)
    assert errored["status"] == "unknown"
    assert "sysctl_error" in errored["reason"]

    missing_linux = cfo_guard.inspect_swap(
        4096.0,
        platform_name="linux",
        meminfo_path=tmp_path / "nonexistent_meminfo",
    )
    assert missing_linux["status"] == "unknown"
    assert "meminfo_error" in missing_linux["reason"]

    unsupported = cfo_guard.inspect_swap(4096.0, platform_name="win32")
    assert unsupported["status"] == "unknown"
    assert unsupported["reason"] == "unsupported_platform"

    rc_default = cli.main(
        ["guard", "--workspace", str(tmp_path), "--format", "json"],
        swap_probe_fn=lambda lim: cfo_guard.inspect_swap(lim, platform_name="win32"),
    )
    assert rc_default == 0

    rc_strict = cli.main(
        ["guard", "--workspace", str(tmp_path), "--fail-on-unknown", "--format", "json"],
        swap_probe_fn=lambda lim: cfo_guard.inspect_swap(lim, platform_name="win32"),
    )
    assert rc_strict == 1


def test_cfo_guard_limits_two_strike_and_teardown_never_kills_real_pids(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_os_kill(_pid: int, _sig: int) -> None:
        raise AssertionError("Real os.kill must never be called during tests")

    monkeypatch.setattr(os, "kill", _forbid_os_kill)

    def _mock_probe(limit_mb: float) -> dict[str, Any]:
        return cfo_guard.inspect_swap(
            limit_mb,
            platform_name="darwin",
            runner=lambda _cmd: _darwin_line(8192.0, 512.0, 7680.0),
        )

    terminated: list[int] = []
    guard = cfo_guard.CFOGuard(
        base_dir=tmp_path,
        state_path=tmp_path / "reports" / "cfo_state.json",
        tmp_dir=tmp_path / "_tmp",
        probe_fn=_mock_probe,
        terminate_fn=lambda pid: terminated.append(pid) or True,
    )
    guard.init_run()

    for idx in range(1, cfo_guard.MAX_TASKS + 1):
        guard.register_task(f"task_{idx}", retries=0)
    with pytest.raises(cfo_guard.CFOLimitExceeded) as exc_info:
        guard.register_task("task_overflow", retries=0)
    assert exc_info.value.code == "MAX_TASKS_EXCEEDED"

    # Two-strike and round limit behavior in a fresh state.
    g2 = cfo_guard.CFOGuard(
        base_dir=tmp_path / "s2",
        state_path=tmp_path / "s2" / "state.json",
        tmp_dir=tmp_path / "s2" / "_tmp",
        probe_fn=_mock_probe,
        terminate_fn=lambda pid: terminated.append(pid) or True,
    )
    g2.init_run()
    r1 = g2.record_round_verdict(1, "FAIL", "First failure")
    r2 = g2.record_round_verdict(2, "FAIL", "Second consecutive failure")
    r3 = g2.record_round_verdict(3, "FAIL", "Third round failure")
    assert r1["strike2_triggered"] is False
    assert r2["strike2_triggered"] is True
    assert g2.state["session_switch_required"] is True
    assert r3["round"] == 3
    assert g2.state["status"] == "BLOCKED"

    # Context-manager teardown cleans _tmp and calls mock terminator only.
    g3 = cfo_guard.CFOGuard(
        base_dir=tmp_path / "s3",
        state_path=tmp_path / "s3" / "state.json",
        tmp_dir=tmp_path / "s3" / "_tmp",
        probe_fn=_mock_probe,
        terminate_fn=lambda pid: terminated.append(pid) or True,
    )
    g3.init_run()
    g3.register_pid(888888, label="mock_worker")
    (tmp_path / "s3" / "_tmp" / "scratch.txt").write_text("temp", encoding="utf-8")

    with pytest.raises(RuntimeError), g3:
        raise RuntimeError("simulated worker crash")

    assert 888888 in terminated
    assert not (tmp_path / "s3" / "_tmp").exists()
    persisted = json.loads((tmp_path / "s3" / "state.json").read_text(encoding="utf-8"))
    assert persisted["teardown"]["remaining_child_pids"] == 0
