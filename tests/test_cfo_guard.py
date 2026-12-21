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


@pytest.mark.parametrize(
    ("raw", "expected_total", "expected_used", "expected_free", "expected_status"),
    [
        (
            "total = 1048576B  used = 524288B  free = 524288B",
            1.0,
            0.5,
            0.5,
            "ok",
        ),
        (
            "total = 512B  used = 0B  free = 512B",
            0.0,
            0.0,
            0.0,
            "ok",
        ),
        (
            "total = 2048.00K  used = 512.00K  free = 1536.00K",
            2.0,
            0.5,
            1.5,
            "ok",
        ),
        (
            "total = 2048.00KB  used = 1024.00kb  free = 1024.00kB",
            2.0,
            1.0,
            1.0,
            "ok",
        ),
        (
            "total = 100.00M  used = 25.50MB  free = 74.50mb",
            100.0,
            25.5,
            74.5,
            "ok",
        ),
        (
            "total = 8.00GB  used = 4.50g  free = 3.50Gb",
            8192.0,
            4608.0,
            3584.0,
            "over_limit",
        ),
        (
            "total = 1.00T  used = 0.00TB  free = 1.00tb",
            1048576.0,
            0.0,
            1048576.0,
            "ok",
        ),
        (
            "total = 2.00G  used = 512.00K  free = 1.99G",
            2048.0,
            0.5,
            2037.76,
            "ok",
        ),
        (
            "free = 3072.00M  total = 4096.00M  used = 1024.00M",
            4096.0,
            1024.0,
            3072.0,
            "ok",
        ),
    ],
)
def test_darwin_swapusage_units_mixed_and_reordered(
    raw: str,
    expected_total: float,
    expected_used: float,
    expected_free: float,
    expected_status: str,
) -> None:
    snap = cfo_guard.inspect_swap(4096.0, platform_name="darwin", runner=lambda _cmd: raw)
    assert snap["status"] == expected_status
    assert snap["total_mb"] == expected_total
    assert snap["used_mb"] == expected_used
    assert snap["free_mb"] == expected_free


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "total = -1.0M  used = 0.0M  free = 0.0M",
        "total = 10.0M  used = -2.0M  free = 12.0M",
        "total = 10.0M  used = 2.0M  free = -1.0M",
        "total = 2048P  used = 1024P  free = 1024P",
        "total = 2048PB  used = 1024PB  free = 1024PB",
        "total = 2048MBX  used = 1024MB  free = 1024MB",
        "total = 1024.00M  used = 512.00M",
        "total = 1024.00M  free = 512.00M",
        "used = 512.00M  free = 512.00M",
        "total = 1.0.2M  used = 0.0M  free = 1.0M",
        f"total = {'9' * 400}T  used = 0T  free = 0T",
    ],
)
def test_darwin_swapusage_invalid_inputs_return_unknown(raw: str) -> None:
    snap = cfo_guard.inspect_swap(4096.0, platform_name="darwin", runner=lambda _cmd: raw)
    assert snap["status"] == "unknown"
    assert snap["reason"] == "darwin_parse_failed"
    assert snap["effective_max_lanes"] == 1
    assert snap["parallel_allowed"] is False


@pytest.mark.parametrize(
    ("exc", "expected_reason"),
    [
        (subprocess.TimeoutExpired(["sysctl"], 10), "sysctl_error:TimeoutExpired"),
        (subprocess.CalledProcessError(1, ["sysctl"]), "sysctl_error:CalledProcessError"),
        (FileNotFoundError("sysctl missing"), "sysctl_error:FileNotFoundError"),
        (PermissionError("sysctl denied"), "sysctl_error:PermissionError"),
    ],
)
def test_darwin_sysctl_runner_errors_return_unknown(
    exc: BaseException,
    expected_reason: str,
) -> None:
    def _raise(_cmd: list[str]) -> str:
        raise exc

    snap = cfo_guard.inspect_swap(4096.0, platform_name="darwin", runner=_raise)
    assert snap["status"] == "unknown"
    assert snap["reason"] == expected_reason
    assert snap["effective_max_lanes"] == 1


def test_linux_meminfo_boundary_cases(tmp_path: Path) -> None:
    # Exact kB -> MB fractional rounding.
    frac = tmp_path / "meminfo_frac"
    frac.write_text(
        "MemAvailable:   2049 kB\nSwapTotal:      1536 kB\nSwapFree:       513 kB\n",
        encoding="utf-8",
    )
    snap_frac = cfo_guard.inspect_swap(4096.0, platform_name="linux", meminfo_path=frac)
    assert snap_frac["status"] == "ok"
    assert snap_frac["total_mb"] == 1.5
    assert snap_frac["free_mb"] == 0.5
    assert snap_frac["used_mb"] == 1.0
    assert snap_frac["mem_available_mb"] == 2.0

    # Tiny non-zero swap (4 kB rounds to 0.00 MB) must NOT be misclassified as disabled.
    tiny = tmp_path / "meminfo_tiny"
    tiny.write_text("SwapTotal:      4 kB\nSwapFree:       4 kB\n", encoding="utf-8")
    snap_tiny = cfo_guard.inspect_swap(4096.0, platform_name="linux", meminfo_path=tiny)
    assert snap_tiny["status"] == "ok"
    assert snap_tiny["status"] != "disabled"
    assert snap_tiny["reason"] == "within_limit"
    assert snap_tiny["mem_available_mb"] is None

    # SwapFree > SwapTotal clamps used_mb to 0.0.
    clamped = tmp_path / "meminfo_clamped"
    clamped.write_text("SwapTotal:      1024 kB\nSwapFree:       2048 kB\n", encoding="utf-8")
    snap_clamped = cfo_guard.inspect_swap(4096.0, platform_name="linux", meminfo_path=clamped)
    assert snap_clamped["status"] == "ok"
    assert snap_clamped["used_mb"] == 0.0

    # Missing SwapTotal or SwapFree or non-kB unit -> unknown.
    for name, content in [
        ("missing_total", "SwapFree:       1024 kB\n"),
        ("missing_free", "SwapTotal:      1024 kB\n"),
        ("non_kb_unit", "SwapTotal:      1024 MB\nSwapFree:       512 MB\n"),
    ]:
        p = tmp_path / name
        p.write_text(content, encoding="utf-8")
        snap_bad = cfo_guard.inspect_swap(4096.0, platform_name="linux", meminfo_path=p)
        assert snap_bad["status"] == "unknown"
        assert snap_bad["reason"] == "linux_parse_failed"

    # Corrupt UTF-8 file -> unknown with UnicodeDecodeError.
    corrupt_utf8 = tmp_path / "meminfo_utf8"
    corrupt_utf8.write_bytes(b"\xff\xfe\x80\x81")
    snap_utf8 = cfo_guard.inspect_swap(4096.0, platform_name="linux", meminfo_path=corrupt_utf8)
    assert snap_utf8["status"] == "unknown"
    assert snap_utf8["reason"] == "meminfo_error:UnicodeDecodeError"

    # Directory passed as meminfo_path -> unknown with IsADirectoryError.
    mem_dir = tmp_path / "meminfo_dir"
    mem_dir.mkdir()
    snap_dir = cfo_guard.inspect_swap(4096.0, platform_name="linux", meminfo_path=mem_dir)
    assert snap_dir["status"] == "unknown"
    assert snap_dir["reason"] == "meminfo_error:IsADirectoryError"


@pytest.mark.parametrize(
    "bad_limit",
    [0.0, -1.0, float("nan"), float("inf"), float("-inf")],
)
def test_inspect_swap_rejects_invalid_limit(bad_limit: float) -> None:
    with pytest.raises(ValueError):
        cfo_guard.inspect_swap(swap_limit_mb=bad_limit, platform_name="darwin")


def test_cfo_guard_lanes_rounds_verdict_reset_and_state_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_os_kill(_pid: int, _sig: int) -> None:
        raise AssertionError("Real os.kill must never be called during tests")

    monkeypatch.setattr(os, "kill", _forbid_os_kill)

    def _probe_ok(limit_mb: float) -> dict[str, Any]:
        return cfo_guard.inspect_swap(
            limit_mb,
            platform_name="darwin",
            runner=lambda _cmd: _darwin_line(8192.0, 100.0, 8092.0),
        )

    def _probe_over(limit_mb: float) -> dict[str, Any]:
        return cfo_guard.inspect_swap(
            limit_mb,
            platform_name="darwin",
            runner=lambda _cmd: _darwin_line(8192.0, 5000.0, 3192.0),
        )

    def _probe_unknown(limit_mb: float) -> dict[str, Any]:
        return cfo_guard.inspect_swap(limit_mb, platform_name="win32")

    # check_lanes under ok: 1 and 2 pass, 0 and 3 fail.
    g_ok = cfo_guard.CFOGuard(base_dir=tmp_path / "lanes_ok", probe_fn=_probe_ok)
    assert g_ok.check_lanes(1) == 1
    assert g_ok.check_lanes(2) == 2
    with pytest.raises(cfo_guard.CFOLimitExceeded) as exc_zero:
        g_ok.check_lanes(0)
    assert exc_zero.value.code == "LANES_LIMIT_EXCEEDED"

    g_ok3 = cfo_guard.CFOGuard(base_dir=tmp_path / "lanes_ok3", probe_fn=_probe_ok)
    with pytest.raises(cfo_guard.CFOLimitExceeded) as exc_three:
        g_ok3.check_lanes(3)
    assert exc_three.value.code == "LANES_LIMIT_EXCEEDED"

    # check_lanes under over_limit and unknown: 1 passes; 0, 2, and 3 fail.
    for label, probe in [("over", _probe_over), ("unknown", _probe_unknown)]:
        for bad_lanes in (0, 2, 3):
            g_lim = cfo_guard.CFOGuard(
                base_dir=tmp_path / f"lanes_{label}_{bad_lanes}",
                probe_fn=probe,
            )
            assert g_lim.check_lanes(1) == 1
            with pytest.raises(cfo_guard.CFOLimitExceeded) as exc_lim:
                g_lim.check_lanes(bad_lanes)
            assert exc_lim.value.code == "LANES_LIMIT_EXCEEDED"

    # start_round boundaries: 1..3 ok, 0 and 4 exceed MAX_ROUNDS, subsequent call ALREADY_BLOCKED.
    g_round = cfo_guard.CFOGuard(base_dir=tmp_path / "rounds_ok", probe_fn=_probe_ok)
    assert [g_round.start_round(r) for r in (1, 2, 3)] == [1, 2, 3]
    with pytest.raises(cfo_guard.CFOLimitExceeded) as exc_r4:
        g_round.start_round(4)
    assert exc_r4.value.code == "MAX_ROUNDS_EXCEEDED"
    with pytest.raises(cfo_guard.CFOLimitExceeded) as exc_blocked:
        g_round.start_round(1)
    assert exc_blocked.value.code == "ALREADY_BLOCKED"

    g_round0 = cfo_guard.CFOGuard(base_dir=tmp_path / "rounds_0", probe_fn=_probe_ok)
    with pytest.raises(cfo_guard.CFOLimitExceeded) as exc_r0:
        g_round0.start_round(0)
    assert exc_r0.value.code == "MAX_ROUNDS_EXCEEDED"

    # FAIL -> PASS resets consecutive_fails and session_switch_required.
    g_verdict = cfo_guard.CFOGuard(base_dir=tmp_path / "verdict_reset", probe_fn=_probe_ok)
    g_verdict.record_round_verdict(1, "FAIL", "strike one")
    g_verdict.record_round_verdict(2, "FAIL", "strike two")
    assert g_verdict.state["consecutive_fails"] == 2
    assert g_verdict.state["session_switch_required"] is True
    r_pass = g_verdict.record_round_verdict(3, "PASS", "recovered")
    assert r_pass["consecutive_fails"] == 0
    assert r_pass["session_switch_required"] is False
    assert g_verdict.state["status"] == "PASS"

    with pytest.raises(ValueError):
        g_verdict.record_round_verdict(1, "UNKNOWN", "invalid verdict")

    # Corrupt state.json recovery (invalid JSON, corrupt UTF-8, non-dict JSON root, directory).
    for case_name, writer in [
        ("invalid_json", lambda p: p.write_text("{corrupt", encoding="utf-8")),
        ("corrupt_utf8", lambda p: p.write_bytes(b"\xff\xfe")),
        ("non_dict_list", lambda p: p.write_text("[1, 2, 3]\n", encoding="utf-8")),
        ("non_dict_scalar", lambda p: p.write_text('"string"\n', encoding="utf-8")),
        ("is_dir", lambda p: p.mkdir()),
    ]:
        state_file = tmp_path / f"state_{case_name}"
        writer(state_file)
        g_rec = cfo_guard.CFOGuard(
            base_dir=tmp_path / f"rec_{case_name}",
            state_path=state_file,
            probe_fn=_probe_ok,
        )
        assert g_rec.state["status"] == "RUNNING"
        assert "CORRUPT_STATE_RESET" in g_rec.state["warnings"]


def test_cfo_guard_teardown_corrupt_pid_files_and_failed_terminate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_os_kill(_pid: int, _sig: int) -> None:
        raise AssertionError("Real os.kill must never be called during tests")

    monkeypatch.setattr(os, "kill", _forbid_os_kill)

    def _probe_ok(limit_mb: float) -> dict[str, Any]:
        return cfo_guard.inspect_swap(
            limit_mb,
            platform_name="darwin",
            runner=lambda _cmd: _darwin_line(8192.0, 128.0, 8064.0),
        )

    calls: list[int] = []

    def _mock_terminate(pid: int) -> bool:
        calls.append(pid)
        return pid != 666666

    guard = cfo_guard.CFOGuard(
        base_dir=tmp_path,
        state_path=tmp_path / "state.json",
        tmp_dir=tmp_path / "_tmp",
        probe_fn=_probe_ok,
        terminate_fn=_mock_terminate,
    )
    guard.init_run()
    (guard.pid_dir / "bad.pid").write_text("not-json", encoding="utf-8")
    (guard.pid_dir / "777777.pid").write_text("{corrupt", encoding="utf-8")
    (guard.pid_dir / "0.pid").write_text('{"pid": 0}\n', encoding="utf-8")
    (guard.pid_dir / "-1.pid").write_text('{"pid": -1}\n', encoding="utf-8")
    guard.register_pid(666666, label="stubborn_mock_worker")

    result = guard.teardown()
    assert calls == [666666, 777777]
    assert result["terminated_pids"] == [777777]
    assert result["remaining_child_pids"] == 1
    assert not guard.tmp_dir.exists()
