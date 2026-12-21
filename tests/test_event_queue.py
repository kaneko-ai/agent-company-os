"""Unit tests for file-locked Always-On queue primitives (event_queue.py)."""

from __future__ import annotations

import fcntl
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from agent_company_os import event_queue


def test_event_queue_selftest_in_tmp_path(tmp_path: Path) -> None:
    res = event_queue.run_selftest(sandbox_root=tmp_path / "eq_sandbox")
    assert res["all_passed"] is True


def test_worker_lock_mutual_exclusion_and_requeue(tmp_path: Path) -> None:
    enq = event_queue.enqueue_event(tmp_path, "dup-1", "cli", "check", {"k": "v"})
    dup = event_queue.enqueue_event(tmp_path, "dup-1", "cli", "check", {"k": "v"})
    assert enq["deduplicated"] is False
    assert dup["deduplicated"] is True

    with event_queue.acquire_worker_lock(tmp_path) as lock:
        claimed = event_queue.claim_batch(
            tmp_path, worker_id="w1", now_epoch=100.0, worker_lock=lock
        )
        assert claimed["claimed_count"] == 1
        with pytest.raises(event_queue.WorkerLockError):
            event_queue.claim_batch(tmp_path, worker_id="w2", now_epoch=101.0)

    requeued = event_queue.requeue_stale(tmp_path, stale_after_sec=50.0, now_epoch=200.0)
    assert requeued["requeued_count"] == 1


def test_empty_and_corrupt_stores_handled_deterministically(tmp_path: Path) -> None:
    # Empty directory has zero counts and passes live store check.
    ok_empty, errs_empty, counts_empty = event_queue.check_live_stores(tmp_path)
    assert ok_empty is True
    assert errs_empty == []
    assert counts_empty == {"inbox_events": 0, "timers": 0, "outbox_messages": 0}

    # Empty files in inbox/outbox are valid empty queues; empty timers.json is flagged.
    (tmp_path / "inbox").mkdir()
    (tmp_path / "timers").mkdir()
    (tmp_path / "outbox").mkdir()
    (tmp_path / "inbox" / "events.jsonl").write_text("\n", encoding="utf-8")
    (tmp_path / "timers" / "timers.json").write_text("", encoding="utf-8")
    (tmp_path / "outbox" / "messages.jsonl").write_text("", encoding="utf-8")

    ok_blank, errs_blank, _ = event_queue.check_live_stores(tmp_path)
    assert ok_blank is False
    assert any("Empty JSON file" in e for e in errs_blank)

    # Corrupt JSONL and corrupt timers JSON are caught without crashing.
    (tmp_path / "inbox" / "events.jsonl").write_text("{corrupt\n", encoding="utf-8")
    (tmp_path / "timers" / "timers.json").write_text('{"not": "a list"}\n', encoding="utf-8")
    (tmp_path / "outbox" / "messages.jsonl").write_text('{"no_dedup": true}\n', encoding="utf-8")

    ok_bad, errs_bad, _ = event_queue.check_live_stores(tmp_path)
    assert ok_bad is False
    assert len(errs_bad) == 3


def test_permissions_and_timers_validation(tmp_path: Path) -> None:
    assert event_queue.classify_action("read_only_diagnose")["decision"] == "auto"
    assert event_queue.classify_action("release_publish")["decision"] == "deferred"
    assert event_queue.classify_action("read_secret_env")["decision"] == "blocked"
    assert event_queue.classify_action("unknown_op")["decision"] == "deferred"

    with pytest.raises(ValueError):
        event_queue.add_timer(tmp_path, "bad", "invalid_cat", 100.0, "src", "kind")
    with pytest.raises(ValueError):
        event_queue.add_timer(
            tmp_path, "bad_sched", "schedule", 100.0, "src", "kind", interval_sec=0
        )
    with pytest.raises(ValueError):
        event_queue.enqueue_event(tmp_path, "   ", "src", "kind")


def test_external_fd_lock_contention_and_nonblocking_enqueue(tmp_path: Path) -> None:
    lock_dir = tmp_path / "_tmp" / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / "inbox_worker.lock"
    ext_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(ext_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        with (
            pytest.raises(event_queue.WorkerLockError),
            event_queue.acquire_worker_lock(tmp_path),
        ):
            pass
        with pytest.raises(event_queue.WorkerLockError):
            event_queue.claim_batch(tmp_path, worker_id="w_ext", now_epoch=100.0)
        with pytest.raises(event_queue.WorkerLockError):
            event_queue.complete_events(tmp_path, ["evt_missing"])
        with pytest.raises(event_queue.WorkerLockError):
            event_queue.requeue_stale(tmp_path, stale_after_sec=10.0, now_epoch=200.0)

        # enqueue_event uses inbox_io store lock and stays non-blocking during worker lock hold.
        enq = event_queue.enqueue_event(tmp_path, "evt_while_locked", "hook", "ping")
        assert enq["ok"] is True
        assert enq["deduplicated"] is False
    finally:
        try:
            fcntl.flock(ext_fd, fcntl.LOCK_UN)
        finally:
            os.close(ext_fd)


def test_released_and_cross_workspace_worker_lock_handles(tmp_path: Path) -> None:
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()

    with event_queue.acquire_worker_lock(ws_a) as lock_a:
        # Cross-workspace lock handle rejected by all worker-locked operations.
        with pytest.raises(event_queue.WorkerLockError):
            event_queue.claim_batch(ws_b, worker_lock=lock_a)
        with pytest.raises(event_queue.WorkerLockError):
            event_queue.complete_events(ws_b, ["evt_1"], worker_lock=lock_a)
        with pytest.raises(event_queue.WorkerLockError):
            event_queue.requeue_stale(ws_b, worker_lock=lock_a)

    # Released handle rejected on its original workspace.
    with pytest.raises(event_queue.WorkerLockError):
        event_queue.claim_batch(ws_a, worker_lock=lock_a)
    with pytest.raises(event_queue.WorkerLockError):
        event_queue.complete_events(ws_a, ["evt_1"], worker_lock=lock_a)
    with pytest.raises(event_queue.WorkerLockError):
        event_queue.requeue_stale(ws_a, worker_lock=lock_a)


def test_multithreaded_concurrent_enqueue_and_push_outbox(tmp_path: Path) -> None:
    num_threads = 8
    unique_per_thread = 10
    barrier_in = threading.Barrier(num_threads)
    barrier_out = threading.Barrier(num_threads)

    def _enqueue_worker(tid: int) -> tuple[int, int]:
        barrier_in.wait()
        created = 0
        deduped = 0
        for idx in range(unique_per_thread):
            res = event_queue.enqueue_event(
                tmp_path, f"evt_t{tid}_{idx}", "thread", "burst", {"tid": tid, "idx": idx}
            )
            created += int(not res["deduplicated"])
            deduped += int(res["deduplicated"])
        shared = event_queue.enqueue_event(tmp_path, "evt_shared_dup", "thread", "burst")
        created += int(not shared["deduplicated"])
        deduped += int(shared["deduplicated"])
        return created, deduped

    def _outbox_worker(tid: int) -> tuple[int, int]:
        barrier_out.wait()
        created = 0
        deduped = 0
        for idx in range(unique_per_thread):
            res = event_queue.push_outbox(
                tmp_path, f"out_t{tid}_{idx}", "Burst", f"item {tid}-{idx}"
            )
            created += int(not res["deduplicated"])
            deduped += int(res["deduplicated"])
        shared = event_queue.push_outbox(tmp_path, "out_shared_dup", "Shared", "dup")
        created += int(not shared["deduplicated"])
        deduped += int(shared["deduplicated"])
        return created, deduped

    with ThreadPoolExecutor(max_workers=num_threads) as pool:
        enq_results = list(pool.map(_enqueue_worker, range(num_threads)))
        out_results = list(pool.map(_outbox_worker, range(num_threads)))

    expected_unique = num_threads * unique_per_thread + 1
    assert sum(c for c, _ in enq_results) == expected_unique
    assert sum(d for _, d in enq_results) == num_threads - 1
    assert sum(c for c, _ in out_results) == expected_unique
    assert sum(d for _, d in out_results) == num_threads - 1

    ok, errs, counts = event_queue.check_live_stores(tmp_path)
    assert ok is True
    assert errs == []
    assert counts["inbox_events"] == expected_unique
    assert counts["outbox_messages"] == expected_unique
    assert list((tmp_path / "inbox").glob("*.tmp.*")) == []
    assert list((tmp_path / "outbox").glob("*.tmp.*")) == []


def test_corrupt_jsonl_timers_and_atomic_write_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / "inbox").mkdir()
    (tmp_path / "timers").mkdir()
    (tmp_path / "outbox").mkdir()

    # Truncated JSONL and non-dict JSON lines.
    (tmp_path / "inbox" / "events.jsonl").write_text(
        '{"dedup_id": "ok"}\n{"trunc', encoding="utf-8"
    )
    (tmp_path / "outbox" / "messages.jsonl").write_text("[1, 2]\n", encoding="utf-8")
    (tmp_path / "timers" / "timers.json").write_text('[1, "bad"]\n', encoding="utf-8")

    ok_corrupt, errs_corrupt, _ = event_queue.check_live_stores(tmp_path)
    assert ok_corrupt is False
    assert any("inbox/events.jsonl" in e for e in errs_corrupt)
    assert any("outbox/messages.jsonl" in e for e in errs_corrupt)
    assert any("timers/timers.json[1]" in e for e in errs_corrupt)
    assert any("timers/timers.json[2]" in e for e in errs_corrupt)

    with pytest.raises(TypeError, match="entries must be objects"):
        event_queue.add_timer(tmp_path, "tm_new", "follow_up", 10.0, "src", "kind")
    with pytest.raises(TypeError, match="entries must be objects"):
        event_queue.tick_timers(tmp_path, now_epoch=20.0)

    # Non-UTF-8 bytes across inbox, timers, and outbox.
    (tmp_path / "inbox" / "events.jsonl").write_bytes(b"\xff\xfe\x80")
    (tmp_path / "timers" / "timers.json").write_bytes(b"\xff\xfe\x80")
    (tmp_path / "outbox" / "messages.jsonl").write_bytes(b"\xff\xfe\x80")
    ok_utf8, errs_utf8, _ = event_queue.check_live_stores(tmp_path)
    assert ok_utf8 is False
    assert len(errs_utf8) == 3

    # Atomic temp files are unlinked when os.replace raises.
    def _fail_replace(_src: Path | str, _dst: Path | str) -> None:
        raise OSError("simulated replace failure")

    clean_ws = tmp_path / "atomic_fail"
    monkeypatch.setattr(os, "replace", _fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        event_queue._write_jsonl_atomic(clean_ws / "inbox" / "events.jsonl", [{"dedup_id": "d1"}])
    with pytest.raises(OSError, match="simulated replace failure"):
        event_queue._save_timers(clean_ws / "timers" / "timers.json", [])
    assert list((clean_ws / "inbox").glob("*.tmp.*")) == []
    assert list((clean_ws / "timers").glob("*.tmp.*")) == []


def test_symlinks_dangling_and_symlinked_store_dirs_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Dangling file symlinks in inbox, timers, outbox.
    dangling_ws = tmp_path / "dangling_files"
    for store_dir, fname in [
        ("inbox", "events.jsonl"),
        ("timers", "timers.json"),
        ("outbox", "messages.jsonl"),
    ]:
        (dangling_ws / store_dir).mkdir(parents=True)
        (dangling_ws / store_dir / fname).symlink_to(tmp_path / f"missing_{fname}")

    ok_dangling, errs_dangling, _ = event_queue.check_live_stores(dangling_ws)
    assert ok_dangling is False
    assert "Symlink not allowed for inbox/events.jsonl" in errs_dangling
    assert "Symlink not allowed for timers/timers.json" in errs_dangling
    assert "Symlink not allowed for outbox/messages.jsonl" in errs_dangling

    # Symlinked store directories (pointing to valid external dirs).
    ext_dir = tmp_path / "external_store"
    ext_dir.mkdir()
    (ext_dir / "events.jsonl").write_text(json.dumps({"dedup_id": "ext"}) + "\n", encoding="utf-8")
    (ext_dir / "timers.json").write_text("[]\n", encoding="utf-8")
    (ext_dir / "messages.jsonl").write_text(
        json.dumps({"dedup_id": "ext"}) + "\n", encoding="utf-8"
    )
    symdir_ws = tmp_path / "symlink_dirs"
    symdir_ws.mkdir()
    for store_dir in ("inbox", "timers", "outbox"):
        (symdir_ws / store_dir).symlink_to(ext_dir)

    ok_symdir, errs_symdir, _ = event_queue.check_live_stores(symdir_ws)
    assert ok_symdir is False
    assert len(errs_symdir) == 3
    assert all("Symlink not allowed" in e for e in errs_symdir)

    # Dangling symlinked memory directory.
    mem_symdir_ws = tmp_path / "mem_symdir"
    mem_symdir_ws.mkdir()
    (mem_symdir_ws / "memory").symlink_to(tmp_path / "missing_memory")
    ok_memdir, errs_memdir, _ = event_queue.check_memory_store(mem_symdir_ws)
    assert ok_memdir is False
    assert any("Symlink not allowed for memory directory" in e for e in errs_memdir)

    # Dangling memory file symlink and OSError on memory read.
    mem_file_ws = tmp_path / "mem_files"
    (mem_file_ws / "memory").mkdir(parents=True)
    (mem_file_ws / "memory" / "instructions.md").symlink_to(tmp_path / "missing_inst")
    (mem_file_ws / "memory" / "index.md").write_text("ok\n", encoding="utf-8")
    (mem_file_ws / "memory" / "reported.md").write_text("ok\n", encoding="utf-8")
    ok_memfile, errs_memfile, _ = event_queue.check_memory_store(mem_file_ws)
    assert ok_memfile is False
    assert any(
        "Symlink not allowed for memory file: memory/instructions.md" in e for e in errs_memfile
    )

    real_read_text = Path.read_text

    def _mock_read_text(self: Path, *args: object, **kwargs: object) -> str:
        if self.name == "index.md":
            raise PermissionError("mock unreadable")
        return real_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", _mock_read_text)
    ok_oserr, errs_oserr, _ = event_queue.check_memory_store(mem_file_ws)
    assert ok_oserr is False
    assert any("Unreadable memory file: memory/index.md" in e for e in errs_oserr)


@pytest.mark.parametrize(
    ("timer_id", "due_at_epoch"),
    [
        ("", 100.0),
        ("   ", 100.0),
        ("tm_nan", float("nan")),
        ("tm_inf", float("inf")),
        ("tm_ninf", float("-inf")),
        ("tm_bool_t", True),
        ("tm_bool_f", False),
        ("tm_str", "not-a-number"),
    ],
)
def test_add_timer_rejects_empty_id_and_invalid_due_epoch(
    tmp_path: Path,
    timer_id: str,
    due_at_epoch: object,
) -> None:
    with pytest.raises(ValueError):
        event_queue.add_timer(
            tmp_path,
            timer_id,
            "follow_up",
            due_at_epoch,  # type: ignore[arg-type]
            "src",
            "kind",
        )


def test_requeue_stale_and_tick_timers_o1_catchup_boundaries(tmp_path: Path) -> None:
    event_queue.enqueue_event(tmp_path, "stale_boundary", "cli", "check")
    claimed = event_queue.claim_batch(tmp_path, worker_id="w1", now_epoch=100.0)
    assert claimed["claimed_count"] == 1

    # Just below stale_after_sec: stays running.
    not_yet = event_queue.requeue_stale(tmp_path, stale_after_sec=50.0, now_epoch=149.99)
    assert not_yet["requeued_count"] == 0

    # Exact stale_after_sec boundary: requeued.
    at_boundary = event_queue.requeue_stale(tmp_path, stale_after_sec=50.0, now_epoch=150.0)
    assert at_boundary["requeued_count"] == 1

    # O(1) schedule catch-up across 100,000 missed intervals.
    event_queue.add_timer(
        tmp_path,
        "tm_catchup",
        "schedule",
        1000.0,
        "cron",
        "heartbeat",
        interval_sec=60,
    )
    assert event_queue.tick_timers(tmp_path, now_epoch=999.9)["fired_count"] == 0

    jump_now = 1000.0 + 100_000 * 60
    tick_jump = event_queue.tick_timers(tmp_path, now_epoch=jump_now)
    assert tick_jump["fired_count"] == 1
    assert tick_jump["fired"][0]["enqueued"] is True

    # Immediate repeat tick does not double-fire.
    assert event_queue.tick_timers(tmp_path, now_epoch=jump_now)["fired_count"] == 0
    timers = event_queue._load_timers(tmp_path / "timers" / "timers.json")
    sched = next(t for t in timers if t["timer_id"] == "tm_catchup")
    assert sched["due_at_epoch"] == jump_now + 60.0

    # Just before the next scheduled slot does not fire; exact slot fires once.
    assert event_queue.tick_timers(tmp_path, now_epoch=jump_now + 59.99)["fired_count"] == 0
    assert event_queue.tick_timers(tmp_path, now_epoch=jump_now + 60.0)["fired_count"] == 1
