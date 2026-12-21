"""Unit tests for file-locked Always-On queue primitives (event_queue.py)."""

from __future__ import annotations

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
