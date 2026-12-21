"""File-locked Always-On coordination primitives using the Python standard library.

Provides five local, daemon-free primitives:
  1. Event Inbox (inbox/events.jsonl): dedup_id deduplication, exclusive worker lock,
     batch claiming, and stale-event crash recovery.
  2. Timers (timers/timers.json): one-shot follow_up and O(1)-stepping schedule timers.
  3. Memory (memory/): bounded always-loaded files (instructions.md, index.md, reported.md).
  4. Permissions: deterministic auto / deferred / blocked action classification.
  5. Outbox (outbox/messages.jsonl): deduplicated operator summary and approval queue.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import tempfile
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MEMORY_REQUIRED_FILES = ("instructions.md", "index.md", "reported.md")
MEMORY_MAX_TOTAL_BYTES = 8000

AUTO_ACTIONS = frozenset(
    {
        "read_only_diagnose",
        "local_workspace_write",
        "deterministic_gate",
        "selftest",
        "report_generate",
        "memory_index_update",
    }
)
DEFERRED_ACTIONS = frozenset(
    {
        "release_publish",
        "dependency_upgrade",
        "schema_migration",
        "prod_deploy_unapproved",
        "credential_rotation",
        "external_config_update",
    }
)
BLOCKED_ACTIONS = frozenset(
    {
        "read_secret_env",
        "stop_system_daemon",
        "service_manager_mutate",
        "unscoped_kill",
        "external_post",
        "send_email",
        "paid_billing",
        "force_push",
        "global_install",
    }
)


class WorkerLockError(RuntimeError):
    """Raised when a second worker attempts to acquire an already-held inbox lock."""


class WorkerLockHandle:
    """Handle representing an active exclusive worker lock for one workspace."""

    def __init__(self, base_dir: Path, fd: int) -> None:
        self.base_dir = base_dir.resolve()
        self._fd = fd
        self.held = True

    def matches(self, base_dir: Path) -> bool:
        return self.held and self.base_dir == base_dir.resolve()


def now_utc_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with trailing Z."""
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            raise TypeError(f"Expected JSON object in {path.name}")
        records.append(parsed)
    return records


def _write_jsonl_atomic(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}")
    body = "".join(json.dumps(rec, ensure_ascii=True) + "\n" for rec in records)
    try:
        tmp_path.write_text(body, encoding="utf-8")
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


@contextmanager
def _acquire_store_lock(base_dir: Path, store_name: str) -> Iterator[None]:
    """Acquire a short-lived blocking file lock to prevent lost updates on store writes."""
    lock_dir = base_dir / "_tmp" / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / f"{store_name}.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@contextmanager
def acquire_worker_lock(base_dir: Path) -> Iterator[WorkerLockHandle]:
    """Acquire a non-blocking exclusive worker lock and release it on exit."""
    resolved = base_dir.resolve()
    lock_dir = resolved / "_tmp" / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / "inbox_worker.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    handle = WorkerLockHandle(resolved, fd)
    acquired = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
        except BlockingIOError as exc:
            handle.held = False
            raise WorkerLockError("Another active worker holds the inbox lock") from exc
        yield handle
    finally:
        handle.held = False
        try:
            if acquired:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@contextmanager
def _ensure_worker_lock(
    base_dir: Path,
    worker_lock: WorkerLockHandle | None,
) -> Iterator[WorkerLockHandle]:
    if worker_lock is not None:
        if not worker_lock.matches(base_dir):
            raise WorkerLockError("Provided worker_lock is released or belongs to another base_dir")
        yield worker_lock
        return
    with acquire_worker_lock(base_dir) as acquired:
        yield acquired


def enqueue_event(
    base_dir: Path,
    dedup_id: str,
    source: str,
    kind: str,
    payload: dict[str, Any] | None = None,
    session_id: str = "",
) -> dict[str, Any]:
    """Append an event to inbox/events.jsonl with dedup_id deduplication."""
    clean_dedup = dedup_id.strip()
    if not clean_dedup:
        raise ValueError("dedup_id must be non-empty")

    inbox_path = base_dir / "inbox" / "events.jsonl"
    with _acquire_store_lock(base_dir, "inbox_io"):
        records = _read_jsonl(inbox_path)
        for rec in records:
            if rec.get("dedup_id") == clean_dedup and rec.get("status") in (
                "pending",
                "running",
                "done",
            ):
                return {
                    "ok": True,
                    "deduplicated": True,
                    "status": "dropped",
                    "dedup_id": clean_dedup,
                    "existing_event_id": rec.get("event_id"),
                    "existing_status": rec.get("status"),
                }

        now_iso = now_utc_iso()
        event = {
            "event_id": f"evt_{uuid.uuid4().hex[:12]}",
            "dedup_id": clean_dedup,
            "source": source.strip() or "manual",
            "kind": kind.strip() or "generic",
            "payload": payload if payload is not None else {},
            "session_id": session_id.strip(),
            "status": "pending",
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        records.append(event)
        _write_jsonl_atomic(inbox_path, records)
    return {
        "ok": True,
        "deduplicated": False,
        "status": "pending",
        "event": event,
    }


def claim_batch(
    base_dir: Path,
    worker_id: str = "worker_1",
    max_items: int = 10,
    now_epoch: float | None = None,
    worker_lock: WorkerLockHandle | None = None,
) -> dict[str, Any]:
    """Claim up to max_items pending inbox events under the exclusive worker lock."""
    inbox_path = base_dir / "inbox" / "events.jsonl"
    ts_epoch = time.time() if now_epoch is None else float(now_epoch)
    now_iso = now_utc_iso()

    with _ensure_worker_lock(base_dir, worker_lock), _acquire_store_lock(base_dir, "inbox_io"):
        records = _read_jsonl(inbox_path)
        claimed: list[dict[str, Any]] = []
        for rec in records:
            if rec.get("status") == "pending" and len(claimed) < max_items:
                rec["status"] = "running"
                rec["claimed_by"] = worker_id
                rec["claimed_at_epoch"] = ts_epoch
                rec["updated_at"] = now_iso
                claimed.append(rec)
        if claimed:
            _write_jsonl_atomic(inbox_path, records)
    return {"ok": True, "claimed_count": len(claimed), "events": claimed}


def complete_events(
    base_dir: Path,
    event_ids: list[str],
    result_summary: str = "",
    worker_lock: WorkerLockHandle | None = None,
) -> dict[str, Any]:
    """Mark running events as done."""
    target_ids = set(event_ids)
    inbox_path = base_dir / "inbox" / "events.jsonl"
    now_iso = now_utc_iso()
    updated = 0

    with _ensure_worker_lock(base_dir, worker_lock), _acquire_store_lock(base_dir, "inbox_io"):
        records = _read_jsonl(inbox_path)
        for rec in records:
            if rec.get("event_id") in target_ids and rec.get("status") == "running":
                rec["status"] = "done"
                rec["completed_at"] = now_iso
                rec["updated_at"] = now_iso
                if result_summary:
                    rec["result_summary"] = result_summary
                updated += 1
        if updated:
            _write_jsonl_atomic(inbox_path, records)
    return {"ok": True, "completed_count": updated}


def requeue_stale(
    base_dir: Path,
    stale_after_sec: float = 600.0,
    now_epoch: float | None = None,
    worker_lock: WorkerLockHandle | None = None,
) -> dict[str, Any]:
    """Move stalled running events back to pending for crash recovery."""
    inbox_path = base_dir / "inbox" / "events.jsonl"
    ts_epoch = time.time() if now_epoch is None else float(now_epoch)
    now_iso = now_utc_iso()
    requeued_ids: list[str] = []

    with _ensure_worker_lock(base_dir, worker_lock), _acquire_store_lock(base_dir, "inbox_io"):
        records = _read_jsonl(inbox_path)
        for rec in records:
            if rec.get("status") != "running":
                continue
            claimed_epoch = float(rec.get("claimed_at_epoch", 0.0))
            if ts_epoch - claimed_epoch >= stale_after_sec:
                rec["status"] = "pending"
                rec["requeued_at"] = now_iso
                rec["updated_at"] = now_iso
                rec.pop("claimed_by", None)
                rec.pop("claimed_at_epoch", None)
                requeued_ids.append(str(rec.get("event_id", "")))
        if requeued_ids:
            _write_jsonl_atomic(inbox_path, records)
    return {"ok": True, "requeued_count": len(requeued_ids), "event_ids": requeued_ids}


def _load_timers(timers_path: Path) -> list[dict[str, Any]]:
    if not timers_path.exists():
        return []
    raw_text = timers_path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []
    raw = json.loads(raw_text)
    if not isinstance(raw, list):
        raise TypeError("timers/timers.json root must be a list")
    if not all(isinstance(item, dict) for item in raw):
        raise TypeError("timers/timers.json entries must be objects")
    return raw


def _save_timers(timers_path: Path, timers: list[dict[str, Any]]) -> None:
    timers_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = timers_path.with_suffix(
        timers_path.suffix + f".tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    )
    try:
        tmp_path.write_text(
            json.dumps(timers, ensure_ascii=True, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(tmp_path, timers_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def add_timer(
    base_dir: Path,
    timer_id: str,
    category: str,
    due_at_epoch: float,
    source: str,
    kind: str,
    payload: dict[str, Any] | None = None,
    interval_sec: int = 0,
) -> dict[str, Any]:
    """Register a follow_up or schedule timer in timers/timers.json."""
    clean_timer_id = timer_id.strip() if isinstance(timer_id, str) else ""
    if not clean_timer_id:
        raise ValueError("timer_id must be non-empty")
    if isinstance(due_at_epoch, bool):
        due_float = math.nan
    else:
        try:
            due_float = float(due_at_epoch)
        except (TypeError, ValueError) as exc:
            raise ValueError("due_at_epoch must be a finite number") from exc
    if not math.isfinite(due_float):
        raise ValueError("due_at_epoch must be a finite number")
    if category not in ("follow_up", "schedule"):
        raise ValueError("category must be 'follow_up' or 'schedule'")
    if category == "schedule" and interval_sec <= 0:
        raise ValueError("schedule timer requires positive interval_sec")

    timers_path = base_dir / "timers" / "timers.json"
    with _acquire_store_lock(base_dir, "timers_io"):
        timers = _load_timers(timers_path)
        for item in timers:
            if item.get("timer_id") == clean_timer_id:
                return {"ok": True, "deduplicated": True, "timer": item}

        entry = {
            "timer_id": clean_timer_id,
            "category": category,
            "due_at_epoch": due_float,
            "interval_sec": int(interval_sec) if category == "schedule" else 0,
            "source": source,
            "kind": kind,
            "payload": payload if payload is not None else {},
            "status": "active",
            "created_at": now_utc_iso(),
        }
        timers.append(entry)
        _save_timers(timers_path, timers)
    return {"ok": True, "deduplicated": False, "timer": entry}


def tick_timers(base_dir: Path, now_epoch: float | None = None) -> dict[str, Any]:
    """Fire due timers into the inbox with idempotent dedup_ids and O(1) schedule advance."""
    ts_epoch = time.time() if now_epoch is None else float(now_epoch)
    timers_path = base_dir / "timers" / "timers.json"
    fired: list[dict[str, Any]] = []
    changed = False

    with _acquire_store_lock(base_dir, "timers_io"):
        timers = _load_timers(timers_path)
        for item in timers:
            if item.get("status") != "active":
                continue
            due = float(item.get("due_at_epoch", 0.0))
            if due > ts_epoch:
                continue

            dedup_id = f"timer:{item['timer_id']}:{int(due)}"
            enq = enqueue_event(
                base_dir=base_dir,
                dedup_id=dedup_id,
                source=str(item.get("source", "timer")),
                kind=str(item.get("kind", "timer_fired")),
                payload=dict(item.get("payload") or {}),
            )
            if item["category"] == "follow_up":
                item["status"] = "done"
                item["fired_at"] = now_utc_iso()
            else:
                step = max(1, int(item.get("interval_sec", 60)))
                steps = int((ts_epoch - due) // step) + 1
                item["due_at_epoch"] = due + steps * step
                item["last_fired_at"] = now_utc_iso()
            changed = True
            fired.append(
                {
                    "timer_id": item["timer_id"],
                    "category": item["category"],
                    "dedup_id": dedup_id,
                    "enqueued": not enq["deduplicated"],
                }
            )

        if changed:
            _save_timers(timers_path, timers)
    return {"ok": True, "fired_count": len(fired), "fired": fired}


def classify_action(action: str) -> dict[str, Any]:
    """Deterministically classify an action into auto, deferred, or blocked."""
    norm = action.strip().lower()
    if norm in BLOCKED_ACTIONS:
        return {"action": norm, "decision": "blocked", "reason": "ABSOLUTE_PROHIBITION"}
    if norm in AUTO_ACTIONS:
        return {"action": norm, "decision": "auto", "reason": "SAFE_ISOLATED_ACTION"}
    if norm in DEFERRED_ACTIONS:
        return {"action": norm, "decision": "deferred", "reason": "HUMAN_APPROVAL_REQUIRED"}
    return {"action": norm, "decision": "deferred", "reason": "UNKNOWN_ACTION_FAIL_SAFE"}


def push_outbox(
    base_dir: Path,
    dedup_id: str,
    title: str,
    summary: str,
    kind: str = "outcome",
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a deduplicated summary or approval card to outbox/messages.jsonl."""
    clean_dedup = dedup_id.strip()
    if not clean_dedup:
        raise ValueError("dedup_id must be non-empty")

    outbox_path = base_dir / "outbox" / "messages.jsonl"
    with _acquire_store_lock(base_dir, "outbox_io"):
        records = _read_jsonl(outbox_path)
        for rec in records:
            if rec.get("dedup_id") == clean_dedup:
                return {
                    "ok": True,
                    "deduplicated": True,
                    "status": "dropped",
                    "dedup_id": clean_dedup,
                    "existing_message_id": rec.get("message_id"),
                }

        msg = {
            "message_id": f"msg_{uuid.uuid4().hex[:12]}",
            "dedup_id": clean_dedup,
            "kind": kind,
            "title": title,
            "summary": summary,
            "details": details if details is not None else {},
            "status": "pending",
            "created_at": now_utc_iso(),
        }
        records.append(msg)
        _write_jsonl_atomic(outbox_path, records)
    return {"ok": True, "deduplicated": False, "status": "pending", "message": msg}


def defer_approval(
    base_dir: Path,
    dedup_id: str,
    action: str,
    reason: str,
    context_summary: str,
) -> dict[str, Any]:
    """Emit a non-blocking deferred approval card to the outbox, or reject blocked actions."""
    verdict = classify_action(action)
    if verdict["decision"] == "blocked":
        return {"ok": False, "decision": "blocked", "reason": verdict["reason"]}
    return push_outbox(
        base_dir=base_dir,
        dedup_id=dedup_id,
        title=f"Approval Needed: {verdict['action']}",
        summary=reason,
        kind="deferred_approval",
        details={"action": verdict["action"], "context": context_summary},
    )


def deliver_outbox(base_dir: Path) -> dict[str, Any]:
    """Mark pending outbox messages as delivered and return them."""
    outbox_path = base_dir / "outbox" / "messages.jsonl"
    delivered: list[dict[str, Any]] = []
    now_iso = now_utc_iso()

    with _acquire_store_lock(base_dir, "outbox_io"):
        records = _read_jsonl(outbox_path)
        for rec in records:
            if rec.get("status") == "pending":
                rec["status"] = "delivered"
                rec["delivered_at"] = now_iso
                delivered.append(rec)
        if delivered:
            _write_jsonl_atomic(outbox_path, records)
    return {"ok": True, "delivered_count": len(delivered), "messages": delivered}


def check_memory_store(base_dir: Path) -> tuple[bool, list[str], dict[str, Any]]:
    """Validate that required memory/ files exist, are non-empty, and stay <= 8,000 bytes."""
    errors: list[str] = []
    mem_dir = base_dir / "memory"
    sizes: dict[str, int] = {}
    total_bytes = 0

    if mem_dir.is_symlink():
        errors.append("Symlink not allowed for memory directory: memory")
        return (
            False,
            errors,
            {"files": sizes, "total_bytes": total_bytes, "limit_bytes": MEMORY_MAX_TOTAL_BYTES},
        )

    for fname in MEMORY_REQUIRED_FILES:
        fpath = mem_dir / fname
        if fpath.is_symlink():
            errors.append(f"Symlink not allowed for memory file: memory/{fname}")
            continue
        if not fpath.is_file():
            errors.append(f"Missing required memory file: memory/{fname}")
            continue
        try:
            raw = fpath.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"Non-UTF-8 memory file: memory/{fname}")
            continue
        except OSError as exc:
            errors.append(f"Unreadable memory file: memory/{fname}: {exc}")
            continue
        bsize = len(raw.encode("utf-8"))
        if bsize == 0:
            errors.append(f"Empty required memory file: memory/{fname}")
        sizes[fname] = bsize
        total_bytes += bsize

    if total_bytes > MEMORY_MAX_TOTAL_BYTES:
        errors.append(
            f"Always-loaded memory files total {total_bytes} bytes exceeds {MEMORY_MAX_TOTAL_BYTES}"
        )

    return (
        len(errors) == 0,
        errors,
        {"files": sizes, "total_bytes": total_bytes, "limit_bytes": MEMORY_MAX_TOTAL_BYTES},
    )


def check_live_stores(base_dir: Path) -> tuple[bool, list[str], dict[str, int]]:
    """Validate syntax and required keys of inbox, timers, and outbox stores."""
    errors: list[str] = []
    counts: dict[str, int] = {}

    inbox_dir = base_dir / "inbox"
    inbox_path = inbox_dir / "events.jsonl"
    if inbox_dir.is_symlink():
        errors.append("Symlink not allowed for inbox directory: inbox")
    elif inbox_path.is_symlink():
        errors.append("Symlink not allowed for inbox/events.jsonl")
    elif inbox_path.exists():
        try:
            items = _read_jsonl(inbox_path)
            for idx, rec in enumerate(items, start=1):
                if not isinstance(rec, dict) or not rec.get("dedup_id"):
                    errors.append(f"inbox/events.jsonl:L{idx} missing dedup_id object")
            counts["inbox_events"] = len(items)
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
        ) as exc:
            errors.append(f"Invalid JSONL in inbox/events.jsonl: {exc}")
    else:
        counts["inbox_events"] = 0

    timers_dir = base_dir / "timers"
    timers_path = timers_dir / "timers.json"
    if timers_dir.is_symlink():
        errors.append("Symlink not allowed for timers directory: timers")
    elif timers_path.is_symlink():
        errors.append("Symlink not allowed for timers/timers.json")
    elif timers_path.exists():
        try:
            raw_text = timers_path.read_text(encoding="utf-8")
            if not raw_text.strip():
                errors.append("Empty JSON file: timers/timers.json")
            else:
                raw = json.loads(raw_text)
                if not isinstance(raw, list):
                    errors.append("timers/timers.json root must be a list")
                else:
                    for idx, item in enumerate(raw, start=1):
                        if not isinstance(item, dict) or not item.get("timer_id"):
                            errors.append(f"timers/timers.json[{idx}] missing timer_id")
                    counts["timers"] = len(raw)
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
        ) as exc:
            errors.append(f"Invalid JSON in timers/timers.json: {exc}")
    else:
        counts["timers"] = 0

    outbox_dir = base_dir / "outbox"
    outbox_path = outbox_dir / "messages.jsonl"
    if outbox_dir.is_symlink():
        errors.append("Symlink not allowed for outbox directory: outbox")
    elif outbox_path.is_symlink():
        errors.append("Symlink not allowed for outbox/messages.jsonl")
    elif outbox_path.exists():
        try:
            items = _read_jsonl(outbox_path)
            for idx, rec in enumerate(items, start=1):
                if not isinstance(rec, dict) or not rec.get("dedup_id"):
                    errors.append(f"outbox/messages.jsonl:L{idx} missing dedup_id object")
            counts["outbox_messages"] = len(items)
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
        ) as exc:
            errors.append(f"Invalid JSONL in outbox/messages.jsonl: {exc}")
    else:
        counts["outbox_messages"] = 0

    return (len(errors) == 0), errors, counts


def run_selftest(sandbox_root: Path | None = None) -> dict[str, Any]:
    """Run isolated Always-On primitive tests inside a temporary directory."""
    if sandbox_root is None:
        with tempfile.TemporaryDirectory(prefix="agent_company_eq_") as tmp_name:
            return _run_selftest_in_dir(Path(tmp_name))
    return _run_selftest_in_dir(sandbox_root)


def _run_selftest_in_dir(sandbox: Path) -> dict[str, Any]:
    results: dict[str, Any] = {}

    e1 = enqueue_event(
        sandbox, "evt_dup_001", "webhook", "ci_check", {"project": "example-project"}
    )
    e2 = enqueue_event(
        sandbox, "evt_dup_001", "webhook", "ci_check", {"project": "example-project"}
    )
    e3 = enqueue_event(
        sandbox, "evt_uniq_002", "manual", "health_check", {"project": "example-project"}
    )
    results["dedup_id_rejection"] = (
        (not e1["deduplicated"])
        and e2["deduplicated"]
        and e2["status"] == "dropped"
        and (not e3["deduplicated"])
    )

    lock_blocked = False
    with acquire_worker_lock(sandbox) as wlock:
        claimed_one = claim_batch(
            sandbox, worker_id="worker_alpha", max_items=1, now_epoch=1000.0, worker_lock=wlock
        )
        enq_during_run = enqueue_event(
            sandbox, "evt_midrun_003", "webhook", "mid_run_msg", {"note": "non_blocking"}
        )
        try:
            claim_batch(sandbox, worker_id="competing_worker", max_items=1, now_epoch=1001.0)
        except WorkerLockError:
            lock_blocked = True
        done_one = complete_events(
            sandbox,
            [ev["event_id"] for ev in claimed_one["events"]],
            result_summary="ok_under_lock",
            worker_lock=wlock,
        )

    claimed_rest = claim_batch(sandbox, worker_id="worker_alpha2", max_items=10, now_epoch=1005.0)
    done_second = complete_events(
        sandbox, [claimed_rest["events"][0]["event_id"]], result_summary="ok_2"
    )
    results["single_worker_lock_and_batch"] = (
        claimed_one["claimed_count"] == 1
        and (not enq_during_run["deduplicated"])
        and lock_blocked
        and done_one["completed_count"] == 1
        and claimed_rest["claimed_count"] == 2
        and done_second["completed_count"] == 1
    )

    requeued = requeue_stale(sandbox, stale_after_sec=300.0, now_epoch=1400.0)
    reclaimed = claim_batch(sandbox, worker_id="worker_beta", max_items=10, now_epoch=1401.0)
    done_third = complete_events(
        sandbox, [ev["event_id"] for ev in reclaimed["events"]], result_summary="recovered"
    )
    results["stale_crash_recovery"] = (
        requeued["requeued_count"] == 1
        and reclaimed["claimed_count"] == 1
        and done_third["completed_count"] == 1
    )

    add_timer(sandbox, "tm_fu_1", "follow_up", 2000.0, "agent", "check_reply", {"ref": "r1"})
    add_timer(
        sandbox,
        "tm_sc_1",
        "schedule",
        2000.0,
        "cron",
        "daily_digest",
        {"scope": "ops"},
        interval_sec=3600,
    )
    tick1 = tick_timers(sandbox, now_epoch=9500.0)
    tick2 = tick_timers(sandbox, now_epoch=9500.0)
    timers_after = _load_timers(sandbox / "timers" / "timers.json")
    fu_after = next(t for t in timers_after if t["timer_id"] == "tm_fu_1")
    sc_after = next(t for t in timers_after if t["timer_id"] == "tm_sc_1")
    results["timers_followup_and_schedule"] = (
        tick1["fired_count"] == 2
        and tick2["fired_count"] == 0
        and fu_after["status"] == "done"
        and sc_after["status"] == "active"
        and sc_after["due_at_epoch"] == 12800.0
    )

    c_auto = classify_action("read_only_diagnose")["decision"]
    c_def = classify_action("release_publish")["decision"]
    c_blk = classify_action("read_secret_env")["decision"]
    c_unk = classify_action("unregistered_op")["decision"]
    def_res = defer_approval(
        sandbox,
        "appr_rel_001",
        "release_publish",
        "Pending human sign-off before public tag push",
        "Staging checks completed",
    )
    blk_res = defer_approval(sandbox, "appr_blk_001", "read_secret_env", "forbidden", "blocked")
    results["permissions_and_deferred_outbox"] = (
        c_auto == "auto"
        and c_def == "deferred"
        and c_blk == "blocked"
        and c_unk == "deferred"
        and def_res["ok"] is True
        and (not def_res["deduplicated"])
        and blk_res["ok"] is False
        and blk_res["decision"] == "blocked"
    )

    o1 = push_outbox(sandbox, "out_sum_001", "Stage Done", "example-project checks passed")
    o2 = push_outbox(sandbox, "out_sum_001", "Stage Done", "Duplicate summary")
    deliv1 = deliver_outbox(sandbox)
    deliv2 = deliver_outbox(sandbox)
    results["outbox_dedup_and_deliver"] = (
        (not o1["deduplicated"])
        and o2["deduplicated"]
        and deliv1["delivered_count"] == 2
        and deliv2["delivered_count"] == 0
    )

    mem_ok_dir = sandbox / "mem_ok"
    (mem_ok_dir / "memory").mkdir(parents=True, exist_ok=True)
    for fn in MEMORY_REQUIRED_FILES:
        (mem_ok_dir / "memory" / fn).write_text("ok\n", encoding="utf-8")
    ok_good, _, _ = check_memory_store(mem_ok_dir)

    mem_big_dir = sandbox / "mem_big"
    (mem_big_dir / "memory").mkdir(parents=True, exist_ok=True)
    (mem_big_dir / "memory" / "instructions.md").write_text("a" * 8001, encoding="utf-8")
    (mem_big_dir / "memory" / "index.md").write_text("ok", encoding="utf-8")
    (mem_big_dir / "memory" / "reported.md").write_text("ok", encoding="utf-8")
    ok_big, _, _ = check_memory_store(mem_big_dir)

    mem_miss_dir = sandbox / "mem_miss"
    (mem_miss_dir / "memory").mkdir(parents=True, exist_ok=True)
    (mem_miss_dir / "memory" / "instructions.md").write_text("ok", encoding="utf-8")
    ok_miss, _, _ = check_memory_store(mem_miss_dir)

    results["memory_store_validation"] = ok_good and (not ok_big) and (not ok_miss)
    results["all_passed"] = all(bool(v) for k, v in results.items() if k != "all_passed")
    return results
