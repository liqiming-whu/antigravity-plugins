"""Concurrency control, non-blocking background jobs, and Hajimi-hardened read-only IPC server.

Key guarantees:
  - MaintenanceBarrier: readers/normal writers take non-blocking shared holds; destructive DB
    restore takes an exclusive barrier after draining in-flight ops and verifying no active jobs.
  - BackgroundJobManager: runs long operations (`reindex`, `run_digest`) asynchronously with
    live progress tracking (`job_status`) and cooperative cancellation (`job_cancel`).
  - Batched reindex computes ONNX embeddings OUTSIDE `bridge._lock` and writes small SQLite batches
    with revision checks so IPC `peek_related` and panel UI stay responsive.
  - HajimiReadOnlyIpcServer: subclasses `ProfileReadOnlyIpcServer` to hard-forbid `allow_private=True`
    and coordinate multi-instance ownership over `ipc.json` via `ipc-owner.lock` + ACL hardening.
"""

from __future__ import annotations

import json
import ctypes
import os
import secrets
import hmac
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from persona_memory.bridge import PersonaMemoryBridge
from persona_memory.config import interprocess_file_lock
from persona_memory.ipc_bridge import ProfileReadOnlyIpcServer
from persona_memory.native_store import (
    OfflinePolicyError,
    begin_immediate,
    embedding_doc_hash,
    embedding_document,
    embedding_to_blob,
    utc_now,
)

from .runtime_config import HajimiRuntimeConfig
from .policy import _atomic_write_json, redact_response_fail_closed


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        # os.kill(pid, 0) terminates the target on Windows.
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = ctypes.c_void_p
        handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            return ctypes.get_last_error() != 87  # only ERROR_INVALID_PARAMETER proves absence
        try:
            return kernel.WaitForSingleObject(ctypes.c_void_p(handle), 0) != 0
        finally:
            kernel.CloseHandle(ctypes.c_void_p(handle))
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class MaintenanceBusyError(RuntimeError):
    """Raised when an operation cannot run concurrently with an exclusive maintenance barrier."""


class MaintenanceBarrier:
    """In-process RW barrier: shared holds for normal ops, exclusive hold for DB restore."""

    def __init__(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._local = threading.local()
        self._active_shared = 0
        self._exclusive_active = False
        self._exclusive_waiting = 0

    @contextmanager
    def shared(self, *, timeout_sec: float = 5.0) -> Iterator[None]:
        if getattr(self._local, "shared", False):
            yield
            return
        deadline = time.monotonic() + max(0.1, timeout_sec)
        with self._cond:
            while self._exclusive_active or self._exclusive_waiting > 0:
                remain = deadline - time.monotonic()
                if remain <= 0:
                    raise MaintenanceBusyError("记忆库正在执行维护恢复操作，请稍后重试。")
                self._cond.wait(timeout=remain)
            self._active_shared += 1
            self._local.shared = True
        try:
            yield
        finally:
            with self._cond:
                self._local.shared = False
                self._active_shared -= 1
                if self._active_shared == 0:
                    self._cond.notify_all()

    @contextmanager
    def exclusive(self, *, timeout_sec: float = 10.0) -> Iterator[None]:
        deadline = time.monotonic() + max(0.2, timeout_sec)
        with self._cond:
            self._exclusive_waiting += 1
            try:
                while self._exclusive_active or self._active_shared > 0:
                    remain = deadline - time.monotonic()
                    if remain <= 0:
                        raise MaintenanceBusyError("当前有正在进行的记忆读写操作，无法获取独占恢复屏障，请稍后重试。")
                    self._cond.wait(timeout=remain)
                self._exclusive_active = True
            finally:
                self._exclusive_waiting -= 1
                self._cond.notify_all()
        try:
            yield
        finally:
            with self._cond:
                self._exclusive_active = False
                self._cond.notify_all()


@dataclass
class JobRecord:
    job_id: str
    kind: str
    status: str = "queued"  # queued | running | succeeded | failed | cancelled
    created_at: str = field(default_factory=_iso_now)
    started_at: str = ""
    finished_at: str = ""
    progress: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] | None = None
    error: str = ""
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)

    def to_public_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "job_id": self.job_id,
            "kind": self.kind,
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "progress": dict(self.progress),
        }
        if self.result is not None:
            out["result"] = self.result
        if self.error:
            out["error"] = self.error
        return out


class BackgroundJobManager:
    """Manages tracked background jobs (`reindex`, `run_digest`) with cancellation & history cap."""

    def __init__(self, *, max_history: int = 32) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, JobRecord] = {}
        self._order: list[str] = []
        self._max_history = max_history

    def has_active_jobs(self, *, kind: str | None = None) -> bool:
        with self._lock:
            for rec in self._jobs.values():
                if rec.status in ("queued", "running") and (kind is None or rec.kind == kind):
                    return True
            return False

    def active_job_ids(self) -> list[str]:
        with self._lock:
            return [
                rec.job_id
                for rec in self._jobs.values()
                if rec.status in ("queued", "running")
            ]

    def submit(
        self,
        *,
        kind: str,
        worker: Callable[[JobRecord], dict[str, Any]],
        singleton_kind: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            if singleton_kind:
                for rec in self._jobs.values():
                    if rec.kind == kind and rec.status in ("queued", "running"):
                        return {
                            "ok": True,
                            "already_running": True,
                            "job": rec.to_public_dict(),
                        }
            job_id = f"hjm_job_{kind}_{secrets.token_hex(6)}"
            rec = JobRecord(job_id=job_id, kind=kind, status="queued")
            self._jobs[job_id] = rec
            self._order.append(job_id)
            self._prune_locked()

        def _runner() -> None:
            with self._lock:
                if rec.cancel_event.is_set():
                    rec.status = "cancelled"
                    rec.finished_at = _iso_now()
                    return
                rec.status = "running"
                rec.started_at = _iso_now()
            try:
                res = worker(rec)
                with self._lock:
                    if res.get("cancelled"):
                        rec.status = "cancelled"
                        rec.result = res
                    elif res.get("ok") is False:
                        rec.status = "failed"
                        rec.result = res
                    else:
                        rec.status = "succeeded"
                        rec.result = res
                    rec.finished_at = _iso_now()
            except Exception as exc:
                with self._lock:
                    rec.status = "cancelled" if rec.cancel_event.is_set() else "failed"
                    rec.error = f"{type(exc).__name__}: 后台任务失败。"
                    rec.finished_at = _iso_now()

        t = threading.Thread(target=_runner, name=f"hajimi-job-{job_id}", daemon=False)
        try:
            t.start()
        except Exception:
            with self._lock:
                rec.status = "failed"
                rec.finished_at = _iso_now()
            raise
        return {
            "ok": True,
            "already_running": False,
            "job": rec.to_public_dict(),
        }

    def update_progress(self, rec: JobRecord, progress: dict[str, Any]) -> None:
        with self._lock:
            rec.progress = dict(progress)

    def get_status(self, job_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if job_id:
                rec = self._jobs.get(job_id)
                if rec is None:
                    raise KeyError(f"Unknown job_id: {job_id!r}")
                return {"ok": True, "job": rec.to_public_dict()}
            items = [self._jobs[jid].to_public_dict() for jid in reversed(self._order) if jid in self._jobs]
            return {"ok": True, "jobs": items[:20]}

    def cancel(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            rec = self._jobs.get(job_id)
            if rec is None:
                raise KeyError(f"Unknown job_id: {job_id!r}")
            if rec.status in ("succeeded", "failed", "cancelled"):
                return {"ok": True, "already_finished": True, "job": rec.to_public_dict()}
            if rec.kind == "run_digest" and rec.status == "running":
                raise MaintenanceBusyError("已开始的外部整理请求无法撤回。")
            rec.cancel_event.set()
            if rec.status == "queued":
                rec.status = "cancelled"
                rec.finished_at = _iso_now()
            return {"ok": True, "cancel_requested": True, "job": rec.to_public_dict()}

    def _prune_locked(self) -> None:
        while len(self._order) > self._max_history:
            oldest = next((k for k in self._order if self._jobs[k].status not in ("queued", "running")), None)
            if oldest is None:
                break
            self._order.remove(oldest)
            self._jobs.pop(oldest, None)


def run_batched_reindex(
    bridge: PersonaMemoryBridge,
    barrier: MaintenanceBarrier,
    jobs: BackgroundJobManager,
    rec: JobRecord,
    *,
    force: bool = False,
    batch_size: int = 4,
) -> dict[str, Any]:
    """Compute ONNX embeddings in small batches OUTSIDE `bridge._lock` so live queries never stall."""
    if not bridge.semantic_enabled or bridge.embedder is None:
        raise OfflinePolicyError("当前处于 offline 模式或本机 ONNX 模型缺失，无法重建向量索引。")

    t0 = time.perf_counter()
    with barrier.shared(timeout_sec=5.0):
        with bridge._open_read_store(busy_timeout_ms=5000) as store:
            instance = store.get_db_instance_id()
            rows = store.conn.execute(
                "SELECT m.id, m.name, m.cue_text, m.content, m.revision, "
                "me.embedding_model, me.embedding_doc_hash "
                "FROM memories m "
                "LEFT JOIN memory_embeddings me ON me.memory_id = m.id "
                "WHERE m.archived = 0"
            ).fetchall()

    to_embed: list[tuple[int, int, str, str]] = []
    for r in rows:
        doc = embedding_document(r["name"], r["cue_text"], r["content"])
        if not doc.strip():
            continue
        dhash = embedding_doc_hash(doc)
        stored_model = r["embedding_model"]
        stored_hash = r["embedding_doc_hash"] or ""
        if force or stored_model != bridge.profile.embedding_model_id or stored_hash != dhash:
            to_embed.append((int(r["id"]), int(r["revision"]), doc, dhash))

    total = len(to_embed)
    jobs.update_progress(rec, {"processed": 0, "total": total, "written": 0, "percent": 100 if total == 0 else 0})
    if total == 0:
        return {
            "ok": True,
            "reindexed": 0,
            "total": 0,
            "model": bridge.profile.embedding_model_id,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        }

    written = 0
    processed = 0
    step = max(1, min(int(batch_size), 16))
    for start in range(0, total, step):
        if rec.cancel_event.is_set():
            break
        batch = to_embed[start : start + step]
        # Heavy ONNX inference happens OUTSIDE bridge._lock and OUTSIDE SQLite write txn!
        vecs = bridge.embedder.embed([doc for _, _, doc, _ in batch], is_query=False)
        if rec.cancel_event.is_set():
            break

        now = utc_now()
        batch_written = 0
        with barrier.shared(timeout_sec=5.0):
            with interprocess_file_lock(bridge.profile.state_dir / "hajimi-write.lock"), bridge._lock:
                if rec.cancel_event.is_set():
                    break
                with bridge._open_store(
                    f"{bridge.profile.host}:{bridge.profile.profile_id}:reindex",
                    touch_session=False,
                ) as store:
                    with begin_immediate(store.conn):
                        if store.get_db_instance_id() != instance:
                            raise MaintenanceBusyError("重建期间数据库已更换。")
                        for (mid, snap_rev, _doc, dhash), vec in zip(batch, vecs, strict=True):
                            cur = store.conn.execute(
                                "SELECT revision,name,cue_text,content FROM memories WHERE id = ? AND archived=0", (mid,)
                            ).fetchone()
                            if cur is None or int(cur["revision"]) != snap_rev:
                                continue
                            if embedding_document(cur["name"], cur["cue_text"], cur["content"]) != _doc:
                                continue
                            store.conn.execute(
                                """
                                INSERT INTO memory_embeddings
                                    (memory_id, embedding, embedding_model, dimensions, embedding_doc_hash, updated_at)
                                VALUES (?, ?, ?, ?, ?, ?)
                                ON CONFLICT(memory_id) DO UPDATE SET
                                    embedding = excluded.embedding,
                                    embedding_model = excluded.embedding_model,
                                    dimensions = excluded.dimensions,
                                    embedding_doc_hash = excluded.embedding_doc_hash,
                                    updated_at = excluded.updated_at
                                """,
                                (
                                    mid,
                                    embedding_to_blob(vec),
                                    bridge.profile.embedding_model_id,
                                    len(vec),
                                    dhash,
                                    now,
                                ),
                            )
                            batch_written += 1
                        if batch_written:
                            store.bump_index_generation_in_tx()
        written += batch_written
        processed += len(batch)
        pct = min(100, int(round(processed * 100 / total)))
        jobs.update_progress(rec, {"processed": processed, "total": total, "written": written, "percent": pct})

    return {
        "ok": True,
        "reindexed": written,
        "processed": processed,
        "total": total,
        "cancelled": rec.cancel_event.is_set(),
        "model": bridge.profile.embedding_model_id,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
    }


class HajimiReadOnlyIpcServer(ProfileReadOnlyIpcServer):
    """Hardened local read-only IPC listener for Hajimi.

    Additions over `ProfileReadOnlyIpcServer`:
      - P0-5: Rejects `allow_private: true` outright (`private_forbidden`).
      - Multi-instance ownership coordination on `ipc.json` via `ipc-owner.lock` + PID liveness check,
        plus Windows user-only ACL hardening on `ipc.json`.
    """

    def __init__(
        self,
        bridge: PersonaMemoryBridge,
        runtime: HajimiRuntimeConfig,
        *,
        allow_cold_load: bool = False,
        preferred_transport: str = "auto",
    ) -> None:
        super().__init__(bridge, allow_cold_load=allow_cold_load, preferred_transport=preferred_transport)
        self._runtime = runtime
        self._owns_ipc_info = False
        self._standby: threading.Thread | None = None

    def dispatch_request(self, raw_line: bytes) -> bytes:
        invalid = self._encode_resp({"ok": False, "error": "invalid_request"})
        if not raw_line or len(raw_line) > 8192 or b"\n" in raw_line.removesuffix(b"\n"):
            return invalid
        try:
            req = json.loads(raw_line.decode("utf-8"))
            if not isinstance(req, dict):
                return invalid
            if req.get("allow_private", False) is not False:
                return self._encode_resp({"ok": False, "error": "private_forbidden"})
            fields = {"auth_token", "profile_id", "op", "allow_private"}
            if req.get("op") == "peek_related":
                fields.update(("query", "world", "exclude_keys", "max_cards", "min_score", "min_semantic", "budget_ms"))
                if not isinstance(req.get("query"), str) or not isinstance(req.get("world", ""), str):
                    return invalid
                excluded = req.get("exclude_keys", [])
                if not isinstance(excluded, list) or not all(isinstance(x, str) for x in excluded):
                    return invalid
                for k, lo, hi in (("max_cards", 1, 2), ("budget_ms", 40, 200),
                                  ("min_score", .25, .95), ("min_semantic", .20, .95)):
                    v = req.get(k, lo)
                    if type(v) not in ((int,) if type(lo) is int else (int, float)) or not lo <= v <= hi:
                        return invalid
            if req.keys() - fields or req.get("profile_id") != "hajimi":
                return invalid
            token = req.get("auth_token")
            if not isinstance(token, str) or not token.isascii() or not hmac.compare_digest(token, self.auth_token):
                return self._encode_resp({"ok": False, "error": "unauthorized"})
            self._runtime.check_live_paths()
            result = json.loads(super().dispatch_request(raw_line))
            return self._encode_resp(redact_response_fail_closed(self._runtime, result))
        except Exception:
            return invalid

    def start(self) -> dict[str, Any]:
        try:
            result = super().start()
            if not self._owns_ipc_info and (self._standby is None or not self._standby.is_alive()):
                self._standby = threading.Thread(target=self._await_ownership, name="hajimi-ipc-owner", daemon=True)
                self._standby.start()
            return result
        except Exception:
            self.stop()
            raise

    def _await_ownership(self) -> None:
        while not self._stop_event.wait(1.0) and not self._owns_ipc_info:
            try:
                self._write_info_file()
            except (TimeoutError, OSError, ValueError, KeyError):
                continue

    def stop(self) -> None:
        self._stop_event.set()
        if self._standby is not None and self._standby.is_alive():
            self._standby.join(timeout=6)
        super().stop()

    def _write_info_file(self) -> None:
        self._runtime.check_live_paths()
        with interprocess_file_lock(self._runtime.ipc_owner_lock_path, timeout_sec=5.0):
            if self._stop_event.is_set():
                return
            if self.info_path.is_file():
                cur = json.loads(self.info_path.read_text(encoding="utf-8-sig"))
                pid = cur["pid"]
                if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
                    raise ValueError("Invalid IPC owner.")
                if _is_pid_alive(pid):
                    return
            _atomic_write_json(self.info_path, {
                "version": 1, "profile_id": "hajimi", "pid": os.getpid(),
                "transport": self.transport, "endpoint": self.endpoint,
                "auth_token": self.auth_token, "started_at": utc_now(),
            }, secret_acl=True)
            self._owns_ipc_info = True

    def _remove_info_file_if_owned(self) -> None:
        if not self._owns_ipc_info:
            if self._unix_sock_path is not None:
                self._unix_sock_path.unlink(missing_ok=True)
            return
        try:
            with interprocess_file_lock(self._runtime.ipc_owner_lock_path, timeout_sec=3.0):
                super()._remove_info_file_if_owned()
                self._owns_ipc_info = False
        except (TimeoutError, OSError):
            # Never unlink another instance's endpoint without the ownership lock.
            return
