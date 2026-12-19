"""Per-profile, strictly read-only local IPC bridge for resident Memory MCP servers.

Transport priority:
  - Windows: Native Named Pipe (`\\\\.\\pipe\\persona-memory-<hash>-<pid>-<rand>`)
    created with `PIPE_REJECT_REMOTE_CLIENTS | FILE_FLAG_OVERLAPPED` (pure stdlib `ctypes`).
  - Linux / macOS: Unix Domain Socket (`<profile>/state/ipc.sock`, `0o600`).
  - Fallback: Ephemeral loopback TCP (`127.0.0.1:0`) gated by the same 256-bit `auth_token`.

Security & isolation invariants:
  - Hard-locked to the resident `PersonaMemoryBridge` instance's fixed `profile_id`.
  - Rejects foreign `profile_id` or any `db_path` field in requests.
  - Exposes ONLY two read-only operations: `ping` and `peek_related`.
  - Zero write/create/revise/purge/backup/restore methods exist on this surface.
  - Constant-time `hmac.compare_digest` verification against per-process 256-bit `auth_token`.
  - Hard bounds: <= 8 KiB request/response, <= 320-char query, <= 2 cards, <= 200ms budget.
"""

from __future__ import annotations

import atexit
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import socket
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__
from .native_store import utc_now

if TYPE_CHECKING:
    from .bridge import PersonaMemoryBridge

MAX_IPC_BYTES = 8192
MAX_QUERY_CHARS = 320
MAX_EXCLUDE_KEYS = 256
IO_TIMEOUT_MS = 250


def _restrict_file_mode(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


if os.name == "nt":
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _PIPE_ACCESS_DUPLEX = 0x00000003
    _FILE_FLAG_OVERLAPPED = 0x40000000
    _PIPE_TYPE_BYTE = 0x00000000
    _PIPE_READMODE_BYTE = 0x00000000
    _PIPE_WAIT = 0x00000000
    _PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _ERROR_IO_PENDING = 997
    _ERROR_PIPE_CONNECTED = 535
    _WAIT_OBJECT_0 = 0x00000000

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    _k32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
    ]
    _k32.CreateNamedPipeW.restype = wintypes.HANDLE
    _k32.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    _k32.CreateEventW.restype = wintypes.HANDLE
    _k32.ResetEvent.argtypes = [wintypes.HANDLE]
    _k32.ResetEvent.restype = wintypes.BOOL
    _k32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED)]
    _k32.ConnectNamedPipe.restype = wintypes.BOOL
    _k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_OVERLAPPED),
    ]
    _k32.ReadFile.restype = wintypes.BOOL
    _k32.WriteFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_OVERLAPPED),
    ]
    _k32.WriteFile.restype = wintypes.BOOL
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.GetOverlappedResult.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_OVERLAPPED),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
    ]
    _k32.GetOverlappedResult.restype = wintypes.BOOL
    _k32.CancelIo.argtypes = [wintypes.HANDLE]
    _k32.CancelIo.restype = wintypes.BOOL
    _k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _k32.FlushFileBuffers.restype = wintypes.BOOL
    _k32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
    _k32.DisconnectNamedPipe.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL


class ProfileReadOnlyIpcServer:
    """Background daemon IPC server serving strictly read-only `ping` & `peek_related` for one profile."""

    def __init__(
        self,
        bridge: "PersonaMemoryBridge",
        *,
        preferred_transport: str = "auto",
        allow_cold_load: bool = False,
    ) -> None:
        self.bridge = bridge
        self.preferred_transport = preferred_transport
        self.allow_cold_load = bool(allow_cold_load)
        self.auth_token = secrets.token_hex(32)
        self.transport: str = ""
        self.endpoint: str = ""
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self._unix_sock_path: Path | None = None
        self._start_error: Exception | None = None

    @property
    def info_path(self) -> Path:
        return self.bridge.profile.ipc_info_path

    def dispatch_request(self, raw_bytes: bytes) -> bytes:
        """Validate, authenticate, and dispatch a single bounded NDJSON read-only IPC request."""
        try:
            if not raw_bytes or len(raw_bytes) > MAX_IPC_BYTES:
                return self._encode_resp({"ok": False, "error": "payload_too_large"})
            line = raw_bytes.split(b"\n", 1)[0].strip()
            if not line:
                return self._encode_resp({"ok": False, "error": "empty_request"})
            req = json.loads(line.decode("utf-8"))
            if not isinstance(req, dict):
                return self._encode_resp({"ok": False, "error": "invalid_json_object"})
        except Exception:
            return self._encode_resp({"ok": False, "error": "invalid_json"})

        token = req.get("auth_token")
        if not isinstance(token, str) or not hmac.compare_digest(token, self.auth_token):
            return self._encode_resp({"ok": False, "error": "unauthorized"})

        if "db_path" in req:
            return self._encode_resp({"ok": False, "error": "forbidden_parameter"})
        req_pid = req.get("profile_id")
        if req_pid is not None and str(req_pid) != self.bridge.profile.profile_id:
            return self._encode_resp({"ok": False, "error": "profile_mismatch"})

        op = str(req.get("op") or "").strip()
        if op == "ping":
            return self._encode_resp(
                {
                    "ok": True,
                    "profile_id": self.bridge.profile.profile_id,
                    "pid": os.getpid(),
                    "version": __version__,
                    "transport": self.transport,
                    "semantic_enabled": self.bridge.semantic_enabled,
                    "embedder_loaded": bool(self.bridge.embedder and self.bridge.embedder.is_loaded),
                    "vec_cache_loaded": self.bridge._vec_cache is not None,
                }
            )

        if op == "peek_related":
            query = str(req.get("query") or "")[:MAX_QUERY_CHARS]
            raw_world = req.get("world")
            world = str(raw_world).strip() if isinstance(raw_world, str) and raw_world.strip() else None
            raw_excl = req.get("exclude_keys")
            exclude_keys: list[str] = []
            if isinstance(raw_excl, list):
                for item in raw_excl[:MAX_EXCLUDE_KEYS]:
                    s = str(item).strip()
                    if s and len(s) <= 64:
                        exclude_keys.append(s)

            try:
                max_cards = max(1, min(int(req.get("max_cards", 2)), 2))
            except (TypeError, ValueError):
                max_cards = 2
            try:
                min_score = max(0.25, min(float(req.get("min_score", 0.48)), 0.95))
            except (TypeError, ValueError):
                min_score = 0.48
            try:
                min_semantic = max(0.20, min(float(req.get("min_semantic", 0.43)), 0.95))
            except (TypeError, ValueError):
                min_semantic = 0.43
            try:
                budget_ms = max(30, min(int(req.get("budget_ms", 120)), 200))
            except (TypeError, ValueError):
                budget_ms = 120
            allow_private = bool(req.get("allow_private", False))

            try:
                res = self.bridge.peek_related(
                    query=query,
                    world=world,
                    exclude_keys=exclude_keys,
                    max_cards=max_cards,
                    min_score=min_score,
                    min_semantic=min_semantic,
                    budget_ms=budget_ms,
                    allow_private=allow_private,
                    allow_cold_load=self.allow_cold_load,
                )
            except Exception as exc:
                res = {"ok": False, "error": type(exc).__name__}
            return self._encode_resp(res)

        return self._encode_resp({"ok": False, "error": "unsupported_op"})

    @staticmethod
    def _encode_resp(payload: dict[str, Any]) -> bytes:
        raw = (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        if len(raw) > MAX_IPC_BYTES:
            trimmed = {
                "ok": True,
                "profile_id": payload.get("profile_id", ""),
                "cards": [],
                "skipped_reason": "response_too_large",
            }
            return (json.dumps(trimmed, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        return raw

    def _write_info_file(self) -> None:
        self.bridge.profile.state_dir.mkdir(parents=True, exist_ok=True)
        info = {
            "version": 1,
            "profile_id": self.bridge.profile.profile_id,
            "pid": os.getpid(),
            "transport": self.transport,
            "endpoint": self.endpoint,
            "auth_token": self.auth_token,
            "started_at": utc_now(),
        }
        tmp = self.info_path.with_name(f"{self.info_path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
        tmp.write_text(json.dumps(info, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        _restrict_file_mode(tmp)
        os.replace(tmp, self.info_path)
        _restrict_file_mode(self.info_path)

    def _remove_info_file_if_owned(self) -> None:
        try:
            if self.info_path.is_file():
                cur = json.loads(self.info_path.read_text(encoding="utf-8-sig"))
                if (
                    isinstance(cur, dict)
                    and cur.get("pid") == os.getpid()
                    and cur.get("auth_token") == self.auth_token
                ):
                    self.info_path.unlink(missing_ok=True)
        except Exception:
            pass
        if self._unix_sock_path is not None:
            try:
                self._unix_sock_path.unlink(missing_ok=True)
            except OSError:
                pass

    def start(self) -> dict[str, Any]:
        if self._thread is not None and self._thread.is_alive():
            return {"transport": self.transport, "endpoint": self.endpoint}

        self._stop_event.clear()
        self._ready_event.clear()
        self._start_error = None

        want = self.preferred_transport
        if want == "auto":
            if os.name == "nt":
                want = "named_pipe"
            elif hasattr(socket, "AF_UNIX"):
                want = "unix"
            else:
                want = "loopback"

        if want == "named_pipe" and os.name == "nt":
            digest = hashlib.sha256(str(self.bridge.profile.profile_dir).encode("utf-8")).hexdigest()[:16]
            self.transport = "named_pipe"
            self.endpoint = rf"\\.\pipe\persona-memory-{digest}-{os.getpid()}-{secrets.token_hex(2)}"
            target = self._serve_windows_pipe
        elif want == "unix" and hasattr(socket, "AF_UNIX"):
            self.bridge.profile.state_dir.mkdir(parents=True, exist_ok=True)
            sock_path = self.bridge.profile.state_dir / f"ipc-{os.getpid()}.sock"
            sock_path.unlink(missing_ok=True)
            self._unix_sock_path = sock_path
            self.transport = "unix"
            self.endpoint = str(sock_path)
            target = self._serve_socket
        else:
            self.transport = "loopback"
            self.endpoint = ""
            target = self._serve_socket

        self._thread = threading.Thread(
            target=target,
            name=f"pm-ipc-{self.bridge.profile.profile_id}",
            daemon=True,
        )
        self._thread.start()
        self._ready_event.wait(timeout=3.0)

        if self._start_error is not None:
            if want != "loopback":
                # Clean automatic fallback to authenticated loopback if named pipe / unix socket fails
                self._stop_event.set()
                self._thread.join(timeout=1.0)
                self._thread = None
                self.preferred_transport = "loopback"
                return self.start()
            raise self._start_error

        self._write_info_file()
        atexit.register(self.stop)
        return {"transport": self.transport, "endpoint": self.endpoint}

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None
        self._remove_info_file_if_owned()

    def _serve_socket(self) -> None:
        srv: socket.socket | None = None
        try:
            if self.transport == "unix":
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(self.endpoint)
                _restrict_file_mode(Path(self.endpoint))
            else:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.bind(("127.0.0.1", 0))
                port = srv.getsockname()[1]
                self.endpoint = f"127.0.0.1:{port}"
            srv.listen(8)
            srv.settimeout(0.1)
            self._sock = srv
        except Exception as exc:
            self._start_error = exc
            self._ready_event.set()
            if srv is not None:
                try:
                    srv.close()
                except Exception:
                    pass
            return

        self._ready_event.set()
        try:
            while not self._stop_event.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(IO_TIMEOUT_MS / 1000.0)
                    buf = bytearray()
                    while len(buf) < MAX_IPC_BYTES:
                        chunk = conn.recv(min(4096, MAX_IPC_BYTES - len(buf)))
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if b"\n" in chunk:
                            break
                    resp = self.dispatch_request(bytes(buf))
                    conn.sendall(resp)
                except Exception:
                    pass
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass
        finally:
            try:
                srv.close()
            except Exception:
                pass

    def _serve_windows_pipe(self) -> None:
        h_event = _k32.CreateEventW(None, True, False, None)
        if not h_event:
            self._start_error = OSError("Failed to create Windows OVERLAPPED event handle.")
            self._ready_event.set()
            return

        def _create_instance() -> int:
            return _k32.CreateNamedPipeW(
                self.endpoint,
                _PIPE_ACCESS_DUPLEX | _FILE_FLAG_OVERLAPPED,
                _PIPE_TYPE_BYTE | _PIPE_READMODE_BYTE | _PIPE_WAIT | _PIPE_REJECT_REMOTE_CLIENTS,
                8,
                MAX_IPC_BYTES,
                MAX_IPC_BYTES,
                IO_TIMEOUT_MS,
                None,
            )

        first_pipe = _create_instance()
        if first_pipe == _INVALID_HANDLE_VALUE:
            self._start_error = OSError(f"CreateNamedPipeW failed with WinError {ctypes.get_last_error()}")
            _k32.CloseHandle(h_event)
            self._ready_event.set()
            return

        self._ready_event.set()
        pipe = first_pipe
        try:
            while not self._stop_event.is_set():
                if pipe == _INVALID_HANDLE_VALUE:
                    pipe = _create_instance()
                    if pipe == _INVALID_HANDLE_VALUE:
                        break

                _k32.ResetEvent(h_event)
                ov = _OVERLAPPED()
                ov.hEvent = h_event
                connected = bool(_k32.ConnectNamedPipe(pipe, ctypes.byref(ov)))
                if not connected:
                    err = ctypes.get_last_error()
                    if err == _ERROR_PIPE_CONNECTED:
                        connected = True
                    elif err == _ERROR_IO_PENDING:
                        while not self._stop_event.is_set():
                            w = _k32.WaitForSingleObject(h_event, 100)
                            if w == _WAIT_OBJECT_0:
                                dummy = wintypes.DWORD(0)
                                connected = bool(_k32.GetOverlappedResult(pipe, ctypes.byref(ov), ctypes.byref(dummy), False))
                                break
                        if not connected:
                            _k32.CancelIo(pipe)
                            continue
                    else:
                        _k32.CloseHandle(pipe)
                        pipe = _INVALID_HANDLE_VALUE
                        continue

                try:
                    req_buf = self._win_read_line(pipe, h_event)
                    resp = self.dispatch_request(req_buf)
                    self._win_write_all(pipe, h_event, resp)
                    _k32.FlushFileBuffers(pipe)
                    # Wait briefly (up to 35ms) for client to close after receiving NDJSON line so Node sees clean EOF
                    self._win_wait_client_close(pipe, h_event, timeout_ms=35)
                except Exception:
                    pass
                finally:
                    _k32.DisconnectNamedPipe(pipe)
                    _k32.CloseHandle(pipe)
                    pipe = _INVALID_HANDLE_VALUE
        finally:
            if pipe != _INVALID_HANDLE_VALUE:
                _k32.CloseHandle(pipe)
            _k32.CloseHandle(h_event)

    @staticmethod
    def _win_read_line(pipe: int, h_event: int) -> bytes:
        buf = bytearray()
        tmp = ctypes.create_string_buffer(4096)
        while len(buf) < MAX_IPC_BYTES:
            _k32.ResetEvent(h_event)
            ov = _OVERLAPPED()
            ov.hEvent = h_event
            nread = wintypes.DWORD(0)
            to_read = min(4096, MAX_IPC_BYTES - len(buf))
            ok = bool(_k32.ReadFile(pipe, tmp, to_read, ctypes.byref(nread), ctypes.byref(ov)))
            if not ok:
                err = ctypes.get_last_error()
                if err == _ERROR_IO_PENDING:
                    if _k32.WaitForSingleObject(h_event, IO_TIMEOUT_MS) != _WAIT_OBJECT_0:
                        _k32.CancelIo(pipe)
                        break
                    if not _k32.GetOverlappedResult(pipe, ctypes.byref(ov), ctypes.byref(nread), False):
                        break
                else:
                    break
            if nread.value <= 0:
                break
            chunk = tmp.raw[: nread.value]
            buf.extend(chunk)
            if b"\n" in chunk:
                break
        return bytes(buf)

    @staticmethod
    def _win_write_all(pipe: int, h_event: int, data: bytes) -> None:
        view = memoryview(data)
        sent = 0
        total = len(data)
        while sent < total:
            _k32.ResetEvent(h_event)
            ov = _OVERLAPPED()
            ov.hEvent = h_event
            nw = wintypes.DWORD(0)
            chunk = bytes(view[sent:])
            ok = bool(_k32.WriteFile(pipe, chunk, len(chunk), ctypes.byref(nw), ctypes.byref(ov)))
            if not ok:
                err = ctypes.get_last_error()
                if err == _ERROR_IO_PENDING:
                    if _k32.WaitForSingleObject(h_event, IO_TIMEOUT_MS) != _WAIT_OBJECT_0:
                        _k32.CancelIo(pipe)
                        return
                    if not _k32.GetOverlappedResult(pipe, ctypes.byref(ov), ctypes.byref(nw), False):
                        return
                else:
                    return
            if nw.value <= 0:
                return
            sent += nw.value

    @staticmethod
    def _win_wait_client_close(pipe: int, h_event: int, *, timeout_ms: int = 35) -> None:
        _k32.ResetEvent(h_event)
        ov = _OVERLAPPED()
        ov.hEvent = h_event
        sink = ctypes.create_string_buffer(1)
        nread = wintypes.DWORD(0)
        ok = bool(_k32.ReadFile(pipe, sink, 1, ctypes.byref(nread), ctypes.byref(ov)))
        if not ok and ctypes.get_last_error() == _ERROR_IO_PENDING:
            if _k32.WaitForSingleObject(h_event, timeout_ms) != _WAIT_OBJECT_0:
                _k32.CancelIo(pipe)
