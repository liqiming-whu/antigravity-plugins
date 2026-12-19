"""Local-only multi-persona Web Console (FastAPI).

Security & isolation invariants:
  - Strictly bound to loopback (`127.0.0.1` / `localhost` / `::1`) — refuses non-loopback hosts.
  - Host-header allowlist blocks DNS rebinding.
  - Per-launch random session token + HttpOnly SameSite=Strict cookie + X-Console-Token CSRF header
    + same-origin check on all mutating requests.
  - Strict CSP (`default-src 'self'`), zero external CDN requests; offline by default
    (outbound HTTP occurs ONLY when the user explicitly configures and enables `external_api` auto-digest).
  - Per-profile API routes (`/ai/{profile_id}/api/...`) resolved strictly against local `profiles.json`
    with isolated SQLite DBs and per-profile RLock; shares read-only stateless CPU ONNX embedder.
"""

from __future__ import annotations

import hmac
import secrets
import threading
import webbrowser
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from .bridge import PersonaMemoryBridge
from .config import (
    default_memory_home,
    default_models_root,
    get_proactive_status,
    load_profiles_registry,
    reset_shadow_stats,
    resolve_profile,
    save_digest_settings_atomic,
    save_proactive_config,
    validate_profile_id,
)
from .digest import (
    approve_digest_candidate,
    build_subagent_copy_command,
    dismiss_digest_candidate,
    get_digest_badge_counts,
    get_digest_status,
    normalize_custom_prompt,
    redact_digest_payload_for_profile,
    redact_secrets,
    run_digest_external,
    test_external_llm_connection,
)
from .embedder import LocalOnnxEmbedder
from .native_store import MAX_CUE_LEN, OfflinePolicyError

UI_DIR = Path(__file__).resolve().parent / "console_ui"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
SESSION_COOKIE_NAME = "pm_console_session"
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


class CreateMemoryBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    content: str = Field(..., min_length=1, max_length=20000)
    when_to_read: str | None = Field(default=None, max_length=MAX_CUE_LEN)
    kind: str = "episode"
    world: str | None = None
    importance: str = "medium"
    confidence: str = "confirmed"
    source: str = "manual"
    occurred_at: str | None = None
    tags: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)
    boot: bool = False
    status: str = "active"
    valid_until: str | None = None
    supersedes_id: int | None = None
    auto_recall: bool | None = None
    recall_hint: str = ""
    force: bool = False


class ReviseMemoryBody(BaseModel):
    expected_revision: int | None = None
    new_content: str | None = None
    append: str | None = None
    old_text: str | None = None
    new_text: str | None = None
    new_name: str | None = None
    new_when_to_read: str | None = None
    add_tags: list[str] | None = None
    remove_tags: list[str] | None = None
    add_aliases: list[str] | None = None
    kind: str | None = None
    world: str | None = None
    importance: str | None = None
    confidence: str | None = None
    occurred_at: str | None = None
    boot: bool | None = None
    archived: bool | None = None
    status: str | None = None
    valid_until: str | None = None
    clear_valid_until: bool = False
    supersedes_id: int | None = None
    auto_recall: bool | None = None
    recall_hint: str | None = None
    confirm_now: bool = False


class ReviewActionBody(BaseModel):
    expected_revision: int | None = None


class PurgeMemoryBody(BaseModel):
    confirm_name: str = Field(..., min_length=1)
    expected_revision: int | None = None


class RestoreBackupBody(BaseModel):
    filename: str = Field(..., min_length=1, max_length=140)


class DigestConfigBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: str | None = None
    trigger_every_turns: StrictInt | None = None
    min_new_chars: StrictInt | None = None
    auto_apply: StrictBool | None = None
    direct_write_auto_approve: StrictBool | None = None
    persona_can_review_candidates: StrictBool = True
    max_ops_per_run: StrictInt | None = None
    api_base_url: str | None = None
    api_model: str | None = None
    api_timeout_sec: StrictInt | None = None
    subagent_model: str | None = None
    custom_prompt: str | None = None
    reset_custom_prompt: StrictBool = False
    api_key: str | None = None
    clear_api_key: StrictBool = False


class DigestTestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_base_url: str | None = None
    api_model: str | None = None
    api_key: str | None = None
    anonymous: StrictBool = False


class DigestRunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conversation_id: str | None = None
    executor: Literal["external_api", "subagent"] = "external_api"
    allow_when_off: StrictBool = False


class DigestCandidateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_id: str = Field(..., min_length=1, max_length=80)


class ProactiveConfigBody(BaseModel):
    mode: str | None = None
    min_score: float | None = None
    min_semantic: float | None = None
    max_cards: int | None = None
    budget_ms: int | None = None
    hard_timeout_ms: int | None = None
    allow_private: bool | None = None
    default_world: str | None = None


def _extract_host_and_port(host_header: str) -> tuple[str, int | None]:
    raw = (host_header or "").strip().lower()
    if not raw:
        return "", None
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return raw, None
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, None
    if ":" in raw:
        h, p = raw.rsplit(":", 1)
        if p.isdigit():
            return h, int(p)
        return h, None
    return raw, None


def _extract_host_without_port(host_header: str) -> str:
    return _extract_host_and_port(host_header)[0]


def _is_origin_allowed(origin: str, host_header: str, allowed_hosts: set[str]) -> bool:
    try:
        parsed = urlparse(origin)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    o_host = (parsed.hostname or "").lower()
    if o_host not in allowed_hosts:
        return False
    req_host, req_port = _extract_host_and_port(host_header)
    if req_host and o_host != req_host:
        return False
    o_port = parsed.port
    if req_port is not None and o_port is not None and o_port != req_port:
        return False
    if (req_port is not None) != (o_port is not None):
        default_port = 443 if parsed.scheme == "https" else 80
        if (req_port or default_port) != (o_port or default_port):
            return False
    return True


def _map_exception(exc: Exception, *, profile: Any = None) -> HTTPException:
    def _clean(msg: str) -> str:
        if profile is not None:
            try:
                return str(redact_digest_payload_for_profile(profile, msg))
            except Exception:
                pass
        return redact_secrets(msg, max_chars=400)

    if isinstance(exc, (KeyError, FileNotFoundError)):
        return HTTPException(status_code=404, detail=_clean(str(exc)))
    if isinstance(exc, OfflinePolicyError):
        return HTTPException(status_code=400, detail=_clean(str(exc)))
    if isinstance(exc, ValueError):
        msg = _clean(str(exc))
        status = 409 if "conflict" in msg.lower() else 400
        return HTTPException(status_code=status, detail=msg)
    return HTTPException(status_code=500, detail=_clean(f"{type(exc).__name__}: {exc}"))


class _ConsoleState:
    """Thread-safe cache of isolated per-profile bridges sharing stateless CPU ONNX embedders."""

    def __init__(
        self,
        *,
        memory_home: Path,
        models_root: Path,
        console_token: str,
        session_secret: str,
        csrf_token: str,
        cookie_name: str = SESSION_COOKIE_NAME,
    ) -> None:
        self.memory_home = memory_home.resolve()
        self.models_root = models_root.resolve()
        self.console_token = console_token
        self.session_secret = session_secret
        self.csrf_token = csrf_token
        self.cookie_name = cookie_name
        self.launch_token_redeemed = False
        self._lock = threading.RLock()
        self._bridges: dict[str, PersonaMemoryBridge] = {}
        self._embedders: dict[tuple[Any, ...], LocalOnnxEmbedder] = {}

    def _get_shared_embedder(self, profile) -> LocalOnnxEmbedder | None:
        if profile.mode != "local-onnx" or profile.embedding_provider == "none":
            return None
        model_dir = profile.model_dir
        if model_dir is None:
            return None
        key = (
            profile.embedding_provider,
            str(model_dir),
            profile.model_filename,
            profile.embedding_model_id,
            profile.embedding_dimensions,
            profile.query_instruction,
        )
        with self._lock:
            emb = self._embedders.get(key)
            if emb is None:
                emb = LocalOnnxEmbedder(
                    provider=profile.embedding_provider,
                    model_dir=model_dir,
                    model_id=profile.embedding_model_id,
                    model_filename=profile.model_filename,
                    dimensions=profile.embedding_dimensions,
                    query_instruction=profile.query_instruction,
                )
                self._embedders[key] = emb
            return emb

    def get_bridge(self, profile_id: str) -> PersonaMemoryBridge:
        pid = validate_profile_id(profile_id)
        profile = resolve_profile(
            pid,
            memory_home=self.memory_home,
            models_root=self.models_root,
            allow_unregistered=False,
        )
        with self._lock:
            cached = self._bridges.get(pid)
            if cached is not None and cached.profile == profile:
                return cached
            emb = self._get_shared_embedder(profile)
            bridge = PersonaMemoryBridge(profile, shared_embedder=emb)
            self._bridges[pid] = bridge
            return bridge

    def list_profiles_with_status(self) -> list[dict[str, Any]]:
        registry = load_profiles_registry(self.memory_home)
        results: list[dict[str, Any]] = []
        for pid in sorted(registry.keys()):
            try:
                bridge = self.get_bridge(pid)
                st = bridge.status()
            except Exception as exc:
                st = {
                    "ok": False,
                    "initialized": False,
                    "profile_id": pid,
                    "display_name": str(registry[pid].get("display_name") or pid),
                    "error": str(exc),
                }
            results.append(st)
        return results


def create_console_app(
    *,
    memory_home: Path | None = None,
    models_root: Path | None = None,
    token: str | None = None,
    port: int | None = None,
    allow_test_host: bool = False,
) -> FastAPI:
    """Create the local multi-persona management FastAPI application."""
    resolved_home = (memory_home or default_memory_home()).resolve()
    resolved_models = (models_root or default_models_root()).resolve()
    console_token = token or secrets.token_urlsafe(32)
    session_secret = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    cookie_name = f"{SESSION_COOKIE_NAME}_{int(port)}" if port is not None else SESSION_COOKIE_NAME

    allowed_hosts = set(LOOPBACK_HOSTS)
    if allow_test_host:
        allowed_hosts.add("testserver")

    state = _ConsoleState(
        memory_home=resolved_home,
        models_root=resolved_models,
        console_token=console_token,
        session_secret=session_secret,
        csrf_token=csrf_token,
        cookie_name=cookie_name,
    )

    app = FastAPI(
        title="Persona Memory Local Console",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.console_state = state
    app.state.console_token = console_token
    app.state.csrf_token = csrf_token

    def _is_authenticated(request: Request) -> bool:
        cookie_val = request.cookies.get(state.cookie_name, "")
        if cookie_val and hmac.compare_digest(cookie_val, state.session_secret):
            return True
        header_val = request.headers.get("x-console-token", "")
        if header_val and hmac.compare_digest(header_val, state.console_token):
            return True
        return False

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        # Strip raw `input` payloads & redact configured + transient request `api_key` secrets from loc/msg
        # so HTTP 422 NEVER echoes saved or unsaved API keys or secret CIDs!
        prof_422 = None
        path_parts = [p for p in request.url.path.split("/") if p]
        if len(path_parts) >= 2 and path_parts[0] == "ai":
            try:
                prof_422 = state.get_bridge(path_parts[1]).profile
            except Exception:
                prof_422 = None
        transient_keys: list[str] = []
        raw_errs = exc.errors()
        # 1) Pull transient `api_key` from already-parsed Pydantic error inputs (works at ANY body size!)
        for err in raw_errs:
            if isinstance(err, dict) and isinstance(err.get("input"), dict):
                ak_in = err["input"].get("api_key")
                if isinstance(ak_in, str) and ak_in.strip() and ak_in.strip() not in transient_keys:
                    transient_keys.append(ak_in.strip())
        # 2) Also scan raw request body (JSON up to 4 MiB + regex fallback for arbitrarily large/malformed bodies)
        try:
            import json as _json_422
            import re as _re_422

            raw_body = await request.body()
            if raw_body:
                if len(raw_body) <= 4 * 1024 * 1024:
                    try:
                        parsed_body = _json_422.loads(raw_body.decode("utf-8", errors="ignore"))
                        if isinstance(parsed_body, dict):
                            raw_ak = parsed_body.get("api_key")
                            if isinstance(raw_ak, str) and raw_ak.strip() and raw_ak.strip() not in transient_keys:
                                transient_keys.append(raw_ak.strip())
                    except Exception:
                        pass
                body_txt = raw_body.decode("utf-8", errors="ignore")
                for m_ak in _re_422.finditer(r'"api_key"\s*:\s*"((?:[^"\\]|\\.){1,512})"', body_txt):
                    try:
                        val_ak = _json_422.loads(f'"{m_ak.group(1)}"')
                    except Exception:
                        val_ak = m_ak.group(1)
                    if isinstance(val_ak, str) and val_ak.strip() and val_ak.strip() not in transient_keys:
                        transient_keys.append(val_ak.strip())
        except Exception:
            pass
        tk_opt = transient_keys or None
        sanitized_errors: list[dict[str, Any]] = []
        for err in raw_errs:
            if not isinstance(err, dict):
                continue
            err_type = str(err.get("type") or "validation_error")
            raw_loc = list(err.get("loc") or [])
            if err_type == "extra_forbidden" and len(raw_loc) >= 2 and raw_loc[0] == "body":
                # Never echo untrusted client-supplied unknown field names on HTTP 422 regardless of payload size!
                safe_loc: list[Any] = ["body", "<unexpected_field>"]
            else:
                safe_loc = [
                    redact_secrets(x, max_chars=120, extra_secrets=tk_opt) if isinstance(x, str) else x
                    for x in raw_loc
                ]
            item: dict[str, Any] = {
                "type": err_type,
                "loc": safe_loc,
                "msg": redact_secrets(str(err.get("msg") or "Invalid request payload."), max_chars=200, extra_secrets=tk_opt),
            }
            if prof_422 is not None:
                try:
                    item = redact_digest_payload_for_profile(prof_422, item, extra_keys=tk_opt)
                except Exception:
                    pass
            sanitized_errors.append(item)
        return JSONResponse(status_code=422, content={"detail": sanitized_errors})

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        host_header = request.headers.get("host", "")
        host = _extract_host_without_port(host_header)
        if host not in allowed_hosts:
            return JSONResponse(
                status_code=403,
                content={"ok": False, "detail": f"Forbidden host header: {host!r}"},
            )

        path = request.url.path
        is_api = path.startswith("/api/") or "/api/" in path

        if is_api:
            if not _is_authenticated(request):
                return JSONResponse(
                    status_code=401,
                    content={"ok": False, "detail": "Unauthorized: open console with the local launch token."},
                )
            if request.method in MUTATING_METHODS:
                origin = request.headers.get("origin")
                if origin and not _is_origin_allowed(origin, host_header, allowed_hosts):
                    return JSONResponse(
                        status_code=403,
                        content={"ok": False, "detail": "Cross-origin mutating request blocked."},
                    )
                sec_site = (request.headers.get("sec-fetch-site") or "").lower()
                if sec_site and sec_site not in ("same-origin", "none"):
                    return JSONResponse(
                        status_code=403,
                        content={"ok": False, "detail": f"Cross-site request blocked ({sec_site})."},
                    )
                hdr_token = request.headers.get("x-console-token", "")
                hdr_csrf = request.headers.get("x-csrf-token", "")
                valid_mutator = (
                    (hdr_token and hmac.compare_digest(hdr_token, state.console_token))
                    or (hdr_csrf and hmac.compare_digest(hdr_csrf, state.csrf_token))
                )
                if not valid_mutator:
                    return JSONResponse(
                        status_code=403,
                        content={"ok": False, "detail": "Missing or invalid CSRF/Console token."},
                    )

        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = CSP_HEADER
        return response

    # ── UI Routes ────────────────────────────────────────────────────────────

    @app.get("/")
    def index_page(request: Request, token_q: str | None = Query(default=None, alias="token")):
        if token_q is not None:
            with state._lock:
                already_used = state.launch_token_redeemed
                valid = (not already_used) and hmac.compare_digest(token_q, state.console_token)
                if valid:
                    state.launch_token_redeemed = True
            if not valid:
                return HTMLResponse(
                    "<!doctype html><meta charset='utf-8'><h3>访问令牌无效或已失效</h3>"
                    "<p>一次性启动令牌仅可兑换一次会话 Cookie，请重新启动控制台或使用已认证标签页。</p>",
                    status_code=401,
                )
            resp = RedirectResponse(url="/", status_code=303)
            resp.set_cookie(
                key=state.cookie_name,
                value=state.session_secret,
                httponly=True,
                samesite="strict",
                path="/",
            )
            return resp

        if not _is_authenticated(request):
            return HTMLResponse(
                "<!doctype html><meta charset='utf-8'>"
                "<body style='font-family:system-ui,sans-serif;max-width:520px;margin:72px auto;padding:0 20px;color:#222'>"
                "<h2>本地私密记忆控制台</h2>"
                "<p>为保护本地记忆隐私，请使用命令行启动时输出的完整链接（含一次性 <code>?token=...</code>）打开本页面。</p>"
                "</body>",
                status_code=401,
            )

        index_file = UI_DIR / "index.html"
        if not index_file.is_file():
            raise HTTPException(status_code=500, detail="Console UI assets not found.")
        return FileResponse(index_file, media_type="text/html; charset=utf-8")

    @app.get("/static/{filename}")
    def static_asset(filename: str, request: Request):
        if not _is_authenticated(request):
            raise HTTPException(status_code=401, detail="Unauthorized.")
        allowed_static = {
            "app.js": "application/javascript; charset=utf-8",
            "styles.css": "text/css; charset=utf-8",
        }
        if filename not in allowed_static:
            raise HTTPException(status_code=404, detail="Static file not found.")
        target = (UI_DIR / filename).resolve()
        if not target.is_file() or target.parent != UI_DIR.resolve():
            raise HTTPException(status_code=404, detail="Static file not found.")
        return FileResponse(target, media_type=allowed_static[filename])

    # ── Global Session & Profile Registry API ────────────────────────────────

    @app.get("/api/session")
    def get_session_info():
        return {
            "ok": True,
            "csrf_token": state.csrf_token,
            "memory_home": str(state.memory_home),
            "offline_policy": "offline-by-default-opt-in-external-digest",
        }

    @app.get("/api/profiles")
    def list_profiles():
        return {
            "ok": True,
            "profiles": state.list_profiles_with_status(),
        }

    # ── Per-Profile Isolated API (/ai/{profile_id}/api/...) ──────────────────

    @app.get("/ai/{profile_id}/api/status")
    def profile_status(profile_id: str):
        try:
            return state.get_bridge(profile_id).status()
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/memories")
    def profile_list_memories(
        profile_id: str,
        world: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        include_archived: bool = False,
        limit: int = Query(default=200, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ):
        try:
            bridge = state.get_bridge(profile_id)
            return bridge.list_memories(
                world=world or None,
                kind=kind or None,
                tag=tag or None,
                include_archived=include_archived,
                limit=limit,
                offset=offset,
            )
        except Exception as exc:
            raise _map_exception(exc)

    @app.post("/ai/{profile_id}/api/memories")
    def profile_create_memory(profile_id: str, body: CreateMemoryBody):
        try:
            bridge = state.get_bridge(profile_id)
            cue = (body.when_to_read or "").strip() or f"聊到「{body.name.strip()}」相关话题或回忆时打开"
            return bridge.memory_remember(
                f"console:{profile_id}:ui",
                name=body.name,
                content=body.content,
                when_to_read=cue,
                kind=body.kind,
                world=body.world,
                importance=body.importance,
                confidence=body.confidence,
                source=body.source,
                occurred_at=body.occurred_at,
                tags=body.tags,
                aliases=body.aliases,
                boot=body.boot,
                status=body.status,
                valid_until=body.valid_until,
                supersedes_id=body.supersedes_id,
                auto_recall=body.auto_recall,
                recall_hint=body.recall_hint,
                force=body.force,
            )
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/search")
    def profile_search(
        profile_id: str,
        q: str = Query(..., min_length=1),
        mode: str = Query(default="hybrid", pattern="^(hybrid|semantic|keyword)$"),
        world: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        include_archived: bool = False,
        limit: int = Query(default=20, ge=1, le=30),
    ):
        try:
            bridge = state.get_bridge(profile_id)
            return bridge.memory_search(
                f"console:{profile_id}:search",
                query=q,
                mode=mode,
                world=world or None,
                kind=kind or None,
                tag=tag or None,
                limit=limit,
                include_archived=include_archived,
                exclude_seen=False,
            )
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/memories/{concept_id}")
    def profile_memory_detail(profile_id: str, concept_id: int):
        try:
            bridge = state.get_bridge(profile_id)
            return bridge.get_neighborhood(concept_id)
        except Exception as exc:
            raise _map_exception(exc)

    @app.patch("/ai/{profile_id}/api/memories/{concept_id}")
    def profile_revise_memory(profile_id: str, concept_id: int, body: ReviseMemoryBody):
        try:
            bridge = state.get_bridge(profile_id)
            return bridge.memory_revise(
                f"console:{profile_id}:ui",
                id_or_name=concept_id,
                expected_revision=body.expected_revision,
                new_content=body.new_content,
                append=body.append,
                old_text=body.old_text,
                new_text=body.new_text,
                new_name=body.new_name,
                new_when_to_read=body.new_when_to_read,
                add_tags=body.add_tags,
                remove_tags=body.remove_tags,
                add_aliases=body.add_aliases,
                kind=body.kind,
                world=body.world,
                importance=body.importance,
                confidence=body.confidence,
                occurred_at=body.occurred_at,
                boot=body.boot,
                archived=body.archived,
                status=body.status,
                valid_until=body.valid_until,
                clear_valid_until=body.clear_valid_until,
                supersedes_id=body.supersedes_id,
                auto_recall=body.auto_recall,
                recall_hint=body.recall_hint,
                confirm_now=body.confirm_now,
            )
        except Exception as exc:
            raise _map_exception(exc)

    @app.post("/ai/{profile_id}/api/memories/{concept_id}/purge")
    def profile_purge_memory(profile_id: str, concept_id: int, body: PurgeMemoryBody):
        try:
            bridge = state.get_bridge(profile_id)
            return bridge.purge_memory(
                concept_id,
                confirm_name=body.confirm_name,
                expected_revision=body.expected_revision,
            )
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/graph")
    def profile_graph(profile_id: str, include_archived: bool = False):
        try:
            return state.get_bridge(profile_id).get_graph_data(include_archived=include_archived)
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/conflicts")
    def profile_conflicts(
        profile_id: str,
        sim_threshold: float = Query(default=0.82, ge=0.55, le=0.99),
        max_pairs: int = Query(default=50, ge=1, le=200),
    ):
        try:
            return state.get_bridge(profile_id).scan_conflicts(
                sim_threshold=sim_threshold,
                max_pairs=max_pairs,
            )
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/reviews")
    def profile_reviews(profile_id: str):
        try:
            return state.get_bridge(profile_id).list_reviews()
        except Exception as exc:
            raise _map_exception(exc)

    @app.post("/ai/{profile_id}/api/reviews/{concept_id}/approve")
    def profile_approve_review(profile_id: str, concept_id: int, body: ReviewActionBody):
        try:
            return state.get_bridge(profile_id).approve_review(
                concept_id, expected_revision=body.expected_revision
            )
        except Exception as exc:
            raise _map_exception(exc)

    @app.post("/ai/{profile_id}/api/reviews/{concept_id}/rollback")
    def profile_rollback_review(profile_id: str, concept_id: int, body: ReviewActionBody):
        try:
            return state.get_bridge(profile_id).rollback_review(
                concept_id, expected_revision=body.expected_revision
            )
        except Exception as exc:
            raise _map_exception(exc)

    @app.post("/ai/{profile_id}/api/reindex")
    def profile_reindex(profile_id: str, force: bool = False):
        try:
            return state.get_bridge(profile_id).reindex_embeddings(force=force)
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/backups")
    def profile_list_backups(profile_id: str):
        try:
            return state.get_bridge(profile_id).list_backups()
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/proactive")
    def profile_get_proactive(profile_id: str):
        try:
            return get_proactive_status(state.get_bridge(profile_id).profile)
        except Exception as exc:
            raise _map_exception(exc)

    @app.patch("/ai/{profile_id}/api/proactive")
    def profile_update_proactive(profile_id: str, body: ProactiveConfigBody):
        try:
            prof = state.get_bridge(profile_id).profile
            updates = {
                k: v
                for k, v in body.model_dump().items()
                if v is not None
            }
            save_proactive_config(prof, updates)
            return get_proactive_status(prof)
        except Exception as exc:
            raise _map_exception(exc)

    @app.post("/ai/{profile_id}/api/proactive/reset-stats")
    def profile_reset_shadow_stats(profile_id: str):
        try:
            prof = state.get_bridge(profile_id).profile
            reset_shadow_stats(prof)
            return get_proactive_status(prof)
        except Exception as exc:
            raise _map_exception(exc)

    @app.get("/ai/{profile_id}/api/digest")
    def profile_get_digest(profile_id: str, badge_only: bool = False):
        prof = None
        try:
            prof = state.get_bridge(profile_id).profile
            out = get_digest_badge_counts(prof) if badge_only else get_digest_status(prof)
            return redact_digest_payload_for_profile(prof, out)
        except Exception as exc:
            raise _map_exception(exc, profile=prof)

    @app.post("/ai/{profile_id}/api/digest/config")
    def profile_update_digest(profile_id: str, body: DigestConfigBody):
        prof = None
        try:
            prof = state.get_bridge(profile_id).profile
            updates: dict[str, Any] = {
                k: getattr(body, k)
                for k in (
                    "mode",
                    "trigger_every_turns",
                    "min_new_chars",
                    "auto_apply",
                    "direct_write_auto_approve",
                    "persona_can_review_candidates",
                    "max_ops_per_run",
                    "api_base_url",
                    "api_model",
                    "api_timeout_sec",
                    "subagent_model",
                )
                if k in body.model_fields_set and getattr(body, k) is not None
            }
            if body.reset_custom_prompt:
                updates["reset_custom_prompt"] = True
            elif body.custom_prompt is not None:
                updates["custom_prompt"] = normalize_custom_prompt(body.custom_prompt)
            save_digest_settings_atomic(
                prof,
                updates,
                api_key=body.api_key.strip() if (body.api_key and body.api_key.strip()) else None,
                clear_api_key=bool(body.clear_api_key),
            )
            return redact_digest_payload_for_profile(prof, get_digest_status(prof))
        except Exception as exc:
            raise _map_exception(exc, profile=prof)

    @app.post("/ai/{profile_id}/api/digest/test")
    def profile_test_digest(profile_id: str, body: DigestTestBody):
        prof = None
        transient_keys = [body.api_key.strip()] if (body.api_key and body.api_key.strip()) else None
        try:
            prof = state.get_bridge(profile_id).profile
            res = test_external_llm_connection(
                prof,
                api_base_url=body.api_base_url,
                api_model=body.api_model,
                api_key=body.api_key,
                anonymous=bool(body.anonymous),
            )
            res = redact_digest_payload_for_profile(prof, res, extra_keys=transient_keys)
            if not res.get("ok"):
                return JSONResponse(status_code=502, content=res)
            return res
        except Exception as exc:
            http_exc = _map_exception(exc, profile=prof)
            if transient_keys and prof is not None:
                http_exc.detail = redact_digest_payload_for_profile(prof, http_exc.detail, extra_keys=transient_keys)
            raise http_exc

    @app.post("/ai/{profile_id}/api/digest/run")
    def profile_run_digest(profile_id: str, body: DigestRunBody):
        prof = None
        try:
            br = state.get_bridge(profile_id)
            prof = br.profile
            if body.executor == "subagent":
                res = build_subagent_copy_command(
                    br.profile,
                    conversation_id=body.conversation_id,
                )
            else:
                res = run_digest_external(
                    br,
                    conversation_id=body.conversation_id,
                    transcript_path=None,
                    force=True,
                    allow_when_off=bool(body.allow_when_off),
                    allow_unregistered_path=False,
                )
            res["digest_status"] = get_digest_status(br.profile)
            res = redact_digest_payload_for_profile(br.profile, res)
            if res.get("ok") is False:
                return JSONResponse(status_code=502, content=res)
            return res
        except Exception as exc:
            raise _map_exception(exc, profile=prof)

    @app.post("/ai/{profile_id}/api/digest/candidates/approve")
    def profile_approve_digest_cand(profile_id: str, body: DigestCandidateBody):
        prof = None
        try:
            br = state.get_bridge(profile_id)
            prof = br.profile
            res = approve_digest_candidate(br, body.candidate_id)
            res["digest_status"] = get_digest_status(br.profile)
            res = redact_digest_payload_for_profile(br.profile, res)
            approved_cnt = int(res.get("approved_count") or 0)
            failed_cnt = int(res.get("failed_count") or 0)
            if approved_cnt == 0 and failed_cnt > 0:
                return JSONResponse(status_code=409, content=res)
            if approved_cnt > 0 and failed_cnt > 0:
                return JSONResponse(status_code=207, content=res)
            return res
        except Exception as exc:
            raise _map_exception(exc, profile=prof)

    @app.post("/ai/{profile_id}/api/digest/candidates/dismiss")
    def profile_dismiss_digest_cand(profile_id: str, body: DigestCandidateBody):
        prof = None
        try:
            prof = state.get_bridge(profile_id).profile
            res = dismiss_digest_candidate(prof, body.candidate_id)
            res["digest_status"] = get_digest_status(prof)
            return redact_digest_payload_for_profile(prof, res)
        except Exception as exc:
            raise _map_exception(exc, profile=prof)

    @app.post("/ai/{profile_id}/api/backups")
    def profile_create_backup(profile_id: str):
        try:
            return state.get_bridge(profile_id).backup_db()
        except Exception as exc:
            raise _map_exception(exc)

    @app.post("/ai/{profile_id}/api/backups/restore")
    def profile_restore_backup(profile_id: str, body: RestoreBackupBody):
        try:
            return state.get_bridge(profile_id).restore_backup_by_name(body.filename)
        except Exception as exc:
            raise _map_exception(exc)

    return app


def run_console_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8710,
    open_browser: bool = False,
    memory_home: Path | None = None,
    models_root: Path | None = None,
) -> None:
    """Start uvicorn on loopback only and print the one-time authenticated local URL."""
    clean_host = (host or "127.0.0.1").strip().lower()
    if clean_host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind non-loopback host {host!r}. Only 127.0.0.1 / localhost / ::1 are allowed."
        )

    import uvicorn

    app = create_console_app(
        memory_home=memory_home,
        models_root=models_root,
        port=int(port),
    )
    url_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    url = f"http://{url_host}:{port}/?token={app.state.console_token}"
    print("=" * 72, flush=True)
    print("Persona Memory Local Console (Loopback Only · Offline by Default)", flush=True)
    print(f"Open URL: {url}", flush=True)
    print("=" * 72, flush=True)

    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    uvicorn.run(app, host=clean_host, port=int(port), log_level="warning")
