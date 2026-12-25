"""Comprehensive test suite for hajimi-memory (P0-2..P0-5, provenance, jobs, protocol, isolation)."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent.parent
PKG_ROOT = (
    PLUGIN_DIR.parent / "persona-memory"
    if (PLUGIN_DIR.parent / "persona-memory" / "persona_memory" / "bridge.py").is_file()
    else PLUGIN_DIR.parent.parent / "persona-memory"
)
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

from server.app_server import (
    ALL_TOOLS_WITH_UI,
    PANEL_APP_MIME_TYPE,
    PANEL_APP_URI,
    PUBLIC_TOOLS_NO_UI,
    PUBLIC_TOOLS_WITH_UI,
    HajimiAppServer,
    _read_bounded_line,
    serve_stdio_threaded,
)
from server.jobs import HajimiReadOnlyIpcServer, MaintenanceBarrier
from server.policy import (
    PolicyError,
    PrivateDataViolationError,
    ensure_hajimi_db_invariants,
)
from server.runtime_config import (
    HAJIMI_PROFILE_ID,
    RuntimeConfigError,
    build_hajimi_runtime_config,
    dpapi_protect_bytes,
    dpapi_unprotect_bytes,
    resolve_hajimi_memory_home,
    resolve_verified_workspace_file,
)
from server.service import HajimiMemoryService


def _make_service(tmp_dir: Path, workspace_dir: Path | None = None) -> tuple[HajimiMemoryService, HajimiAppServer]:
    mem_home = tmp_dir / "hajimi-home"
    ws_roots = [workspace_dir] if workspace_dir else [tmp_dir]
    runtime = build_hajimi_runtime_config(
        explicit_home=mem_home,
        explicit_workspace_roots=ws_roots,
        mode_override="offline",
        pkg_root=PKG_ROOT,
    )
    service = HajimiMemoryService(runtime)
    app = HajimiAppServer(service)
    return service, app


def _init_ui(app: HajimiAppServer, *, with_ui: bool = True) -> dict:
    params: dict = {"protocolVersion": "2025-11-25", "capabilities": {}}
    if with_ui:
        params["capabilities"]["extensions"] = {
            "io.modelcontextprotocol/ui": {"mimeTypes": [PANEL_APP_MIME_TYPE]}
        }
    resp = app.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params})
    if with_ui:
        page = app.handle_message({"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": PANEL_APP_URI}})
        html = page["result"]["contents"][0]["text"]
        app.test_capability = re.search(r"const PANEL_TOKEN = '([0-9a-f]{64})'", html)[1]
    return resp


def _call_tool(app: HajimiAppServer, name: str, args: dict | None = None, *, cid: str = "conv-test-1") -> tuple[bool, dict]:
    if name == "hajimi_app_rpc" and hasattr(app, "test_capability"):
        args = {"panel_token": app.test_capability, **(args or {})}
    resp = app.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": args or {},
                "_meta": {"antigravity.google/conversation_id": cid},
            },
        }
    )
    assert resp is not None and "result" in resp, f"Unexpected RPC response: {resp}"
    res = resp["result"]
    is_err = bool(res.get("isError"))
    payload = res.get("structuredContent") or json.loads(res["content"][0]["text"])
    return is_err, payload


class TestHajimiIsolationAndRuntimeConfig(unittest.TestCase):
    def test_p02_rejects_private_agent_data_overlap_and_unexpanded_vars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            private_root = fake_home / ".gemini" / "config" / "agent-data"
            (private_root / "persona-memory").mkdir(parents=True)

            with self.assertRaises(RuntimeConfigError):
                resolve_hajimi_memory_home(
                    explicit_home=private_root / "persona-memory",
                    home_dir=fake_home,
                )
            with self.assertRaises(RuntimeConfigError):
                resolve_hajimi_memory_home(
                    explicit_home=private_root / "hajimi-nested",
                    home_dir=fake_home,
                )
            with self.assertRaises(RuntimeConfigError):
                resolve_hajimi_memory_home(
                    env={"HAJIMI_MEMORY_HOME": "${PLUGIN_DATA}"},
                    home_dir=fake_home,
                )
            with self.assertRaises(RuntimeConfigError):
                resolve_hajimi_memory_home(
                    explicit_home=r"\\server\share\hajimi",
                    home_dir=fake_home,
                )
            # Ignores PERSONA_MEMORY_HOME and uses default plugin_data/hajimi-memory
            resolved = resolve_hajimi_memory_home(
                env={"PERSONA_MEMORY_HOME": str(private_root / "persona-memory")},
                home_dir=fake_home,
            )
            self.assertEqual(
                resolved,
                (fake_home / ".gemini" / "antigravity" / "plugin_data" / "hajimi-memory").resolve(),
            )

    def test_p02_cli_plugin_data_shares_canonical_desktop_home(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td).resolve()
            desktop_home = fake_home / ".gemini" / "antigravity" / "plugin_data" / "hajimi-memory"
            cli_home = fake_home / ".gemini" / "antigravity-cli" / "plugin_data" / "hajimi-memory"

            for key in ("PLUGIN_DATA", "HAJIMI_MEMORY_HOME"):
                for raw in (str(cli_home), cli_home.as_posix(), cli_home.as_posix() + "/"):
                    resolved = resolve_hajimi_memory_home(env={key: raw}, home_dir=fake_home)
                    self.assertEqual(resolved, desktop_home)

            # Explicit --memory-home still respects the caller's exact path
            explicit = resolve_hajimi_memory_home(explicit_home=cli_home, env={}, home_dir=fake_home)
            self.assertEqual(explicit, cli_home)

            # Traversal disguised as cli_home must fail closed instead of normalizing into desktop_home
            tricky = str(fake_home / ".gemini" / "antigravity-cli" / "plugin_data" / "x" / ".." / "hajimi-memory")
            with self.assertRaises(RuntimeConfigError):
                resolve_hajimi_memory_home(env={"PLUGIN_DATA": tricky}, home_dir=fake_home)

            # Normalized path still enforces PERSONA_MEMORY_HOME disjointness
            with self.assertRaises(RuntimeConfigError):
                resolve_hajimi_memory_home(
                    env={"PLUGIN_DATA": str(cli_home), "PERSONA_MEMORY_HOME": str(desktop_home)},
                    home_dir=fake_home,
                )

    def test_p02_tech_demotion_permanently_false(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = build_hajimi_runtime_config(
                explicit_home=Path(td) / "home",
                mode_override="offline",
                pkg_root=PKG_ROOT,
            )
            self.assertEqual(rt.profile.profile_id, HAJIMI_PROFILE_ID)
            self.assertFalse(rt.profile.tech_demotion)

    def test_dpapi_roundtrip_on_windows(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows DPAPI only")
        secret = b'{"authorized_origin":"https://api.example.com"}'
        blob = dpapi_protect_bytes(secret)
        self.assertIsNotNone(blob)
        self.assertNotIn("example.com", blob or "")
        plain = dpapi_unprotect_bytes(blob or "")
        self.assertEqual(plain, secret)

    def test_workspace_file_uri_verification_blocks_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            outside = Path(td) / "outside"
            (ws / "proj").mkdir(parents=True)
            outside.mkdir(parents=True)
            good = ws / "proj" / "demo.py"
            good.write_text("print('ok')\n", encoding="utf-8")
            secret = outside / "secret.txt"
            secret.write_text("nope\n", encoding="utf-8")

            roots = (ws.resolve(),)
            ok_rel = resolve_verified_workspace_file("proj/demo.py#L1-L5", roots)
            self.assertTrue(ok_rel["openable"])
            self.assertTrue((ok_rel["uri"] or "").startswith("file:///"))

            ok_abs = resolve_verified_workspace_file(str(good), roots)
            self.assertTrue(ok_abs["openable"])

            for bad in [
                "../outside/secret.txt",
                str(secret),
                r"\\evil-host\share\a.py",
                "proj/demo.py:ads_stream",
                "proj/CON.txt",
                "proj/%2e%2e/outside/secret.txt",
                "file://evil-host/share/demo.py",
            ]:
                res = resolve_verified_workspace_file(bad, roots)
                self.assertFalse(res["openable"], f"Should reject {bad!r}: {res}")
                self.assertIsNone(res["uri"])


class TestHajimiSovereignMemoryAndSecurity(unittest.TestCase):
    def test_schema_contract_3_eager_7_lazy_1_app_only_and_zero_anyof(self) -> None:
        self.assertEqual(len(PUBLIC_TOOLS_WITH_UI), 10)
        self.assertEqual(len(ALL_TOOLS_WITH_UI), 11)
        eager = [t["name"] for t in PUBLIC_TOOLS_WITH_UI if (t.get("_meta") or {}).get("antigravity/alwaysLoad") is True]
        lazy = [t["name"] for t in PUBLIC_TOOLS_WITH_UI if (t.get("_meta") or {}).get("antigravity/alwaysLoad") is not True]
        self.assertEqual(eager, ["hajimi_memory_boot", "hajimi_memory_search", "hajimi_memory_read"])
        self.assertCountEqual(lazy, [
            "hajimi_open_panel", "hajimi_memory_remember", "hajimi_memory_revise",
            "hajimi_memory_purge", "hajimi_memory_maintain", "hajimi_memory_config",
            "hajimi_memory_candidates",
        ])
        panel_meta = {
            "ui": {"resourceUri": PANEL_APP_URI},
            "ui/resourceUri": PANEL_APP_URI,
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "哈基米记忆屋", "hideFloatingComposer": True},
                    {"type": "global", "title": "哈基米记忆屋"},
                ]
            },
        }
        for tools, ui in ((PUBLIC_TOOLS_WITH_UI, True), (PUBLIC_TOOLS_NO_UI, False)):
            self.assertCountEqual([tool["name"] for tool in tools], eager + lazy)
            for tool in tools:
                if tool["name"] in eager:
                    self.assertEqual(tool["_meta"], {"antigravity/alwaysLoad": True})
                    self.assertIs(tool["_meta"]["antigravity/alwaysLoad"], True)
                elif ui and tool["name"] == "hajimi_open_panel":
                    self.assertEqual(tool["_meta"], panel_meta)
                else:
                    self.assertNotIn("_meta", tool)
        app_tool = next(t for t in ALL_TOOLS_WITH_UI if t["name"] == "hajimi_app_rpc")
        self.assertEqual(app_tool["_meta"], {"ui": {"visibility": ["app"]}})
        for tool in ALL_TOOLS_WITH_UI + PUBLIC_TOOLS_NO_UI:
            raw = json.dumps(tool["inputSchema"], ensure_ascii=False)
            self.assertNotIn('"anyOf"', raw, f"anyOf found in {tool['name']}")
            self.assertNotIn('""', raw.replace('"description": ""', ""), f"empty enum in {tool['name']}")
            self.assertNotIn('"private"', raw, f"'private' leaked into schema of {tool['name']}")

    def test_no_ui_panel_returns_state_without_claiming_to_open(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, app = _make_service(Path(td))
            _init_ui(app, with_ui=False)
            tools = app.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
            self.assertEqual(tools, PUBLIC_TOOLS_NO_UI)
            panel = next(t for t in tools if t["name"] == "hajimi_open_panel")
            self.assertIn("不支持 UI", panel["description"])
            is_err, payload = _call_tool(app, "hajimi_open_panel", {"tab": "library"})
            self.assertFalse(is_err)
            self.assertIs(payload["opened"], False)
            self.assertIs(payload["ui_available"], False)
            self.assertIn("未打开", payload["message"])
            self.assertIn("db_state", payload)
            self.assertIn("panel_view_state", payload)
            self.assertIn("session_scope", payload)

    def test_p05_no_private_everywhere_including_sqlite_triggers_and_ipc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svc, app = _make_service(Path(td))
            _init_ui(app, with_ui=True)

            # 1. Model tool & App RPC reject kind='private'
            is_err, payload = _call_tool(
                app,
                "hajimi_memory_remember",
                {"name": "p1", "content": "nope", "when_to_read": "never", "kind": "private"},
            )
            self.assertTrue(is_err)
            self.assertIn("private", payload["error"]["message"].lower())

            is_err_rpc, _ = _call_tool(
                app,
                "hajimi_app_rpc",
                {"action": "create_memory", "payload": {"name": "p2", "content": "x", "when_to_read": "y", "kind": "private"}},
            )
            self.assertTrue(is_err_rpc)

            # 2. Raw SQLite INSERT/UPDATE trigger blocks kind='private' directly at DB layer
            conn = sqlite3.connect(str(svc.runtime.profile.db_path))
            try:
                with self.assertRaises(sqlite3.IntegrityError) as ctx:
                    conn.execute(
                        "INSERT INTO memories (name, content, cue_text, kind, world, content_hash, created_at, updated_at) "
                        "VALUES ('raw_p', 'secret', 'cue', 'private', 'daily', 'h1', '2026-12-18T00:00:00Z', '2026-12-18T00:00:00Z')"
                    )
                self.assertIn("HAJIMI_PRIVATE_FORBIDDEN", str(ctx.exception))
            finally:
                conn.close()

            # 3. Proactive config rejects allow_private
            is_err_pro, _ = _call_tool(
                app,
                "hajimi_app_rpc",
                {"action": "config_set_proactive", "payload": {"mode": "inject", "allow_private": True}},
            )
            self.assertTrue(is_err_pro)

            # 4. IPC Server rejects allow_private: true outright
            ipc = HajimiReadOnlyIpcServer(svc.bridge, svc.runtime)
            raw_resp = ipc.dispatch_request(
                json.dumps(
                    {
                        "op": "peek_related",
                        "profile_id": HAJIMI_PROFILE_ID,
                        "auth_token": ipc.auth_token,
                        "query": "test query",
                        "allow_private": True,
                    }
                ).encode("utf-8")
            )
            ipc_resp = json.loads(raw_resp.decode("utf-8"))
            self.assertFalse(ipc_resp["ok"])
            self.assertEqual(ipc_resp["error"], "private_forbidden")

    def test_engineering_provenance_no_tech_demotion_and_readonly_simulator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            (ws / "repo").mkdir(parents=True)
            src_file = ws / "repo" / "wal_fix.py"
            src_file.write_text("# wal fix\n", encoding="utf-8")

            svc, app = _make_service(Path(td), workspace_dir=ws)
            _init_ui(app, with_ui=True)

            # Create two technical memories in different projects
            err1, c1 = _call_tool(
                app,
                "hajimi_memory_remember",
                {
                    "name": "SQLite WAL 备份锁排查结论",
                    "content": "修复 SQLite WAL 备份并发锁冲突：使用 BEGIN IMMEDIATE 与 maintenance_lock，详见 repo/wal_fix.py。",
                    "when_to_read": "排查 SQLite WAL 锁冲突或备份恢复并发问题时读取",
                    "kind": "reflection",
                    "world": "work",
                    "tags": ["sqlite", "wal", "root-cause"],
                    "project": "demo-project",
                    "file_refs": ["repo/wal_fix.py"],
                    "git_commit": "3e9063c",
                    "verification_status": "verified",
                    "verified_at": "2026-12-18",
                },
            )
            self.assertFalse(err1, c1)
            self.assertEqual(c1["ext"]["project"], "demo-project")
            self.assertEqual(c1["ext"]["verification_status"], "verified")

            err2, c2 = _call_tool(
                app,
                "hajimi_memory_remember",
                {
                    "name": "另一个项目的 SQLite 笔记",
                    "content": "SQLite WAL 基础配置参考。",
                    "when_to_read": "查阅其他项目 SQLite WAL 配置时读取",
                    "kind": "episode",
                    "world": "work",
                    "project": "other-repo",
                    "verification_status": "stale",
                },
            )
            self.assertFalse(err2, c2)

            # Search with project boost (cross-project still visible, matching project boosted)
            err_s, sr = _call_tool(
                app,
                "hajimi_memory_search",
                {"query": "SQLite WAL 备份", "project": "demo-project", "limit": 5},
            )
            self.assertFalse(err_s, sr)
            self.assertFalse(sr["tech_demotion"])
            self.assertGreaterEqual(len(sr["results"]), 2)
            self.assertEqual(sr["results"][0]["id"], c1["id"])
            self.assertEqual(sr["results"][0]["tech_demotion"], 0.0)
            self.assertGreater(sr["results"][0]["project_boost"], 0.0)

            # Panel read-only get_memory resolves workspace file URI and NEVER pollutes fresh session seen
            err_g, gm = _call_tool(
                app, "hajimi_app_rpc", {"action": "get_memory", "payload": {"memory_id": c1["id"]}}, cid="conv-panel-ro"
            )
            self.assertFalse(err_g, gm)
            refs = gm["memory"]["verified_file_refs"]
            self.assertTrue(any(r["openable"] and r["display"] == "repo/wal_fix.py" for r in refs))
            self.assertEqual(svc.bridge._get_seen("antigravity:hajimi:conv-panel-ro"), [])

            # Simulator explains scores without touching seen
            err_sim, sim = _call_tool(
                app,
                "hajimi_app_rpc",
                {"action": "simulate_recall", "payload": {"query": "SQLite WAL 备份锁", "project": "demo-project"}},
                cid="conv-panel-ro",
            )
            self.assertFalse(err_sim, sim)
            self.assertEqual(sim["tech_demotion"], 0.0)
            self.assertTrue(len(sim["explained_candidates"]) >= 1)
            self.assertEqual(svc.bridge._get_seen("antigravity:hajimi:conv-panel-ro"), [])

    def test_p04_two_phase_purge_and_irreversible_tombstone_survives_old_backup_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svc, app = _make_service(Path(td))
            _init_ui(app, with_ui=True)

            # Create A and B
            _, m_a = _call_tool(
                app,
                "hajimi_memory_remember",
                {"name": "待彻底遗忘的旧结论A", "content": "旧方案A已经废弃，绝不可复活。", "when_to_read": "旧方案A", "world": "work"},
            )
            _, m_b = _call_tool(
                app,
                "hajimi_memory_remember",
                {"name": "保留的核心结论B", "content": "新方案B持续有效。", "when_to_read": "新方案B", "world": "work"},
            )

            # Create backup BEFORE purging A
            err_bk, bk = _call_tool(app, "hajimi_memory_maintain", {"action": "backup_create"})
            self.assertFalse(err_bk, bk)
            bk_name = bk["filename"]

            # Phase 1 purge -> issues confirm_token
            err_p1, p1 = _call_tool(app, "hajimi_memory_purge", {"id_or_name": str(m_a["id"])})
            self.assertFalse(err_p1, p1)
            self.assertTrue(p1["needs_confirmation"])
            token = p1["confirm_token"]

            # Wrong token fails
            err_bad, _ = _call_tool(
                app, "hajimi_memory_purge", {"id_or_name": str(m_a["id"]), "confirm_token": "hjm_cfm_wrong"}
            )
            self.assertTrue(err_bad)

            # Phase 2 purge with valid token succeeds & records out-of-DB tombstone
            err_p2, p2 = _call_tool(
                app, "hajimi_memory_purge", {"id_or_name": str(m_a["id"]), "confirm_token": token}
            )
            self.assertFalse(err_p2, p2)
            self.assertTrue(p2["irreversible_tombstone_logged"])
            self.assertTrue(svc.runtime.tombstone_log_path.is_file())

            # Reusing the single-use token fails
            err_reuse, _ = _call_tool(
                app, "hajimi_memory_purge", {"id_or_name": str(m_b["id"]), "confirm_token": token}
            )
            self.assertTrue(err_reuse)

            # Restore the OLD backup (which still contained A!) -> two-phase confirm
            err_r1, r1 = _call_tool(
                app, "hajimi_memory_maintain", {"action": "backup_restore", "backup_filename": bk_name}
            )
            self.assertFalse(err_r1, r1)
            self.assertTrue(r1["needs_confirmation"])

            err_r2, r2 = _call_tool(
                app,
                "hajimi_memory_maintain",
                {"action": "backup_restore", "backup_filename": bk_name, "confirm_token": r1["confirm_token"]},
            )
            self.assertFalse(err_r2, r2)
            self.assertIn(m_a["id"], r2["tombstone_replay"]["suppressed_resurrected_ids"])

            # Verify A did NOT resurrect while B is intact!
            _, listed = _call_tool(app, "hajimi_memory_maintain", {"action": "list"})
            names = [it["name"] for it in listed["items"]]
            self.assertNotIn("待彻底遗忘的旧结论A", names)
            self.assertIn("保留的核心结论B", names)

    def test_p05_restore_rejects_backup_containing_private_row(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svc, app = _make_service(Path(td))
            _init_ui(app, with_ui=True)
            _, bk = _call_tool(app, "hajimi_memory_maintain", {"action": "backup_create"})
            poisoned = svc.runtime.profile.backups_dir / "poisoned-backup.db"
            shutil.copy2(svc.runtime.profile.backups_dir / bk["filename"], poisoned)

            # Drop trigger inside the poisoned backup and inject a private row
            conn = sqlite3.connect(str(poisoned))
            try:
                conn.execute("DROP TRIGGER IF EXISTS trg_hajimi_no_private_insert")
                conn.execute(
                    "INSERT INTO memories (name, content, cue_text, kind, world, content_hash, created_at, updated_at) "
                    "VALUES ('secret_row', 'leaked', 'cue', 'private', 'daily', 'hp1', '2026-12-18T00:00:00Z', '2026-12-18T00:00:00Z')"
                )
                conn.commit()
            finally:
                conn.close()

            _, r1 = _call_tool(
                app, "hajimi_memory_maintain", {"action": "backup_restore", "backup_filename": "poisoned-backup.db"}
            )
            is_err, err_body = _call_tool(
                app,
                "hajimi_memory_maintain",
                {"action": "backup_restore", "backup_filename": "poisoned-backup.db", "confirm_token": r1["confirm_token"]},
            )
            self.assertTrue(is_err)
            self.assertIn("private", err_body["error"]["message"].lower())

    def test_p03_credential_boundary_and_non_ui_client_hides_app_rpc(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svc, app = _make_service(Path(td))

            # Non-UI client (e.g., agy CLI): app_rpc hidden in tools/list and rejected on direct call
            _init_ui(app, with_ui=False)
            tlist = app.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tool_names = [t["name"] for t in tlist["result"]["tools"]]
            self.assertNotIn("hajimi_app_rpc", tool_names)
            is_err_noui, body_noui = _call_tool(app, "hajimi_app_rpc", {"action": "status"})
            self.assertTrue(is_err_noui)
            self.assertEqual(body_noui["error"]["code"], "UiCapabilityRequired")

            # Model CANNOT enable external_api before UI authorizes an endpoint
            is_err_ext, _ = _call_tool(
                app, "hajimi_memory_config", {"action": "set_digest", "digest_mode": "external_api"}
            )
            self.assertTrue(is_err_ext)

            # Model CAN configure subagent mode and proactive mode
            is_err_sub, sub_res = _call_tool(
                app, "hajimi_memory_config", {"action": "set_digest", "digest_mode": "subagent", "trigger_turns": 6}
            )
            self.assertFalse(is_err_sub, sub_res)
            self.assertEqual(sub_res["digest"]["config"]["mode"], "subagent")

            # A different client must start a new transport, never upgrade the CLI in place.
            app = HajimiAppServer(svc)
            _init_ui(app, with_ui=True)
            test_secret = "sk-hajimi-super-secret-9988776655"
            is_err_ui, ui_res = _call_tool(
                app,
                "hajimi_app_rpc",
                {
                    "action": "config_set_digest",
                    "payload": {
                        "mode": "external_api",
                        "api_base_url": "http://127.0.0.1:11434/v1",
                        "api_model": "qwen3:8b",
                        "api_key": test_secret,
                    },
                },
            )
            self.assertFalse(is_err_ui, ui_res)
            self.assertNotIn(test_secret, json.dumps(ui_res, ensure_ascii=False))

            # Redaction scrubs test_secret from memory outputs and markdown exports
            _call_tool(
                app,
                "hajimi_memory_remember",
                {
                    "name": "脱敏验证条目",
                    "content": f"测试脱敏守卫：包含 {test_secret} 的正文必须被抹除。",
                    "when_to_read": "测试脱敏",
                },
            )
            _, md = _call_tool(app, "hajimi_app_rpc", {"action": "export_markdown", "payload": {}})
            self.assertNotIn(test_secret, md["markdown"])

    def test_snapshot_protection_and_panel_view_state_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, app = _make_service(Path(td))
            _init_ui(app, with_ui=True)

            # Before UI reports, open_panel strictly reports pending
            err_op1, op1 = _call_tool(app, "hajimi_open_panel", {"tab": "graph"})
            self.assertFalse(err_op1, op1)
            self.assertEqual(op1["panel_view_state"]["status"], "pending")
            self.assertTrue(op1["navigation_command"]["requested"])
            self.assertEqual(op1["navigation_command"]["tab"], "graph")

            # After UI reports sync_view_state, open_panel sees synced state cleanly
            _, sync_res = _call_tool(
                app,
                "hajimi_app_rpc",
                {
                    "action": "sync_view_state",
                    "payload": {"tab": "library", "query": "SQLite", "selected_ids": [1], "pinned_ids": [1], "view_revision": 3},
                },
            )
            self.assertEqual(sync_res["panel_view_state"]["status"], "synced")
            _, op2 = _call_tool(app, "hajimi_open_panel", {})
            self.assertEqual(op2["panel_view_state"]["status"], "synced")
            self.assertEqual(op2["panel_view_state"]["query"], "SQLite")
            self.assertFalse(op2["navigation_command"]["requested"])

            # Snapshot safety: full replace auto-captures snapshot; silent close-snapshot revise is blocked
            _, created = _call_tool(
                app,
                "hajimi_memory_remember",
                {"name": "重要锚点", "content": "原始正文 V1", "when_to_read": "核心锚点", "boot": True},
            )
            err_rev1, rev1 = _call_tool(
                app,
                "hajimi_memory_revise",
                {"id_or_name": str(created["id"]), "new_content": "修改后的正文 V2"},
            )
            self.assertFalse(err_rev1, rev1)
            self.assertTrue(rev1["capture_snapshot"])

            # Closing snapshot while pending snapshot exists MUST fail unless overwrite_pending_snapshot=True
            err_rev2, _ = _call_tool(
                app,
                "hajimi_memory_revise",
                {
                    "id_or_name": str(created["id"]),
                    "append": "补充一句话",
                    "capture_snapshot_mode": "false",
                },
            )
            self.assertTrue(err_rev2)

            # Rollback restores V1 cleanly
            _, rb = _call_tool(
                app, "hajimi_memory_maintain", {"action": "rollback_review", "memory_id": created["id"]}
            )
            self.assertEqual(rb["action"], "rolled_back")
            _, read_back = _call_tool(app, "hajimi_memory_read", {"ids_or_names": [str(created["id"])]})
            self.assertEqual(read_back["memories"][0]["content"], "原始正文 V1")

    def test_bounded_line_reader_and_threaded_stdio_loop(self) -> None:
        oversized = io.BytesIO(b"x" * 200 + b"\n" + b'{"ok":1}\n')
        line1, over1 = _read_bounded_line(oversized, max_bytes=64)
        self.assertTrue(over1)
        self.assertEqual(line1, b"")
        line2, over2 = _read_bounded_line(oversized, max_bytes=64)
        self.assertFalse(over2)
        self.assertEqual(line2, b'{"ok":1}\n')

        with tempfile.TemporaryDirectory() as td:
            _, app = _make_service(Path(td))
            reqs = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": [PANEL_APP_MIME_TYPE]}}},
                    },
                },
                {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": PANEL_APP_URI}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "hajimi_memory_boot", "arguments": {}}},
            ]
            in_buf = io.BytesIO(("\n".join(json.dumps(r) for r in reqs) + "\n").encode("utf-8"))
            out_buf = io.BytesIO()
            serve_stdio_threaded(app, in_stream=in_buf, out_stream=out_buf, max_workers=4)
            lines = [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
            by_id = {m["id"]: m for m in lines}
            self.assertEqual(set(by_id.keys()), {1, 2, 3, 4})
            self.assertIn("哈基米记忆屋", by_id[3]["result"]["contents"][0]["text"])
            boot_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
            self.assertTrue(boot_payload["ok"])
            self.assertFalse(boot_payload["tech_demotion"])
            self.assertFalse(boot_payload["private_allowed"])
            self.assertIn("哈基米记忆库简明索引", boot_payload["protocol_hint"])

    def test_maintenance_barrier_excludes_concurrent_shared_and_exclusive(self) -> None:
        barrier = MaintenanceBarrier()
        order: list[str] = []
        entered_shared = threading.Event()
        release_shared = threading.Event()

        def _reader() -> None:
            with barrier.shared(timeout_sec=2.0):
                order.append("shared_in")
                entered_shared.set()
                release_shared.wait(timeout=2.0)
                order.append("shared_out")

        def _writer() -> None:
            entered_shared.wait(timeout=2.0)
            with barrier.exclusive(timeout_sec=2.0):
                order.append("exclusive_in")
                order.append("exclusive_out")

        t1 = threading.Thread(target=_reader)
        t2 = threading.Thread(target=_writer)
        t1.start()
        t2.start()
        entered_shared.wait(timeout=2.0)
        time.sleep(0.05)
        release_shared.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        self.assertEqual(order, ["shared_in", "shared_out", "exclusive_in", "exclusive_out"])

    def test_compact_llm_wire_payload_preserves_panel_rpc_full_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, app = _make_service(Path(td))
            _init_ui(app, with_ui=True)
            for idx in range(5):
                err, _ = _call_tool(
                    app,
                    "hajimi_memory_remember",
                    {
                        "name": f"核心锚点_{idx + 1}",
                        "content": f"工程锚点 {idx + 1}：" + "保留完整架构结论与验证记录。" * 10,
                        "when_to_read": f"开场加载锚点 {idx + 1}",
                        "kind": "episode",
                        "world": "work",
                        "boot": True,
                        "project": "hajimi-memory",
                        "file_refs": ["README.md"],
                        "verification_status": "verified",
                        "confidence": "inferred" if idx == 1 else "confirmed",
                        "force": True,
                    },
                )
                self.assertFalse(err)
            err_e, extra = _call_tool(
                app,
                "hajimi_memory_remember",
                {
                    "name": "增量排查笔记",
                    "content": "修复 MCP 输出体积超限截断。",
                    "when_to_read": "排查 MCP 截断时",
                    "kind": "reflection",
                    "world": "work",
                    "force": True,
                },
            )
            self.assertFalse(err_e)
            boot_resp = app.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": {"name": "hajimi_memory_boot", "arguments": {}},
                }
            )
            raw_text = boot_resp["result"]["content"][0]["text"]
            self.assertNotIn("\n  ", raw_text)
            self.assertLess(len(raw_text.encode("utf-8")), 8000)
            boot = json.loads(raw_text)
            self.assertEqual(len(boot["boot_nodes"]), 5)
            n0 = boot["boot_nodes"][0]
            self.assertNotIn("when_to_read", n0)
            self.assertNotIn("cue_text", n0["meta"])
            self.assertNotIn("valid_from", n0["meta"])
            self.assertNotIn("file_refs", n0.get("ext", {}))
            self.assertEqual(n0["ext"]["project"], "hajimi-memory")
            self.assertEqual(n0["ext"]["verification_status"], "verified")
            self.assertEqual(boot["boot_nodes"][1]["meta"]["confidence"], "inferred")
            recent_ids = [r["id"] for r in boot["recent_memories"]]
            self.assertEqual(recent_ids, [extra["id"]])
            self.assertIn("哈基米记忆库简明索引", boot["protocol_hint"])
            self.assertLess(len(boot["protocol_hint"].encode("utf-8")), 1000)

            # Panel RPC (include_structured=True) must keep full unpruned fields!
            rpc_resp = app.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "tools/call",
                    "params": {
                        "name": "hajimi_app_rpc",
                        "arguments": {
                            "panel_token": app.test_capability,
                            "action": "get_memory",
                            "payload": {"memory_id": boot["boot_nodes"][0]["id"]},
                        },
                    },
                }
            )
            sc_mem = rpc_resp["result"]["structuredContent"]["memory"]
            self.assertIn("when_to_read", sc_mem)
            self.assertIn("file_refs", sc_mem["ext"])
            self.assertIn("cue_text", sc_mem["meta"])


if __name__ == "__main__":
    unittest.main()
