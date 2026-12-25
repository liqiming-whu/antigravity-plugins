"""Tests for the Antigravity sidebar MCP App plugin (`persona-memory-console`)."""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_SERVER_DIR = PKG_ROOT / "console_app"
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))
if str(PLUGIN_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_SERVER_DIR))

from app_server import (  # noqa: E402
    MCP_APPS_EXTENSION_ID,
    PANEL_APP_MIME_TYPE,
    PANEL_APP_URI,
    PersonaConsoleAppServer,
)
from persona_memory.bridge import PersonaMemoryBridge  # noqa: E402
from persona_memory.config import (  # noqa: E402
    ProfileConfig,
    default_models_root,
    save_profile_to_registry,
)


def _forbid_network(*args, **kwargs):
    raise AssertionError(f"Outbound HTTP attempted during MCP App test: {args} {kwargs}")


class McpAppConsoleTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pm_mcp_app_test_")
        self.home = Path(self._tmp.name)
        self.models_root = default_models_root()
        self._orig_profiles_env = os.environ.pop("PERSONA_MEMORY_PROFILES_FILE", None)

        for pid, name in (("alpha", "角色甲"), ("beta", "角色乙")):
            prof = ProfileConfig(
                profile_id=pid,
                display_name=name,
                mode="offline",
                memory_home=self.home,
                models_root=self.models_root,
            )
            save_profile_to_registry(prof)
            PersonaMemoryBridge(prof).ensure_initialized()

        self.server = PersonaConsoleAppServer(
            memory_home=self.home,
            models_root=self.models_root,
            panel_html_path=PLUGIN_SERVER_DIR / "panel.html",
        )

    def tearDown(self) -> None:
        if self._orig_profiles_env is not None:
            os.environ["PERSONA_MEMORY_PROFILES_FILE"] = self._orig_profiles_env
        self._tmp.cleanup()

    def _init_ui(self) -> dict:
        resp = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {
                        "extensions": {
                            MCP_APPS_EXTENSION_ID: {
                                "mimeTypes": [PANEL_APP_MIME_TYPE],
                            }
                        }
                    },
                },
            }
        )
        self.assertIsNotNone(resp)
        self.assertNotIn("error", resp)
        return resp["result"]

    def test_sep1865_handshake_visibility_entrypoints_and_schema_hygiene(self) -> None:
        # 1. Non-UI client does NOT receive app-only tools or ui:// resources
        non_ui = PersonaConsoleAppServer(
            memory_home=self.home,
            models_root=self.models_root,
            panel_html_path=PLUGIN_SERVER_DIR / "panel.html",
        )
        non_ui.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        non_ui_tools = non_ui.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        self.assertEqual([t["name"] for t in non_ui_tools], ["pm_open_console"])
        self.assertNotIn("_meta", non_ui_tools[0])
        self.assertIn("不支持 UI", non_ui_tools[0]["description"])
        result = non_ui.handle_message({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "pm_open_console", "arguments": {}},
        })["result"]
        self.assertEqual(result["structuredContent"], {
            "ok": True, "opened": False, "ui_available": False,
            "offline_policy": "offline-by-default-opt-in-external-digest",
        })
        self.assertIn("未打开", result["content"][0]["text"])
        blocked = non_ui.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "pm_app_rpc", "arguments": {"action": "pm_app_list_profiles", "payload": {}}},
            }
        )["result"]
        self.assertTrue(blocked["isError"])

        # 2. UI-capable Antigravity host receives entrypoints, resource, and single multiplexed app-only RPC
        init_res = self._init_ui()
        self.assertIn("resources", init_res["capabilities"])
        self.assertIn(MCP_APPS_EXTENSION_ID, init_res["capabilities"]["extensions"])

        tools = self.server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["pm_open_console", "pm_app_rpc"])
        self.assertLessEqual(len(tools), 20)
        open_tool = next(t for t in tools if t["name"] == "pm_open_console")
        self.assertEqual(open_tool["_meta"]["ui"]["resourceUri"], PANEL_APP_URI)
        eps = open_tool["_meta"]["com.google.antigravity/ui"]["entrypoints"]
        self.assertEqual({e["type"] for e in eps}, {"aux_pane", "global"})

        # Every non-open tool MUST be strictly app-only (hidden from LLM)
        app_tools = [t for t in tools if t["name"] != "pm_open_console"]
        self.assertEqual(len(app_tools), 1)
        rpc_actions = app_tools[0]["inputSchema"]["properties"]["action"]["enum"]
        self.assertEqual(len(rpc_actions), 27)
        self.assertIn("pm_app_update_proactive_settings", rpc_actions)
        self.assertIn("pm_app_update_digest_settings", rpc_actions)
        self.assertIn("pm_app_prepare_compact", rpc_actions)
        for t in tools:
            raw_schema = json.dumps(t["inputSchema"], ensure_ascii=False)
            self.assertNotIn('"anyOf"', raw_schema)
            self.assertNotIn('""', raw_schema)
            if t["name"] != "pm_open_console":
                self.assertEqual(t["_meta"]["ui"]["visibility"], ["app"])

        # Resource read returns valid HTML with syntactically valid inline JS
        res_read = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": PANEL_APP_URI},
            }
        )["result"]["contents"][0]
        self.assertEqual(res_read["mimeType"], PANEL_APP_MIME_TYPE)
        self.assertFalse(res_read["_meta"]["ui"]["prefersBorder"])
        html = res_read["text"]
        self.assertIn("ui/initialize", html)

        # Syntax check inline JS via node --check and ensure no blocked window.confirm call
        m = re.search(r"<script>([\s\S]*?)</script>", html)
        self.assertIsNotNone(m)
        js_src = m.group(1)
        self.assertNotIn("window.confirm", js_src)
        # v2.2.1 UI isolation & timeout invariants
        self.assertIn("RPC_TIMEOUT_MS = 130_000", js_src)
        self.assertIn("badge_only: true", js_src)
        self.assertIn("state.digestReady = false", js_src)
        self.assertIn("bindEpoch", js_src)
        self.assertNotIn("transcript_path: transcriptPath", js_src)
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
            tf.write(js_src)
            js_path = tf.name
        try:
            chk = subprocess.run(["node", "--check", js_path], capture_output=True, text=True, timeout=10)
            self.assertEqual(chk.returncode, 0, f"Inline JS syntax error: {chk.stderr}")
        finally:
            Path(js_path).unlink(missing_ok=True)

    def test_app_only_rpc_isolation_open_console_zero_leak_and_full_crud(self) -> None:
        with (
            mock.patch.object(urllib.request, "urlopen", side_effect=_forbid_network),
            mock.patch.object(http.client.HTTPConnection, "request", side_effect=_forbid_network),
            mock.patch.object(http.client.HTTPSConnection, "request", side_effect=_forbid_network),
        ):
            self._init_ui()

            def call(name: str, arguments: dict | None = None) -> dict:
                if name == "pm_open_console":
                    params = {"name": name, "arguments": arguments or {}}
                else:
                    params = {"name": "pm_app_rpc", "arguments": {"action": name, "payload": arguments or {}}}
                r = self.server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": params,
                    }
                )
                return r["result"]

            # Unknown action and non-object payload are strictly rejected
            bad_act = self.server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "pm_app_rpc", "arguments": {"action": "pm_app_nope", "payload": {}}},
                }
            )["result"]
            self.assertTrue(bad_act.get("isError"))
            bad_payload = self.server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {"name": "pm_app_rpc", "arguments": {"action": "pm_app_list_profiles", "payload": "bad"}},
                }
            )["result"]
            self.assertTrue(bad_payload.get("isError"))

            # Seed secrets into alpha and beta
            c_a = call(
                "pm_app_create_memory",
                {
                    "profile_id": "alpha",
                    "name": "甲专属秘密",
                    "content": "秘密内容 SECRET_ALPHA_441。",
                    "world": "daily",
                    "kind": "private",
                    "boot": True,
                },
            )
            self.assertFalse(c_a.get("isError"))
            cid_a = c_a["structuredContent"]["id"]

            c_b = call(
                "pm_app_create_memory",
                {
                    "profile_id": "beta",
                    "name": "乙专属秘密",
                    "content": "秘密内容 SECRET_BETA_882。",
                    "world": "daily",
                    "kind": "private",
                },
            )
            self.assertFalse(c_b.get("isError"))

            # pm_open_console MUST NEVER leak any character memory text into model-visible result
            opened = call("pm_open_console", {})
            self.assertIs(opened["structuredContent"]["opened"], True)
            opened_dump = json.dumps(opened, ensure_ascii=False)
            self.assertNotIn("SECRET_ALPHA_441", opened_dump)
            self.assertNotIn("SECRET_BETA_882", opened_dump)
            self.assertNotIn("甲专属秘密", opened_dump)

            # Cross-profile search isolation
            s_a = call("pm_app_search", {"profile_id": "alpha", "query": "SECRET_BETA_882", "mode": "keyword"})
            self.assertEqual(s_a["structuredContent"]["results"], [])

            # Revise + graph + conflicts + backups + purge via MCP App RPC
            rev = call(
                "pm_app_revise_memory",
                {
                    "profile_id": "alpha",
                    "concept_id": cid_a,
                    "expected_revision": 1,
                    "new_when_to_read": "更新后的触发书腰",
                },
            )
            self.assertFalse(rev.get("isError"))
            self.assertEqual(rev["structuredContent"]["revision"], 2)

            bk = call("pm_app_create_backup", {"profile_id": "alpha"})
            self.assertFalse(bk.get("isError"))

            purged = call(
                "pm_app_purge_memory",
                {
                    "profile_id": "alpha",
                    "concept_id": cid_a,
                    "confirm_name": "甲专属秘密",
                    "expected_revision": 2,
                },
            )
            self.assertFalse(purged.get("isError"))
            self.assertEqual(purged["structuredContent"]["action"], "purged")

            # Proactive / shadow settings per-profile isolation via app-only RPCs
            pro_a0 = call("pm_app_get_proactive_settings", {"profile_id": "alpha"})["structuredContent"]
            self.assertEqual(pro_a0["config"]["mode"], "off")
            pro_a1 = call(
                "pm_app_update_proactive_settings",
                {"profile_id": "alpha", "mode": "shadow", "min_score": 0.50, "budget_ms": 130},
            )["structuredContent"]
            self.assertEqual(pro_a1["config"]["mode"], "shadow")
            self.assertAlmostEqual(pro_a1["config"]["min_score"], 0.50, places=2)
            pro_b = call("pm_app_get_proactive_settings", {"profile_id": "beta"})["structuredContent"]
            self.assertEqual(pro_b["config"]["mode"], "off")
            rst = call("pm_app_reset_shadow_stats", {"profile_id": "alpha"})["structuredContent"]
            self.assertEqual(rst["shadow_stats"]["total_turns"], 0)

            # v2.2 auto-digest settings & direct_write_auto_approve isolation via pm_app_rpc
            dg0 = call("pm_app_get_digest_status", {"profile_id": "alpha"})["structuredContent"]
            self.assertEqual(dg0["config"]["mode"], "off")
            self.assertTrue(dg0["config"]["direct_write_auto_approve"])
            self.assertTrue(dg0["config"]["persona_can_review_candidates"])
            self.assertFalse(dg0["using_custom_prompt"])
            self.assertTrue(bool(dg0["default_prompt"]))
            dg1 = call(
                "pm_app_update_digest_settings",
                {
                    "profile_id": "alpha",
                    "mode": "subagent",
                    "trigger_every_turns": 8,
                    "subagent_model": "flash",
                    "persona_can_review_candidates": False,
                    "api_base_url": "http://127.0.0.1:11434/v1",
                    "api_model": "qwen2.5:7b",
                    "custom_prompt": "重点提炼{display_name}与用户的日常约定和情绪细节。",
                },
            )["structuredContent"]
            self.assertEqual(dg1["config"]["mode"], "subagent")
            self.assertEqual(dg1["config"]["trigger_every_turns"], 8)
            self.assertFalse(dg1["config"]["persona_can_review_candidates"])
            self.assertTrue(dg1["using_custom_prompt"])
            self.assertIn("日常约定", dg1["config"]["custom_prompt"])
            dg_b = call("pm_app_get_digest_status", {"profile_id": "beta"})["structuredContent"]
            self.assertEqual(dg_b["config"]["mode"], "off")
            self.assertTrue(dg_b["config"]["persona_can_review_candidates"])
            self.assertFalse(dg_b["using_custom_prompt"])
            dg_reset = call(
                "pm_app_update_digest_settings",
                {"profile_id": "alpha", "reset_custom_prompt": True},
            )["structuredContent"]
            self.assertFalse(dg_reset["using_custom_prompt"])
            self.assertEqual(dg_reset["config"]["custom_prompt"], "")

            # v2.2.1 strict validation: badge_only, strict bools, unknown keys, prompt cap, executor & transcript_path guard
            badge = call("pm_app_get_digest_status", {"profile_id": "alpha", "badge_only": True})["structuredContent"]
            self.assertEqual(badge["mode"], "subagent")
            self.assertFalse(badge["persona_can_review_candidates"])
            self.assertNotIn("sessions", badge)

            bad_bool = call("pm_app_update_digest_settings", {"profile_id": "alpha", "auto_apply": "false"})
            self.assertTrue(bad_bool.get("isError"))
            for bad in ("true", 1, None):
                bad_review_bool = call(
                    "pm_app_update_digest_settings",
                    {"profile_id": "alpha", "persona_can_review_candidates": bad},
                )
                self.assertTrue(bad_review_bool.get("isError"))
            # R2 P1-02: strict bool validation across non-digest RPCs + contradictory key ops
            self.assertTrue(
                call("pm_app_create_memory", {"profile_id": "alpha", "name": "x", "content": "y", "boot": "false"}).get("isError")
            )
            self.assertTrue(
                call("pm_app_list_memories", {"profile_id": "alpha", "include_archived": "false"}).get("isError")
            )
            self.assertTrue(
                call(
                    "pm_app_update_digest_settings",
                    {"profile_id": "alpha", "clear_api_key": True, "api_key": "sk-contradict"},
                ).get("isError")
            )
            bad_field = call("pm_app_update_digest_settings", {"profile_id": "alpha", "evil_extra": 1})
            self.assertTrue(bad_field.get("isError"))
            bad_prompt = call("pm_app_update_digest_settings", {"profile_id": "alpha", "custom_prompt": "a" * 4001})
            self.assertTrue(bad_prompt.get("isError"))
            bad_exec = call("pm_app_run_digest_now", {"profile_id": "beta", "executor": "bogus"})
            self.assertTrue(bad_exec.get("isError"))
            bad_tp = call(
                "pm_app_run_digest_now",
                {"profile_id": "beta", "executor": "external_api", "transcript_path": "C:/evil/transcript.jsonl"},
            )
            self.assertTrue(bad_tp.get("isError"))
            # mode=off MUST skip without outbound HTTP
            off_run = call("pm_app_run_digest_now", {"profile_id": "beta", "executor": "external_api"})
            self.assertFalse(off_run.get("isError"))
            self.assertTrue(off_run["structuredContent"].get("skipped"))
            self.assertEqual(off_run["structuredContent"].get("reason"), "digest_mode_is_off")

            # Custom-agent-compatible persona compact command helper (`pm_app_prepare_compact`)
            cmp_norm = call(
                "pm_app_prepare_compact",
                {"profile_id": "alpha", "mode": "normal", "copy_to_clipboard": False},
            )
            self.assertFalse(cmp_norm.get("isError"))
            sc_norm = cmp_norm["structuredContent"]
            self.assertTrue(sc_norm["command"].startswith("[/compact](slashCommand;compact) "))
            self.assertIn("memory_boot", sc_norm["command"])
            self.assertFalse(sc_norm["copied_to_clipboard"])

            cmp_ext = call(
                "pm_app_prepare_compact",
                {"profile_id": "alpha", "mode": "extreme", "copy_to_clipboard": False},
            )
            self.assertFalse(cmp_ext.get("isError"))
            self.assertTrue(cmp_ext["structuredContent"]["command"].startswith("[/compact](slashCommand;compact) "))
            self.assertIn("极致", cmp_ext["structuredContent"]["command"])

            self.assertTrue(
                call("pm_app_prepare_compact", {"profile_id": "alpha", "mode": "bogus", "copy_to_clipboard": False}).get("isError")
            )
            self.assertTrue(
                call("pm_app_prepare_compact", {"profile_id": "alpha", "mode": "normal", "copy_to_clipboard": "false"}).get("isError")
            )
            self.assertTrue(
                call("pm_app_prepare_compact", {"profile_id": "alpha", "evil_extra": 1}).get("isError")
            )

    def test_live_c_plugin_stdio_subprocess_readonly_smoke(self) -> None:
        live_launcher = PLUGIN_SERVER_DIR / "run_app_mcp.py"
        if not live_launcher.is_file():
            self.skipTest("Console launcher not found")

        env = dict(os.environ)
        env.pop("PERSONA_MEMORY_PROFILES_FILE", None)
        env["PERSONA_MEMORY_PKG_ROOT"] = str(PKG_ROOT)
        env["PERSONA_MEMORY_MODEL_DIR"] = str(self.models_root)
        env["PERSONA_MEMORY_HOME"] = str(self.home)
        env["PYTHONUTF8"] = "1"

        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {
                        "extensions": {
                            MCP_APPS_EXTENSION_ID: {"mimeTypes": [PANEL_APP_MIME_TYPE]}
                        }
                    },
                },
            },
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": PANEL_APP_URI}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "pm_app_rpc", "arguments": {"action": "pm_app_list_profiles", "payload": {}}},
            },
        ]
        proc = subprocess.run(
            ["python", str(live_launcher)],
            input="".join(json.dumps(req, ensure_ascii=False) + "\n" for req in requests),
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, f"Live launcher stderr: {proc.stderr}")
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(responses), len(requests))
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "persona-memory-console")
        self.assertEqual(responses[0]["result"]["serverInfo"]["version"], "2.2.1")
        self.assertEqual([t["name"] for t in responses[1]["result"]["tools"]], ["pm_open_console", "pm_app_rpc"])
        self.assertIn("记忆控制台", responses[2]["result"]["contents"][0]["text"])
        profs = responses[3]["result"]["structuredContent"]["profiles"]
        self.assertEqual({p["profile_id"] for p in profs}, {"alpha", "beta"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
