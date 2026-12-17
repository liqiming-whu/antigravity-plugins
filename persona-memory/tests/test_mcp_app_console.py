"""Tests for the Antigravity sidebar MCP App plugin (`persona-memory-console`)."""

from __future__ import annotations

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
        blocked = non_ui.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "pm_app_list_profiles", "arguments": {}},
            }
        )["result"]
        self.assertTrue(blocked["isError"])

        # 2. UI-capable Antigravity host receives entrypoints, resource, and app-only tools
        init_res = self._init_ui()
        self.assertIn("resources", init_res["capabilities"])
        self.assertIn(MCP_APPS_EXTENSION_ID, init_res["capabilities"]["extensions"])

        tools = self.server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        open_tool = next(t for t in tools if t["name"] == "pm_open_console")
        self.assertEqual(open_tool["_meta"]["ui"]["resourceUri"], PANEL_APP_URI)
        eps = open_tool["_meta"]["com.google.antigravity/ui"]["entrypoints"]
        self.assertEqual({e["type"] for e in eps}, {"aux_pane", "global"})

        # Every non-open tool MUST be strictly app-only (hidden from LLM)
        app_tools = [t for t in tools if t["name"] != "pm_open_console"]
        self.assertGreaterEqual(len(app_tools), 15)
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
        self.assertNotIn("window.confirm", m.group(1))
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
            tf.write(m.group(1))
            js_path = tf.name
        try:
            chk = subprocess.run(["node", "--check", js_path], capture_output=True, text=True, timeout=10)
            self.assertEqual(chk.returncode, 0, f"Inline JS syntax error: {chk.stderr}")
        finally:
            Path(js_path).unlink(missing_ok=True)

    def test_app_only_rpc_isolation_open_console_zero_leak_and_full_crud(self) -> None:
        with mock.patch.object(urllib.request, "urlopen", side_effect=_forbid_network):
            self._init_ui()

            def call(name: str, arguments: dict | None = None) -> dict:
                r = self.server.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": arguments or {}},
                    }
                )
                return r["result"]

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

    def test_plugin_launcher_stdio_subprocess_readonly_smoke(self) -> None:
        launcher = PLUGIN_SERVER_DIR / "run_app_mcp.py"
        self.assertTrue(launcher.is_file())

        env = dict(os.environ)
        env.pop("PERSONA_MEMORY_PROFILES_FILE", None)
        env["PERSONA_MEMORY_PKG_ROOT"] = str(PKG_ROOT)
        env["PERSONA_MEMORY_MODEL_DIR"] = str(self.models_root)
        env["PERSONA_MEMORY_HOME"] = str(self.home)
        env["PYTHONUTF8"] = "1"
        env["PYTHONPATH"] = os.pathsep.join(p for p in [os.environ.get("PYTHONPATH", ""), *sys.path] if p)

        proc = subprocess.Popen(
            [sys.executable, str(launcher)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
        )
        try:
            assert proc.stdin and proc.stdout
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
                    "params": {"name": "pm_app_list_profiles", "arguments": {}},
                },
            ]
            for req in requests:
                proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
            proc.stdin.flush()
            proc.stdin.close()

            responses = [json.loads(proc.stdout.readline()) for _ in requests]
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "persona-memory-console")
            self.assertEqual(responses[0]["result"]["serverInfo"]["version"], "2.0.1")
            self.assertEqual(len(responses[1]["result"]["tools"]), 18)
            self.assertIn("记忆控制台", responses[2]["result"]["contents"][0]["text"])
            profs = responses[3]["result"]["structuredContent"]["profiles"]
            self.assertEqual({p["profile_id"] for p in profs}, {"alpha", "beta"})
        finally:
            proc.wait(timeout=15)
            stderr = proc.stderr.read() if proc.stderr else ""
            self.assertEqual(proc.returncode, 0, f"Live launcher stderr: {stderr}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
