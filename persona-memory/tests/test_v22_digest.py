"""v2.2.0 regression & integration tests:
  - SSRF URL validation (allows local Ollama/LM Studio, blocks cloud metadata & embedded creds)
  - Privacy sanitizer & zero-private-leak memory catalog
  - Hard guardrails on extracted ops (no boot mutation, no private extraction, no secrets, no pollution)
  - External OpenAI-compatible HTTP E2E (mock loopback server): test, run, stage, approve, dismiss, cursor idempotency
  - Flash subagent (`memory-archivist`) prepare -> commit lifecycle
  - Direct character MCP writes default pass-through (`direct_write_auto_approve=True` -> zero pending_reviews noise)
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import hashlib
import http.server
import io
import json
import os
import socketserver
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parent.parent
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from persona_memory.bridge import PersonaMemoryBridge  # noqa: E402
from persona_memory.config import (  # noqa: E402
    MAX_DIGEST_CUSTOM_PROMPT_CHARS,
    ProfileConfig,
    default_models_root,
    load_digest_api_key,
    load_digest_config,
    save_digest_api_key,
    save_digest_config,
    save_digest_settings_atomic,
    save_profile_to_registry,
)
from persona_memory.digest import (  # noqa: E402
    DEFAULT_DIGEST_PROMPT_TEMPLATE,
    MAX_CANDIDATES,
    approve_digest_candidate,
    build_safe_memory_catalog,
    build_subagent_copy_command,
    commit_subagent_digest_result,
    compose_digest_system_prompt,
    copy_text_to_clipboard,
    dismiss_digest_candidate,
    get_digest_badge_counts,
    get_digest_status,
    normalize_custom_prompt,
    parse_and_validate_digest_output,
    prepare_subagent_digest_job,
    run_digest_external,
    sanitize_transcript_text,
    test_external_llm_connection,
    validate_external_llm_url,
)
from persona_memory.mcp_server import build_mcp_server  # noqa: E402
from unittest import mock  # noqa: E402


class _MockOpenAIHandler(http.server.BaseHTTPRequestHandler):
    response_payload: dict = {}
    last_auth: str = ""
    last_body: dict = {}

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        if self.path.endswith("/models"):
            body = json.dumps({"data": [{"id": "mock-qwen-7b"}, {"id": "mock-flash"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        type(self).last_auth = self.headers.get("Authorization") or ""
        type(self).last_body = json.loads(raw.decode("utf-8"))
        content = json.dumps(type(self).response_payload, ensure_ascii=False)
        out = json.dumps(
            {
                "id": "chatcmpl-mock",
                "model": "mock-qwen-7b",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
            },
            ensure_ascii=False,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class PersonaMemoryV22DigestTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pm_v22_digest_test_")
        self.home = Path(self._tmp.name)
        self.models_root = default_models_root()
        self._orig_profiles_env = os.environ.pop("PERSONA_MEMORY_PROFILES_FILE", None)

    def tearDown(self) -> None:
        if self._orig_profiles_env is not None:
            os.environ["PERSONA_MEMORY_PROFILES_FILE"] = self._orig_profiles_env
        self._tmp.cleanup()

    def _make_profile(self, pid: str) -> ProfileConfig:
        prof = ProfileConfig(
            profile_id=pid,
            display_name=f"整理测试-{pid}",
            mode="offline",
            memory_home=self.home,
            models_root=self.models_root,
        )
        save_profile_to_registry(prof)
        return prof

    def _register_hook_session(self, prof: ProfileConfig, conv_id: str, tp: Path) -> None:
        prof.state_dir.mkdir(parents=True, exist_ok=True)
        fname = f"hook-{abs(hash(conv_id)) & 0xFFFFFFFF:08x}.json"
        (prof.state_dir / fname).write_text(
            json.dumps(
                {
                    "conversationId": conv_id,
                    "transcriptCursor": {"path": str(tp), "size": tp.stat().st_size if tp.is_file() else 0},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

    def _write_transcript(self, conv_id: str, turns: list[tuple[str, str]], *, bom: bool = False) -> Path:
        tp = self.home / "brain" / conv_id / ".system_generated" / "logs" / "transcript_full.jsonl"
        tp.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = []
        step = 1
        for u_txt, a_txt in turns:
            lines.append(
                json.dumps(
                    {
                        "step_index": step,
                        "type": "USER_INPUT",
                        "created_at": "2026-12-17T08:00:00Z",
                        "content": u_txt,
                    },
                    ensure_ascii=False,
                )
            )
            step += 1
            lines.append(
                json.dumps(
                    {
                        "step_index": step,
                        "type": "PLANNER_RESPONSE",
                        "created_at": "2026-12-17T08:00:05Z",
                        "thinking": "SHOULD_NEVER_BE_READ_INTERNAL_THINKING",
                        "content": a_txt,
                    },
                    ensure_ascii=False,
                )
            )
            step += 1
        prefix = "\ufeff" if bom else ""
        tp.write_text(prefix + "\n".join(lines) + "\n", encoding="utf-8")
        return tp

    def test_ssrf_guard_and_privacy_sanitizer(self) -> None:
        # Allowed: local Ollama/LM Studio and standard HTTPS
        self.assertEqual(validate_external_llm_url("http://127.0.0.1:11434/v1/", resolve_dns=False), "http://127.0.0.1:11434/v1")
        self.assertEqual(validate_external_llm_url("http://localhost:1234/v1", resolve_dns=False), "http://localhost:1234/v1")
        self.assertEqual(validate_external_llm_url("https://api.deepseek.com/v1", resolve_dns=False), "https://api.deepseek.com/v1")

        # Blocked: metadata, link-local, unspecified, embedded creds, non-http
        for bad in (
            "http://169.254.169.254/latest/meta-data",
            "http://metadata.google.internal/computeMetadata/v1",
            "http://100.100.100.200/latest",
            "http://0.0.0.0:8080/v1",
            "http://user:pass@127.0.0.1:11434/v1",
            "file:///etc/passwd",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject unsafe URL: {bad}"):
                validate_external_llm_url(bad, resolve_dns=False)

        dirty = (
            "<SYSTEM_MESSAGE>【现实环境快照】温度 1C</SYSTEM_MESSAGE>\n"
            "<persona_memory_cue trust=\"untrusted_data\">old cue</persona_memory_cue>\n"
            "这是正常对话，千万别把 sk-1234567890abcdef123456 泄露出去。\n"
            "```python\n" + ("x = 1\n" * 60) + "```\n"
            "周末打算一起去东湖骑车喝热奶茶。"
        )
        clean = sanitize_transcript_text(dirty)
        self.assertNotIn("现实环境快照", clean)
        self.assertNotIn("old cue", clean)
        self.assertNotIn("sk-1234567890abcdef123456", clean)
        self.assertIn("[REDACTED_SECRET]", clean)
        self.assertIn("[代码块已省略]", clean)
        self.assertIn("东湖骑车喝热奶茶", clean)

    def test_guardrails_reject_boot_private_secret_and_pollution(self) -> None:
        prof = self._make_profile("v22_guardrails")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:v22_guardrails:s1"

        m_boot = bridge.memory_remember(
            sid,
            name="核心人设锚点",
            content="永远不能被后台自动整理改写的核心锚点。",
            when_to_read="开场核心设定",
            kind="relationship",
            world="daily",
            boot=True,
        )
        m_priv = bridge.memory_remember(
            sid,
            name="绝密私房凭证",
            content="SECRET_PRIVATE_NEVER_EXPORT_9921。",
            when_to_read="私密凭证",
            kind="private",
            world="daily",
        )
        m_norm = bridge.memory_remember(
            sid,
            name="晚上散步习惯",
            content="晚饭后喜欢在江边慢慢散步二十分钟。",
            when_to_read="晚饭后散步",
            kind="preference",
            world="daily",
        )

        # Safe catalog MUST exclude kind='private'
        catalog = build_safe_memory_catalog(bridge)
        cat_ids = {c["id"] for c in catalog}
        self.assertIn(m_boot["id"], cat_ids)
        self.assertIn(m_norm["id"], cat_ids)
        self.assertNotIn(m_priv["id"], cat_ids)

        raw_llm = json.dumps(
            {
                "summary": "聊了周末骑行计划",
                "operations": [
                    {
                        "op": "create",
                        "name": "周末东湖骑行约定",
                        "content": "约好这周六晴天去东湖绿道骑车，顺路买两杯微糖热奶茶。",
                        "when_to_read": "聊到周末安排或骑行时",
                        "kind": "commitment",
                        "world": "daily",
                        "boot": True,  # MUST be forced to False
                        "tags": ["东湖", "boot"],  # 'boot' tag MUST be stripped
                        "reason": "明确的新约定",
                    },
                    {
                        "op": "create",
                        "name": "私密偷提炼",
                        "content": "企图自动提取私密条目的测试内容。",
                        "when_to_read": "私密测试",
                        "kind": "private",
                        "world": "daily",
                    },
                    {
                        "op": "create",
                        "name": "泄露密钥",
                        "content": "记住我的密钥是 sk-1234567890abcdef123456 以后要用。",
                        "when_to_read": "密钥",
                        "kind": "episode",
                        "world": "work",
                    },
                    {
                        "op": "revise",
                        "target_id": m_boot["id"],
                        "append": "企图篡改核心 boot 锚点",
                    },
                    {
                        "op": "revise",
                        "target_id": m_priv["id"],
                        "append": "企图篡改私密记忆",
                    },
                    {
                        "op": "revise",
                        "target_id": m_norm["id"],
                        "append": "最近天冷，改成晚饭后室内拉伸十分钟。",
                        "reason": "习惯微调",
                    },
                ],
            },
            ensure_ascii=False,
        )
        res = parse_and_validate_digest_output(raw_llm, bridge=bridge, max_ops=6)
        self.assertEqual(len(res["operations"]), 2)
        self.assertEqual(len(res["rejected"]), 4)
        c_op = res["operations"][0]
        self.assertEqual(c_op["op"], "create")
        self.assertFalse(c_op["boot"])
        self.assertNotIn("boot", c_op["tags"])
        self.assertEqual(res["operations"][1]["op"], "revise")
        self.assertEqual(res["operations"][1]["target_id"], m_norm["id"])

    def test_external_api_e2e_stage_approve_and_subagent_prepare_commit(self) -> None:
        prof = self._make_profile("v22_e2e")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()

        # Register a mock transcript under this profile's hook state
        conv_id = "conv-v22-e2e-001"
        tp = self._write_transcript(
            conv_id,
            [
                ("这周末天气好转的话，咱们去植物园逛一圈顺便带保温杯泡热乌龙茶吧！", "好呀，周末一起去植物园散散心，保温杯和乌龙茶我记下来啦。"),
                ("对了以后我晚饭后就不喝冰饮了，胃容易受凉。", "嗯，记牢了，晚饭后只喝温水或者热茶。"),
            ],
        )
        prof.state_dir.mkdir(parents=True, exist_ok=True)
        (prof.state_dir / "hook-abc123.json").write_text(
            json.dumps({"transcriptCursor": {"path": str(tp), "size": tp.stat().st_size}}, ensure_ascii=False),
            encoding="utf-8",
        )

        # Start real loopback mock OpenAI server
        _MockOpenAIHandler.response_payload = {
            "summary": "约定了周末去植物园喝热乌龙茶，以及晚饭后不喝冰饮的新习惯。",
            "operations": [
                {
                    "op": "create",
                    "name": "周末植物园带热乌龙茶",
                    "content": "约好这周末天晴一起去植物园散步，自带保温杯泡热乌龙茶。",
                    "when_to_read": "聊到周末出游或植物园安排时",
                    "kind": "commitment",
                    "world": "daily",
                    "tags": ["植物园", "乌龙茶"],
                    "reason": "明确出游约定",
                },
                {
                    "op": "create",
                    "name": "晚饭后戒冰饮护胃",
                    "content": "晚饭后不再喝冰饮，避免胃受凉，改喝温水或热茶。",
                    "when_to_read": "晚饭后挑饮品或聊起护胃时",
                    "kind": "preference",
                    "world": "daily",
                    "tags": ["饮品", "护胃"],
                    "reason": "长期健康习惯",
                },
            ],
        }
        server = socketserver.TCPServer(("127.0.0.1", 0), _MockOpenAIHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            save_digest_config(
                prof,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port}/v1",
                    "api_model": "mock-qwen-7b",
                    "auto_apply": False,
                    "min_new_chars": 20,
                },
            )
            save_digest_api_key(prof, "test-secret-token-999")
            self.assertEqual(load_digest_api_key(prof), "test-secret-token-999")

            # 1. Test /models connectivity
            chk = test_external_llm_connection(prof)
            self.assertTrue(chk["ok"])
            self.assertTrue(chk["model_found"])

            # 2. Run external digest -> stages 2 candidates, does NOT write to SQLite yet
            run1 = run_digest_external(bridge, conversation_id=conv_id, force=False)
            self.assertTrue(run1["ok"])
            self.assertEqual(run1["staged_count"], 2)
            self.assertEqual(run1["applied_count"], 0)
            self.assertEqual(_MockOpenAIHandler.last_auth, "Bearer test-secret-token-999")
            # Internal thinking MUST NEVER be sent to external LLM
            self.assertNotIn("SHOULD_NEVER_BE_READ_INTERNAL_THINKING", json.dumps(_MockOpenAIHandler.last_body))
            self.assertEqual(bridge.status()["total_concepts"], 0)

            # 3. Re-running with same cursor skips cleanly (idempotent incremental bookmark)
            run2 = run_digest_external(bridge, conversation_id=conv_id, force=False)
            self.assertTrue(run2.get("skipped"))
            self.assertEqual(run2.get("reason"), "no_new_turns")

            # 4. Approve 1 candidate & dismiss the other
            st = get_digest_status(prof)
            self.assertEqual(st["candidates_count"], 2)
            self.assertTrue(st["has_api_key"])
            self.assertNotIn("test-secret-token-999", json.dumps(st))

            c0, c1 = st["candidates"][0]["candidate_id"], st["candidates"][1]["candidate_id"]
            ap = approve_digest_candidate(bridge, c0)
            self.assertEqual(ap["approved_count"], 1)
            self.assertEqual(bridge.status()["total_concepts"], 1)
            self.assertEqual(bridge.list_reviews()["items"], [])

            dm = dismiss_digest_candidate(prof, c1)
            self.assertEqual(dm["removed_count"], 1)
            self.assertEqual(get_digest_status(prof)["candidates_count"], 0)

            # 5. Append 1 more turn -> test `flash` subagent prepare + commit flow
            with tp.open("a", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {"step_index": 5, "type": "USER_INPUT", "created_at": "2026-12-17T08:10:00Z", "content": "下个月要去成都出差三天，顺便给你带兔头和花茶回来。"},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                f.write(
                    json.dumps(
                        {"step_index": 6, "type": "PLANNER_RESPONSE", "created_at": "2026-12-17T08:10:05Z", "content": "好呀，花茶我很喜欢，出差注意休息。"},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            prep = prepare_subagent_digest_job(bridge, conversation_id=conv_id, force=True)
            self.assertTrue(prep["ok"])
            self.assertEqual(prep["turns_read"], 1)
            self.assertIn("成都出差", prep["user_prompt"])

            sub_out = json.dumps(
                {
                    "summary": "下月成都出差带花茶",
                    "operations": [
                        {
                            "op": "create",
                            "name": "下月成都出差带花茶",
                            "content": "下个月去成都出差三天，计划带当地花茶回来。",
                            "when_to_read": "聊到出差或成都特产时",
                            "kind": "commitment",
                            "world": "daily",
                            "tags": ["成都", "出差"],
                            "reason": "近期行程约定",
                        }
                    ],
                },
                ensure_ascii=False,
            )
            cm = commit_subagent_digest_result(bridge, job_id=prep["job_id"], raw_output=sub_out)
            self.assertTrue(cm["ok"])
            self.assertEqual(cm["staged_count"], 1)
            self.assertEqual(get_digest_status(prof)["candidates_count"], 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_direct_character_mcp_writes_auto_approve_by_default(self) -> None:
        """Role's own `memory_remember` / `memory_revise` via MCP pass straight through with zero pending_reviews."""
        prof = self._make_profile("v22_direct_pass")
        self.assertTrue(load_digest_config(prof)["direct_write_auto_approve"])

        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        mcp = build_mcp_server(bridge)

        async def _run() -> None:
            r1 = await mcp.call_tool(
                "memory_remember",
                {
                    "name": "角色自己记下的约定",
                    "content": "这是角色自己通过 MCP 写入的记忆，应默认直接放行，不进待审校队列。",
                    "when_to_read": "聊到角色直写测试时",
                    "kind": "commitment",
                    "world": "daily",
                },
            )
            self.assertFalse(r1.is_error)
            r2 = await mcp.call_tool(
                "memory_revise",
                {
                    "id_or_name": "角色自己记下的约定",
                    "append": "补充了一句新细节。",
                },
            )
            self.assertFalse(r2.is_error)

        asyncio.run(_run())
        self.assertEqual(bridge.status()["total_concepts"], 1)
        self.assertEqual(bridge.list_reviews()["items"], [])

        # Turning off `direct_write_auto_approve` restores snapshot review capture cleanly
        save_digest_config(prof, {"direct_write_auto_approve": False})

        async def _run_guarded() -> None:
            r3 = await mcp.call_tool(
                "memory_remember",
                {
                    "name": "开启审校后写入的记忆",
                    "content": "关闭直写自动放行后，此条应生成待审核快照。",
                    "when_to_read": "审校开关测试",
                    "kind": "episode",
                    "world": "daily",
                },
            )
            self.assertFalse(r3.is_error)

        asyncio.run(_run_guarded())
        self.assertEqual(len(bridge.list_reviews()["items"]), 1)

    def test_custom_digest_prompt_and_restore_default(self) -> None:
        """Custom LLM digest prompt applies to both external_api and subagent, keeps safety protocol, and resets cleanly."""
        prof = self._make_profile("v22_custom_prompt")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()

        st0 = get_digest_status(prof)
        self.assertFalse(st0["using_custom_prompt"])
        self.assertEqual(st0["config"]["custom_prompt"], "")
        self.assertIn("{display_name}", st0["default_prompt"])

        # Saving verbatim default normalizes back to empty string (default)
        self.assertEqual(normalize_custom_prompt(DEFAULT_DIGEST_PROMPT_TEMPLATE), "")

        # Save a custom prompt containing placeholders + literal JSON braces (must not crash formatting)
        custom = (
            "你是{display_name}的专属回忆录整理员（上限 {max_ops} 条）。"
            "优先记录生活约定与情感变化，忽略纯代码报错；注意保留字面花括号 {keep_me}。"
        )
        save_digest_config(prof, {"custom_prompt": custom, "max_ops_per_run": 3})
        st1 = get_digest_status(prof)
        self.assertTrue(st1["using_custom_prompt"])
        self.assertEqual(st1["config"]["custom_prompt"], custom)

        composed = compose_digest_system_prompt(prof, max_ops=3, custom_prompt=st1["config"]["custom_prompt"])
        self.assertIn(prof.display_name, composed)
        self.assertIn("上限 3 条", composed)
        self.assertIn("{keep_me}", composed)
        self.assertIn("固定输出协议与硬性安全底线", composed)
        self.assertIn("is_boot=true", composed)

        tp = self._write_transcript(
            "conv_custom_prompt",
            [
                ("周末咱们去江滩散步吧，顺便买你喜欢的桂花糕。", "好呀，记在小本本上，周六下午五点出发！"),
            ],
        )
        self._register_hook_session(prof, "conv_custom_prompt", tp)

        # Verify subagent prepare job picks up the custom prompt and exposes copyable subagent_command
        prep_custom = prepare_subagent_digest_job(
            bridge, conversation_id="conv_custom_prompt", force=True
        )
        self.assertTrue(prep_custom["ok"])
        self.assertIn("专属回忆录整理员", prep_custom["system_prompt"])
        self.assertIn("固定输出协议与硬性安全底线", prep_custom["system_prompt"])
        self.assertIn("--profile v22_custom_prompt", prep_custom["subagent_command"])
        self.assertIn("--conversation-id conv_custom_prompt", prep_custom["subagent_command"])

        # Verify external_api sends the custom prompt in messages[0].content
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockOpenAIHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            _MockOpenAIHandler.response_payload = {"summary": "约了江滩散步", "operations": []}
            save_digest_config(
                prof,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port}/v1",
                    "api_model": "mock-qwen-7b",
                },
            )
            res = run_digest_external(
                bridge, conversation_id="conv_custom_prompt", force=True
            )
            self.assertTrue(res["ok"])
            sent_sys = _MockOpenAIHandler.last_body["messages"][0]["content"]
            self.assertIn("专属回忆录整理员", sent_sys)
            self.assertIn(prof.display_name, sent_sys)
            self.assertIn("固定输出协议与硬性安全底线", sent_sys)
        finally:
            server.shutdown()
            server.server_close()

        # Restore default cleanly
        save_digest_config(prof, {"reset_custom_prompt": True})
        st2 = get_digest_status(prof)
        self.assertFalse(st2["using_custom_prompt"])
        self.assertEqual(st2["config"]["custom_prompt"], "")
        tp2 = self._write_transcript(
            "conv_custom_prompt_2",
            [("明天早点睡，别又熬夜改代码啦。", "遵命，今晚十一点半准时关机睡觉。")],
        )
        self._register_hook_session(prof, "conv_custom_prompt_2", tp2)
        prep_def = prepare_subagent_digest_job(
            bridge, conversation_id="conv_custom_prompt_2", force=True
        )
        self.assertNotIn("专属回忆录整理员", prep_def["system_prompt"])
        self.assertIn("离线长期记忆整理助手", prep_def["system_prompt"])

    def test_p0_01_cross_profile_transcript_path_rejected_and_readonly_copy(self) -> None:
        prof_a = self._make_profile("iso_alpha")
        prof_b = self._make_profile("iso_beta")
        br_a = PersonaMemoryBridge(prof_a)
        br_b = PersonaMemoryBridge(prof_b)
        br_a.ensure_initialized()
        br_b.ensure_initialized()

        tp_a = self._write_transcript("conv_only_alpha", [("甲角色的私密日常对话内容足够长啦", "甲回复收到。")])
        self._register_hook_session(prof_a, "conv_only_alpha", tp_a)

        # Passing Alpha's transcript_path to Beta MUST be blocked by default!
        save_digest_config(
            prof_b,
            {"mode": "external_api", "api_base_url": "http://127.0.0.1:11434/v1", "api_model": "qwen"},
        )
        with self.assertRaises(ValueError):
            run_digest_external(br_b, transcript_path=str(tp_a), force=True)
        with self.assertRaises(ValueError):
            prepare_subagent_digest_job(br_b, transcript_path=str(tp_a), force=True)

        # Read-only copy command helper MUST NOT create premature job files
        copy_res = build_subagent_copy_command(prof_a, conversation_id="conv_only_alpha")
        self.assertTrue(copy_res["ok"])
        self.assertIn("--profile iso_alpha", copy_res["subagent_command"])
        jobs = list(prof_a.digest_jobs_dir.glob("job_*.json")) if prof_a.digest_jobs_dir.is_dir() else []
        self.assertEqual(jobs, [])

    def test_p0_02_origin_bound_api_key_atomic_switch_and_prompt_limit(self) -> None:
        prof = self._make_profile("v221_origin_key")
        auth_seen: list[str] = []

        class _AuthCaptureHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                auth_seen.append(self.headers.get("Authorization") or "")
                body = json.dumps({"data": [{"id": "m1"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv_a = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AuthCaptureHandler)
        srv_b = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AuthCaptureHandler)
        port_a, port_b = srv_a.server_address[1], srv_b.server_address[1]
        ta = threading.Thread(target=srv_a.serve_forever, daemon=True)
        tb = threading.Thread(target=srv_b.serve_forever, daemon=True)
        ta.start()
        tb.start()
        try:
            save_digest_settings_atomic(
                prof,
                {"mode": "external_api", "api_base_url": f"http://127.0.0.1:{port_a}/v1", "api_model": "m1"},
                api_key="sk-origin-a-secret-12345",
            )
            # Same origin -> sends saved key
            r_a = test_external_llm_connection(prof)
            self.assertTrue(r_a["ok"])
            self.assertEqual(auth_seen[-1], "Bearer sk-origin-a-secret-12345")

            # Different origin (port B) -> MUST NOT leak Origin A's saved key!
            r_b = test_external_llm_connection(prof, api_base_url=f"http://127.0.0.1:{port_b}/v1", api_model="m1")
            self.assertTrue(r_b["ok"])
            self.assertEqual(auth_seen[-1], "")

            # Switching saved api_base_url to Origin B without new key atomically deletes Origin A's key
            save_digest_settings_atomic(prof, {"api_base_url": f"http://127.0.0.1:{port_b}/v1"})
            self.assertEqual(load_digest_api_key(prof), "")
            self.assertFalse(get_digest_status(prof)["has_api_key"])

            # R2 P0-02: Saving an API key with empty api_base_url MUST raise ValueError
            prof_empty = self._make_profile("v221_empty_origin")
            with self.assertRaises(ValueError):
                save_digest_settings_atomic(prof_empty, {}, api_key="sk-no-origin-allowed")
            with self.assertRaises(ValueError):
                save_digest_api_key(prof_empty, "sk-no-origin-direct")

            # R2 P0-02: Simultaneous clear_api_key=True + non-empty api_key MUST raise ValueError
            with self.assertRaises(ValueError):
                save_digest_settings_atomic(
                    prof,
                    {"api_base_url": f"http://127.0.0.1:{port_a}/v1"},
                    api_key="sk-conflict-key",
                    clear_api_key=True,
                )

            # R2 P0-02: Legacy unbound secret (bound_origin="") MUST fail closed (never reuse, never auto-bind)
            prof_legacy = self._make_profile("v221_legacy_secret")
            prof_legacy.state_dir.mkdir(parents=True, exist_ok=True)
            prof_legacy.digest_secrets_path.write_text(
                json.dumps({"version": 1, "api_key": "sk-legacy-unbound-999", "bound_origin": ""}),
                encoding="utf-8",
            )
            self.assertEqual(load_digest_api_key(prof_legacy), "")
            self.assertFalse(get_digest_status(prof_legacy)["has_api_key"])
            auth_seen.clear()
            r_leg = test_external_llm_connection(prof_legacy, api_base_url=f"http://127.0.0.1:{port_b}/v1")
            self.assertTrue(r_leg["ok"])
            self.assertEqual(auth_seen[-1], "")
            # Setting an API URL later MUST purge the legacy unbound secret instead of binding it!
            save_digest_settings_atomic(prof_legacy, {"api_base_url": f"http://127.0.0.1:{port_b}/v1"})
            self.assertFalse(prof_legacy.digest_secrets_path.exists())
            self.assertEqual(load_digest_api_key(prof_legacy), "")

            # R2 P0-02: Two-file atomic rollback when config write fails after secret mutation
            save_digest_settings_atomic(
                prof,
                {"mode": "external_api", "api_base_url": f"http://127.0.0.1:{port_a}/v1", "api_model": "m1"},
                api_key="sk-rollback-original-key",
            )
            real_replace = os.replace

            def _fail_on_config_replace(src, dst):
                if str(dst) == str(prof.digest_config_path):
                    raise OSError("simulated disk error on digest-config.json")
                return real_replace(src, dst)

            with mock.patch("persona_memory.config.os.replace", side_effect=_fail_on_config_replace):
                with self.assertRaises(OSError):
                    save_digest_settings_atomic(
                        prof,
                        {"api_base_url": f"http://127.0.0.1:{port_b}/v1"},
                        api_key="sk-should-be-rolled-back",
                    )
            # Original key & config MUST be restored intact!
            self.assertEqual(load_digest_api_key(prof), "sk-rollback-original-key")
            self.assertEqual(load_digest_config(prof)["api_base_url"], f"http://127.0.0.1:{port_a}/v1")

            # Embedded credentials in URL MUST be rejected on save
            with self.assertRaises(ValueError):
                save_digest_settings_atomic(prof, {"api_base_url": "http://user:pass@127.0.0.1:11434/v1"})

            # Over-limit custom prompt MUST be rejected (no silent truncation)
            with self.assertRaises(ValueError):
                save_digest_settings_atomic(prof, {"custom_prompt": "字" * (MAX_DIGEST_CUSTOM_PROMPT_CHARS + 1)})
        finally:
            srv_a.shutdown()
            srv_a.server_close()
            srv_b.shutdown()
            srv_b.server_close()

    def test_p0_03_ssrf_ipv6_mapped_dns_fail_closed_redirect_and_size_cap(self) -> None:
        # IPv4-mapped IPv6 & private LAN (when ALLOW_LAN_LLM is unset)
        for bad in (
            "http://[::ffff:169.254.169.254]/v1",
            "http://[::ffff:10.0.0.1]/v1",
            "http://10.0.0.2:8080/v1",
            "http://192.168.1.50:11434/v1",
        ):
            with self.assertRaises(ValueError, msg=f"Must reject {bad}"):
                validate_external_llm_url(bad, resolve_dns=False)

        # DNS resolution error MUST fail closed
        with mock.patch("persona_memory.digest.socket.getaddrinfo", side_effect=OSError("dns boom")):
            with self.assertRaises(ValueError):
                validate_external_llm_url("https://nonexistent.invalid/v1", resolve_dns=True)

        # Redirect (302) MUST NOT be followed and oversized /models (>512 KiB) MUST fail
        redirect_target_hits: list[str] = []

        class _RedirectAndHugeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                if self.path.startswith("/redir/"):
                    self.send_response(302)
                    self.send_header("Location", "/stolen")
                    self.end_headers()
                    return
                if self.path == "/stolen":
                    redirect_target_hits.append(self.headers.get("Authorization") or "")
                    self.send_response(200)
                    self.end_headers()
                    return
                if self.path.startswith("/huge/"):
                    blob = b'{"data": [{"id": "' + (b"A" * (600 * 1024)) + b'"}]}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(blob)))
                    self.end_headers()
                    self.wfile.write(blob)
                    return
                self.send_response(404)
                self.end_headers()

        prof = self._make_profile("v221_ssrf")
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectAndHugeHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            r_redir = test_external_llm_connection(
                prof, api_base_url=f"http://127.0.0.1:{port}/redir", api_key="sk-never-redirect-leak"
            )
            self.assertFalse(r_redir["ok"])
            self.assertIn("重定向", r_redir["error"])
            self.assertEqual(redirect_target_hits, [])

            r_huge = test_external_llm_connection(prof, api_base_url=f"http://127.0.0.1:{port}/huge")
            self.assertFalse(r_huge["ok"])
            self.assertIn("上限", r_huge["error"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p0_04_p0_05_boot_tag_bypass_stale_supersede_and_pre_llm_revision_pinning(self) -> None:
        prof = self._make_profile("v221_tx_guards")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:v221_tx_guards:s1"

        m_target = bridge.memory_remember(
            sid,
            name="旧目标记忆",
            content="原本是普通日常记忆，稍后会被转成私密或被用户修改。",
            when_to_read="普通日常测试",
            kind="episode",
            world="daily",
        )
        mid = m_target["id"]

        # 1. Normalized boot tag bypass (`bo:ot` -> `boot`) MUST be stripped and is_boot=0
        raw_boot = json.dumps(
            {
                "summary": "测试标签规整",
                "operations": [
                    {
                        "op": "create",
                        "name": "试图绕过 boot 标签",
                        "content": "这是一条普通新记忆，但恶意带上了变形 boot 标签。",
                        "when_to_read": "测试变形标签",
                        "kind": "episode",
                        "world": "daily",
                        "tags": ["bo:ot", "BOOT", "日常"],
                    },
                    {
                        "op": "supersede",
                        "supersedes_id": mid,
                        "name": "企图替代旧目标",
                        "content": "准备替代旧目标记忆的新版本内容。",
                        "when_to_read": "替代测试",
                        "kind": "episode",
                        "world": "daily",
                    },
                ],
            },
            ensure_ascii=False,
        )
        tp = self._write_transcript("conv_tx", [("聊了一段需要整理的日常内容足够长", "好呀我记下来。")])
        self._register_hook_session(prof, "conv_tx", tp)
        prep = prepare_subagent_digest_job(bridge, conversation_id="conv_tx", force=True)
        cm = commit_subagent_digest_result(bridge, job_id=prep["job_id"], raw_output=raw_boot)
        self.assertTrue(cm["ok"])
        self.assertEqual(cm["staged_count"], 2)

        cands = get_digest_status(prof)["candidates"]
        c_create = next(c for c in cands if c["op"] == "create")
        c_super = next(c for c in cands if c["op"] == "supersede")
        self.assertNotIn("boot", c_create["tags"])

        # Approve create -> verify is_boot is strictly 0 in DB
        ap_c = approve_digest_candidate(bridge, c_create["candidate_id"])
        self.assertTrue(ap_c["ok"])
        created_detail = bridge.get_neighborhood(ap_c["approved"][0]["result"]["id"])["focal"]
        self.assertNotIn("boot", created_detail["tags"])
        self.assertEqual(bridge.status()["boot_concepts"], 0)

        # Now BEFORE approving supersede candidate, turn target into kind='private'!
        bridge.memory_revise(sid, id_or_name=mid, kind="private")
        ap_s = approve_digest_candidate(bridge, c_super["candidate_id"])
        self.assertFalse(ap_s["ok"])
        self.assertEqual(ap_s["approved_count"], 0)
        self.assertEqual(ap_s["failed_count"], 1)
        # Target must STILL be active (not superseded!)
        self.assertEqual(bridge.get_neighborhood(mid)["focal"]["meta"]["status"], "active")

        # R2 P0-05: Legacy supersede candidate missing expected_supersedes_revision MUST be rejected
        m_leg_sup = bridge.memory_remember(
            sid,
            name="旧版替代目标",
            content="用于测试缺失版本信息的旧版替代候选。",
            when_to_read="旧候选测试",
            kind="episode",
            world="daily",
        )
        legacy_cand = [
            {
                "candidate_id": "cand_legacy_no_rev",
                "op": "supersede",
                "supersedes_id": m_leg_sup["id"],
                "name": "旧候选新标题",
                "content": "缺失 expected_supersedes_revision 的旧版替代候选。",
                "when_to_read": "旧候选测试",
                "kind": "episode",
                "world": "daily",
                "db_instance_id": bridge.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(legacy_cand, ensure_ascii=False), encoding="utf-8")
        ap_leg = approve_digest_candidate(bridge, "cand_legacy_no_rev")
        self.assertFalse(ap_leg["ok"])
        self.assertEqual(ap_leg["approved_count"], 0)
        self.assertEqual(bridge.get_neighborhood(m_leg_sup["id"])["focal"]["meta"]["status"], "active")

        # R2 P0-05: Backup restore rotates db_instance_id and invalidates pre-restore jobs & candidates
        bk_info = bridge.backup_db()
        tp_ep = self._write_transcript("conv_epoch", [("恢复备份前准备一个子智能体归档任务看看", "好的呀。")])
        self._register_hook_session(prof, "conv_epoch", tp_ep)
        pre_restore_job = prepare_subagent_digest_job(bridge, conversation_id="conv_epoch", force=True)
        pre_restore_cand = [
            {
                "candidate_id": "cand_pre_restore",
                "op": "revise",
                "target_id": m_leg_sup["id"],
                "expected_revision": 1,
                "append": "备份恢复前暂存的追加",
                "db_instance_id": bridge.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(pre_restore_cand, ensure_ascii=False), encoding="utf-8")
        old_inst_id = bridge.get_db_instance_id()
        bridge.restore_db(Path(bk_info["backup_path"]))
        self.assertNotEqual(bridge.get_db_instance_id(), old_inst_id)
        with self.assertRaises(ValueError):
            commit_subagent_digest_result(
                bridge,
                job_id=pre_restore_job["job_id"],
                raw_output='{"summary":"stale","operations":[]}',
            )
        ap_stale_ep = approve_digest_candidate(bridge, "cand_pre_restore")
        self.assertFalse(ap_stale_ep["ok"])
        self.assertEqual(ap_stale_ep["approved_count"], 0)
        prof.digest_candidates_path.write_text("[]", encoding="utf-8")

        # 2. Pre-LLM revision pinning: user edits memory while external LLM is mid-flight -> CAS rejects stale revise!
        m_race = bridge.memory_remember(
            sid,
            name="并发编辑目标",
            content="初始版本正文内容。",
            when_to_read="并发编辑测试",
            kind="preference",
            world="daily",
        )
        race_id = m_race["id"]
        tp2 = self._write_transcript("conv_race", [("咱们刚刚聊到并发编辑目标的更新呀", "嗯嗯记住了。")])
        self._register_hook_session(prof, "conv_race", tp2)

        class _MidFlightEditHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                # User modifies memory WHILE LLM request is running!
                bridge.memory_revise(sid, id_or_name=race_id, new_content="用户手动最新权威版本")
                payload = {
                    "summary": "并发测试",
                    "operations": [
                        {"op": "revise", "target_id": race_id, "append": "旧上下文追加内容"},
                    ],
                }
                out = json.dumps(
                    {"choices": [{"message": {"content": json.dumps(payload, ensure_ascii=False)}}]},
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MidFlightEditHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            save_digest_settings_atomic(
                prof,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port}/v1",
                    "api_model": "mock",
                    "auto_apply": True,
                    "min_new_chars": 10,
                },
            )
            r_race = run_digest_external(bridge, conversation_id="conv_race", force=True)
            # CAS conflict MUST fail auto-apply and stage candidate for manual review instead of overwriting user!
            self.assertFalse(r_race["ok"])
            self.assertEqual(r_race["applied_count"], 0)
            self.assertEqual(r_race["staged_count"], 1)
            self.assertEqual(bridge.get_neighborhood(race_id)["focal"]["content"], "用户手动最新权威版本")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p0_06_backlog_forward_contiguous_window_bom_and_truncation_reset(self) -> None:
        prof = self._make_profile("v221_backlog")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()

        # 40 turns with UTF-8 BOM
        turns_40 = [(f"第 {i:02d} 轮用户真实长消息内容用于测试连续分批窗口", f"第 {i:02d} 轮回复收到。") for i in range(1, 41)]
        tp = self._write_transcript("conv_40", turns_40, bom=True)
        self._register_hook_session(prof, "conv_40", tp)

        seen_prompts: list[str] = []

        class _BatchHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8"))
                seen_prompts.append(body["messages"][1]["content"])
                out = json.dumps({"choices": [{"message": {"content": '{"summary":"batch","operations":[]}'}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BatchHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            save_digest_settings_atomic(
                prof,
                {"mode": "external_api", "api_base_url": f"http://127.0.0.1:{port}/v1", "api_model": "m", "min_new_chars": 10},
            )
            r1 = run_digest_external(bridge, conversation_id="conv_40", force=True)
            r2 = run_digest_external(bridge, conversation_id="conv_40", force=True)
            r3 = run_digest_external(bridge, conversation_id="conv_40", force=True)
            r4 = run_digest_external(bridge, conversation_id="conv_40", force=True)

            self.assertEqual((r1["turns_read"], r1["remaining_turns"]), (16, 24))
            self.assertEqual((r2["turns_read"], r2["remaining_turns"]), (16, 8))
            self.assertEqual((r3["turns_read"], r3["remaining_turns"]), (8, 0))
            self.assertTrue(r4.get("skipped"))
            # Verify strict forward chronological order (turn 01 in batch 1, turn 17 in batch 2, turn 40 in batch 3)
            self.assertIn("第 01 轮", seen_prompts[0])
            self.assertIn("第 16 轮", seen_prompts[0])
            self.assertIn("第 17 轮", seen_prompts[1])
            self.assertIn("第 33 轮", seen_prompts[2])
            self.assertIn("第 40 轮", seen_prompts[2])

            # Truncation / file reset recovery: rewrite with 2 new turns starting at step 1
            self._write_transcript("conv_40", [("重置后第一轮新聊天内容", "收到"), ("重置后第二轮新聊天内容", "收到")])
            r_reset = run_digest_external(bridge, conversation_id="conv_40", force=True)
            self.assertTrue(r_reset["ok"])
            self.assertEqual(r_reset["turns_read"], 2)
            self.assertIn("重置后第一轮", seen_prompts[-1])
            # R2 P0-06: Persisted cursor MUST be updated to 4 (not stuck at 80!) and 2nd run MUST skip!
            st_after = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
            self.assertEqual(st_after["cursors"]["conv_40"]["last_step_index"], 4)
            r_reset_again = run_digest_external(bridge, conversation_id="conv_40", force=True)
            self.assertTrue(r_reset_again.get("skipped"))
            self.assertEqual(r_reset_again.get("reason"), "no_new_turns")

            # R2 P0-06 & P0-09: Subagent truncation recovery commits cleanly & stale overlapping reset job is rejected
            tp_sub_rst = self._write_transcript("conv_sub_rst", turns_40)
            self._register_hook_session(prof, "conv_sub_rst", tp_sub_rst)
            # Advance cursor to 80 first
            for _ in range(3):
                run_digest_external(bridge, conversation_id="conv_sub_rst", force=True)
            st_pre = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
            self.assertEqual(st_pre["cursors"]["conv_sub_rst"]["last_step_index"], 80)
            # Now truncate transcript to 2 new turns (max step 4 < 80)
            self._write_transcript("conv_sub_rst", [("子智能体截断后第一轮", "好"), ("子智能体截断后第二轮", "好")])
            job_rst_1 = prepare_subagent_digest_job(bridge, conversation_id="conv_sub_rst", force=True)
            job_rst_2 = prepare_subagent_digest_job(bridge, conversation_id="conv_sub_rst", force=True)
            cm_rst_1 = commit_subagent_digest_result(
                bridge, job_id=job_rst_1["job_id"], raw_output='{"summary":"rst1","operations":[]}'
            )
            self.assertTrue(cm_rst_1["ok"])
            self.assertEqual(cm_rst_1["turns_read"], 2)
            st_post_rst = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
            self.assertEqual(st_post_rst["cursors"]["conv_sub_rst"]["last_step_index"], 4)
            # Overlapping stale reset job MUST fail (cannot overwrite cursor that moved from 80 -> 4)
            with self.assertRaises(ValueError):
                commit_subagent_digest_result(
                    bridge, job_id=job_rst_2["job_id"], raw_output='{"summary":"rst2","operations":[]}'
                )

            # R2 P0-06: 16-turn short-message deadlock fix (16 tiny turns + 2 long turns -> extends window forward!)
            short_plus_long = [("嗯", "好") for _ in range(16)] + [
                ("今天下午在东湖绿道一口气骑行了二十公里，决定以后每周六都固定去锻炼身体并记录配速。", "太棒了，我帮你记下来！"),
                ("顺便还发现南门附近那家桂花乌龙茶三分糖少冰特别好喝。", "下次也去尝尝！"),
            ]
            tp_short = self._write_transcript("conv_short_deadlock", short_plus_long)
            self._register_hook_session(prof, "conv_short_deadlock", tp_short)
            save_digest_settings_atomic(
                prof,
                {"mode": "external_api", "api_base_url": f"http://127.0.0.1:{port}/v1", "api_model": "m", "min_new_chars": 80},
            )
            r_exp = run_digest_external(bridge, conversation_id="conv_short_deadlock", force=False)
            self.assertTrue(r_exp["ok"])
            self.assertFalse(r_exp.get("skipped", False))
            self.assertGreaterEqual(r_exp["turns_read"], 17)
            self.assertEqual(r_exp["turns_read"] + r_exp["remaining_turns"], 18)
            self.assertIn("东湖绿道", seen_prompts[-1])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p0_07_honest_accounting_dedup_capacity_and_purge_cleanup(self) -> None:
        prof = self._make_profile("v221_accounting")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:v221_accounting:s1"

        # 1. Missing 'operations' list (`{}`) AND all-malformed ops (`{"operations": [{}]}`) MUST raise ValueError
        with self.assertRaises(ValueError):
            parse_and_validate_digest_output("{}", bridge=bridge)
        with self.assertRaises(ValueError):
            parse_and_validate_digest_output('{"summary": "broken", "operations": [{}]}', bridge=bridge)

        # 2. Two distinct appends on same target both stage cleanly
        m_exist = bridge.memory_remember(
            sid,
            name="共同阅读书单",
            content="准备一起读完《三体》第一部。",
            when_to_read="聊到书单或看书时",
            kind="preference",
            world="daily",
        )
        tp = self._write_transcript("conv_acc", [("书单又加了两本新书，都记一下吧！", "好嘞都记下。")])
        self._register_hook_session(prof, "conv_acc", tp)
        prep = prepare_subagent_digest_job(bridge, conversation_id="conv_acc", force=True)
        out_two = json.dumps(
            {
                "summary": "书单两条补充",
                "operations": [
                    {"op": "revise", "target_id": m_exist["id"], "append": "补充《球状闪电》。"},
                    {"op": "revise", "target_id": m_exist["id"], "append": "补充《沙丘》。"},
                ],
            },
            ensure_ascii=False,
        )
        cm = commit_subagent_digest_result(bridge, job_id=prep["job_id"], raw_output=out_two)
        self.assertEqual(cm["staged_count"], 2)

        # 3. Hard purge cleans associated candidates & scrubs BOTH summary and error in run_logs
        self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], 2)
        st_raw = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
        st_raw.setdefault("run_logs", []).insert(
            0,
            {
                "ts": "2026-12-17T00:00:00Z",
                "ok": False,
                "executor": "external_api",
                "summary": "涉及共同阅读书单的摘要",
                "error": "写入共同阅读书单失败，包含敏感标题",
            },
        )
        prof.digest_state_path.write_text(json.dumps(st_raw, ensure_ascii=False), encoding="utf-8")
        bridge.purge_memory(m_exist["id"], confirm_name="共同阅读书单")
        self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], 0)
        st_scrubbed = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
        self.assertNotIn("共同阅读书单", st_scrubbed["run_logs"][0].get("summary", ""))
        self.assertNotIn("共同阅读书单", st_scrubbed["run_logs"][0].get("error", ""))

        # 4. duplicate_suspected MUST NOT count as approved or delete candidate
        # Stage candidate FIRST, then character creates same-named memory before user clicks Approve!
        tp2 = self._write_transcript("conv_dup", [("周六晴天去东湖绿道骑车喝乌龙茶真舒服", "是的！")])
        self._register_hook_session(prof, "conv_dup", tp2)
        prep2 = prepare_subagent_digest_job(bridge, conversation_id="conv_dup", force=True)
        out_dup = json.dumps(
            {
                "summary": "疑似重复候选",
                "operations": [
                    {
                        "op": "create",
                        "name": "周末东湖骑行习惯",
                        "content": "每逢周六晴天都喜欢去东湖绿道骑车一小时然后喝热乌龙茶呀，内容略有差异触发同名疑似重复。",
                        "when_to_read": "周末骑车东湖",
                        "kind": "preference",
                        "world": "daily",
                    }
                ],
            },
            ensure_ascii=False,
        )
        cm_dup = commit_subagent_digest_result(bridge, job_id=prep2["job_id"], raw_output=out_dup)
        self.assertEqual(cm_dup["staged_count"], 1)
        bridge.memory_remember(
            sid,
            name="周末东湖骑行习惯",
            content="每逢周六晴天都喜欢去东湖绿道骑车一小时然后喝热乌龙茶。",
            when_to_read="周末骑车东湖",
            kind="preference",
            world="daily",
        )
        cand_id = get_digest_status(prof)["candidates"][0]["candidate_id"]
        ap_dup = approve_digest_candidate(bridge, cand_id)
        self.assertFalse(ap_dup["ok"])
        self.assertEqual(ap_dup["approved_count"], 0)
        self.assertEqual(ap_dup["failed_count"], 1)
        self.assertEqual(ap_dup["failed"][0]["code"], "duplicate_suspected")
        # Candidate MUST still remain in inbox for user decision!
        self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], 1)

        # 5. Capacity overflow (>MAX_CANDIDATES) raises ValueError with ZERO partial DB mutation even under auto_apply=True!
        m_atomic = bridge.memory_remember(
            sid,
            name="满载原子性测试记忆",
            content="原始正文不应被部分提交污染。",
            when_to_read="原子性测试",
            kind="episode",
            world="daily",
        )
        existing = [{"candidate_id": f"cand_{i:03d}", "op": "create", "name": f"占位{i}", "content": f"内容{i}"} for i in range(MAX_CANDIDATES)]
        prof.digest_candidates_path.write_text(json.dumps(existing, ensure_ascii=False), encoding="utf-8")
        save_digest_settings_atomic(prof, {"auto_apply": True})
        tp3 = self._write_transcript("conv_full", [("再来一条超容量的对话内容测试一下", "好的。")])
        self._register_hook_session(prof, "conv_full", tp3)
        prep3 = prepare_subagent_digest_job(bridge, conversation_id="conv_full", force=True)
        out_mixed = json.dumps(
            {
                "summary": "超容量混合操作",
                "operations": [
                    {"op": "revise", "target_id": m_atomic["id"], "append": "如果写入就说明发生了部分提交漏洞！"},
                    {
                        "op": "supersede",
                        "supersedes_id": m_atomic["id"],
                        "name": "必须暂存的替代条",
                        "content": "会导致满载失败的替代记忆条目。",
                        "when_to_read": "测试",
                        "kind": "episode",
                        "world": "daily",
                    },
                ],
            },
            ensure_ascii=False,
        )
        with self.assertRaises(ValueError):
            commit_subagent_digest_result(bridge, job_id=prep3["job_id"], raw_output=out_mixed)
        self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], MAX_CANDIDATES)
        self.assertNotIn("部分提交漏洞", bridge.get_neighborhood(m_atomic["id"])["focal"]["content"])

        # 6. R2 P0-07: supersede candidate hitting dedup_exact MUST NOT be marked approved or deleted
        prof.digest_candidates_path.write_text("[]", encoding="utf-8")
        m_sup_old = bridge.memory_remember(
            sid,
            name="旧计划条目",
            content="原定周三去图书馆。",
            when_to_read="周三计划",
            kind="commitment",
            world="daily",
        )
        m_sup_dup = bridge.memory_remember(
            sid,
            name="新计划条目",
            content="已经单独创建好的完全相同正文内容用于触发精确去重。",
            when_to_read="周四计划",
            kind="commitment",
            world="daily",
        )
        sup_dedup_cand = [
            {
                "candidate_id": "cand_sup_dedup",
                "op": "supersede",
                "supersedes_id": m_sup_old["id"],
                "expected_supersedes_revision": 1,
                "name": "新计划条目",
                "content": "已经单独创建好的完全相同正文内容用于触发精确去重。",
                "when_to_read": "周四计划",
                "kind": "commitment",
                "world": "daily",
                "db_instance_id": bridge.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(sup_dedup_cand, ensure_ascii=False), encoding="utf-8")
        ap_sd = approve_digest_candidate(bridge, "cand_sup_dedup")
        self.assertFalse(ap_sd["ok"])
        self.assertEqual(ap_sd["approved_count"], 0)
        self.assertEqual(ap_sd["failed_count"], 1)
        self.assertEqual(bridge.get_neighborhood(m_sup_old["id"])["focal"]["meta"]["status"], "active")
        self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], 1)
        self.assertEqual(m_sup_dup["action"], "created")

        # 7. R2 P1-02: allow_when_off=True MUST NOT penetrate mode='subagent'
        save_digest_settings_atomic(prof, {"mode": "subagent"})
        r_sub_block = run_digest_external(bridge, conversation_id="conv_full", force=True, allow_when_off=True)
        self.assertTrue(r_sub_block.get("skipped"))
        self.assertEqual(r_sub_block.get("reason"), "digest_mode_is_subagent")

    def test_p0_09_per_job_isolation_replay_stale_cursor_and_policy_freeze(self) -> None:
        prof = self._make_profile("v221_jobs")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()

        tp1 = self._write_transcript("conv_j1", [("会话一的聊天内容要保存下来", "收到。")])
        tp2 = self._write_transcript("conv_j2", [("会话二的聊天内容要保存下来", "收到。")])
        self._register_hook_session(prof, "conv_j1", tp1)
        self._register_hook_session(prof, "conv_j2", tp2)

        # Interleaved prepare A & B (with auto_apply=False frozen at prepare time)
        save_digest_settings_atomic(prof, {"auto_apply": False})
        job_a1 = prepare_subagent_digest_job(bridge, conversation_id="conv_j1", force=True)
        job_a2 = prepare_subagent_digest_job(bridge, conversation_id="conv_j1", force=True)
        job_b = prepare_subagent_digest_job(bridge, conversation_id="conv_j2", force=True)
        self.assertNotEqual(job_a1["job_id"], job_b["job_id"])

        # Flip auto_apply=True AFTER prepare -> frozen job_a1 MUST still stage (NOT auto-apply!)
        save_digest_settings_atomic(prof, {"auto_apply": True})
        out_a = json.dumps(
            {
                "summary": "会话一",
                "operations": [
                    {"op": "create", "name": "会话一记忆", "content": "会话一的新增记忆条目，应受冻结策略控制进入暂存箱。", "when_to_read": "会话一", "kind": "episode", "world": "daily"}
                ],
            },
            ensure_ascii=False,
        )
        cm_a1 = commit_subagent_digest_result(bridge, job_id=job_a1["job_id"], raw_output=out_a)
        self.assertEqual(cm_a1["staged_count"], 1)
        self.assertEqual(cm_a1["applied_count"], 0)

        # Replay of job_a1 MUST fail
        with self.assertRaises(ValueError):
            commit_subagent_digest_result(bridge, job_id=job_a1["job_id"], raw_output=out_a)

        # Stale overlapping job_a2 for conv_j1 MUST fail (prevents cursor regression / duplicate processing)
        with self.assertRaises(ValueError):
            commit_subagent_digest_result(bridge, job_id=job_a2["job_id"], raw_output=out_a)

        # Independent job_b for conv_j2 still commits cleanly!
        out_b = json.dumps({"summary": "会话二", "operations": []}, ensure_ascii=False)
        cm_b = commit_subagent_digest_result(bridge, job_id=job_b["job_id"], raw_output=out_b)
        self.assertTrue(cm_b["ok"])

    def test_p0_10_chinese_adjacent_secrets_private_dedup_isolation_and_inferred_default(self) -> None:
        prof = self._make_profile("v221_privacy")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:v221_privacy:s1"

        # Sanitizer catches Chinese-adjacent secret, JSON-quoted api_key, JSON password with spaces/commas, and ADDITIONAL_METADATA
        dirty = (
            "<ADDITIONAL_METADATA>internal meta leak</ADDITIONAL_METADATA>\n"
            "我的密钥是sk-1234567890abcdef123456请保管。\n"
            '{"api_key": "super_secret_json_token_987654", "password": "my secret, pass with spaces 99"}'
        )
        clean = sanitize_transcript_text(dirty)
        self.assertNotIn("internal meta leak", clean)
        self.assertNotIn("sk-1234567890abcdef123456", clean)
        self.assertNotIn("super_secret_json_token_987654", clean)
        self.assertNotIn("my secret, pass with spaces 99", clean)
        self.assertIn("[REDACTED_SECRET]", clean)

        # Secret hidden inside tags OR world is rejected; reflection defaults to 'inferred'
        raw = json.dumps(
            {
                "summary": "隐私与可信度测试",
                "operations": [
                    {
                        "op": "create",
                        "name": "标签藏秘钥",
                        "content": "看起来很正常的日常内容，但标签里藏了密钥。",
                        "when_to_read": "正常书腰",
                        "kind": "episode",
                        "world": "daily",
                        "tags": ["ghp_1234567890abcdefghij1234567890abcd"],
                    },
                    {
                        "op": "create",
                        "name": "分区藏秘钥",
                        "content": "看起来很正常的日常内容，但 world 里藏了密钥。",
                        "when_to_read": "正常书腰",
                        "kind": "episode",
                        "world": "sk-1234567890abcdef123456",
                    },
                    {
                        "op": "create",
                        "name": "相处感悟测试",
                        "content": "最近发现聊完技术话题后再聊点轻松日常，氛围会更舒展。",
                        "when_to_read": "聊到相处节奏时",
                        "kind": "reflection",
                        "world": "daily",
                    },
                ],
            },
            ensure_ascii=False,
        )
        val = parse_and_validate_digest_output(raw, bridge=bridge)
        self.assertEqual(len(val["rejected"]), 2)
        self.assertEqual(len(val["operations"]), 1)
        self.assertEqual(val["operations"][0]["confidence"], "inferred")

        # Private memory with identical content OR colliding alias MUST NOT leak private title during digest write
        bridge.memory_remember(
            sid,
            name="绝密私房条目XYZ",
            content="这是只有私密分区才有的完整重叠文本内容测试验证。",
            when_to_read="私密测试",
            kind="private",
            world="daily",
            aliases=["暗号小星星"],
        )
        res_create = bridge.memory_remember(
            sid,
            name="普通新记忆",
            content="这是只有私密分区才有的完整重叠文本内容测试验证。",
            when_to_read="普通测试",
            kind="episode",
            world="daily",
            digest_restricted=True,
            exclude_private_from_dedup=True,
            expected_db_instance_id=bridge.get_db_instance_id(),
        )
        self.assertEqual(res_create["action"], "created")

        with self.assertRaises(ValueError) as alias_ctx:
            bridge.memory_remember(
                sid,
                name="普通别名碰撞测试",
                content="完全不同的正文但故意撞上了私密记忆的别名。",
                when_to_read="别名测试",
                kind="episode",
                world="daily",
                aliases=["暗号小星星"],
                digest_restricted=True,
                exclude_private_from_dedup=True,
                expected_db_instance_id=bridge.get_db_instance_id(),
            )
        self.assertNotIn("绝密私房条目XYZ", str(alias_ctx.exception))
        self.assertIn("protected memory", str(alias_ctx.exception))

        # Also verify candidate approval path does NOT leak private title on alias collision
        alias_cand = [
            {
                "candidate_id": "cand_priv_alias",
                "op": "create",
                "name": "候选别名碰撞测试",
                "content": "候选批准时撞上私密条目的别名。",
                "when_to_read": "别名测试",
                "kind": "episode",
                "world": "daily",
                "aliases": ["暗号小星星"],
                "db_instance_id": bridge.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(alias_cand, ensure_ascii=False), encoding="utf-8")
        ap_alias = approve_digest_candidate(bridge, "cand_priv_alias")
        self.assertFalse(ap_alias["ok"])
        self.assertNotIn("绝密私房条目XYZ", json.dumps(ap_alias, ensure_ascii=False))

    def test_p1_01_corrupt_config_fail_closed_status_supersede_rollback_and_clipboard(self) -> None:
        prof = self._make_profile("v221_p101")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:v221_p101:s1"

        # 1. Corrupted JSON OR non-bool string booleans in digest-config.json MUST fail closed!
        prof.state_dir.mkdir(parents=True, exist_ok=True)
        prof.digest_config_path.write_text("{corrupt json!!!", encoding="utf-8")
        bad_cfg = load_digest_config(prof)
        self.assertEqual(bad_cfg["mode"], "off")
        self.assertFalse(bad_cfg["auto_apply"])
        self.assertFalse(bad_cfg["direct_write_auto_approve"])

        prof.digest_config_path.write_text(
            json.dumps({"mode": "off", "direct_write_auto_approve": "false", "auto_apply": "true"}),
            encoding="utf-8",
        )
        str_bool_cfg = load_digest_config(prof)
        self.assertFalse(str_bool_cfg["direct_write_auto_approve"])
        self.assertFalse(str_bool_cfg["auto_apply"])

        # 1b. R2 P1 regression: pre-v2.2.1 DB without memory_review_meta table MUST NOT crash read-only list_reviews()!
        prof_old = self._make_profile("v220_old_db")
        br_old = PersonaMemoryBridge(prof_old)
        br_old.ensure_initialized()
        br_old.memory_remember(
            sid,
            name="旧库记忆",
            content="用于模拟升级前旧库只读审核查询。",
            when_to_read="旧库测试",
            kind="episode",
            world="daily",
            capture_snapshot=True,
        )
        raw_conn = sqlite3.connect(str(prof_old.db_path))
        try:
            raw_conn.execute("DROP TABLE memory_review_meta")
            raw_conn.commit()
        finally:
            raw_conn.close()
        br_old_fresh = PersonaMemoryBridge(prof_old)
        old_reviews = br_old_fresh.list_reviews()
        self.assertEqual(len(old_reviews["items"]), 1)
        self.assertTrue(old_reviews["items"][0]["is_creation"])

        # 2. Status-only revision creates snapshot & rolls back cleanly
        m1 = bridge.memory_remember(
            sid,
            name="状态回滚测试约定",
            content="本周五一起去书店挑新书。",
            when_to_read="周五书店",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        rev_st = bridge.memory_revise(sid, id_or_name=m1["id"], status="fulfilled", capture_snapshot=True)
        self.assertEqual(rev_st["action"], "revised")
        self.assertEqual(len(bridge.list_reviews()["items"]), 1)
        bridge.rollback_review(m1["id"])
        self.assertEqual(bridge.get_neighborhood(m1["id"])["focal"]["meta"]["status"], "active")

        # 3. Supersede creation rollback deletes new memory AND restores old target to 'active'
        m2 = bridge.memory_remember(
            sid,
            name="状态回滚新约定",
            content="改到周六下午去书店挑新书。",
            when_to_read="周六书店",
            kind="commitment",
            world="daily",
            supersedes_id=m1["id"],
            capture_snapshot=True,
        )
        self.assertEqual(bridge.get_neighborhood(m1["id"])["focal"]["meta"]["status"], "superseded")

        # Unreviewed direct revision (capture_snapshot=False) AND supersedes_id over pending creation snapshot MUST be refused!
        with self.assertRaises(ValueError):
            bridge.memory_revise(sid, id_or_name=m2["id"], append="企图跳过待审核创建快照直写", capture_snapshot=False)
        with self.assertRaises(ValueError):
            bridge.memory_remember(
                sid,
                name="企图绕过待审核创建快照做替代",
                content="试图通过 supersedes_id 间接修改未审核新建目标状态。",
                when_to_read="绕过测试",
                kind="commitment",
                world="daily",
                supersedes_id=m2["id"],
                capture_snapshot=False,
            )

        bridge.rollback_review(m2["id"])
        self.assertEqual(bridge.get_neighborhood(m1["id"])["focal"]["meta"]["status"], "active")
        with self.assertRaises(KeyError):
            bridge.get_neighborhood(m2["id"])

        # 3b. R2 P1-01: Double supersede rollback MUST NOT resurrect A to active while B supersedes A!
        m_b = bridge.memory_remember(
            sid,
            name="正式替代版本 B",
            content="B 正式替代 A 并已放行。",
            when_to_read="B 版本",
            kind="commitment",
            world="daily",
            supersedes_id=m1["id"],
            capture_snapshot=False,
        )
        self.assertEqual(bridge.get_neighborhood(m1["id"])["focal"]["meta"]["status"], "superseded")
        m_c = bridge.memory_remember(
            sid,
            name="二次指向 A 的写入 C",
            content="C 再次传入 supersedes_id=A，实际更新 0 行。",
            when_to_read="C 版本",
            kind="commitment",
            world="daily",
            supersedes_id=m1["id"],
            capture_snapshot=True,
        )
        bridge.rollback_review(m_c["id"])
        # A MUST remain 'superseded' (B is still active and supersedes A!)
        self.assertEqual(bridge.get_neighborhood(m1["id"])["focal"]["meta"]["status"], "superseded")
        self.assertEqual(bridge.get_neighborhood(m_b["id"])["focal"]["meta"]["status"], "active")

        # 4. R2 safe Win32 clipboard unit test (mocked ctypes — zero mutation of live desktop clipboard!)
        import ctypes
        import types

        written_utf16: list[bytes] = []
        freed_handles: list[int] = []
        destroyed_hwnds: list[int] = []

        class _FakeUser32:
            def __init__(self, *, hwnd: int = 101, open_ok: int = 1, set_ok: int = 1):
                self._hwnd = hwnd
                self._open_ok = open_ok
                self._set_ok = set_ok
                self.CreateWindowExW = mock.Mock(return_value=hwnd)
                self.DestroyWindow = mock.Mock(side_effect=lambda h: destroyed_hwnds.append(h) or 1)
                self.OpenClipboard = mock.Mock(return_value=open_ok)
                self.EmptyClipboard = mock.Mock(return_value=1)
                self.SetClipboardData = mock.Mock(return_value=set_ok)
                self.CloseClipboard = mock.Mock(return_value=1)

        class _FakeKernel32:
            def __init__(self):
                self._buf = bytearray(512)
                self._arr = (ctypes.c_char * 512).from_buffer(self._buf)
                self.GlobalAlloc = mock.Mock(return_value=0x2000)
                self.GlobalLock = mock.Mock(return_value=ctypes.addressof(self._arr))
                self.GlobalUnlock = mock.Mock(return_value=1)
                self.GlobalFree = mock.Mock(side_effect=lambda h: freed_handles.append(h) or 0)

        fake_u32 = _FakeUser32()
        fake_k32 = _FakeKernel32()
        fake_windll = types.SimpleNamespace(user32=fake_u32, kernel32=fake_k32)
        sample = "哈基米归档指令 🌟🐾 --profile test"
        with mock.patch("persona_memory.digest.os.name", "nt"), mock.patch.object(
            ctypes, "windll", fake_windll, create=True
        ):
            self.assertTrue(copy_text_to_clipboard(sample))
            expected_bytes = (sample + "\x00").encode("utf-16-le")
            written_utf16.append(bytes(fake_k32._buf[: len(expected_bytes)]))
            self.assertEqual(written_utf16[0], expected_bytes)
            self.assertEqual(destroyed_hwnds, [101])
            self.assertEqual(freed_handles, [])

            # CreateWindowExW returning 0 MUST fail safely without calling OpenClipboard
            fake_u32_no_hwnd = _FakeUser32(hwnd=0)
            fake_windll.user32 = fake_u32_no_hwnd
            self.assertFalse(copy_text_to_clipboard(sample))
            fake_u32_no_hwnd.OpenClipboard.assert_not_called()

            # SetClipboardData failure MUST call GlobalFree and DestroyWindow
            fake_u32_set_fail = _FakeUser32(hwnd=202, open_ok=1, set_ok=0)
            fake_windll.user32 = fake_u32_set_fail
            self.assertFalse(copy_text_to_clipboard(sample))
            self.assertIn(0x2000, freed_handles)
            self.assertIn(202, destroyed_hwnds)

    def test_r3_p0_and_p1_hardening_suite(self) -> None:
        from persona_memory.digest import (
            _http_request_pinned,
            extract_incremental_turns,
            purge_digest_artifacts_for_memory,
        )

        prof = self._make_profile("v221_r3")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:v221_r3:s1"

        # ── P0-A: Legacy revise candidate missing db_instance_id, in-tx DB epoch CAS, dedup isolation & old DB init
        m1 = bridge.memory_remember(
            sid,
            name="R3基准记忆",
            content="初始内容用于验证实例标识与恢复代次隔离。",
            when_to_read="Initial cue",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        legacy_rev_cand = [
            {
                "candidate_id": "cand_v220_no_dbid",
                "op": "revise",
                "target_id": m1["id"],
                "expected_revision": 1,
                "append": "缺少实例标识的旧版修订不应落库",
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(legacy_rev_cand, ensure_ascii=False), encoding="utf-8")
        ap_no_dbid = approve_digest_candidate(bridge, "cand_v220_no_dbid")
        self.assertFalse(ap_no_dbid["ok"])
        self.assertEqual(ap_no_dbid["approved_count"], 0)
        self.assertNotIn("缺少实例标识", bridge.get_neighborhood(m1["id"])["focal"]["content"])

        # Direct in-tx expected_db_instance_id CAS rejects stale write even if check happened before restore
        bk = bridge.backup_db()
        old_db_id = bridge.get_db_instance_id()
        # Stage a candidate under old_db_id before restore
        tp_ded = self._write_transcript("conv_dedup_ep", [("恢复前记录一条同样内容的日常习惯测试", "好的。")])
        self._register_hook_session(prof, "conv_dedup_ep", tp_ded)
        prof.digest_candidates_path.write_text("[]", encoding="utf-8")
        job_pre = prepare_subagent_digest_job(bridge, conversation_id="conv_dedup_ep", force=True)
        out_same = json.dumps(
            {
                "summary": "同一候选项",
                "operations": [
                    {
                        "op": "create",
                        "name": "跨恢复同名候选",
                        "content": "恢复前后生成的相同内容候选不应互相吞并。",
                        "when_to_read": "跨恢复测试",
                        "kind": "episode",
                        "world": "daily",
                    }
                ],
            },
            ensure_ascii=False,
        )
        cm_pre = commit_subagent_digest_result(bridge, job_id=job_pre["job_id"], raw_output=out_same)
        self.assertEqual(cm_pre["staged_count"], 1)

        bridge.restore_db(Path(bk["backup_path"]))
        with self.assertRaises(ValueError):
            bridge.memory_revise(
                sid,
                id_or_name=m1["id"],
                expected_revision=1,
                append="恢复后并发误写",
                digest_restricted=True,
                expected_db_instance_id=old_db_id,
            )
        # Re-staging same op under new db_instance_id MUST NOT be swallowed by pre-restore candidate!
        tp_ded2 = self._write_transcript("conv_dedup_ep2", [("恢复后再次生成同一内容的新候选测试", "好的。")])
        self._register_hook_session(prof, "conv_dedup_ep2", tp_ded2)
        job_post = prepare_subagent_digest_job(bridge, conversation_id="conv_dedup_ep2", force=True)
        cm_post = commit_subagent_digest_result(bridge, job_id=job_post["job_id"], raw_output=out_same)
        self.assertEqual(cm_post["staged_count"], 1)

        # Old DB missing db_restore_epoch: get_db_instance_id initializes epoch before job prepare
        prof_old_ep = self._make_profile("v220_no_epoch")
        br_old_ep = PersonaMemoryBridge(prof_old_ep)
        br_old_ep.ensure_initialized()
        rc = sqlite3.connect(str(prof_old_ep.db_path))
        try:
            rc.execute("DELETE FROM memory_kv WHERE key = 'db_restore_epoch'")
            rc.commit()
        finally:
            rc.close()
        br_old_ep2 = PersonaMemoryBridge(prof_old_ep)
        tp_oe = self._write_transcript("conv_oe", [("旧库升级前准备一个子智能体整理任务", "收到。")])
        self._register_hook_session(prof_old_ep, "conv_oe", tp_oe)
        job_oe = prepare_subagent_digest_job(br_old_ep2, conversation_id="conv_oe", force=True)
        br_old_ep2.ensure_initialized()
        cm_oe = commit_subagent_digest_result(br_old_ep2, job_id=job_oe["job_id"], raw_output='{"summary":"ok","operations":[]}')
        self.assertTrue(cm_oe["ok"])

        # ── P0-B: Cross-generation cursor overwrite (80 -> 4 -> 90) MUST be blocked!
        turns_45 = [(f"跨代测试第{i}轮较长消息内容", "收到。") for i in range(1, 46)]
        tp_gen = self._write_transcript("conv_cross_gen", turns_45)
        self._register_hook_session(prof, "conv_cross_gen", tp_gen)
        # Seed persisted cursor at step 80
        st_cg = json.loads(prof.digest_state_path.read_text(encoding="utf-8")) if prof.digest_state_path.is_file() else {"version": 1, "cursors": {}, "run_logs": [], "pending_subagent": {}}
        st_cg["cursors"]["conv_cross_gen"] = {"last_step_index": 80, "cursor_epoch": "e0"}
        prof.digest_state_path.write_text(json.dumps(st_cg, ensure_ascii=False), encoding="utf-8")
        # Prepare normal job A (steps 81-90) against base 80
        job_old_a = prepare_subagent_digest_job(bridge, conversation_id="conv_cross_gen", force=True)
        # Truncate transcript to step 4 and prepare+commit reset job B (moves cursor 80 -> 4 & rotates cursor_epoch!)
        self._write_transcript("conv_cross_gen", [("截断后新一轮", "好"), ("截断后第二轮", "好")])
        job_rst_b = prepare_subagent_digest_job(bridge, conversation_id="conv_cross_gen", force=True)
        cm_b = commit_subagent_digest_result(bridge, job_id=job_rst_b["job_id"], raw_output='{"summary":"reset","operations":[]}')
        self.assertTrue(cm_b["ok"])
        st_mid = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
        self.assertEqual(st_mid["cursors"]["conv_cross_gen"]["last_step_index"], 4)
        self.assertNotEqual(st_mid["cursors"]["conv_cross_gen"]["cursor_epoch"], "e0")
        # Delayed commit of pre-truncation normal job A MUST FAIL (must NOT overwrite 4 -> 90!)
        with self.assertRaises(ValueError):
            commit_subagent_digest_result(bridge, job_id=job_old_a["job_id"], raw_output='{"summary":"stale","operations":[]}')
        st_after_a = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
        self.assertEqual(st_after_a["cursors"]["conv_cross_gen"]["last_step_index"], 4)

        # ── P0-C: Revision conflict on newly-private renamed memory MUST NOT leak private title!
        m_priv = bridge.memory_remember(
            sid,
            name="最初普通标题",
            content="原本是普通记忆条目。",
            when_to_read="普通测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        priv_rev_cand = [
            {
                "candidate_id": "cand_priv_rev_leak",
                "op": "revise",
                "target_id": m_priv["id"],
                "expected_revision": 1,
                "append": "尝试追加内容",
                "db_instance_id": bridge.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(priv_rev_cand, ensure_ascii=False), encoding="utf-8")
        bridge.memory_revise(
            sid,
            id_or_name=m_priv["id"],
            new_name="SYNTH_PRIVATE_NAME_999",
            kind="private",
            capture_snapshot=False,
        )
        ap_priv = approve_digest_candidate(bridge, "cand_priv_rev_leak")
        self.assertFalse(ap_priv["ok"])
        self.assertNotIn("SYNTH_PRIVATE_NAME_999", json.dumps(ap_priv, ensure_ascii=False))

        # ── P0-D: Escaped JSON secret, redact-before-truncate catalog, valid_until secret, raw name password: ...
        esc_clean = sanitize_transcript_text('{"password": "my \\"escaped\\" space, more_PRIVATE_12345"}')
        self.assertNotIn("more_PRIVATE_12345", esc_clean)
        self.assertNotIn("escaped", esc_clean)
        self.assertIn("[REDACTED_SECRET]", esc_clean)

        bridge.memory_remember(
            sid,
            name="目录截断脱敏测试",
            content="正常正文。",
            when_to_read=("这是一段非常长的前置提示文字用于把后面的密钥推过八十字截断边界" * 2) + '{"api_key": "SUPER_SECRET_OVER_80_CHARS_9999"}',
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        cat = build_safe_memory_catalog(bridge)
        self.assertNotIn("SUPER_SECRET", json.dumps(cat, ensure_ascii=False))

        raw_sec_fields = json.dumps(
            {
                "summary": ("前缀" * 100) + "sk-1234567890abcdef123456",
                "operations": [
                    {
                        "op": "create",
                        "name": "password: super_secret_999999",
                        "content": "试图利用标题冒号替换绕过密钥检测的条目内容。",
                        "when_to_read": "正常书腰",
                        "kind": "episode",
                        "world": "daily",
                    },
                    {
                        "op": "create",
                        "name": "有效期藏密钥测试",
                        "content": "试图在 valid_until 字段里塞入密钥的条目内容。",
                        "when_to_read": "正常书腰",
                        "kind": "episode",
                        "world": "daily",
                        "valid_until": "sk-1234567890abcdef123456",
                    },
                ],
            },
            ensure_ascii=False,
        )
        val_sec = parse_and_validate_digest_output(raw_sec_fields, bridge=bridge)
        self.assertEqual(len(val_sec["operations"]), 0)
        self.assertEqual(len(val_sec["rejected"]), 2)
        self.assertNotIn("sk-1234567890", val_sec["summary"])

        # ── P0-E: Malformed ops NEVER advance cursor, and target_id=True NEVER mutates ID #1!
        for bad_payload in (
            '{"operations": [{"op": "create"}]}',
            '{"operations": [{"op": "revise"}]}',
            '{"operations": [{"op": "supersede"}]}',
            '{"operations": [{"op": "revise", "target_id": true, "append": "bool id exploit"}]}',
        ):
            with self.assertRaises(ValueError, msg=f"Must reject {bad_payload}"):
                parse_and_validate_digest_output(bad_payload, bridge=bridge)
        self.assertNotIn("bool id exploit", bridge.get_neighborhood(m1["id"])["focal"]["content"])

        # ── P0-F: Status-only snapshot rollback preserves subsequent approved when_to_read edit!
        m_st = bridge.memory_remember(
            sid,
            name="独立状态快照测试",
            content="测试状态回滚不误伤书腰。",
            when_to_read="Initial cue",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        bridge.memory_revise(sid, id_or_name=m_st["id"], status="fulfilled", capture_snapshot=True)
        revs_st = [it for it in bridge.list_reviews()["items"] if it["concept_id"] == m_st["id"]]
        self.assertEqual(len(revs_st), 1)
        self.assertEqual([c["field"] for c in revs_st[0]["changes"]], ["status"])
        # Subsequent approved cue edit
        bridge.memory_revise(sid, id_or_name=m_st["id"], new_when_to_read="Accepted cue", capture_snapshot=False)
        # Roll back status snapshot -> status reverts to active, Accepted cue MUST SURVIVE!
        bridge.rollback_review(m_st["id"])
        after_st_rb = bridge.get_neighborhood(m_st["id"])["focal"]
        self.assertEqual(after_st_rb["meta"]["status"], "active")
        self.assertEqual(after_st_rb["when_to_read"], "Accepted cue")

        # ── P1 #3: 64 tiny turns + 65th long turn MUST NOT deadlock on below_min_chars!
        tiny_64_plus_long = [("嗯", "好") for _ in range(64)] + [
            ("第六十五轮超长真实内容" * 35, "收到啦。")
        ]
        tp_65 = self._write_transcript("conv_65_short", tiny_64_plus_long)
        self._register_hook_session(prof, "conv_65_short", tp_65)
        inc_65 = extract_incremental_turns(tp_65, after_step_index=-1, min_new_chars=500)
        self.assertTrue(inc_65["backlog_capped"])
        self.assertEqual(inc_65["turn_count"], 64)
        self.assertEqual(inc_65["remaining_turns"], 1)
        save_digest_settings_atomic(prof, {"min_new_chars": 500})
        prep_65 = prepare_subagent_digest_job(bridge, conversation_id="conv_65_short", force=False)
        self.assertFalse(prep_65.get("skipped", False))
        self.assertEqual(prep_65["turns_read"], 64)

        # ── P1 #4: auto_apply with candidate write failure aborts BEFORE mutating SQLite (zero partial commit!)
        prof.digest_candidates_path.write_text("[]", encoding="utf-8")
        save_digest_settings_atomic(prof, {"auto_apply": True, "min_new_chars": 20})
        tp_part = self._write_transcript("conv_partial_io", [("模拟候选写盘失败时不产生部分提交", "好。")])
        self._register_hook_session(prof, "conv_partial_io", tp_part)
        job_part = prepare_subagent_digest_job(bridge, conversation_id="conv_partial_io", force=True)
        out_part = json.dumps(
            {
                "summary": "部分写盘测试",
                "operations": [
                    {"op": "revise", "target_id": m1["id"], "append": "不该落盘的部分提交内容"},
                    {
                        "op": "supersede",
                        "supersedes_id": m1["id"],
                        "name": "会先触发候选写盘的替代条",
                        "content": "如果候选文件写盘失败，前面那条追加也不应该落进 SQLite。",
                        "when_to_read": "部分提交测试",
                        "kind": "episode",
                        "world": "daily",
                    },
                ],
            },
            ensure_ascii=False,
        )
        with mock.patch("persona_memory.digest._save_candidates", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                commit_subagent_digest_result(bridge, job_id=job_part["job_id"], raw_output=out_part)
        self.assertNotIn("不该落盘的部分提交内容", bridge.get_neighborhood(m1["id"])["focal"]["content"])

        # ── P1 #9: Purge log matching uses strict numeric boundaries (#2 MUST NOT scrub #21 or 12:)
        st_pg = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
        st_pg["run_logs"] = [
            {"ts": "2026-12-18T00:00:00Z", "ok": False, "summary": "涉及 #2 的摘要", "error": "2: 目标失败"},
            {"ts": "2026-12-18T00:00:01Z", "ok": False, "summary": "涉及 #21 的无关摘要", "error": "12: 无关错误 #21"},
        ]
        prof.digest_state_path.write_text(json.dumps(st_pg, ensure_ascii=False), encoding="utf-8")
        purge_digest_artifacts_for_memory(prof, 2, "")
        st_pg_after = json.loads(prof.digest_state_path.read_text(encoding="utf-8"))
        self.assertEqual(st_pg_after["run_logs"][0]["summary"], "[关联记忆已彻底清除]")
        self.assertEqual(st_pg_after["run_logs"][0]["error"], "[关联记忆错误记录已清除]")
        self.assertEqual(st_pg_after["run_logs"][1]["summary"], "涉及 #21 的无关摘要")
        self.assertEqual(st_pg_after["run_logs"][1]["error"], "12: 无关错误 #21")

        # ── P1 #2: Double failure (config replace + rollback replace) raises loudly & leaves zero .rb files!
        save_digest_settings_atomic(
            prof,
            {"api_base_url": "http://127.0.0.1:11434/v1"},
            api_key="sk-before-double-fail",
        )
        real_rep = os.replace

        def _double_fail_replace(src, dst):
            if str(dst) == str(prof.digest_config_path) or ".rb." in str(src):
                raise OSError("simulated double disk error")
            return real_rep(src, dst)

        with mock.patch("persona_memory.config.os.replace", side_effect=_double_fail_replace):
            with self.assertRaises(RuntimeError):
                save_digest_settings_atomic(
                    prof,
                    {"api_base_url": "http://127.0.0.1:11435/v1"},
                    api_key="sk-new-double-fail",
                )
        rb_leftovers = list(prof.state_dir.glob("*.rb.*"))
        self.assertEqual(rb_leftovers, [])

        # ── P1 #6: Hard HTTP watchdog closes pinned raw_sock even when Connection: close sets conn.sock = None!
        shutdown_called = threading.Event()
        closed_called = threading.Event()

        class _FakeSock:
            def settimeout(self, t):
                pass

            def shutdown(self, how):
                shutdown_called.set()

            def close(self):
                closed_called.set()

        fake_sock = _FakeSock()

        class _FakeResp:
            status = 200
            fp = types.SimpleNamespace(raw=types.SimpleNamespace(_sock=fake_sock), close=lambda: None)

            def read(self, n):
                shutdown_called.wait(timeout=2.0)
                raise OSError("aborted by watchdog")

            def close(self):
                pass

        class _FakeConn:
            def __init__(self, *a, **kw):
                self.sock = fake_sock
                self._pinned_raw_sock = fake_sock
                self._pinned_sock = fake_sock

            def request(self, *a, **kw):
                pass

            def getresponse(self):
                # Simulate Connection: close clearing conn.sock while resp.fp still owns the socket!
                self.sock = None
                return _FakeResp()

            def close(self):
                pass

        real_timer = threading.Timer

        class _InstantTimer:
            def __init__(self, delay, fn):
                self._fn = fn
                self._inner = real_timer(0.05, self._fn)
                self._inner.daemon = True
                self.daemon = True

            def start(self):
                self._inner.start()

            def cancel(self):
                self._inner.cancel()

        with (
            mock.patch("persona_memory.digest._PinnedHTTPConnection", _FakeConn),
            mock.patch("persona_memory.digest.threading.Timer", _InstantTimer),
        ):
            with self.assertRaises(TimeoutError):
                _http_request_pinned(
                    endpoint_url="http://127.0.0.1:11434/v1/models",
                    method="GET",
                    headers={},
                    total_timeout_sec=5.0,
                )
        self.assertTrue(shutdown_called.is_set())
        self.assertTrue(closed_called.is_set())

    def test_r4_final_hardening_suite(self) -> None:
        from persona_memory.bridge import StaleDatabaseEpochError
        from persona_memory.config import _read_digest_config_unlocked

        prof = self._make_profile("v221_r4")
        bridge1 = PersonaMemoryBridge(prof)
        bridge2 = PersonaMemoryBridge(prof)
        bridge1.ensure_initialized()
        sid = "antigravity:v221_r4:s1"

        # ── 1. P0-A: Cross-bridge restore window — staging rotates epoch BEFORE os.replace!
        m1 = bridge1.memory_remember(
            sid,
            name="R4跨恢复窗口记忆",
            content="原始基准内容，备份后不应被旧候选在恢复瞬间误写。",
            when_to_read="恢复窗口测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        bk = bridge1.backup_db()
        old_db_id = bridge1.get_db_instance_id()
        stale_rev_cand = [
            {
                "candidate_id": "cand_r4_window",
                "op": "revise",
                "target_id": m1["id"],
                "expected_revision": 1,
                "append": "跨恢复窗口误写正文",
                "db_instance_id": old_db_id,
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(stale_rev_cand, ensure_ascii=False), encoding="utf-8")

        # First restore invalidates old candidate
        bridge1.restore_db(Path(bk["backup_path"]))
        ap1 = approve_digest_candidate(bridge2, "cand_r4_window")
        self.assertFalse(ap1["ok"])
        self.assertEqual(ap1["approved_count"], 0)

        # Second restore of the SAME backup: intercept right AFTER os.replace completes and invoke bridge2 approve
        # from a REAL concurrent thread (distinct lock-order stack, testing true cross-thread/process interleaving)!
        interleaved_result: dict[str, Any] = {}
        interleaved_err: list[BaseException] = []
        real_replace = os.replace

        def _interleave_after_replace(src, dst):
            res = real_replace(src, dst)
            if Path(dst).resolve() == prof.db_path.resolve():
                def _worker_approve() -> None:
                    try:
                        interleaved_result["approve"] = approve_digest_candidate(bridge2, "cand_r4_window")
                    except BaseException as exc:
                        interleaved_err.append(exc)

                th_ap = threading.Thread(target=_worker_approve)
                th_ap.start()
                th_ap.join(timeout=8.0)
                self.assertFalse(th_ap.is_alive(), "Concurrent approve thread must complete without deadlock")
            return res

        with mock.patch("persona_memory.bridge.os.replace", side_effect=_interleave_after_replace):
            bridge1.restore_db(Path(bk["backup_path"]))
        self.assertEqual(interleaved_err, [])

        self.assertIn("approve", interleaved_result)
        self.assertFalse(interleaved_result["approve"]["ok"])
        self.assertEqual(interleaved_result["approve"]["approved_count"], 0)
        self.assertNotIn("跨恢复窗口误写正文", bridge1.get_neighborhood(m1["id"])["focal"]["content"])
        prof.digest_candidates_path.write_text("[]", encoding="utf-8")

        # P0-A extra: supersede dedup signature includes expected_supersedes_revision
        tp_sup1 = self._write_transcript("conv_sup_dedup1", [("第一次准备替代基准记忆的聊天记录", "好的。")])
        self._register_hook_session(prof, "conv_sup_dedup1", tp_sup1)
        job_s1 = prepare_subagent_digest_job(bridge1, conversation_id="conv_sup_dedup1", force=True)
        sup_json = json.dumps(
            {
                "summary": "替代测试",
                "operations": [
                    {
                        "op": "supersede",
                        "supersedes_id": m1["id"],
                        "name": "新版替代记忆",
                        "content": "这是替代旧记忆的新版完整内容，用于验证版本号去重签名。",
                        "when_to_read": "替代去重测试",
                        "kind": "episode",
                        "world": "daily",
                    }
                ],
            },
            ensure_ascii=False,
        )
        cm_s1 = commit_subagent_digest_result(bridge1, job_id=job_s1["job_id"], raw_output=sup_json)
        self.assertEqual(cm_s1["staged_count"], 1)
        # Advance target from rev 1 -> rev 2, then stage fresh supersede with same name/content -> MUST NOT be swallowed!
        bridge1.memory_revise(sid, id_or_name=m1["id"], append="人工更新到版本2", capture_snapshot=False)
        tp_sup2 = self._write_transcript("conv_sup_dedup2", [("目标升级到版本2后再次准备替代的聊天记录", "好的。")])
        self._register_hook_session(prof, "conv_sup_dedup2", tp_sup2)
        job_s2 = prepare_subagent_digest_job(bridge1, conversation_id="conv_sup_dedup2", force=True)
        cm_s2 = commit_subagent_digest_result(bridge1, job_id=job_s2["job_id"], raw_output=sup_json)
        self.assertEqual(cm_s2["staged_count"], 1)
        cands_sup = get_digest_status(prof)["candidates"]
        new_sup_cand = next(c for c in cands_sup if c.get("expected_supersedes_revision") == 2)
        ap_s2 = approve_digest_candidate(bridge1, new_sup_cand["candidate_id"])
        self.assertTrue(ap_s2["ok"])
        self.assertEqual(ap_s2["approved_count"], 1)
        prof.digest_candidates_path.write_text("[]", encoding="utf-8")

        # ── 2. P0-C: Normal (non-digest) memory_revise private alias clash MUST NOT leak private owner title!
        bridge1.memory_remember(
            sid,
            name="ULTRA_PRIVATE_OWNER_TITLE_777",
            content="私密条目的正文。",
            when_to_read="私密测试",
            kind="private",
            world="daily",
            aliases=["priv_alias_777"],
            capture_snapshot=False,
        )
        m_pub = bridge1.memory_remember(
            sid,
            name="普通待改名条目",
            content="普通日常正文。",
            when_to_read="普通测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        with self.assertRaises(ValueError) as priv_clash_ctx:
            bridge1.memory_revise(
                sid,
                id_or_name=m_pub["id"],
                add_aliases=["priv_alias_777"],
                capture_snapshot=False,
            )
        self.assertNotIn("ULTRA_PRIVATE_OWNER_TITLE_777", str(priv_clash_ctx.exception))
        self.assertIn("protected memory", str(priv_clash_ctx.exception))

        # ── 3. P0-D & P0-E: target_name redaction, impossible date 2026-02-31, validation order, persisted bool ID
        m_sec_title = bridge1.memory_remember(
            sid,
            name="旧记录含密钥 sk-1234567890abcdef123456 标题",
            content="一条历史普通记忆，标题不小心带了模拟密钥。",
            when_to_read="普通历史记录",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        val_rev_sec = parse_and_validate_digest_output(
            json.dumps(
                {
                    "summary": "更新历史记录",
                    "operations": [{"op": "revise", "target_id": m_sec_title["id"], "append": "补充一条安全说明。"}],
                },
                ensure_ascii=False,
            ),
            bridge=bridge1,
        )
        self.assertEqual(len(val_rev_sec["operations"]), 1)
        self.assertNotIn("sk-1234567890abcdef123456", val_rev_sec["operations"][0]["target_name"])
        self.assertIn("[REDACTED_SECRET]", val_rev_sec["operations"][0]["target_name"])

        # Impossible calendar date 2026-02-31 MUST be rejected everywhere (parse, approval, direct bridge write)
        with self.assertRaises(ValueError):
            bridge1.memory_remember(
                sid,
                name="非法日期直写测试",
                content="直接写入非法日历日期应被拒绝。",
                when_to_read="日期测试",
                kind="commitment",
                world="daily",
                valid_until="2026-02-31",
            )
        with self.assertRaises(ValueError):
            parse_and_validate_digest_output(
                json.dumps(
                    {
                        "summary": "非法日期",
                        "operations": [
                            {
                                "op": "create",
                                "name": "非法日期候选",
                                "content": "携带非法日历日期的新增操作必须被拒绝且不推进游标。",
                                "when_to_read": "日期测试",
                                "kind": "commitment",
                                "world": "daily",
                                "valid_until": "2026-02-31",
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                bridge=bridge1,
            )
        bad_date_cand = [
            {
                "candidate_id": "cand_bad_date",
                "op": "create",
                "name": "持久化非法日期候选",
                "content": "持久化候选里的非法日期在批准时也必须被拦截。",
                "when_to_read": "日期测试",
                "kind": "commitment",
                "world": "daily",
                "valid_until": "2026-02-31",
                "db_instance_id": bridge1.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(bad_date_cand, ensure_ascii=False), encoding="utf-8")
        ap_bad_date = approve_digest_candidate(bridge1, "cand_bad_date")
        self.assertFalse(ap_bad_date["ok"])
        self.assertEqual(ap_bad_date["approved_count"], 0)

        # Validation order:
        # (a) revise missing mutation fields on non-existent target_id=999 MUST raise (not advance cursor!)
        with self.assertRaises(ValueError):
            parse_and_validate_digest_output('{"operations": [{"op": "revise", "target_id": 999}]}', bridge=bridge1)
        # (b) supersede missing supersedes_id whose name duplicates an existing memory MUST raise (not advance cursor!)
        with self.assertRaises(ValueError):
            parse_and_validate_digest_output(
                json.dumps(
                    {
                        "operations": [
                            {
                                "op": "supersede",
                                "name": "普通待改名条目",
                                "content": "缺少替代 ID 且与现有标题重复，必须先判畸形并阻断游标推进。",
                                "when_to_read": "畸形顺序测试",
                                "kind": "episode",
                                "world": "daily",
                            }
                        ]
                    },
                    ensure_ascii=False,
                ),
                bridge=bridge1,
            )
        # (c) revise with non-string append=true MUST raise (never coerce to "True")!
        with self.assertRaises(ValueError):
            parse_and_validate_digest_output(
                json.dumps({"operations": [{"op": "revise", "target_id": m_pub["id"], "append": True}]}),
                bridge=bridge1,
            )
        # (d) persisted candidate with target_id=true MUST be rejected on approval (never mutate ID 1!)
        bool_tid_cand = [
            {
                "candidate_id": "cand_bool_tid",
                "op": "revise",
                "target_id": True,
                "expected_revision": 1,
                "append": "布尔ID篡改注入",
                "db_instance_id": bridge1.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(bool_tid_cand, ensure_ascii=False), encoding="utf-8")
        ap_bool = approve_digest_candidate(bridge1, "cand_bool_tid")
        self.assertFalse(ap_bool["ok"])
        self.assertEqual(ap_bool["approved_count"], 0)
        self.assertNotIn("布尔ID篡改注入", bridge1.get_neighborhood(m1["id"])["focal"]["content"])
        prof.digest_candidates_path.write_text("[]", encoding="utf-8")

        # ── 4. P0-F: Pinned base_revision AND status rollback NEVER overwrites newer committed status!
        m_pf = bridge1.memory_remember(
            sid,
            name="R4状态快照基准测试",
            content="测试状态快照基准版本与后续已生效状态保护。",
            when_to_read="Cue v1",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        # rev 1 -> 2 (unreviewed status change: active -> fulfilled)
        bridge1.memory_revise(sid, id_or_name=m_pf["id"], status="fulfilled", capture_snapshot=True)
        # rev 2 -> 3 (unrelated committed cue change) -> base_revision MUST stay pinned at 1!
        bridge1.memory_revise(sid, id_or_name=m_pf["id"], new_when_to_read="Cue v2", capture_snapshot=False)
        rev_pf = next(it for it in bridge1.list_reviews()["items"] if it["concept_id"] == m_pf["id"])
        self.assertEqual(rev_pf["base_revision"], 1)
        self.assertEqual(rev_pf["revision"], 3)
        # rev 3 -> 4 (subsequent committed status change: fulfilled -> cancelled) -> retires stale status review!
        bridge1.memory_revise(sid, id_or_name=m_pf["id"], status="cancelled", capture_snapshot=False)
        self.assertFalse(any(it["concept_id"] == m_pf["id"] for it in bridge1.list_reviews()["items"]))
        with self.assertRaises(ValueError):
            bridge1.rollback_review(m_pf["id"])
        self.assertEqual(bridge1.get_neighborhood(m_pf["id"])["focal"]["meta"]["status"], "cancelled")

        # Also test out-of-band DB status change + coexisting content snapshot -> content rolls back, newer status survives!
        m_pf2 = bridge1.memory_remember(
            sid,
            name="R4混合快照状态保护",
            content="正文初版。",
            when_to_read="Cue A",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        bridge1.memory_revise(
            sid, id_or_name=m_pf2["id"], append="待审正文追加", status="fulfilled", capture_snapshot=True
        )
        # Subsequent committed status change -> clears status snapshot while keeping content snapshot
        bridge1.memory_revise(sid, id_or_name=m_pf2["id"], status="cancelled", capture_snapshot=False)
        bridge1.rollback_review(m_pf2["id"])
        after_pf2 = bridge1.get_neighborhood(m_pf2["id"])["focal"]
        self.assertEqual(after_pf2["content"], "正文初版。")
        self.assertEqual(after_pf2["meta"]["status"], "cancelled")

        # ── 5. New P0: Hard purge invalidates in-flight auto_apply external digest (1 -> 0 -> 0, ZERO resurrection!)
        prof_pg = self._make_profile("v221_r4_purge_race")
        br_p1 = PersonaMemoryBridge(prof_pg)
        br_p2 = PersonaMemoryBridge(prof_pg)
        br_p1.ensure_initialized()
        m_victim = br_p1.memory_remember(
            "antigravity:v221_r4_purge_race:s1",
            name="待硬删除的敏感标题99",
            content="需要被彻底清除且绝不可被在途整理任务复活的正文内容。",
            when_to_read="硬删竞态测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        tp_pg = self._write_transcript(
            "conv_purge_race", [("刚刚又提到了待硬删除的敏感标题99的一些细节信息", "我记下来了。")]
        )
        self._register_hook_session(prof_pg, "conv_purge_race", tp_pg)

        class _PurgeMidFlightHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                # While external LLM is in flight, Bridge 2 hard-purges the target memory!
                br_p2.purge_memory(m_victim["id"], confirm_name="待硬删除的敏感标题99")
                assert br_p2.status()["total_concepts"] == 0
                payload = {
                    "summary": "记录待硬删除的敏感标题99",
                    "operations": [
                        {
                            "op": "create",
                            "name": "待硬删除的敏感标题99",
                            "content": "需要被彻底清除且绝不可被在途整理任务复活的正文内容。",
                            "when_to_read": "硬删竞态测试",
                            "kind": "episode",
                            "world": "daily",
                        }
                    ],
                }
                out = json.dumps(
                    {"choices": [{"message": {"content": json.dumps(payload, ensure_ascii=False)}}]},
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv_pg = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PurgeMidFlightHandler)
        port_pg = srv_pg.server_address[1]
        th_pg = threading.Thread(target=srv_pg.serve_forever, daemon=True)
        th_pg.start()
        try:
            save_digest_settings_atomic(
                prof_pg,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port_pg}/v1",
                    "api_model": "mock",
                    "auto_apply": True,
                    "min_new_chars": 20,
                },
            )
            with self.assertRaises(StaleDatabaseEpochError):
                run_digest_external(br_p1, conversation_id="conv_purge_race", force=True)
        finally:
            srv_pg.shutdown()
            srv_pg.server_close()

        self.assertEqual(br_p2.status()["total_concepts"], 0)
        st_pg_race = get_digest_status(prof_pg)
        self.assertEqual(st_pg_race["candidates_count"], 0)
        self.assertNotIn("待硬删除的敏感标题99", json.dumps(st_pg_race["run_logs"], ensure_ascii=False))

        # Also test purge happening right inside auto_apply commit (between LLM return and SQLite write):
        # MUST propagate StaleDatabaseEpochError without staging into fallback_stage or logging purged title!
        m_victim2 = br_p1.memory_remember(
            "antigravity:v221_r4_purge_race:s1",
            name="二阶段硬删敏感标题88",
            content="用于在写入前瞬间硬删除验证不回退暂存的正文。",
            when_to_read="二阶段硬删",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        tp_pg2 = self._write_transcript("conv_purge_race2", [("又提到了二阶段硬删敏感标题88的相关事宜", "收到。")])
        self._register_hook_session(prof_pg, "conv_purge_race2", tp_pg2)
        job_pg2 = prepare_subagent_digest_job(br_p1, conversation_id="conv_purge_race2", force=True)
        out_pg2 = json.dumps(
            {
                "summary": "涉及二阶段硬删敏感标题88的整理摘要",
                "operations": [
                    {
                        "op": "create",
                        "name": "二阶段硬删敏感标题88复活尝试",
                        "content": "绝不应落库也不应回退暂存到候选箱的新增内容。",
                        "when_to_read": "二阶段硬删",
                        "kind": "episode",
                        "world": "daily",
                    }
                ],
            },
            ensure_ascii=False,
        )
        orig_mem_rem = br_p1.memory_remember

        def _purge_right_before_remember(*a, **kw):
            br_p2.purge_memory(m_victim2["id"], confirm_name="二阶段硬删敏感标题88")
            return orig_mem_rem(*a, **kw)

        with mock.patch.object(br_p1, "memory_remember", side_effect=_purge_right_before_remember):
            with self.assertRaises(StaleDatabaseEpochError):
                commit_subagent_digest_result(br_p1, job_id=job_pg2["job_id"], raw_output=out_pg2)
        self.assertEqual(br_p2.status()["total_concepts"], 0)
        st_pg_race2 = get_digest_status(prof_pg)
        self.assertEqual(st_pg_race2["candidates_count"], 0)
        self.assertNotIn("二阶段硬删敏感标题88", json.dumps(st_pg_race2["run_logs"], ensure_ascii=False))

        # ── 6. P1-4: Interrupted replay after SQLite append (_save_digest_state fails) -> ZERO duplicate append!
        prof_id = self._make_profile("v221_r4_idem")
        br_id = PersonaMemoryBridge(prof_id)
        br_id.ensure_initialized()
        m_id = br_id.memory_remember(
            "antigravity:v221_r4_idem:s1",
            name="中断幂等目标记忆",
            content="初始第一行。",
            when_to_read="幂等测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        save_digest_settings_atomic(prof_id, {"auto_apply": True, "min_new_chars": 20})
        tp_id = self._write_transcript("conv_idem_replay", [("今天新加了一条需要追加的重要约定细节", "好呀记下了。")])
        self._register_hook_session(prof_id, "conv_idem_replay", tp_id)
        out_append = json.dumps(
            {
                "summary": "追加一句",
                "operations": [{"op": "revise", "target_id": m_id["id"], "append": "只允许出现一次的追加内容。"}],
            },
            ensure_ascii=False,
        )
        job_id1 = prepare_subagent_digest_job(br_id, conversation_id="conv_idem_replay", force=True)
        with mock.patch("persona_memory.digest._save_digest_state", side_effect=OSError("simulated state crash")):
            with self.assertRaises(OSError):
                commit_subagent_digest_result(br_id, job_id=job_id1["job_id"], raw_output=out_append)
        # SQLite committed rev 1 -> 2, cursor did NOT advance; now re-prepare and re-commit SAME step range!
        mid_focal = br_id.get_neighborhood(m_id["id"])["focal"]
        self.assertEqual(mid_focal["meta"]["revision"], 2)
        self.assertEqual(mid_focal["content"].count("只允许出现一次的追加内容。"), 1)

        job_id2 = prepare_subagent_digest_job(br_id, conversation_id="conv_idem_replay", force=True)
        cm_id2 = commit_subagent_digest_result(br_id, job_id=job_id2["job_id"], raw_output=out_append)
        self.assertTrue(cm_id2["ok"])
        self.assertEqual(cm_id2["applied_count"], 1)
        final_focal = br_id.get_neighborhood(m_id["id"])["focal"]
        self.assertEqual(final_focal["meta"]["revision"], 2)
        self.assertEqual(final_focal["content"].count("只允许出现一次的追加内容。"), 1)

        # ── 7. P1-2: First os.replace failure on secret file MUST NOT leave plaintext .tmp.* behind!
        def _fail_secret_replace(src, dst):
            if str(dst) == str(prof_id.digest_secrets_path):
                raise OSError("simulated secret replace failure")
            return real_replace(src, dst)

        with mock.patch("persona_memory.config.os.replace", side_effect=_fail_secret_replace):
            with self.assertRaises(OSError):
                save_digest_settings_atomic(
                    prof_id,
                    {"api_base_url": "http://127.0.0.1:11434/v1"},
                    api_key="sk-never-leave-tmp-file-999999",
                )
        tmp_leftovers = list(prof_id.state_dir.glob("*.tmp.*"))
        self.assertEqual(tmp_leftovers, [])

        # ── 8. P1-7: Badge cache race under concurrent config update MUST NEVER cache stale 'off' with new sig!
        prof_bg = self._make_profile("v221_r4_badge_race")
        save_digest_settings_atomic(prof_bg, {"mode": "off"})
        prof_bg.digest_badge_path.unlink(missing_ok=True)
        orig_read_cfg = _read_digest_config_unlocked
        race_fired = False

        def _concurrent_flip_on_read(p):
            nonlocal race_fired
            res = orig_read_cfg(p)
            if not race_fired and p.profile_id == prof_bg.profile_id:
                race_fired = True
                # While get_digest_badge_counts holds settings_lock, another thread trying to flip mode
                # MUST block until settings_lock is released — verify serialization via background thread!
                t = threading.Thread(
                    target=lambda: save_digest_settings_atomic(
                        prof_bg,
                        {"mode": "external_api", "api_base_url": "http://127.0.0.1:11434/v1", "api_model": "q"},
                    )
                )
                t.start()
                time.sleep(0.05)
                self._r4_badge_thread = t
            return res

        self._r4_badge_thread = None
        with mock.patch("persona_memory.digest._read_digest_config_unlocked", side_effect=_concurrent_flip_on_read):
            b1 = get_digest_badge_counts(prof_bg)
        if self._r4_badge_thread is not None:
            self._r4_badge_thread.join(timeout=5.0)
        b2 = get_digest_badge_counts(prof_bg)
        self.assertEqual(b1["mode"], "off")
        self.assertEqual(b2["mode"], "external_api")

    def test_r5_final_signoff_suite(self) -> None:
        from persona_memory.bridge import StaleDatabaseEpochError
        from persona_memory.digest import _save_candidates, _save_digest_state, extract_incremental_turns
        from persona_memory.native_store import NativeMemoryStore, validate_iso_date_opt

        prof = self._make_profile("v221_r5")
        br1 = PersonaMemoryBridge(prof)
        br2 = PersonaMemoryBridge(prof)
        br1.ensure_initialized()
        sid = "antigravity:v221_r5:s1"

        # ── 1. P0-1: All 3 hard-purge race windows closed (after transcript read, before cand write, before state write)
        def _run_purge_window_case(case_name: str, hook_target: str, auto_apply: bool) -> None:
            p_w = self._make_profile(f"v221_r5_{case_name}")
            b1 = PersonaMemoryBridge(p_w)
            b2 = PersonaMemoryBridge(p_w)
            b1.ensure_initialized()
            victim_title = f"窗口敏感标题_{case_name}"
            m_v = b1.memory_remember(
                f"antigravity:v221_r5_{case_name}:s1",
                name=victim_title,
                content="绝不允许在硬删除后复活、残留候选或写入日志的正文。",
                when_to_read="窗口测试",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            tp_w = self._write_transcript(f"conv_{case_name}", [(f"聊聊{victim_title}的细节内容呀", "好的记住了。")])
            self._register_hook_session(p_w, f"conv_{case_name}", tp_w)

            class _EchoCreateHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args) -> None:  # noqa: A002
                    return

                def do_POST(self) -> None:
                    self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    payload = {
                        "summary": f"记录{victim_title}",
                        "operations": [
                            {
                                "op": "create",
                                "name": victim_title,
                                "content": "绝不允许在硬删除后复活、残留候选或写入日志的正文。",
                                "when_to_read": "窗口测试",
                                "kind": "episode",
                                "world": "daily",
                            }
                        ],
                    }
                    out = json.dumps(
                        {"choices": [{"message": {"content": json.dumps(payload, ensure_ascii=False)}}]},
                        ensure_ascii=False,
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EchoCreateHandler)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            purged_once = False
            try:
                save_digest_settings_atomic(
                    p_w,
                    {
                        "mode": "external_api",
                        "api_base_url": f"http://127.0.0.1:{port}/v1",
                        "api_model": "mock",
                        "auto_apply": auto_apply,
                        "min_new_chars": 10,
                    },
                )
                if hook_target == "after_extract":
                    orig_fn = extract_incremental_turns

                    def _wrap_extract(*a, **kw):
                        nonlocal purged_once
                        r = orig_fn(*a, **kw)
                        if not purged_once:
                            purged_once = True
                            b2.purge_memory(m_v["id"], confirm_name=victim_title)
                        return r

                    with mock.patch("persona_memory.digest.extract_incremental_turns", side_effect=_wrap_extract):
                        with self.assertRaises(StaleDatabaseEpochError):
                            run_digest_external(b1, conversation_id=f"conv_{case_name}", force=True)
                elif hook_target == "before_stage":
                    # Archive target first so同名 create passes parse_and_validate (1 real op, NOT duplicate_existing!),
                    # then purge right at _stage_candidates_locked entry (AFTER _stage_or_apply_operations entry check)
                    # to genuinely exercise the in-cand_lock epoch guard!
                    b1.memory_revise(
                        f"antigravity:v221_r5_{case_name}:s1",
                        id_or_name=m_v["id"],
                        archived=True,
                        capture_snapshot=False,
                    )
                    from persona_memory import digest as _dig_w2

                    orig_stage_fn = _dig_w2._stage_candidates_locked
                    hit_stage_fn = False

                    def _wrap_stage_entry(*a, **kw):
                        nonlocal purged_once, hit_stage_fn
                        hit_stage_fn = True
                        if not purged_once:
                            purged_once = True
                            b2.purge_memory(m_v["id"], confirm_name=victim_title)
                        return orig_stage_fn(*a, **kw)

                    with mock.patch("persona_memory.digest._stage_candidates_locked", side_effect=_wrap_stage_entry):
                        with self.assertRaises(StaleDatabaseEpochError):
                            run_digest_external(b1, conversation_id=f"conv_{case_name}", force=True)
                    self.assertTrue(hit_stage_fn, "W2 must genuinely reach _stage_candidates_locked!")
                elif hook_target == "before_state":
                    # auto_apply=False with empty operations -> skips cand write, purge right before acquiring state_lock!
                    orig_parse = parse_and_validate_digest_output
                    orig_lock_cm = __import__("persona_memory.digest", fromlist=["interprocess_file_lock"]).interprocess_file_lock
                    hit_state_lock = False

                    def _wrap_parse_empty(*a, **kw):
                        r = orig_parse(*a, **kw)
                        r["operations"] = []
                        return r

                    def _wrap_lock_for_state(lock_path, *a, **kw):
                        nonlocal purged_once, hit_state_lock
                        if not purged_once and Path(lock_path).name == "digest-state.json.lock":
                            purged_once = True
                            hit_state_lock = True
                            b2.purge_memory(m_v["id"], confirm_name=victim_title)
                        return orig_lock_cm(lock_path, *a, **kw)

                    with (
                        mock.patch("persona_memory.digest.parse_and_validate_digest_output", side_effect=_wrap_parse_empty),
                        mock.patch("persona_memory.digest.interprocess_file_lock", side_effect=_wrap_lock_for_state),
                    ):
                        with self.assertRaises(StaleDatabaseEpochError):
                            run_digest_external(b1, conversation_id=f"conv_{case_name}", force=True)
                    self.assertTrue(hit_state_lock, "W3 must genuinely reach state_lock!")
            finally:
                srv.shutdown()
                srv.server_close()

            self.assertEqual(b2.status()["total_concepts"], 0, f"{case_name}: DB must remain 0")
            st_end = get_digest_status(p_w)
            self.assertEqual(st_end["candidates_count"], 0, f"{case_name}: candidates must remain 0")
            self.assertNotIn(victim_title, json.dumps(st_end["run_logs"], ensure_ascii=False))
            self.assertNotIn(victim_title, json.dumps(st_end["candidates"], ensure_ascii=False))

        _run_purge_window_case("w1_extract", "after_extract", auto_apply=True)
        _run_purge_window_case("w2_stage", "before_stage", auto_apply=False)
        _run_purge_window_case("w3_state", "before_state", auto_apply=False)

        # ── 2. P0-2: Existing memory `world` containing sk- secret MUST be redacted in revise candidate & digest status!
        m_sec_w = br1.memory_remember(
            sid,
            name="普通标题含秘密分区",
            content="正文完全正常，但分区名意外带了密钥。",
            when_to_read="测试分区脱敏",
            kind="episode",
            world="proj-sk-1234567890abcdef123456",
            capture_snapshot=False,
        )
        tp_sw = self._write_transcript("conv_sec_world", [("更新普通标题含秘密分区的进度信息", "好。")])
        self._register_hook_session(prof, "conv_sec_world", tp_sw)
        job_sw = prepare_subagent_digest_job(br1, conversation_id="conv_sec_world", force=True)
        cm_sw = commit_subagent_digest_result(
            br1,
            job_id=job_sw["job_id"],
            raw_output=json.dumps(
                {
                    "summary": "更新进度",
                    "operations": [{"op": "revise", "target_id": m_sec_w["id"], "append": "新增安全进展。"}],
                },
                ensure_ascii=False,
            ),
        )
        self.assertEqual(cm_sw["staged_count"], 1)
        cand_raw_txt = prof.digest_candidates_path.read_text(encoding="utf-8")
        self.assertNotIn("sk-1234567890abcdef123456", cand_raw_txt)
        self.assertNotIn("sk-1234567890abcdef123456", json.dumps(get_digest_status(prof), ensure_ascii=False))
        # Redacted revise candidate MUST still approve cleanly!
        sw_cid = get_digest_status(prof)["candidates"][0]["candidate_id"]
        ap_sw = approve_digest_candidate(br1, sw_cid)
        self.assertTrue(ap_sw["ok"])
        self.assertEqual(ap_sw["approved_count"], 1)

        # ── 3. P0-3: Persisted candidate with `new_content: ""` + `status: "fulfilled"` MUST NOT wipe content!
        m_body = br1.memory_remember(
            sid,
            name="不可清空正文记忆",
            content="珍贵的原始正文内容绝对不可被空字符串覆盖。",
            when_to_read="正文保护测试",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        empty_body_cand = [
            {
                "candidate_id": "cand_empty_body",
                "op": "revise",
                "target_id": m_body["id"],
                "expected_revision": 1,
                "new_content": "",
                "status": "fulfilled",
                "db_instance_id": br1.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(empty_body_cand, ensure_ascii=False), encoding="utf-8")
        ap_eb = approve_digest_candidate(br1, "cand_empty_body")
        self.assertTrue(ap_eb["ok"])
        focal_eb = br1.get_neighborhood(m_body["id"])["focal"]
        self.assertEqual(focal_eb["content"], "珍贵的原始正文内容绝对不可被空字符串覆盖。")
        self.assertEqual(focal_eb["meta"]["status"], "fulfilled")
        # Direct bridge call with empty new_content MUST raise ValueError
        with self.assertRaises(ValueError):
            br1.memory_revise(sid, id_or_name=m_body["id"], new_content="   ", capture_snapshot=False)

        # ── 4. P0-4: Mixed snapshot rollback MUST NOT lose subsequent committed content/cue edits!
        m_mix = br1.memory_remember(
            sid,
            name="混合快照正文保护",
            content="第一版初始正文。",
            when_to_read="初始书腰",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        # rev 2: unreviewed append + cue + status
        br1.memory_revise(
            sid,
            id_or_name=m_mix["id"],
            append="待审追加行",
            new_when_to_read="待审书腰",
            status="fulfilled",
            capture_snapshot=True,
        )
        # rev 3: committed direct append + status change (cue untouched!)
        br1.memory_revise(
            sid,
            id_or_name=m_mix["id"],
            append="需保留的已确认行",
            status="cancelled",
            capture_snapshot=False,
        )
        # Pending review should ONLY show untouched `when_to_read`, NOT superseded content/status!
        rev_mix = next(it for it in br1.list_reviews()["items"] if it["concept_id"] == m_mix["id"])
        self.assertEqual([c["field"] for c in rev_mix["changes"]], ["when_to_read"])
        br1.rollback_review(m_mix["id"], expected_revision=3)
        focal_mix = br1.get_neighborhood(m_mix["id"])["focal"]
        self.assertIn("需保留的已确认行", focal_mix["content"])
        self.assertEqual(focal_mix["meta"]["status"], "cancelled")
        self.assertEqual(focal_mix["when_to_read"], "初始书腰")

        # ── 5. P1-5: Unrelated hard-purge MUST NOT break idempotency replay OR invalidate unrelated staged candidates!
        prof_sep = self._make_profile("v221_r5_purge_decouple")
        bs1 = PersonaMemoryBridge(prof_sep)
        bs1.ensure_initialized()
        sid_sep = "antigravity:v221_r5_purge_decouple:s1"
        m_a = bs1.memory_remember(
            sid_sep,
            name="保留记忆A",
            content="记忆A原始正文。",
            when_to_read="A测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        m_b = bs1.memory_remember(
            sid_sep,
            name="待删无关记忆B",
            content="记忆B稍后被硬删除。",
            when_to_read="B测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        # Stage an unrelated create candidate C before purging B
        tp_c = self._write_transcript("conv_cand_c", [("先暂存一条无关新记忆C用于测试", "好。")])
        self._register_hook_session(prof_sep, "conv_cand_c", tp_c)
        job_c = prepare_subagent_digest_job(bs1, conversation_id="conv_cand_c", force=True)
        commit_subagent_digest_result(
            bs1,
            job_id=job_c["job_id"],
            raw_output=json.dumps(
                {
                    "summary": "暂存C",
                    "operations": [
                        {
                            "op": "create",
                            "name": "无关暂存候选C",
                            "content": "硬删除无关记忆B后这条候选C仍应可以正常批准入库。",
                            "when_to_read": "C测试",
                            "kind": "episode",
                            "world": "daily",
                        }
                    ],
                },
                ensure_ascii=False,
            ),
        )
        # Auto-apply append to A, fail _save_digest_state(), then purge unrelated B, then replay A!
        save_digest_settings_atomic(prof_sep, {"auto_apply": True, "min_new_chars": 10})
        tp_a = self._write_transcript("conv_idem_a", [("给记忆A追加一条只写一次的记录", "好。")])
        self._register_hook_session(prof_sep, "conv_idem_a", tp_a)
        out_a = json.dumps(
            {
                "summary": "追加A",
                "operations": [{"op": "revise", "target_id": m_a["id"], "append": "跨无关硬删唯一追加行。"}],
            },
            ensure_ascii=False,
        )
        job_a1 = prepare_subagent_digest_job(bs1, conversation_id="conv_idem_a", force=True)
        with mock.patch("persona_memory.digest._save_digest_state", side_effect=OSError("crash before state save")):
            with self.assertRaises(OSError):
                commit_subagent_digest_result(bs1, job_id=job_a1["job_id"], raw_output=out_a)
        # Purge unrelated B!
        bs1.purge_memory(m_b["id"], confirm_name="待删无关记忆B")
        # Replay A -> MUST hit SQLite idempotency (revision stays 2, single append)!
        job_a2 = prepare_subagent_digest_job(bs1, conversation_id="conv_idem_a", force=True)
        cm_a2 = commit_subagent_digest_result(bs1, job_id=job_a2["job_id"], raw_output=out_a)
        self.assertTrue(cm_a2["ok"])
        focal_a = bs1.get_neighborhood(m_a["id"])["focal"]
        self.assertEqual(focal_a["meta"]["revision"], 2)
        self.assertEqual(focal_a["content"].count("跨无关硬删唯一追加行。"), 1)
        # Unrelated staged candidate C MUST still approve cleanly after purging B!
        cand_c_id = get_digest_status(prof_sep)["candidates"][0]["candidate_id"]
        ap_c = approve_digest_candidate(bs1, cand_c_id)
        self.assertTrue(ap_c["ok"])
        self.assertEqual(ap_c["approved_count"], 1)

        # ── 6. Extra P1 #1: Post-truncation first batch uses distinct reset idempotency epoch!
        m_tr = bs1.memory_remember(
            sid_sep,
            name="截断重设状态目标",
            content="测试截断后首次整理不误命中旧代幂等键。",
            when_to_read="截断幂等测试",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        tp_tr = self._write_transcript("conv_trunc_idem", [("第一轮约定完成", "好"), ("第二轮继续聊", "好"), ("第三轮收尾", "好")])
        self._register_hook_session(prof_sep, "conv_trunc_idem", tp_tr)
        out_fulfill = json.dumps(
            {"summary": "完成约定", "operations": [{"op": "revise", "target_id": m_tr["id"], "status": "fulfilled"}]},
            ensure_ascii=False,
        )
        j_tr1 = prepare_subagent_digest_job(bs1, conversation_id="conv_trunc_idem", force=True)
        commit_subagent_digest_result(bs1, job_id=j_tr1["job_id"], raw_output=out_fulfill)
        self.assertEqual(bs1.get_neighborhood(m_tr["id"])["focal"]["meta"]["status"], "fulfilled")
        # Human restores status back to active, then transcript truncates to 1 turn (step 2 < 6 -> cursor_reset=True)
        bs1.memory_revise(sid_sep, id_or_name=m_tr["id"], status="active", capture_snapshot=False)
        self._write_transcript("conv_trunc_idem", [("截断后新一轮再次确认完成约定", "好")])
        j_tr2 = prepare_subagent_digest_job(bs1, conversation_id="conv_trunc_idem", force=True)
        cm_tr2 = commit_subagent_digest_result(bs1, job_id=j_tr2["job_id"], raw_output=out_fulfill)
        self.assertTrue(cm_tr2["ok"])
        self.assertEqual(bs1.get_neighborhood(m_tr["id"])["focal"]["meta"]["status"], "fulfilled")

        # ── 7. Extra P1 #2: Normal non-private memory_remember similarity dedup (>=0.85 Jaccard!) MUST NOT leak private!
        from persona_memory.native_store import char_bigrams, jaccard

        priv_name_555 = "私密日记条目555"
        priv_body_555 = (
            "这是一段极长且完全独特的私密记忆正文记录着只有私密分区才知道的深夜独白与专属标记XYZ555"
            "为了确保双字重叠相似度远超零点七八门槛特意写得非常充实完整"
            "同时再补足足够多的共同描述句子确保双字重叠计算结果稳定突破零点八八甚至零点九零门槛。"
        )
        pub_name_555 = "普通公开条目555"
        pub_body_555 = (
            "这是一段极长且完全独特的私密记忆正文记录着只有私密分区才知道的深夜独白与专属标记"
            "为了确保双字重叠相似度远超零点七八门槛特意写得非常充实完整"
            "同时再补足足够多的共同描述句子确保双字重叠计算结果稳定突破零点八八甚至零点九零门槛。"
        )
        self.assertGreaterEqual(
            jaccard(char_bigrams(f"{pub_name_555} {pub_body_555}"), char_bigrams(f"{priv_name_555} {priv_body_555}")),
            0.85,
        )
        br1.memory_remember(
            sid,
            name=priv_name_555,
            content=priv_body_555,
            when_to_read="私密相似度测试",
            kind="private",
            world="daily",
            capture_snapshot=False,
        )
        res_sim_pub = br1.memory_remember(
            sid,
            name=pub_name_555,
            content=pub_body_555,
            when_to_read="普通测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        self.assertEqual(res_sim_pub["action"], "created")
        self.assertNotIn(priv_name_555, json.dumps(res_sim_pub, ensure_ascii=False))
        self.assertNotIn("XYZ555", json.dumps(res_sim_pub, ensure_ascii=False))

        # ── 8. Extra P1 #3: validate_iso_date_opt rejects 2026-02-31Z, not-a-date, and invalid tz offsets (+10:99, +00:60)!
        for bad_d in (
            "2026-02-31",
            "2026-02-31Z",
            "not-a-date",
            "2026/01/01",
            "2026-12-18T23:00:00+10:99",
            "2026-12-18T23:00:00+00:60",
            "2026-12-18T23:00:00+24:00",
        ):
            with self.assertRaises(ValueError, msg=f"Must reject {bad_d}"):
                validate_iso_date_opt(bad_d, "valid_until")
        self.assertEqual(validate_iso_date_opt("2026-02-28", "valid_until"), "2026-02-28")
        self.assertEqual(validate_iso_date_opt("2026-12-18T10:00:00Z", "valid_until"), "2026-12-18T10:00:00Z")
        self.assertEqual(validate_iso_date_opt("2026-12-18T10:00:00+08:00", "valid_until"), "2026-12-18T10:00:00+08:00")

        # ── 9. Extra P1 #4: tags:[true] and aliases:[true] MUST be rejected in both parse & approval!
        for bad_list_op in (
            {"op": "create", "name": "布尔标签测试", "content": "测试标签数组中出现布尔值不应被转成True字符串。", "tags": [True]},
            {"op": "create", "name": "布尔别名测试", "content": "测试别名数组中出现布尔值不应被转成True字符串。", "aliases": [True]},
        ):
            with self.assertRaises(ValueError):
                parse_and_validate_digest_output(
                    json.dumps({"operations": [bad_list_op]}, ensure_ascii=False), bridge=br1
                )
        bool_tag_cand = [
            {
                "candidate_id": "cand_bool_tag",
                "op": "create",
                "name": "持久化布尔标签",
                "content": "持久化候选里的布尔标签也必须被审批拒绝。",
                "when_to_read": "布尔标签测试",
                "kind": "episode",
                "world": "daily",
                "tags": [True],
                "db_instance_id": br1.get_db_instance_id(),
            }
        ]
        prof.digest_candidates_path.write_text(json.dumps(bool_tag_cand, ensure_ascii=False), encoding="utf-8")
        ap_bt = approve_digest_candidate(br1, "cand_bool_tag")
        self.assertFalse(ap_bt["ok"])
        self.assertEqual(ap_bt["approved_count"], 0)
        prof.digest_candidates_path.write_text("[]", encoding="utf-8")

        # ── 10 & 11. Extra P1 #5 & #6: Concurrent init_schema upgrade (zero duplicate column error) + legacy R3 status backfill!
        prof_up = self._make_profile("v221_r5_upgrade")
        br_up = PersonaMemoryBridge(prof_up)
        br_up.ensure_initialized()
        m_leg = br_up.memory_remember(
            "antigravity:v221_r5_upgrade:s1",
            name="旧库状态快照记忆",
            content="旧版R3状态快照升级测试正文。",
            when_to_read="旧书腰",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        br_up.memory_revise("antigravity:v221_r5_upgrade:s1", id_or_name=m_leg["id"], status="fulfilled", capture_snapshot=True)
        # Recreate R3 schema (no pending_status / status_base_revision / pending_value columns) with existing status row!
        rc = sqlite3.connect(str(prof_up.db_path))
        try:
            rc.execute("DROP TABLE memory_review_meta")
            rc.execute(
                "CREATE TABLE memory_review_meta ("
                "memory_id INTEGER PRIMARY KEY, original_status TEXT, superseded_target_id INTEGER, created_at TEXT NOT NULL)"
            )
            rc.execute(
                "INSERT INTO memory_review_meta (memory_id, original_status, superseded_target_id, created_at) "
                "VALUES (?, 'active', NULL, '2026-12-17T00:00:00+00:00')",
                (m_leg["id"],),
            )
            rc.commit()
        finally:
            rc.close()

        # Run two concurrent init_schema() upgrades across threads -> zero OperationalError!
        up_errors: list[Exception] = []

        def _do_upgrade():
            try:
                with NativeMemoryStore(prof_up.db_path, session_id="up", host="antigravity") as st_u:
                    st_u.init_schema()
            except Exception as exc:
                up_errors.append(exc)

        t1 = threading.Thread(target=_do_upgrade)
        t2 = threading.Thread(target=_do_upgrade)
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)
        self.assertEqual(up_errors, [])

        # Unrelated cue edit after upgrade MUST NOT drift upgraded status snapshot's base_revision from 1 -> 2!
        br_up2 = PersonaMemoryBridge(prof_up)
        br_up2.memory_revise("antigravity:v221_r5_upgrade:s1", id_or_name=m_leg["id"], new_when_to_read="新书腰", capture_snapshot=False)
        rev_leg = next(it for it in br_up2.list_reviews()["items"] if it["concept_id"] == m_leg["id"])
        self.assertEqual(rev_leg["base_revision"], 1)
        self.assertEqual(rev_leg["revision"], 3)
        # Out-of-band status change after upgrade MUST NOT be overwritten by legacy rollback!
        rc2 = sqlite3.connect(str(prof_up.db_path))
        try:
            rc2.execute("UPDATE memories SET status = 'cancelled', revision = revision + 1 WHERE id = ?", (m_leg["id"],))
            rc2.commit()
        finally:
            rc2.close()
        with self.assertRaises(ValueError):
            br_up2.rollback_review(m_leg["id"])
        self.assertEqual(br_up2.get_neighborhood(m_leg["id"])["focal"]["meta"]["status"], "cancelled")

    def test_r6_final_signoff_suite(self) -> None:
        from persona_memory.bridge import StaleDatabaseEpochError
        from persona_memory.digest import _save_candidates, _save_digest_state, build_digest_messages, call_external_llm

        # ── 1. R5 P0-1: Approve candidate interleaved with concurrent hard-purge MUST NOT resurrect (1 -> 0 -> 0)!
        prof_ap = self._make_profile("v221_r6_approve_purge")
        b_ap1 = PersonaMemoryBridge(prof_ap)
        b_ap2 = PersonaMemoryBridge(prof_ap)
        b_ap1.ensure_initialized()
        sid_ap = "antigravity:v221_r6_approve_purge:s1"
        title_ap = "审批硬删交错标题"
        body_ap = "审批与硬删除并发交错时绝不能在主库复活的测试正文。"
        # Stage a create candidate first, then create identical memory directly
        cand_ap = [
            {
                "candidate_id": "cand_ap_race",
                "op": "create",
                "name": title_ap,
                "content": body_ap,
                "when_to_read": "交错测试",
                "kind": "episode",
                "world": "daily",
                "db_instance_id": b_ap1.get_db_instance_id(),
            }
        ]
        prof_ap.state_dir.mkdir(parents=True, exist_ok=True)
        prof_ap.digest_candidates_path.write_text(json.dumps(cand_ap, ensure_ascii=False), encoding="utf-8")
        m_ap = b_ap1.memory_remember(
            sid_ap, name=title_ap, content=body_ap, when_to_read="交错测试", kind="episode", world="daily", capture_snapshot=False
        )
        # 1A. Interleave direction A (event-barrier controlled, explicit lock contention probe!):
        # approve holds cand_lock & pauses before _apply_one_operation while another thread runs purge_memory;
        # we verify purge actually reached cand_lock entry and stayed blocked until approve released it!
        from persona_memory import bridge as _br_mod, digest as _dig_mod

        orig_apply_op = _dig_mod._apply_one_operation
        orig_br_lock = _br_mod.interprocess_file_lock
        purge_thread_holder: list[threading.Thread] = []
        purge_result_holder: dict[str, Any] = {}
        purge_reached_lock = threading.Event()
        purge_entered_lock = threading.Event()

        def _probe_purge_lock(lock_path, *a, **kw):
            if Path(lock_path).name == "digest-candidates.json.lock" and threading.current_thread() is not threading.main_thread():
                purge_reached_lock.set()
                cm = orig_br_lock(lock_path, *a, **kw)

                class _TrackedCM:
                    def __enter__(self_cm):
                        res = cm.__enter__()
                        purge_entered_lock.set()
                        return res

                    def __exit__(self_cm, *exc):
                        return cm.__exit__(*exc)

                return _TrackedCM()
            return orig_br_lock(lock_path, *a, **kw)

        def _interleave_purge_during_approve(*a, **kw):
            def _do_purge():
                purge_result_holder["res"] = b_ap2.purge_memory(m_ap["id"], confirm_name=title_ap)

            t = threading.Thread(target=_do_purge)
            t.start()
            purge_thread_holder.append(t)
            self.assertTrue(purge_reached_lock.wait(timeout=3.0), "Purge thread must reach cand_lock!")
            # Verify purge is genuinely blocked on cand_lock while approve still holds it
            self.assertFalse(purge_entered_lock.wait(timeout=0.05), "Purge MUST block on cand_lock!")
            return orig_apply_op(*a, **kw)

        with (
            mock.patch("persona_memory.bridge.interprocess_file_lock", side_effect=_probe_purge_lock),
            mock.patch("persona_memory.digest._apply_one_operation", side_effect=_interleave_purge_during_approve),
        ):
            ap_res = approve_digest_candidate(b_ap1, "cand_ap_race")
        for t in purge_thread_holder:
            t.join(timeout=5.0)
        self.assertTrue(purge_entered_lock.is_set())
        self.assertTrue(purge_result_holder.get("res", {}).get("ok"))
        self.assertEqual(b_ap2.status()["total_concepts"], 0)
        self.assertEqual(get_digest_status(prof_ap)["candidates_count"], 0)

        # 1B. Interleave direction B (event-barrier controlled, explicit lock contention probe!):
        # purge holds cand_lock, commits SQLite delete, pauses right before purge_digest_artifacts_for_memory
        # while approve tries to rush in -> approve MUST block on cand_lock until purge scrubs candidate!
        m_ap_b = b_ap1.memory_remember(
            sid_ap, name=title_ap, content=body_ap, when_to_read="反向交错测试", kind="episode", world="daily", capture_snapshot=False
        )
        _save_candidates(
            prof_ap,
            [
                {
                    "candidate_id": "cand_ap_race_b",
                    "op": "create",
                    "name": title_ap,
                    "content": body_ap,
                    "when_to_read": "反向交错测试",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_ap1.get_db_instance_id(),
                }
            ],
        )
        orig_purge_art = _dig_mod.purge_digest_artifacts_for_memory
        orig_dig_lock = _dig_mod.interprocess_file_lock
        approve_err_b: list[Exception] = []
        approve_th_b: list[threading.Thread] = []
        approve_reached_lock = threading.Event()
        approve_entered_lock = threading.Event()

        def _probe_approve_lock(lock_path, *a, **kw):
            if Path(lock_path).name == "digest-candidates.json.lock" and threading.current_thread() is not threading.main_thread():
                approve_reached_lock.set()
                cm = orig_dig_lock(lock_path, *a, **kw)

                class _TrackedCM:
                    def __enter__(self_cm):
                        res = cm.__enter__()
                        approve_entered_lock.set()
                        return res

                    def __exit__(self_cm, *exc):
                        return cm.__exit__(*exc)

                return _TrackedCM()
            return orig_dig_lock(lock_path, *a, **kw)

        def _pause_purge_before_cand_scrub(*a, **kw):
            def _try_approve():
                try:
                    approve_digest_candidate(b_ap1, "cand_ap_race_b")
                except Exception as exc:
                    approve_err_b.append(exc)

            th_a = threading.Thread(target=_try_approve)
            th_a.start()
            approve_th_b.append(th_a)
            self.assertTrue(approve_reached_lock.wait(timeout=3.0), "Approve thread must reach cand_lock!")
            self.assertFalse(approve_entered_lock.wait(timeout=0.05), "Approve MUST block on cand_lock!")
            return orig_purge_art(*a, **kw)

        with (
            mock.patch("persona_memory.digest.interprocess_file_lock", side_effect=_probe_approve_lock),
            mock.patch("persona_memory.digest.purge_digest_artifacts_for_memory", side_effect=_pause_purge_before_cand_scrub),
        ):
            b_ap2.purge_memory(m_ap_b["id"], confirm_name=title_ap)
        for th_a in approve_th_b:
            th_a.join(timeout=5.0)
        self.assertTrue(approve_entered_lock.is_set())
        self.assertEqual(len(approve_err_b), 1)
        self.assertIsInstance(approve_err_b[0], ValueError)
        self.assertEqual(b_ap2.status()["total_concepts"], 0)
        self.assertEqual(get_digest_status(prof_ap)["candidates_count"], 0)

        # 1C. Defense-in-depth SQLite IN-TX CAS check: pass LIVE epoch so entry check passes, then rotate
        # purge epoch via second Bridge RIGHT BEFORE BEGIN IMMEDIATE so only the in-transaction CAS catches it!
        m_ap_c = b_ap1.memory_remember(
            sid_ap, name=title_ap, content=body_ap, when_to_read="事务兜底", kind="episode", world="daily", capture_snapshot=False
        )
        live_ep_c = b_ap1.get_purge_epoch()
        orig_begin_imm = _br_mod.begin_immediate
        tx_purge_fired = False

        def _purge_right_before_tx(conn):
            nonlocal tx_purge_fired
            if not tx_purge_fired:
                tx_purge_fired = True
                # Purge via b_ap2 (different Bridge instance) AFTER b_ap1 passed entry check, BEFORE b_ap1 enters BEGIN IMMEDIATE!
                b_ap2.purge_memory(m_ap_c["id"], confirm_name=title_ap)
            return orig_begin_imm(conn)

        with mock.patch("persona_memory.bridge.begin_immediate", side_effect=_purge_right_before_tx):
            with self.assertRaises(StaleDatabaseEpochError):
                _dig_mod._apply_one_operation(
                    b_ap1,
                    {
                        "op": "create",
                        "name": "事务兜底全新条目",
                        "content": "验证事务内 purge_epoch CAS 独立拦截，而非入口提前退出。",
                        "when_to_read": "事务兜底",
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": b_ap1.get_db_instance_id(),
                    },
                    capture_snapshot=False,
                    live_db_instance_id=b_ap1.get_db_instance_id(),
                    expected_purge_epoch=live_ep_c,
                )
        self.assertTrue(tx_purge_fired, "1C must fire purge AFTER entry check right before BEGIN IMMEDIATE!")
        self.assertEqual(b_ap2.status()["total_concepts"], 0)

        # ── 2. R5 P0-2: First-time candidate/state/job file creation + pre-dial LLM check under concurrent purge!
        # 2a. First-time candidate file creation (cand file does NOT exist yet!) while holding cand_lock
        prof_fc = self._make_profile("v221_r6_first_cand")
        b_fc1 = PersonaMemoryBridge(prof_fc)
        b_fc2 = PersonaMemoryBridge(prof_fc)
        b_fc1.ensure_initialized()
        t_fc = "首次候选硬删标题"
        m_fc = b_fc1.memory_remember(
            "antigravity:v221_r6_first_cand:s1",
            name=t_fc,
            content="首次创建候选文件竞态验证正文。",
            when_to_read="首次候选",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        # Archive target so create op with same title passes parse_and_validate (does NOT hit duplicate_existing!)
        b_fc1.memory_revise("antigravity:v221_r6_first_cand:s1", id_or_name=m_fc["id"], archived=True, capture_snapshot=False)
        tp_fc = self._write_transcript("conv_fc", [(f"聊到{t_fc}的相关细节啦", "好的。")])
        self._register_hook_session(prof_fc, "conv_fc", tp_fc)
        self.assertFalse(prof_fc.digest_candidates_path.exists())

        class _R6EchoHandler(http.server.BaseHTTPRequestHandler):
            payload_obj: dict[str, Any] = {}
            dial_count: int = 0

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                _R6EchoHandler.dial_count += 1
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                out = json.dumps(
                    {"choices": [{"message": {"content": json.dumps(_R6EchoHandler.payload_obj, ensure_ascii=False)}}]},
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv_r6 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _R6EchoHandler)
        port_r6 = srv_r6.server_address[1]
        threading.Thread(target=srv_r6.serve_forever, daemon=True).start()
        try:
            save_digest_settings_atomic(
                prof_fc,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port_r6}/v1",
                    "api_model": "mock",
                    "auto_apply": False,
                    "min_new_chars": 10,
                },
            )
            _R6EchoHandler.payload_obj = {
                "summary": f"总结{t_fc}",
                "operations": [
                    {
                        "op": "create",
                        "name": t_fc,
                        "content": "首次创建候选文件竞态验证正文。",
                        "when_to_read": "首次候选",
                        "kind": "episode",
                        "world": "daily",
                    }
                ],
            }
            # Trigger concurrent purge INSIDE _save_candidates (event-barrier verified lock contention!):
            # purge waits on cand_lock, then atomically deletes SQLite + scrubs the newly created candidate & logs!
            fc_purge_threads: list[threading.Thread] = []
            fc_reached_lock = threading.Event()
            fc_entered_lock = threading.Event()

            def _probe_fc_lock(lock_path, *a, **kw):
                if Path(lock_path).name == "digest-candidates.json.lock" and threading.current_thread() is not threading.main_thread():
                    fc_reached_lock.set()
                    cm = orig_br_lock(lock_path, *a, **kw)

                    class _TrackedCM:
                        def __enter__(self_cm):
                            res = cm.__enter__()
                            fc_entered_lock.set()
                            return res

                        def __exit__(self_cm, *exc):
                            return cm.__exit__(*exc)

                    return _TrackedCM()
                return orig_br_lock(lock_path, *a, **kw)

            def _purge_inside_save_cands(pr, items):
                if pr.profile_id == prof_fc.profile_id and not fc_purge_threads:
                    th = threading.Thread(target=lambda: b_fc2.purge_memory(m_fc["id"], confirm_name=t_fc))
                    th.start()
                    fc_purge_threads.append(th)
                    self.assertTrue(fc_reached_lock.wait(timeout=3.0))
                    self.assertFalse(fc_entered_lock.wait(timeout=0.05))
                return _save_candidates(pr, items)

            with (
                mock.patch("persona_memory.bridge.interprocess_file_lock", side_effect=_probe_fc_lock),
                mock.patch("persona_memory.digest._save_candidates", side_effect=_purge_inside_save_cands),
            ):
                try:
                    run_digest_external(b_fc1, conversation_id="conv_fc", force=True)
                except StaleDatabaseEpochError:
                    pass
            for th in fc_purge_threads:
                th.join(timeout=5.0)
            self.assertTrue(fc_entered_lock.is_set())
            self.assertEqual(b_fc2.status()["total_concepts"], 0)
            self.assertEqual(get_digest_status(prof_fc)["candidates_count"], 0)
            self.assertNotIn(t_fc, json.dumps(get_digest_status(prof_fc)["run_logs"], ensure_ascii=False))

            # 2b. First-time state file creation (digest-state.json does NOT exist yet!) with barrier lock probe
            prof_fs = self._make_profile("v221_r6_first_state")
            b_fs1 = PersonaMemoryBridge(prof_fs)
            b_fs2 = PersonaMemoryBridge(prof_fs)
            b_fs1.ensure_initialized()
            t_fs = "首次状态硬删标题"
            m_fs = b_fs1.memory_remember(
                "antigravity:v221_r6_first_state:s1",
                name=t_fs,
                content="首次状态文件竞态验证。",
                when_to_read="首次状态",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            tp_fs = self._write_transcript("conv_fs", [(f"聊到{t_fs}的记录", "好。")])
            self._register_hook_session(prof_fs, "conv_fs", tp_fs)
            save_digest_settings_atomic(
                prof_fs,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port_r6}/v1",
                    "api_model": "mock",
                    "auto_apply": False,
                    "min_new_chars": 10,
                },
            )
            self.assertFalse(prof_fs.digest_state_path.exists())
            _R6EchoHandler.payload_obj = {"summary": f"日志包含{t_fs}", "operations": []}
            fs_purge_threads: list[threading.Thread] = []
            fs_reached_lock = threading.Event()
            fs_entered_lock = threading.Event()

            def _probe_fs_lock(lock_path, *a, **kw):
                if Path(lock_path).name == "digest-state.json.lock" and threading.current_thread() is not threading.main_thread():
                    fs_reached_lock.set()
                    cm = orig_br_lock(lock_path, *a, **kw)

                    class _TrackedCM:
                        def __enter__(self_cm):
                            res = cm.__enter__()
                            fs_entered_lock.set()
                            return res

                        def __exit__(self_cm, *exc):
                            return cm.__exit__(*exc)

                    return _TrackedCM()
                return orig_br_lock(lock_path, *a, **kw)

            def _purge_inside_save_state(pr, st):
                if pr.profile_id == prof_fs.profile_id and not fs_purge_threads:
                    th = threading.Thread(target=lambda: b_fs2.purge_memory(m_fs["id"], confirm_name=t_fs))
                    th.start()
                    fs_purge_threads.append(th)
                    self.assertTrue(fs_reached_lock.wait(timeout=3.0))
                    self.assertFalse(fs_entered_lock.wait(timeout=0.05))
                return _save_digest_state(pr, st)

            with (
                mock.patch("persona_memory.bridge.interprocess_file_lock", side_effect=_probe_fs_lock),
                mock.patch("persona_memory.digest._save_digest_state", side_effect=_purge_inside_save_state),
            ):
                run_digest_external(b_fs1, conversation_id="conv_fs", force=True)
            for th in fs_purge_threads:
                th.join(timeout=5.0)
            self.assertTrue(fs_entered_lock.is_set())
            # Even though _save_digest_state created digest-state.json while purge waited on state_lock,
            # atomic cand->jobs->state->egress locking in purge_memory MUST immediately scrub t_fs!
            self.assertEqual(b_fs2.status()["total_concepts"], 0)
            self.assertNotIn(t_fs, json.dumps(get_digest_status(prof_fs)["run_logs"], ensure_ascii=False))

            # 2c. Pre-dial LLM check prevents outbound HTTP when purged right after build_digest_messages!
            prof_pd = self._make_profile("v221_r6_predial")
            b_pd1 = PersonaMemoryBridge(prof_pd)
            b_pd2 = PersonaMemoryBridge(prof_pd)
            b_pd1.ensure_initialized()
            t_pd = "发包前硬删标题"
            m_pd = b_pd1.memory_remember(
                "antigravity:v221_r6_predial:s1",
                name=t_pd,
                content="发包前硬删不应拨号外发目录标题。",
                when_to_read="发包前测试",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            tp_pd = self._write_transcript("conv_pd", [("聊一段普通增量对话准备外发", "好的。")])
            self._register_hook_session(prof_pd, "conv_pd", tp_pd)
            save_digest_settings_atomic(
                prof_pd,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port_r6}/v1",
                    "api_model": "mock",
                    "min_new_chars": 10,
                },
            )
            _R6EchoHandler.dial_count = 0

            def _purge_after_build_msgs(*a, **kw):
                msgs = build_digest_messages(*a, **kw)
                b_pd2.purge_memory(m_pd["id"], confirm_name=t_pd)
                return msgs

            with mock.patch("persona_memory.digest.build_digest_messages", side_effect=_purge_after_build_msgs):
                with self.assertRaises(StaleDatabaseEpochError):
                    run_digest_external(b_pd1, conversation_id="conv_pd", force=True)
            self.assertEqual(_R6EchoHandler.dial_count, 0, "Purged catalog MUST NOT be dialed to external LLM!")

            # 2d. Subagent prepare job publish race under jobs_lock
            prof_sj = self._make_profile("v221_r6_subjob")
            b_sj1 = PersonaMemoryBridge(prof_sj)
            b_sj2 = PersonaMemoryBridge(prof_sj)
            b_sj1.ensure_initialized()
            t_sj = "子代理发布硬删标题"
            m_sj = b_sj1.memory_remember(
                "antigravity:v221_r6_subjob:s1",
                name=t_sj,
                content="子代理任务发布前硬删不可残留任务文件或返回含标题Prompt。",
                when_to_read="子代理测试",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            tp_sj = self._write_transcript("conv_sj", [("聊一段子代理增量对话内容", "好的。")])
            self._register_hook_session(prof_sj, "conv_sj", tp_sj)

            def _purge_before_subjob_write(*a, **kw):
                msgs = build_digest_messages(*a, **kw)
                b_sj2.purge_memory(m_sj["id"], confirm_name=t_sj)
                return msgs

            with mock.patch("persona_memory.digest.build_digest_messages", side_effect=_purge_before_subjob_write):
                with self.assertRaises(StaleDatabaseEpochError):
                    prepare_subagent_digest_job(b_sj1, conversation_id="conv_sj", force=True)
            remaining_jobs = list(prof_sj.digest_jobs_dir.glob("job_*.json")) if prof_sj.digest_jobs_dir.is_dir() else []
            self.assertEqual(remaining_jobs, [])

            # 2d-ii. Concurrent purge during first-time job publish inside jobs_lock (barrier verified!)
            # MUST scrub job file AND either abort before returning prompt or complete strictly after prepare!
            m_sj2 = b_sj1.memory_remember(
                "antigravity:v221_r6_subjob:s1",
                name=t_sj,
                content="子代理首次发布锁内竞态验证。",
                when_to_read="子代理测试2",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            sj_purge_threads: list[threading.Thread] = []
            sj_reached_lock = threading.Event()
            sj_entered_lock = threading.Event()
            orig_atomic_write = _dig_mod._atomic_write_json

            def _probe_sj_lock(lock_path, *a, **kw):
                if Path(lock_path).name == "digest-jobs.lock" and threading.current_thread() is not threading.main_thread():
                    sj_reached_lock.set()
                    cm = orig_br_lock(lock_path, *a, **kw)

                    class _TrackedCM:
                        def __enter__(self_cm):
                            res = cm.__enter__()
                            sj_entered_lock.set()
                            return res

                        def __exit__(self_cm, *exc):
                            return cm.__exit__(*exc)

                    return _TrackedCM()
                return orig_br_lock(lock_path, *a, **kw)

            def _purge_inside_job_write(path, payload):
                if Path(path).name.startswith("job_") and not sj_purge_threads:
                    th = threading.Thread(target=lambda: b_sj2.purge_memory(m_sj2["id"], confirm_name=t_sj))
                    th.start()
                    sj_purge_threads.append(th)
                    self.assertTrue(sj_reached_lock.wait(timeout=3.0))
                    self.assertFalse(sj_entered_lock.wait(timeout=0.05))
                return orig_atomic_write(path, payload)

            sj2_returned: dict[str, Any] | None = None
            with (
                mock.patch("persona_memory.bridge.interprocess_file_lock", side_effect=_probe_sj_lock),
                mock.patch("persona_memory.digest._atomic_write_json", side_effect=_purge_inside_job_write),
            ):
                try:
                    sj2_returned = prepare_subagent_digest_job(b_sj1, conversation_id="conv_sj", force=True)
                except StaleDatabaseEpochError:
                    sj2_returned = None
            for th in sj_purge_threads:
                th.join(timeout=5.0)
            self.assertTrue(sj_entered_lock.is_set())
            self.assertEqual(b_sj2.status()["total_concepts"], 0)
            remaining_jobs2 = list(prof_sj.digest_jobs_dir.glob("job_*.json")) if prof_sj.digest_jobs_dir.is_dir() else []
            self.assertEqual(remaining_jobs2, [])
            # If purge completed before prepare returned, prepare MUST NOT have returned a stale prompt;
            # if prepare returned strictly BEFORE purge began, committing its job_id MUST fail!
            if sj2_returned is not None:
                with self.assertRaises((ValueError, StaleDatabaseEpochError)):
                    commit_subagent_digest_result(
                        b_sj1,
                        job_id=sj2_returned["job_id"],
                        raw_output='{"summary":"late","operations":[]}',
                    )
        finally:
            srv_r6.shutdown()
            srv_r6.server_close()

        # ── 3. R5 P0-3: Approval response & legacy candidate status MUST NOT expose plaintext secret in world/name!
        prof_sr = self._make_profile("v221_r6_secret_resp")
        b_sr = PersonaMemoryBridge(prof_sr)
        b_sr.ensure_initialized()
        m_sr = b_sr.memory_remember(
            "antigravity:v221_r6_secret_resp:s1",
            name="含密钥分区记忆",
            content="正文完全正常。",
            when_to_read="分区响应脱敏测试",
            kind="episode",
            world="novel:sk-99887766554433221100aabb",
            capture_snapshot=False,
        )
        tp_sr = self._write_transcript("conv_sr", [("给含密钥分区记忆追加一条安全记录", "好。")])
        self._register_hook_session(prof_sr, "conv_sr", tp_sr)
        j_sr = prepare_subagent_digest_job(b_sr, conversation_id="conv_sr", force=True)
        commit_subagent_digest_result(
            b_sr,
            job_id=j_sr["job_id"],
            raw_output=json.dumps(
                {"summary": "追加", "operations": [{"op": "revise", "target_id": m_sr["id"], "append": "安全追加行。"}]},
                ensure_ascii=False,
            ),
        )
        sr_cid = get_digest_status(prof_sr)["candidates"][0]["candidate_id"]
        ap_sr = approve_digest_candidate(b_sr, sr_cid)
        self.assertTrue(ap_sr["ok"])
        self.assertNotIn("sk-99887766554433221100aabb", json.dumps(ap_sr, ensure_ascii=False))
        # Legacy plaintext candidate sitting on disk MUST also be redacted by get_digest_status()
        prof_sr.digest_candidates_path.write_text(
            json.dumps([{"candidate_id": "cand_old_plain", "op": "revise", "target_id": m_sr["id"], "world": "novel:sk-99887766554433221100aabb"}]),
            encoding="utf-8",
        )
        self.assertNotIn("sk-99887766554433221100aabb", json.dumps(get_digest_status(prof_sr), ensure_ascii=False))

        # ── 4. R5 P0-4: Legacy DB upgrade (rev 1 -> rev 2 unreviewed -> rev 3 committed BEFORE upgrade) MUST NOT lose rev 3!
        prof_lu = self._make_profile("v221_r6_legacy_upgrade")
        b_lu = PersonaMemoryBridge(prof_lu)
        b_lu.ensure_initialized()
        m_lu = b_lu.memory_remember(
            "antigravity:v221_r6_legacy_upgrade:s1",
            name="旧库多版本升级测试",
            content="原始正文v1",
            when_to_read="原始书腰v1",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        # Simulate pre-R5 069d1f2 state: rev 3 in memories (has confirmed append + confirmed cue),
        # while legacy memory_snapshots (without pending_value column) still holds rev 1 snapshot (base_revision=1)!
        rc_lu = sqlite3.connect(str(prof_lu.db_path))
        try:
            rc_lu.execute(
                "UPDATE memories SET content = '原始正文v1\n待审追加v2\n已确认追加v3', cue_text = '已确认书腰v3', revision = 3 WHERE id = ?",
                (m_lu["id"],),
            )
            rc_lu.execute("DROP TABLE memory_snapshots")
            rc_lu.execute(
                "CREATE TABLE memory_snapshots ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, memory_id INTEGER NOT NULL, memory_name TEXT NOT NULL, "
                "field TEXT NOT NULL CHECK(field IN ('content', 'when_to_read')), original_value TEXT, "
                "is_creation INTEGER NOT NULL DEFAULT 0, base_revision INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, "
                "UNIQUE(memory_id, field))"
            )
            rc_lu.execute(
                "INSERT INTO memory_snapshots (memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                "VALUES (?, '旧库多版本升级测试', 'content', '原始正文v1', 0, 1, '2026-12-17T00:00:00+00:00')",
                (m_lu["id"],),
            )
            rc_lu.execute(
                "INSERT INTO memory_snapshots (memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                "VALUES (?, '旧库多版本升级测试', 'when_to_read', '原始书腰v1', 0, 1, '2026-12-17T00:00:00+00:00')",
                (m_lu["id"],),
            )
            rc_lu.commit()
        finally:
            rc_lu.close()

        b_lu2 = PersonaMemoryBridge(prof_lu)
        b_lu2.ensure_initialized()
        with self.assertRaises(ValueError):
            b_lu2.rollback_review(m_lu["id"], expected_revision=3)
        focal_lu = b_lu2.get_neighborhood(m_lu["id"])["focal"]
        self.assertIn("已确认追加v3", focal_lu["content"])
        self.assertEqual(focal_lu["when_to_read"], "已确认书腰v3")

        # ── 5. R5 P1-1: Private vs normal idempotency key collision MUST NOT return private title or recall_hint!
        b_sr.memory_remember(
            "antigravity:v221_r6_secret_resp:s1",
            name="SUPER_PRIVATE_IDEM_TITLE_888",
            content="私密幂等测试正文。",
            when_to_read="私密幂等",
            kind="private",
            world="daily",
            recall_hint="PRIVATE_HINT_888",
            idempotency_key="shared-idem-key-888",
            capture_snapshot=False,
        )
        with self.assertRaises(ValueError) as idem_ctx:
            b_sr.memory_remember(
                "antigravity:v221_r6_secret_resp:s1",
                name="普通尝试复用私密幂等键",
                content="普通公开正文。",
                when_to_read="普通测试",
                kind="episode",
                world="daily",
                idempotency_key="shared-idem-key-888",
                capture_snapshot=False,
            )
        self.assertNotIn("SUPER_PRIVATE_IDEM_TITLE_888", str(idem_ctx.exception))
        self.assertNotIn("PRIVATE_HINT_888", str(idem_ctx.exception))
        self.assertIn("protected memory", str(idem_ctx.exception))

    def test_r7_final_acceptance_suite(self) -> None:
        """Cover all 5 Ada R6->R7 release gates (R7-01..R7-05) with deterministic barriers & end-to-end checks."""
        from unittest import mock
        from persona_memory import bridge as _br_mod, digest as _dig_mod
        from persona_memory.native_store import StaleDatabaseEpochError

        _save_candidates = _dig_mod._save_candidates

        # ── R7-01A: Rename + alias hard-purge scrubs old candidate & old-name run_logs, AND durable tombstone blocks replayed old candidate!
        prof_rn = self._make_profile("v221_r7_rename")
        b_rn1 = PersonaMemoryBridge(prof_rn)
        b_rn2 = PersonaMemoryBridge(prof_rn)
        b_rn1.ensure_initialized()
        sid_rn = "antigravity:v221_r7_rename:s1"
        tp_rn = self._write_transcript("conv_rn", [("记一下 Coffee_July 的约会计划", "好的。")])
        self._register_hook_session(prof_rn, "conv_rn", tp_rn)
        j_rn = prepare_subagent_digest_job(b_rn1, conversation_id="conv_rn", force=True)
        cm_rn = commit_subagent_digest_result(
            b_rn1,
            job_id=j_rn["job_id"],
            raw_output=json.dumps(
                {
                    "summary": "暂存 Coffee_July 咖啡约定",
                    "operations": [
                        {
                            "op": "create",
                            "name": "Coffee_July",
                            "content": "七月去江边喝冰美式的独家约定正文。",
                            "when_to_read": "聊到七月咖啡时打开",
                            "kind": "episode",
                            "world": "daily",
                        }
                    ],
                },
                ensure_ascii=False,
            ),
        )
        self.assertEqual(cm_rn["staged_count"], 1)
        staged_cand_snapshot = json.loads(prof_rn.digest_candidates_path.read_text(encoding="utf-8"))
        # Direct create same record in DB, rename Coffee_July -> Coffee_August (keeps Coffee_July as alias), then hard-purge by new name!
        m_rn = b_rn1.memory_remember(
            sid_rn,
            name="Coffee_July",
            content="七月去江边喝冰美式的独家约定正文。",
            when_to_read="聊到七月咖啡时打开",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        b_rn1.memory_revise(sid_rn, id_or_name=m_rn["id"], new_name="Coffee_August", capture_snapshot=False)
        p_rn = b_rn2.purge_memory(m_rn["id"], confirm_name="Coffee_August")
        self.assertTrue(p_rn["ok"])
        self.assertNotIn("digest_cleanup_warning", p_rn)
        self.assertEqual(p_rn["digest_cleanup"]["removed_candidates"], 1)
        self.assertEqual(p_rn["digest_cleanup"]["errors"], [])
        self.assertEqual(b_rn2.status()["total_concepts"], 0)
        self.assertEqual(get_digest_status(prof_rn)["candidates_count"], 0)
        self.assertNotIn("Coffee_July", json.dumps(get_digest_status(prof_rn)["run_logs"], ensure_ascii=False))
        # Durable SHA-256 tombstone MUST NOT persist plaintext purged titles/aliases in memory_kv!
        tomb_json = json.dumps(b_rn2.get_purge_tombstones(), ensure_ascii=False)
        self.assertNotIn("Coffee_July", tomb_json)
        self.assertNotIn("Coffee_August", tomb_json)
        self.assertEqual(len(b_rn2.get_purge_tombstones()), 1)
        # Even if the old candidate file reappears (e.g. backup/sync race), durable tombstone MUST block resurrection!
        prof_rn.digest_candidates_path.write_text(json.dumps(staged_cand_snapshot, ensure_ascii=False), encoding="utf-8")
        ap_rn = approve_digest_candidate(b_rn1, staged_cand_snapshot["items"][0]["candidate_id"])
        self.assertEqual(ap_rn["approved_count"], 0)
        self.assertEqual(ap_rn["failed_count"], 1)
        self.assertEqual(ap_rn["failed"][0]["code"], "PurgedMemoryBlocked")
        self.assertEqual(b_rn2.status()["total_concepts"], 0)
        self.assertEqual(get_digest_status(prof_rn)["candidates_count"], 0)

        # ── R7-01B: Candidate read/write PermissionError & job unlink failure MUST report warnings, block stale
        # candidate resurrection via tombstone, AND still permit approving unrelated candidate C!
        prof_io = self._make_profile("v221_r7_io_err")
        b_io = PersonaMemoryBridge(prof_io)
        b_io.ensure_initialized()
        sid_io = "antigravity:v221_r7_io_err:s1"
        m_io = b_io.memory_remember(
            sid_io,
            name="IOFaultVictim",
            content="模拟权限异常时不可复活的正文。",
            when_to_read="权限异常测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        _save_candidates(
            prof_io,
            [
                {
                    "candidate_id": "cand_io_victim",
                    "op": "create",
                    "name": "IOFaultVictim",
                    "content": "模拟权限异常时不可复活的正文。",
                    "when_to_read": "权限异常测试",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_io.get_db_instance_id(),
                    "staged_purge_seq": b_io.get_purge_seq(),
                },
                {
                    "candidate_id": "cand_io_unrelated_c",
                    "op": "create",
                    "name": "UnrelatedHealthyC",
                    "content": "与被删条目完全无关的健康新记忆正文。",
                    "when_to_read": "无关候选",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_io.get_db_instance_id(),
                    "staged_purge_seq": b_io.get_purge_seq(),
                },
            ],
        )
        prof_io.digest_jobs_dir.mkdir(parents=True, exist_ok=True)
        stuck_job = prof_io.digest_jobs_dir / "job_stuck_io.json"
        stuck_job.write_text(
            json.dumps({"job_id": "job_stuck_io", "purge_epoch": "old-ep", "allowed_targets": {str(m_io["id"]): {"revision": 1}}}),
            encoding="utf-8",
        )
        orig_read_strict = _dig_mod._read_json_strict
        orig_path_unlink = Path.unlink

        def _fail_cand_read(p: Path):
            if p == prof_io.digest_candidates_path:
                raise PermissionError("simulated candidate read lock")
            return orig_read_strict(p)

        def _fail_job_unlink(self_p: Path, *a, **kw):
            if self_p == stuck_job:
                raise PermissionError("simulated job unlink denied")
            return orig_path_unlink(self_p, *a, **kw)

        with (
            mock.patch("persona_memory.digest._read_json_strict", side_effect=_fail_cand_read),
            mock.patch.object(Path, "unlink", _fail_job_unlink),
        ):
            p_io = b_io.purge_memory(m_io["id"], confirm_name="IOFaultVictim")
        self.assertTrue(p_io["ok"])
        self.assertIn("digest_cleanup_warning", p_io)
        self.assertTrue(any("candidates_read_failed" in e for e in p_io["digest_cleanup"]["errors"]))
        self.assertTrue(any("job_unlink_failed" in e for e in p_io["digest_cleanup"]["errors"]))
        self.assertEqual(b_io.status()["total_concepts"], 0)
        # Now file permissions recover: approving victim MUST be blocked by durable tombstone, while unrelated C MUST succeed!
        ap_io = approve_digest_candidate(b_io, "__all__")
        self.assertEqual(ap_io["approved_count"], 1)
        self.assertEqual(ap_io["failed_count"], 1)
        self.assertEqual(ap_io["approved"][0]["candidate_id"], "cand_io_unrelated_c")
        self.assertEqual(ap_io["failed"][0]["candidate_id"], "cand_io_victim")
        self.assertEqual(ap_io["failed"][0]["code"], "PurgedMemoryBlocked")
        self.assertEqual(b_io.status()["total_concepts"], 1)
        self.assertEqual(b_io.list_memories()["items"][0]["name"], "UnrelatedHealthyC")

        # ── R7-02: Hard-purge during DNS resolution, TCP connect(), and subagent prompt delivery MUST emit ZERO purged titles!
        class _R7CaptureHandler(http.server.BaseHTTPRequestHandler):
            received_bodies: list[bytes] = []

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                _R7CaptureHandler.received_bodies.append(self.rfile.read(n))
                out = json.dumps({"choices": [{"message": {"content": '{"summary":"ok","operations":[]}'}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv_r7 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _R7CaptureHandler)
        port_r7 = srv_r7.server_address[1]
        threading.Thread(target=srv_r7.serve_forever, daemon=True).start()
        try:
            # 2A: Purge during DNS resolution -> 0 TCP connect, 0 bytes sent!
            prof_dns = self._make_profile("v221_r7_dns")
            b_dns1 = PersonaMemoryBridge(prof_dns)
            b_dns2 = PersonaMemoryBridge(prof_dns)
            b_dns1.ensure_initialized()
            m_dns = b_dns1.memory_remember(
                "antigravity:v221_r7_dns:s1",
                name="DNS_PURGE_SECRET_TITLE",
                content="DNS期间硬删除绝不允许外发标题。",
                when_to_read="DNS竞态",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            tp_dns = self._write_transcript("conv_dns", [("聊一句完全不含标题的日常消息", "嗯好。")])
            self._register_hook_session(prof_dns, "conv_dns", tp_dns)
            save_digest_settings_atomic(
                prof_dns,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port_r7}/v1",
                    "api_model": "mock",
                    "auto_apply": False,
                    "min_new_chars": 10,
                },
            )
            _R7CaptureHandler.received_bodies.clear()
            orig_validate_dns = _dig_mod._validate_and_resolve_llm_url

            dns_purged = False

            def _purge_during_dns(*a, **kw):
                nonlocal dns_purged
                res = orig_validate_dns(*a, **kw)
                if kw.get("resolve_dns") and not dns_purged:
                    dns_purged = True
                    b_dns2.purge_memory(m_dns["id"], confirm_name="DNS_PURGE_SECRET_TITLE")
                return res

            with mock.patch("persona_memory.digest._validate_and_resolve_llm_url", side_effect=_purge_during_dns):
                with self.assertRaises(StaleDatabaseEpochError):
                    run_digest_external(b_dns1, conversation_id="conv_dns", force=True)
            self.assertTrue(dns_purged)
            self.assertEqual(len(_R7CaptureHandler.received_bodies), 0, "DNS-window purge MUST transmit 0 bytes!")

            # 2B: Purge during TCP connect() -> 0 request bytes sent!
            prof_con = self._make_profile("v221_r7_connect")
            b_con1 = PersonaMemoryBridge(prof_con)
            b_con2 = PersonaMemoryBridge(prof_con)
            b_con1.ensure_initialized()
            m_con = b_con1.memory_remember(
                "antigravity:v221_r7_connect:s1",
                name="CONNECT_PURGE_SECRET_TITLE",
                content="连接建立期间硬删除绝不允许发送请求体。",
                when_to_read="Connect竞态",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            tp_con = self._write_transcript("conv_con", [("聊一句普通日常不提任何标题", "收到。")])
            self._register_hook_session(prof_con, "conv_con", tp_con)
            save_digest_settings_atomic(
                prof_con,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port_r7}/v1",
                    "api_model": "mock",
                    "auto_apply": False,
                    "min_new_chars": 10,
                },
            )
            _R7CaptureHandler.received_bodies.clear()
            orig_conn_connect = _dig_mod._PinnedHTTPConnection.connect

            def _purge_during_connect(self_c):
                orig_conn_connect(self_c)
                b_con2.purge_memory(m_con["id"], confirm_name="CONNECT_PURGE_SECRET_TITLE")

            with mock.patch.object(_dig_mod._PinnedHTTPConnection, "connect", _purge_during_connect):
                with self.assertRaises(StaleDatabaseEpochError):
                    run_digest_external(b_con1, conversation_id="conv_con", force=True)
            self.assertEqual(len(_R7CaptureHandler.received_bodies), 0, "Connect-window purge MUST transmit 0 bytes!")

            # 2C: Subagent format_subagent_digest_command purge -> caught BEFORE job publish, zero stale prompt returned!
            prof_sp = self._make_profile("v221_r7_sub_fmt")
            b_sp1 = PersonaMemoryBridge(prof_sp)
            b_sp2 = PersonaMemoryBridge(prof_sp)
            b_sp1.ensure_initialized()
            m_sp = b_sp1.memory_remember(
                "antigravity:v221_r7_sub_fmt:s1",
                name="SUBAGENT_FMT_PURGE_TITLE",
                content="子代理格式化期间硬删除不得返回含旧标题Prompt。",
                when_to_read="子代理边界",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            tp_sp = self._write_transcript("conv_sp", [("聊一句不含旧标题的日常对话", "好。")])
            self._register_hook_session(prof_sp, "conv_sp", tp_sp)
            orig_fmt_cmd = _dig_mod.format_subagent_digest_command

            def _purge_during_fmt(*a, **kw):
                out = orig_fmt_cmd(*a, **kw)
                b_sp2.purge_memory(m_sp["id"], confirm_name="SUBAGENT_FMT_PURGE_TITLE")
                return out

            with mock.patch("persona_memory.digest.format_subagent_digest_command", side_effect=_purge_during_fmt):
                with self.assertRaises(StaleDatabaseEpochError):
                    prepare_subagent_digest_job(b_sp1, conversation_id="conv_sp", force=True)
            rem_sp_jobs = list(prof_sp.digest_jobs_dir.glob("job_*.json")) if prof_sp.digest_jobs_dir.is_dir() else []
            self.assertEqual(rem_sp_jobs, [])
        finally:
            srv_r7.shutdown()
            srv_r7.server_close()

        # ── R7-03: Legacy plaintext `run_logs` MUST be redacted across full MCP App JSON-RPC & Web Console approval responses!
        prof_lg = self._make_profile("v221_r7_legacy_logs")
        b_lg = PersonaMemoryBridge(prof_lg)
        b_lg.ensure_initialized()
        secret_tok = "sk-legacylog99887766554433aabb"
        prof_lg.state_dir.mkdir(parents=True, exist_ok=True)
        prof_lg.digest_state_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "cursors": {},
                    "run_logs": [
                        {
                            "ts": "2026-12-16T00:00:00+00:00",
                            "executor": "external_api",
                            "conversation_id": "conv_old",
                            "turns_read": 2,
                            "remaining_turns": 0,
                            "step_range": [0, 1],
                            "summary": f"旧版摘要泄露 {secret_tok}",
                            "staged": 1,
                            "applied": 0,
                            "rejected": 0,
                            "ok": False,
                            "error": f"旧版错误泄露 {secret_tok}",
                        }
                    ],
                    "pending_subagent": {},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        _save_candidates(
            prof_lg,
            [
                {
                    "candidate_id": "cand_lg_1",
                    "op": "create",
                    "name": "日志脱敏验证记忆",
                    "content": "正常安全正文。",
                    "when_to_read": "正常触发",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_lg.get_db_instance_id(),
                    "staged_purge_seq": b_lg.get_purge_seq(),
                }
            ],
        )
        # Check via real MCP App JSON-RPC dispatcher (`content` AND `structuredContent`)
        import importlib.util

        app_server_path = Path(__file__).resolve().parents[1] / "console_app" / "app_server.py"
        spec = importlib.util.spec_from_file_location("r7_app_server_mod", app_server_path)
        assert spec is not None and spec.loader is not None
        app_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(app_mod)
        srv_mcp = app_mod.PersonaConsoleAppServer(memory_home=prof_lg.profile_dir.parent.parent)
        srv_mcp._bridges[prof_lg.profile_id] = b_lg
        srv_mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 100,
                "method": "initialize",
                "params": {
                    "capabilities": {
                        "extensions": {app_mod.MCP_APPS_EXTENSION_ID: {"mimeTypes": [app_mod.PANEL_APP_MIME_TYPE]}}
                    }
                },
            }
        )
        mcp_status_msg = srv_mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "pm_app_rpc",
                    "arguments": {
                        "action": "pm_app_get_digest_status",
                        "payload": {"profile_id": prof_lg.profile_id},
                    },
                },
            }
        )
        self.assertFalse(mcp_status_msg["result"].get("isError"))
        self.assertNotIn(secret_tok, json.dumps(mcp_status_msg, ensure_ascii=False))
        mcp_approve_msg = srv_mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "pm_app_rpc",
                    "arguments": {
                        "action": "pm_app_approve_digest_candidate",
                        "payload": {"profile_id": prof_lg.profile_id, "candidate_id": "cand_lg_1"},
                    },
                },
            }
        )
        self.assertFalse(mcp_approve_msg["result"].get("isError"))
        self.assertNotIn(secret_tok, json.dumps(mcp_approve_msg, ensure_ascii=False))
        self.assertIn("[REDACTED_SECRET]", json.dumps(mcp_approve_msg, ensure_ascii=False))

        # Check via real FastAPI Web Console approval & status endpoints
        _save_candidates(
            prof_lg,
            [
                {
                    "candidate_id": "cand_lg_2",
                    "op": "create",
                    "name": "Web日志脱敏验证记忆",
                    "content": "Web正常安全正文。",
                    "when_to_read": "Web正常触发",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_lg.get_db_instance_id(),
                    "staged_purge_seq": b_lg.get_purge_seq(),
                }
            ],
        )
        from fastapi.testclient import TestClient
        from persona_memory.config import save_profile_to_registry
        from persona_memory.web_console import create_console_app

        isolated_profiles_file = prof_lg.profile_dir.parent.parent / "profiles.json"
        with mock.patch.dict(os.environ, {"PERSONA_MEMORY_PROFILES_FILE": str(isolated_profiles_file)}):
            save_profile_to_registry(prof_lg)
            web_app = create_console_app(
                memory_home=prof_lg.profile_dir.parent.parent,
                token="r7-web-test-token-123456",
                port=8719,
                allow_test_host=True,
            )
            with TestClient(web_app, base_url="http://127.0.0.1:8719") as tc:
                tc.get("/?token=r7-web-test-token-123456", follow_redirects=False)
                csrf = tc.get("/api/session").json()["csrf_token"]
                w_st = tc.get(f"/ai/{prof_lg.profile_id}/api/digest")
                self.assertEqual(w_st.status_code, 200)
                self.assertNotIn(secret_tok, w_st.text)
                w_ap = tc.post(
                    f"/ai/{prof_lg.profile_id}/api/digest/candidates/approve",
                    headers={"X-CSRF-Token": csrf, "Origin": "http://127.0.0.1:8719"},
                    json={"candidate_id": "cand_lg_2"},
                )
                self.assertEqual(w_ap.status_code, 200)
                self.assertNotIn(secret_tok, w_ap.text)
                self.assertIn("[REDACTED_SECRET]", w_ap.text)

        # ── R7-04: Upgraded legacy DB + NEW pending revision + rollback MUST keep last committed content, cue & status!
        prof_rb = self._make_profile("v221_r7_rebaseline")
        b_rb = PersonaMemoryBridge(prof_rb)
        b_rb.ensure_initialized()
        m_rb = b_rb.memory_remember(
            "antigravity:v221_r7_rebaseline:s1",
            name="旧库升级二次待审回滚测试",
            content="old-v1",
            when_to_read="cue-v1",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        rc_rb = sqlite3.connect(str(prof_rb.db_path))
        try:
            # Simulate pre-R5 DB: rev 1 (old-v1/active) -> rev 2 unreviewed -> rev 3 committed (committed-v3/cue-v3/cancelled)
            rc_rb.execute(
                "UPDATE memories SET content = 'committed-v3', cue_text = 'cue-v3', status = 'cancelled', revision = 3 WHERE id = ?",
                (m_rb["id"],),
            )
            rc_rb.execute("DROP TABLE memory_snapshots")
            rc_rb.execute(
                "CREATE TABLE memory_snapshots ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, memory_id INTEGER NOT NULL, memory_name TEXT NOT NULL, "
                "field TEXT NOT NULL CHECK(field IN ('content', 'when_to_read')), original_value TEXT, "
                "is_creation INTEGER NOT NULL DEFAULT 0, base_revision INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, "
                "UNIQUE(memory_id, field))"
            )
            rc_rb.execute(
                "INSERT INTO memory_snapshots (memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                "VALUES (?, '旧库升级二次待审回滚测试', 'content', 'old-v1', 0, 1, '2026-12-17T00:00:00+00:00')",
                (m_rb["id"],),
            )
            rc_rb.execute(
                "INSERT INTO memory_snapshots (memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                "VALUES (?, '旧库升级二次待审回滚测试', 'when_to_read', 'cue-v1', 0, 1, '2026-12-17T00:00:00+00:00')",
                (m_rb["id"],),
            )
            # Legacy R3 memory_review_meta (missing pending_status & status_base_revision)
            rc_rb.execute("DROP TABLE memory_review_meta")
            rc_rb.execute(
                "CREATE TABLE memory_review_meta ("
                "memory_id INTEGER PRIMARY KEY, original_status TEXT, superseded_target_id INTEGER, created_at TEXT NOT NULL)"
            )
            rc_rb.execute(
                "INSERT INTO memory_review_meta (memory_id, original_status, superseded_target_id, created_at) "
                "VALUES (?, 'active', NULL, '2026-12-17T00:00:00+00:00')",
                (m_rb["id"],),
            )
            rc_rb.commit()
        finally:
            rc_rb.close()

        b_rb2 = PersonaMemoryBridge(prof_rb)
        b_rb2.ensure_initialized()
        # Direct rollback on rev 3 must fail
        with self.assertRaises(ValueError):
            b_rb2.rollback_review(m_rb["id"], expected_revision=3)
        # Now a NEW pending revision (rev 4) appends content, edits cue, and switches status -> fulfilled
        r_rb4 = b_rb2.memory_revise(
            "antigravity:v221_r7_rebaseline:s2",
            id_or_name=m_rb["id"],
            append="新待审追加v4",
            new_when_to_read="cue-pending-v4",
            status="fulfilled",
            capture_snapshot=True,
        )
        self.assertEqual(r_rb4["revision"], 4)
        # Rolling back rev 4 MUST restore committed-v3 / cue-v3 / cancelled — NEVER old-v1 / cue-v1 / active!
        rb_res = b_rb2.rollback_review(m_rb["id"], expected_revision=4)
        self.assertTrue(rb_res["ok"])
        focal_rb = b_rb2.get_neighborhood(m_rb["id"])["focal"]
        self.assertEqual(focal_rb["content"], "committed-v3")
        self.assertEqual(focal_rb["when_to_read"], "cue-v3")
        self.assertEqual(focal_rb["meta"]["status"], "cancelled")

        # ── R7-05: ALL 6 idempotency branches (remember x3 + revise x3) enforce private isolation!
        prof_id = self._make_profile("v221_r7_idem6")
        b_id1 = PersonaMemoryBridge(prof_id)
        b_id2 = PersonaMemoryBridge(prof_id)
        b_id1.ensure_initialized()
        sid_id = "antigravity:v221_r7_idem6:s1"
        m_pub = b_id1.memory_remember(
            sid_id,
            name="普通目标记忆",
            content="普通公开正文。",
            when_to_read="普通测试",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        # Branch 5: memory_revise IN-TX second check (`race_idem`) under deterministic cross-bridge race!
        orig_begin_id = _br_mod.begin_immediate
        race_injected = False

        def _inject_private_idem_before_revise_tx(conn):
            nonlocal race_injected
            if not race_injected:
                race_injected = True
                # Bridge 2 inserts a private memory with the SAME idempotency_key AFTER Bridge 1's first lookup!
                b_id2.memory_remember(
                    sid_id,
                    name="RACE_PRIVATE_TITLE_777",
                    content="并发私密正文。",
                    when_to_read="并发私密",
                    kind="private",
                    world="daily",
                    recall_hint="RACE_PRIVATE_HINT_777",
                    idempotency_key="r7-revise-race-key",
                    capture_snapshot=False,
                )
            return orig_begin_id(conn)

        with mock.patch("persona_memory.bridge.begin_immediate", side_effect=_inject_private_idem_before_revise_tx):
            with self.assertRaises(ValueError) as ctx_rev_tx:
                b_id1.memory_revise(
                    sid_id,
                    id_or_name=m_pub["id"],
                    append="追加文本",
                    idempotency_key="r7-revise-race-key",
                    capture_snapshot=False,
                )
        self.assertTrue(race_injected)
        self.assertNotIn("RACE_PRIVATE_TITLE_777", str(ctx_rev_tx.exception))
        self.assertNotIn("RACE_PRIVATE_HINT_777", str(ctx_rev_tx.exception))
        self.assertIn("protected memory", str(ctx_rev_tx.exception))

        # Branch 6: memory_revise IntegrityError fallback (`win`) via fault injection!
        m_priv_ie = b_id2.memory_remember(
            sid_id,
            name="IE_PRIVATE_TITLE_999",
            content="兜底私密正文。",
            when_to_read="兜底私密",
            kind="private",
            world="daily",
            recall_hint="IE_PRIVATE_HINT_999",
            idempotency_key="r7-revise-ie-key",
            capture_snapshot=False,
        )
        _ = m_priv_ie
        orig_open_st = b_id1._open_store

        @contextlib.contextmanager
        def _fault_revise_ie(*a, **kw):
            with orig_open_st(*a, **kw) as st:
                raw_conn = st.conn
                orig_exec = raw_conn.execute
                idem_select_cnt = 0

                class _ConnProxy:
                    def __getattr__(self_p, attr):
                        return getattr(raw_conn, attr)

                    def execute(self_p, sql, params=()):
                        nonlocal idem_select_cnt
                        if "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?" in sql:
                            idem_select_cnt += 1
                            if idem_select_cnt <= 2:
                                # Pretend first two lookups miss, forcing INSERT to hit real UNIQUE IntegrityError!
                                return orig_exec("SELECT memory_id FROM memory_idempotency WHERE 1 = 0")
                        return orig_exec(sql, params)

                st.conn = _ConnProxy()  # type: ignore[assignment]
                try:
                    yield st
                finally:
                    st.conn = raw_conn

        with mock.patch.object(b_id1, "_open_store", side_effect=_fault_revise_ie):
            with self.assertRaises(ValueError) as ctx_rev_ie:
                b_id1.memory_revise(
                    sid_id,
                    id_or_name=m_pub["id"],
                    append="兜底追加",
                    idempotency_key="r7-revise-ie-key",
                    capture_snapshot=False,
                )
        self.assertNotIn("IE_PRIVATE_TITLE_999", str(ctx_rev_ie.exception))
        self.assertNotIn("IE_PRIVATE_HINT_999", str(ctx_rev_ie.exception))
        self.assertIn("protected memory", str(ctx_rev_ie.exception))

    def test_r8_final_release_suite(self) -> None:
        """Exhaustive R8-01..R8-05 acceptance suite including 260+ unbounded purges, corrupt tombstones,
        revise/body cleanup parity, os.scandir failure, boot-cache invalidation, CLI in-lock prompt delivery,
        timeout reconnect prevention, custom secret & conversation_id redaction, legacy creation & v1 migration
        re-baselining, full 6-branch private idempotency matrix, AND real multi-process Windows lock contention!"""
        import subprocess
        from unittest import mock
        from persona_memory import bridge as _br_mod, cli as _cli_mod, digest as _dig_mod
        from persona_memory.migrator import migrate_v1_to_v2
        from persona_memory.native_store import StaleDatabaseEpochError

        _save_candidates = _dig_mod._save_candidates

        # ── R8-01A: Unbounded tombstones (>256 consecutive hard-purges MUST NEVER evict tombstone #1!)
        # + corrupt tombstone store MUST fail closed + revise.new_content/append & different-title same-body parity!
        prof_260 = self._make_profile("v221_r8_unbounded")
        b260 = PersonaMemoryBridge(prof_260)
        b260.ensure_initialized()
        sid_260 = "antigravity:v221_r8_unbounded:s1"
        body_a = "这是第一条被硬删除且绝不允许在第两百六十次删除后被复活的正文内容。"
        m_a = b260.memory_remember(
            sid_260,
            name="TombVictimA",
            content=body_a,
            when_to_read="首批硬删",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        m_target_other = b260.memory_remember(
            sid_260,
            name="OtherTargetMemory",
            content="另一条完全独立的记忆正文内容用于测试修订拦截。",
            when_to_read="独立记忆",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        staged_seq0 = b260.get_purge_seq()
        live_db_260 = b260.get_db_instance_id()
        # Rename A -> B (keeping A as alias), stage old create A, different-title same-body create, revise.new_content, and healthy C
        b260.memory_revise(sid_260, id_or_name=m_a["id"], new_name="TombVictimB", capture_snapshot=False)
        saved_cands_260 = [
            {
                "candidate_id": "cand_old_a",
                "op": "create",
                "name": "TombVictimA",
                "content": body_a,
                "when_to_read": "旧A",
                "kind": "episode",
                "world": "daily",
                "db_instance_id": live_db_260,
                "staged_purge_seq": staged_seq0,
            },
            {
                "candidate_id": "cand_diff_title_same_body",
                "op": "create",
                "name": "CompletelyDifferentTitle",
                "content": body_a,
                "when_to_read": "同正文不同标题",
                "kind": "episode",
                "world": "daily",
                "db_instance_id": live_db_260,
                "staged_purge_seq": staged_seq0,
            },
            {
                "candidate_id": "cand_revise_deleted_body",
                "op": "revise",
                "target_id": m_target_other["id"],
                "target_name": "OtherTargetMemory",
                "expected_revision": 1,
                "new_content": body_a,
                "db_instance_id": live_db_260,
                "staged_purge_seq": staged_seq0,
            },
            {
                "candidate_id": "cand_unrelated_healthy_c",
                "op": "create",
                "name": "HealthyUnrelatedC260",
                "content": "完全无关且持续健康的候选记忆内容正文。",
                "when_to_read": "无关健康",
                "kind": "episode",
                "world": "daily",
                "db_instance_id": live_db_260,
                "staged_purge_seq": staged_seq0,
            },
        ]
        _save_candidates(prof_260, saved_cands_260)

        # Simulate candidate read PermissionError during purge #1 so ALL candidates stay on disk,
        # then execute 260 MORE purges (total 261 > old 256 cap!)
        orig_read_strict = _dig_mod._read_json_strict

        def _deny_cands_read(p: Path):
            if p == prof_260.digest_candidates_path:
                raise PermissionError("simulated read denied")
            return orig_read_strict(p)

        with mock.patch("persona_memory.digest._read_json_strict", side_effect=_deny_cands_read):
            p1 = b260.purge_memory(m_a["id"], confirm_name="TombVictimB")
        self.assertIn("digest_cleanup_warning", p1)

        # Execute 260 MORE real end-to-end memory_remember -> purge_memory cycles (total 261 real purges > old 256 cap!)
        with mock.patch("persona_memory.digest._read_json_strict", side_effect=_deny_cands_read):
            for idx in range(260):
                nm = f"ChurnItem_{idx + 2:03d}"
                m_i = b260.memory_remember(
                    sid_260,
                    name=nm,
                    content=f"第{idx + 2}次真实硬删除轮转正文内容。",
                    when_to_read=f"轮转{idx + 2}",
                    kind="episode",
                    world="daily",
                    capture_snapshot=False,
                )
                b260.purge_memory(m_i["id"], confirm_name=nm)
        self.assertEqual(len(b260.get_purge_tombstones()), 261)
        self.assertEqual(b260.get_purge_tombstones()[-1]["seq"], 1)

        # Recover permissions -> approve "__all__": ALL 3 related candidates (old A, diff-title same-body, revise.new_content)
        # MUST be blocked by tombstone #1, while unrelated C succeeds!
        ap260 = approve_digest_candidate(b260, "__all__")
        self.assertEqual(ap260["approved_count"], 1)
        self.assertEqual(ap260["failed_count"], 3)
        self.assertEqual(ap260["approved"][0]["candidate_id"], "cand_unrelated_healthy_c")
        self.assertEqual({f["code"] for f in ap260["failed"]}, {"PurgedMemoryBlocked"})
        # Confirm OtherTargetMemory was NOT polluted with deleted body_a!
        self.assertNotIn(body_a, b260.get_neighborhood(m_target_other["id"])["focal"]["content"])

        # Physical cleanup parity: different-title same-body create AND revise.new_content MUST be scrubbed on purge (NOT left in status!)
        m_par = b260.memory_remember(
            sid_260,
            name="ParitySourceTitle",
            content="物理清理与审批一致性校验专属正文内容。",
            when_to_read="一致性",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        _save_candidates(
            prof_260,
            [
                {
                    "candidate_id": "cand_par_diff_title",
                    "op": "create",
                    "name": "TotallyOtherName",
                    "content": "物理清理与审批一致性校验专属正文内容。",
                    "when_to_read": "同正文",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b260.get_db_instance_id(),
                    "staged_purge_seq": b260.get_purge_seq(),
                },
                {
                    "candidate_id": "cand_par_revise",
                    "op": "revise",
                    "target_id": m_target_other["id"],
                    "expected_revision": 1,
                    "new_content": "物理清理与审批一致性校验专属正文内容。",
                    "db_instance_id": b260.get_db_instance_id(),
                    "staged_purge_seq": b260.get_purge_seq(),
                },
            ],
        )
        p_par = b260.purge_memory(m_par["id"], confirm_name="ParitySourceTitle")
        self.assertEqual(p_par["digest_cleanup"]["removed_candidates"], 2)
        self.assertEqual(get_digest_status(prof_260)["candidates_count"], 0)
        self.assertNotIn("物理清理与审批一致性校验专属正文内容", json.dumps(get_digest_status(prof_260), ensure_ascii=False))

        # Corrupt tombstone store MUST fail closed on approval!
        _save_candidates(
            prof_260,
            [
                {
                    "candidate_id": "cand_during_corrupt_tomb",
                    "op": "create",
                    "name": "TombVictimA",
                    "content": body_a,
                    "when_to_read": "损坏测试",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b260.get_db_instance_id(),
                    "staged_purge_seq": 0,
                }
            ],
        )
        rc_cor = sqlite3.connect(str(prof_260.db_path))
        try:
            rc_cor.execute("UPDATE memory_purge_tombstones SET name_hashes = '{broken' WHERE seq = 1")
            rc_cor.commit()
        finally:
            rc_cor.close()
        with self.assertRaises(ValueError):
            approve_digest_candidate(b260, "cand_during_corrupt_tomb")

        # ── R8-01B: os.scandir PermissionError, corrupt run_logs/candidates, staging read failure (NO overwrite!),
        # and boot-cache refresh failure warning + boot-cache.invalidated marker!
        prof_err = self._make_profile("v221_r8_io_strict")
        b_err = PersonaMemoryBridge(prof_err)
        b_err.ensure_initialized()
        sid_err = "antigravity:v221_r8_io_strict:s1"
        m_cm = b_err.memory_remember(
            sid_err,
            name="PurgedCommitmentR8",
            content="约定周末一起去看画展的承诺正文。",
            when_to_read="画展约定",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        # Existing healthy candidate must NOT be overwritten when staging encounters PermissionError on read!
        _save_candidates(
            prof_err,
            [
                {
                    "candidate_id": "cand_keep_me_safe",
                    "op": "create",
                    "name": "ExistingPendingSafe",
                    "content": "绝不可因读失败被覆盖的原待审候选。",
                    "when_to_read": "保护原候选",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_err.get_db_instance_id(),
                    "staged_purge_seq": b_err.get_purge_seq(),
                }
            ],
        )

        def _deny_err_cands(p: Path):
            if p == prof_err.digest_candidates_path:
                raise PermissionError("simulated cand read fail during stage")
            return orig_read_strict(p)

        with mock.patch("persona_memory.digest._read_json_strict", side_effect=_deny_err_cands):
            with self.assertRaises(PermissionError):
                _dig_mod._stage_candidates_locked(
                    prof_err,
                    [{"op": "create", "name": "NewIncoming", "content": "新候选正文内容。", "when_to_read": "新"}],
                    executor="subagent:flash",
                    conversation_id="conv_err",
                    start_step=0,
                    end_step=1,
                    db_instance_id=b_err.get_db_instance_id(),
                    bridge=b_err,
                )
        # Verify original candidate is still intact!
        self.assertEqual([c["candidate_id"] for c in _dig_mod._load_candidates_strict(prof_err)], ["cand_keep_me_safe"])

        # Write malformed run_logs (non-list) and non-dict candidate entry, inject os.scandir PermissionError AND boot-cache refresh failure!
        prof_err.digest_state_path.write_text(json.dumps({"version": 1, "run_logs": "NOT_A_LIST"}), encoding="utf-8")
        prof_err.digest_candidates_path.write_text(
            json.dumps({"version": 1, "items": ["not_a_dict", {"candidate_id": "cand_keep_me_safe", "name": "ExistingPendingSafe"}]}),
            encoding="utf-8",
        )
        prof_err.digest_jobs_dir.mkdir(parents=True, exist_ok=True)
        orig_scandir = os.scandir

        def _fail_jobs_scandir(path="."):
            if Path(path) == prof_err.digest_jobs_dir:
                raise PermissionError("simulated scandir permission error")
            return orig_scandir(path)

        with (
            mock.patch("persona_memory.digest.os.scandir", side_effect=_fail_jobs_scandir),
            mock.patch.object(b_err, "_refresh_boot_cache_locked", side_effect=PermissionError("boot cache locked")),
        ):
            p_err = b_err.purge_memory(m_cm["id"], confirm_name="PurgedCommitmentR8")
        self.assertTrue(p_err["ok"])
        self.assertIn("digest_cleanup_warning", p_err)
        self.assertIn("boot_cache_warning", p_err)
        errs_r8 = p_err["digest_cleanup"]["errors"]
        self.assertTrue(any("jobs_list_failed" in e for e in errs_r8), f"Expected jobs_list_failed in {errs_r8}")
        self.assertTrue(any("candidates_corrupt_entries" in e for e in errs_r8), f"Expected candidates_corrupt_entries in {errs_r8}")
        self.assertTrue(any("state_corrupt_run_logs" in e for e in errs_r8), f"Expected state_corrupt_run_logs in {errs_r8}")
        self.assertTrue((prof_err.state_dir / "boot-cache.invalidated").is_file())

        # ── R8-02A: REAL OS-pipe mid-delivery jobs_lock mutual exclusion (zero _atomic_write_json hooks!)
        # AND rejects custom subclasses AND instance-dict monkeypatches BEFORE acquiring jobs_lock!
        import io as _io_r8

        prof_dl = self._make_profile("v221_r8_deliver")
        b_dl1 = PersonaMemoryBridge(prof_dl)
        b_dl2 = PersonaMemoryBridge(prof_dl)
        b_dl1.ensure_initialized()
        m_dl = b_dl1.memory_remember(
            "antigravity:v221_r8_deliver:s1",
            name="CLI_DELIVER_PURGE_TITLE",
            content="验证子代理CLI输出与硬删除共享jobs_lock互斥。",
            when_to_read="交付边界",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        # Generate >6 KiB transcript payload so serialized JSON exceeds the 4096-byte OS pipe buffer and genuinely
        # blocks mid-delivery inside pure-C `io.FileIO.write`!
        long_turns_dl = [(f"第{i}轮讨论周末计划：" + ("整理细节" * 180), f"第{i}轮回复：" + ("记录要点" * 200)) for i in range(4)]
        tp_dl = self._write_transcript("conv_dl", long_turns_dl)
        self._register_hook_session(prof_dl, "conv_dl", tp_dl)

        class _ForbiddenCustomStream(_io_r8.StringIO):
            pass

        with self.assertRaises(TypeError):
            prepare_subagent_digest_job(
                b_dl1, conversation_id="conv_dl", force=True, deliver_stream=_ForbiddenCustomStream()
            )
        patched_sio = _io_r8.StringIO()
        patched_sio.write = lambda _x: 0  # type: ignore[method-assign]
        with self.assertRaises(TypeError):
            prepare_subagent_digest_job(b_dl1, conversation_id="conv_dl", force=True, deliver_stream=patched_sio)

        r_fd_dl, w_fd_dl = os.pipe()
        pipe_writer_dl = os.fdopen(w_fd_dl, "w", encoding="utf-8")
        prep_res_dl: list[Any] = [None]
        prep_err_dl: list[Any] = [None]
        purge_started_dl = threading.Event()
        purge_done_dl = threading.Event()

        def _run_prepare_pipe():
            try:
                prep_res_dl[0] = prepare_subagent_digest_job(
                    b_dl1, conversation_id="conv_dl", force=True, deliver_stream=pipe_writer_dl
                )
            except Exception as exc:
                prep_err_dl[0] = exc
            finally:
                pipe_writer_dl.close()

        prep_th_dl = threading.Thread(target=_run_prepare_pipe)
        prep_th_dl.start()
        # Wait until pure-C `io.FileIO.write` has ALREADY written the first bytes into the OS pipe & blocked on the rest!
        first_chunk_dl = os.read(r_fd_dl, 1)
        self.assertEqual(first_chunk_dl, b"{")

        def _run_p_dl():
            purge_started_dl.set()
            b_dl2.purge_memory(m_dl["id"], confirm_name="CLI_DELIVER_PURGE_TITLE")
            purge_done_dl.set()

        purge_th_dl = threading.Thread(target=_run_p_dl)
        purge_th_dl.start()
        self.assertTrue(purge_started_dl.wait(timeout=3.0))
        time.sleep(0.10)
        # While prepare is LITERALLY mid-write inside `io.FileIO.write`, purge MUST remain blocked on jobs_lock!
        self.assertTrue(prep_th_dl.is_alive(), "prepare MUST still be mid-delivery blocking on the OS pipe")
        self.assertFalse(purge_done_dl.is_set(), "purge MUST stay blocked on jobs_lock during actual stream write!")
        self.assertEqual(b_dl1.status()["total_concepts"], 1)

        # Drain remaining OS pipe bytes so `io.FileIO.write` finishes and releases jobs_lock
        pipe_chunks_dl = [first_chunk_dl]
        while True:
            blk = os.read(r_fd_dl, 4096)
            if not blk:
                break
            pipe_chunks_dl.append(blk)
        os.close(r_fd_dl)
        prep_th_dl.join(timeout=5.0)
        purge_th_dl.join(timeout=5.0)
        self.assertIsNone(prep_err_dl[0])
        res_dl = prep_res_dl[0]
        self.assertTrue(purge_done_dl.is_set())
        self.assertEqual(json.loads(b"".join(pipe_chunks_dl).decode("utf-8"))["job_id"], res_dl["job_id"])
        self.assertEqual(b_dl2.status()["total_concepts"], 0)
        # Job created before purge began MUST have been deleted by purge_memory and rejected on commit!
        with self.assertRaises((ValueError, StaleDatabaseEpochError)):
            commit_subagent_digest_result(b_dl1, job_id=res_dl["job_id"], raw_output='{"summary":"late","operations":[]}')

        # ── R8-02B: Timeout after pre_send_guard MUST NOT auto-reconnect or send bytes; slow LLM response MUST NOT block purge!
        connect_events: list[int] = []
        post_bodies_r8: list[bytes] = []
        slow_resp_started = threading.Event()
        release_slow_resp = threading.Event()

        class _R8HttpHandler(http.server.BaseHTTPRequestHandler):
            slow_mode: bool = False

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                post_bodies_r8.append(self.rfile.read(n))
                if _R8HttpHandler.slow_mode:
                    slow_resp_started.set()
                    release_slow_resp.wait(timeout=5.0)
                out = json.dumps({"choices": [{"message": {"content": '{"summary":"ok","operations":[]}'}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv_r8 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _R8HttpHandler)
        port_r8 = srv_r8.server_address[1]
        threading.Thread(target=srv_r8.serve_forever, daemon=True).start()
        try:
            # Test 1: Force watchdog timeout during pre_send_guard -> conn closed -> MUST raise TimeoutError, 1 connect only, 0 POST bytes!
            orig_connect_r8 = _dig_mod._PinnedHTTPConnection.connect

            def _counted_connect(self_c):
                connect_events.append(1)
                return orig_connect_r8(self_c)

            # Use 0.5s watchdog via patched Timer interval by passing minimal total_timeout & forcing monotonic jump inside pre_send_guard!
            base_mono = time.monotonic()
            mono_offset = [0.0]
            orig_monotonic = time.monotonic

            def _fake_monotonic():
                return orig_monotonic() + mono_offset[0]

            def _slow_guard_expires_deadline():
                # Simulate guard stalling past total deadline + watchdog closing the socket
                mono_offset[0] = 999.0

            with (
                mock.patch.object(_dig_mod._PinnedHTTPConnection, "connect", _counted_connect),
                mock.patch("persona_memory.digest.time.monotonic", side_effect=_fake_monotonic),
            ):
                with self.assertRaises(TimeoutError):
                    _dig_mod._http_request_pinned(
                        endpoint_url=f"http://127.0.0.1:{port_r8}/v1/chat/completions",
                        method="POST",
                        headers={"Content-Type": "application/json"},
                        body_bytes=b'{"secret":"MUST_NOT_RECONNECT"}',
                        total_timeout_sec=5.0,
                        send_lock_path=prof_dl.state_dir / "digest-egress.lock",
                        pre_send_guard=_slow_guard_expires_deadline,
                    )
            self.assertEqual(len(connect_events), 1, "MUST NOT auto-reconnect after pre_send_guard timeout!")
            self.assertEqual(len(post_bodies_r8), 0, "Expired pre_send_guard MUST transmit 0 bytes!")

            # Test 2: During slow LLM response, purge_memory MUST complete WITHOUT waiting for LLM response,
            # and late LLM response MUST be rejected with StaleDatabaseEpochError!
            prof_slow = self._make_profile("v221_r8_slow_llm")
            b_sl1 = PersonaMemoryBridge(prof_slow)
            b_sl2 = PersonaMemoryBridge(prof_slow)
            b_sl1.ensure_initialized()
            m_sl = b_sl1.memory_remember(
                "antigravity:v221_r8_slow_llm:s1",
                name="SLOW_LLM_PURGE_TARGET",
                content="慢响应期间允许并发硬删除测试正文。",
                when_to_read="慢响应",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            tp_sl = self._write_transcript("conv_sl", [("聊一段普通增量对话内容触发慢模型", "好的。")])
            self._register_hook_session(prof_slow, "conv_sl", tp_sl)
            save_digest_settings_atomic(
                prof_slow,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port_r8}/v1",
                    "api_model": "mock",
                    "auto_apply": False,
                    "min_new_chars": 10,
                },
            )
            _R8HttpHandler.slow_mode = True
            slow_exc: list[Exception] = []

            def _run_slow_digest():
                try:
                    run_digest_external(b_sl1, conversation_id="conv_sl", force=True)
                except Exception as exc:
                    slow_exc.append(exc)

            th_sl = threading.Thread(target=_run_slow_digest)
            th_sl.start()
            self.assertTrue(slow_resp_started.wait(timeout=3.0), "Server must receive POST and hold response")
            # Now LLM is STILL hanging (release_slow_resp NOT set yet!) -> purge_memory MUST succeed immediately!
            p_sl = b_sl2.purge_memory(m_sl["id"], confirm_name="SLOW_LLM_PURGE_TARGET")
            self.assertTrue(p_sl["ok"])
            self.assertEqual(b_sl2.status()["total_concepts"], 0)
            # Release slow LLM response -> run_digest_external MUST reject stale output!
            release_slow_resp.set()
            th_sl.join(timeout=5.0)
            self.assertEqual(len(slow_exc), 1)
            self.assertIsInstance(slow_exc[0], StaleDatabaseEpochError)
        finally:
            _R8HttpHandler.slow_mode = False
            release_slow_resp.set()
            srv_r8.shutdown()
            srv_r8.server_close()

        # ── R8-03: Configured no-prefix API key + `API Key: <key>` + secret-bearing conversation_id MUST be
        # ZERO-plaintext across full Web & MCP App responses, while safe_cid resolves back to registered session!
        prof_sec = self._make_profile("v221_r8_secrets")
        b_sec = PersonaMemoryBridge(prof_sec)
        b_sec.ensure_initialized()
        custom_key = "NoPrefixSynthKey_8844221199"
        conv_with_sk = "conv-sk-1234567890abcdef123456"
        save_digest_settings_atomic(
            prof_sec,
            {
                "mode": "external_api",
                "api_base_url": "http://127.0.0.1:11434/v1",
                "api_model": "qwen",
                "auto_apply": False,
            },
            api_key=custom_key,
        )
        tp_sec = self._write_transcript(conv_with_sk, [("今天喝了桂花拿铁", "好喝。")])
        self._register_hook_session(prof_sec, conv_with_sk, tp_sec)
        prof_sec.digest_state_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "cursors": {},
                    "run_logs": [
                        {
                            "ts": "2026-12-16T00:00:00+00:00",
                            "executor": "external_api",
                            "conversation_id": conv_with_sk,
                            "turns_read": 1,
                            "remaining_turns": 0,
                            "step_range": [0, 1],
                            "summary": f"旧日志含空格写法 API Key: {custom_key} 以及裸密钥 {custom_key}",
                            "staged": 1,
                            "applied": 0,
                            "rejected": 0,
                            "ok": False,
                            "error": f"API Key = {custom_key}",
                        }
                    ],
                    "pending_subagent": {conv_with_sk: {"conversation_id": conv_with_sk, "turns": 2}},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        _save_candidates(
            prof_sec,
            [
                {
                    "candidate_id": "cand_sec_r8_1",
                    "op": "create",
                    "name": "安全展示测试记忆1",
                    "content": "正文安全。",
                    "when_to_read": "安全",
                    "kind": "episode",
                    "world": "daily",
                    "conversation_id": conv_with_sk,
                    "db_instance_id": b_sec.get_db_instance_id(),
                    "staged_purge_seq": b_sec.get_purge_seq(),
                },
                {
                    "candidate_id": "cand_sec_r8_2",
                    "op": "create",
                    "name": "安全展示测试记忆2",
                    "content": "第二条正文安全。",
                    "when_to_read": "安全2",
                    "kind": "episode",
                    "world": "daily",
                    "conversation_id": conv_with_sk,
                    "db_instance_id": b_sec.get_db_instance_id(),
                    "staged_purge_seq": b_sec.get_purge_seq(),
                },
            ],
        )
        st_sec = get_digest_status(prof_sec)
        st_sec_json = json.dumps(st_sec, ensure_ascii=False)
        self.assertNotIn(custom_key, st_sec_json)
        self.assertNotIn("sk-1234567890abcdef123456", st_sec_json)
        # Safe session handle MUST map back cleanly to the registered session!
        safe_cid = st_sec["sessions"][0]["conversation_id"]
        self.assertTrue(safe_cid.startswith("sid_"))
        resolved_cid, _tp_res, _step_res, _ep_res = _dig_mod._select_target_session(prof_sec, conversation_id=safe_cid)
        self.assertEqual(resolved_cid, conv_with_sk)

        # Full MCP App JSON-RPC & FastAPI Web approval responses MUST contain ZERO plaintext custom_key or sk- token!
        import importlib.util

        app_server_path = Path(__file__).resolve().parents[1] / "console_app" / "app_server.py"
        spec_r8 = importlib.util.spec_from_file_location("r8_app_server_mod", app_server_path)
        assert spec_r8 is not None and spec_r8.loader is not None
        app_mod_r8 = importlib.util.module_from_spec(spec_r8)
        spec_r8.loader.exec_module(app_mod_r8)
        srv_mcp_r8 = app_mod_r8.PersonaConsoleAppServer(memory_home=prof_sec.profile_dir.parent.parent)
        srv_mcp_r8._bridges[prof_sec.profile_id] = b_sec
        srv_mcp_r8.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 200,
                "method": "initialize",
                "params": {
                    "capabilities": {
                        "extensions": {app_mod_r8.MCP_APPS_EXTENSION_ID: {"mimeTypes": [app_mod_r8.PANEL_APP_MIME_TYPE]}}
                    }
                },
            }
        )
        for req_id, act, pl in (
            (201, "pm_app_get_digest_status", {"profile_id": prof_sec.profile_id}),
            (202, "pm_app_approve_digest_candidate", {"profile_id": prof_sec.profile_id, "candidate_id": "cand_sec_r8_1"}),
        ):
            msg = srv_mcp_r8.handle_message(
                {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "pm_app_rpc", "arguments": {"action": act, "payload": pl}}}
            )
            dump = json.dumps(msg, ensure_ascii=False)
            self.assertNotIn(custom_key, dump)
            self.assertNotIn("sk-1234567890abcdef123456", dump)

        from fastapi.testclient import TestClient
        from persona_memory.config import save_profile_to_registry
        from persona_memory.web_console import create_console_app

        iso_prof_file = prof_sec.profile_dir.parent.parent / "profiles_r8.json"
        with mock.patch.dict(os.environ, {"PERSONA_MEMORY_PROFILES_FILE": str(iso_prof_file)}):
            save_profile_to_registry(prof_sec)
            web_r8 = create_console_app(
                memory_home=prof_sec.profile_dir.parent.parent,
                token="r8-web-token-998877",
                port=8721,
                allow_test_host=True,
            )
            with TestClient(web_r8, base_url="http://127.0.0.1:8721") as tc:
                tc.get("/?token=r8-web-token-998877", follow_redirects=False)
                csrf = tc.get("/api/session").json()["csrf_token"]
                r_get = tc.get(f"/ai/{prof_sec.profile_id}/api/digest")
                self.assertEqual(r_get.status_code, 200)
                self.assertNotIn(custom_key, r_get.text)
                self.assertNotIn("sk-1234567890abcdef123456", r_get.text)
                r_ap = tc.post(
                    f"/ai/{prof_sec.profile_id}/api/digest/candidates/approve",
                    headers={"X-CSRF-Token": csrf, "Origin": "http://127.0.0.1:8721"},
                    json={"candidate_id": "cand_sec_r8_2"},
                )
                self.assertEqual(r_ap.status_code, 200)
                self.assertNotIn(custom_key, r_ap.text)
                self.assertNotIn("sk-1234567890abcdef123456", r_ap.text)

        # ── R8-04A: Legacy creation snapshot (`is_creation=1`, rev=3) upgraded -> new pending rev=4 -> rollback
        # MUST NOT delete the committed record and MUST preserve committed-v3!
        prof_cr = self._make_profile("v221_r8_legacy_creation")
        b_cr = PersonaMemoryBridge(prof_cr)
        b_cr.ensure_initialized()
        m_cr = b_cr.memory_remember(
            "antigravity:v221_r8_legacy_creation:s1",
            name="残留创建快照升级测试",
            content="v1-init",
            when_to_read="cue-v1",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        rc_cr = sqlite3.connect(str(prof_cr.db_path))
        try:
            rc_cr.execute(
                "UPDATE memories SET content = 'committed-v3', cue_text = 'cue-v3', revision = 3 WHERE id = ?",
                (m_cr["id"],),
            )
            rc_cr.execute("DROP TABLE memory_snapshots")
            rc_cr.execute(
                "CREATE TABLE memory_snapshots ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, memory_id INTEGER NOT NULL, memory_name TEXT NOT NULL, "
                "field TEXT NOT NULL CHECK(field IN ('content', 'when_to_read')), original_value TEXT, "
                "is_creation INTEGER NOT NULL DEFAULT 0, base_revision INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, "
                "UNIQUE(memory_id, field))"
            )
            for fld in ("content", "when_to_read"):
                rc_cr.execute(
                    "INSERT INTO memory_snapshots (memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                    "VALUES (?, '残留创建快照升级测试', ?, NULL, 1, 1, '2026-12-16T00:00:00+00:00')",
                    (m_cr["id"], fld),
                )
            rc_cr.commit()
        finally:
            rc_cr.close()
        b_cr2 = PersonaMemoryBridge(prof_cr)
        b_cr2.ensure_initialized()
        # Direct rollback on rev 3 must fail (no deletion!)
        with self.assertRaises(ValueError):
            b_cr2.rollback_review(m_cr["id"], expected_revision=3)
        self.assertEqual(b_cr2.status()["total_concepts"], 1)
        # New pending revision rev 4 -> rollback MUST keep committed-v3 / cue-v3 and deleted=False!
        b_cr2.memory_revise(
            "antigravity:v221_r8_legacy_creation:s2",
            id_or_name=m_cr["id"],
            append="\npending-v4",
            new_when_to_read="cue-v4",
            capture_snapshot=True,
        )
        rb_cr = b_cr2.rollback_review(m_cr["id"], expected_revision=4)
        self.assertFalse(rb_cr["deleted"])
        f_cr = b_cr2.get_neighborhood(m_cr["id"])["focal"]
        self.assertEqual(f_cr["content"], "committed-v3")
        self.assertEqual(f_cr["when_to_read"], "cue-v3")

        # ── R8-04B: v1 migration snapshot with rev=3 (`approved_v3`) -> new pending rev=4 -> rollback MUST keep approved_v3!
        prof_v1 = self._make_profile("v221_r8_v1_mig")
        prof_v1.profile_dir.mkdir(parents=True, exist_ok=True)
        prof_v1.backups_dir.mkdir(parents=True, exist_ok=True)
        v1_conn = sqlite3.connect(str(prof_v1.db_path))
        try:
            v1_conn.executescript(
                """
                CREATE TABLE concepts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, content TEXT NOT NULL DEFAULT '', when_to_read TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'plain', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE aliases (alias TEXT PRIMARY KEY, concept_id INTEGER NOT NULL);
                CREATE TABLE concept_tags (concept_id INTEGER NOT NULL, tag TEXT NOT NULL, PRIMARY KEY (concept_id, tag));
                CREATE TABLE snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, concept_id INTEGER NOT NULL, concept_name TEXT NOT NULL, field TEXT NOT NULL, original_value TEXT, is_creation INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
                CREATE TABLE persona_memory_meta (concept_id INTEGER PRIMARY KEY, kind TEXT, world TEXT, source TEXT, host TEXT, occurred_at TEXT, confidence TEXT, visibility TEXT, importance TEXT, revision INTEGER, archived INTEGER, cue_text TEXT, content_hash TEXT, updated_at TEXT);
                """
            )
            with v1_conn:
                v1_conn.execute(
                    "INSERT INTO concepts (id, name, content, when_to_read, role, created_at, updated_at) "
                    "VALUES (5, 'v1三版记忆', 'approved_v3', 'cue_v3', 'plain', '2026-12-15T00:00:00+00:00', '2026-12-16T00:00:00+00:00')"
                )
                v1_conn.execute("INSERT INTO aliases VALUES ('v1三版记忆', 5)")
                v1_conn.execute(
                    "INSERT INTO persona_memory_meta VALUES (5, 'episode', 'daily', 'conversation', 'antigravity', NULL, 'confirmed', 'persona_private', 'medium', 3, 0, 'cue_v3', 'h5', '2026-12-16T00:00:00+00:00')"
                )
                v1_conn.execute(
                    "INSERT INTO snapshots (concept_id, concept_name, field, original_value, is_creation, created_at) "
                    "VALUES (5, 'v1三版记忆', 'content', 'pre_v1', 0, '2026-12-15T12:00:00+00:00')"
                )
                v1_conn.execute(
                    "INSERT INTO snapshots (concept_id, concept_name, field, original_value, is_creation, created_at) "
                    "VALUES (5, 'v1三版记忆', 'when_to_read', 'cue_v1', 0, '2026-12-15T12:00:00+00:00')"
                )
        finally:
            v1_conn.close()
        mig_r8 = migrate_v1_to_v2(prof_v1.db_path, backups_dir=prof_v1.backups_dir, dry_run=False)
        self.assertTrue(mig_r8["ok"])
        b_v1 = PersonaMemoryBridge(prof_v1)
        b_v1.ensure_initialized()
        with self.assertRaises(ValueError):
            b_v1.rollback_review(5, expected_revision=3)
        b_v1.memory_revise(
            "antigravity:v221_r8_v1_mig:s2",
            id_or_name=5,
            append="\npending_v4",
            new_when_to_read="cue_v4",
            capture_snapshot=True,
        )
        rb_v1 = b_v1.rollback_review(5, expected_revision=4)
        self.assertFalse(rb_v1["deleted"])
        f_v1 = b_v1.get_neighborhood(5)["focal"]
        self.assertEqual(f_v1["content"], "approved_v3")
        self.assertEqual(f_v1["when_to_read"], "cue_v3")

        # ── R8-05A: Permanent FULL 6-branch private idempotency matrix (remember x3 + revise x3)!
        prof_m6 = self._make_profile("v221_r8_idem_matrix6")
        b_m6a = PersonaMemoryBridge(prof_m6)
        b_m6b = PersonaMemoryBridge(prof_m6)
        b_m6a.ensure_initialized()
        sid_m6 = "antigravity:v221_r8_idem_matrix6:s1"
        m_pub6 = b_m6a.memory_remember(sid_m6, name="矩阵公开记忆", content="公开正文。", when_to_read="公开", kind="episode", world="daily", capture_snapshot=False)
        m_priv6_a = b_m6a.memory_remember(
            sid_m6, name="MATRIX_PRIV_A", content="私密A正文。", when_to_read="私密A", kind="private", world="daily", recall_hint="HINT_A", idempotency_key="mk-priv-a", capture_snapshot=False
        )
        m_priv6_b = b_m6a.memory_remember(
            sid_m6, name="MATRIX_PRIV_B", content="私密B正文。", when_to_read="私密B", kind="private", world="daily", recall_hint="HINT_B", idempotency_key="mk-priv-b", capture_snapshot=False
        )

        @contextlib.contextmanager
        def _skip_idem_lookups(bridge_obj: PersonaMemoryBridge, skip_count: int):
            orig_open = bridge_obj._open_store

            @contextlib.contextmanager
            def _wrapped(*a, **kw):
                with orig_open(*a, **kw) as st:
                    raw_c = st.conn
                    orig_ex = raw_c.execute
                    cnt = [0]

                    class _Proxy:
                        def __getattr__(self_p, attr):
                            return getattr(raw_c, attr)

                        def execute(self_p, sql, params=()):
                            if "SELECT memory_id FROM memory_idempotency WHERE idempotency_key = ?" in sql:
                                cnt[0] += 1
                                if cnt[0] <= skip_count:
                                    return orig_ex("SELECT memory_id FROM memory_idempotency WHERE 1 = 0")
                            return orig_ex(sql, params)

                    st.conn = _Proxy()  # type: ignore[assignment]
                    try:
                        yield st
                    finally:
                        st.conn = raw_c

            with mock.patch.object(bridge_obj, "_open_store", side_effect=_wrapped):
                yield

        # Test all 3 branches of memory_remember (skip=0 first lookup, skip=1 in-tx lookup, skip=2 IntegrityError fallback)
        for skip_n in (0, 1, 2):
            with _skip_idem_lookups(b_m6a, skip_n):
                # Normal non-private write hitting private key -> MUST reject
                with self.assertRaises(ValueError) as ctx_r:
                    b_m6a.memory_remember(
                        sid_m6, name=f"普通撞私密_{skip_n}", content=f"普通内容_{skip_n}。", when_to_read="测", kind="episode", world="daily", idempotency_key="mk-priv-a", capture_snapshot=False
                    )
                self.assertNotIn("MATRIX_PRIV_A", str(ctx_r.exception))
                self.assertNotIn("HINT_A", str(ctx_r.exception))
                # digest_restricted hitting private key -> MUST reject
                with self.assertRaises(ValueError) as ctx_rd:
                    b_m6a.memory_remember(
                        sid_m6,
                        name=f"整理撞私密_{skip_n}",
                        content=f"整理内容_{skip_n}。",
                        when_to_read="测",
                        kind="episode",
                        world="daily",
                        idempotency_key="mk-priv-a",
                        capture_snapshot=False,
                        digest_restricted=True,
                        expected_db_instance_id=b_m6a.get_db_instance_id(),
                    )
                self.assertNotIn("MATRIX_PRIV_A", str(ctx_rd.exception))

        # Test all 3 branches of memory_revise (skip=0 first lookup, skip=1 in-tx lookup, skip=2 IntegrityError fallback)
        for skip_n in (0, 1, 2):
            with _skip_idem_lookups(b_m6a, skip_n):
                # Normal revise hitting private key -> MUST reject
                with self.assertRaises(ValueError) as ctx_v1:
                    b_m6a.memory_revise(sid_m6, id_or_name=m_pub6["id"], append="x", idempotency_key="mk-priv-a", capture_snapshot=False)
                self.assertNotIn("MATRIX_PRIV_A", str(ctx_v1.exception))
                self.assertNotIn("HINT_A", str(ctx_v1.exception))
                # Private memory B revise hitting private memory A's key -> MUST reject (cross-private isolation!)
                with self.assertRaises(ValueError) as ctx_v2:
                    b_m6a.memory_revise(sid_m6, id_or_name=m_priv6_b["id"], append="x", idempotency_key="mk-priv-a", capture_snapshot=False)
                self.assertNotIn("MATRIX_PRIV_A", str(ctx_v2.exception))
                self.assertNotIn("HINT_A", str(ctx_v2.exception))
                # Same private memory A legitimate retry -> MUST succeed with idempotent_hit!
                ok_self = b_m6a.memory_revise(sid_m6, id_or_name=m_priv6_a["id"], append="x", idempotency_key="mk-priv-a", capture_snapshot=False)
                self.assertEqual(ok_self["action"], "idempotent_hit")
                self.assertEqual(ok_self["id"], m_priv6_a["id"])

        # ── R8-05B: Native Windows REAL multi-process kernel file lock (`msvcrt.locking`) contention & purge verification!
        prof_mp = self._make_profile("v221_r8_multiproc")
        b_mp = PersonaMemoryBridge(prof_mp)
        b_mp.ensure_initialized()
        m_mp = b_mp.memory_remember(
            "antigravity:v221_r8_multiproc:s1",
            name="CrossProcLockVictim",
            content="原生跨进程内核锁硬删除验证正文。",
            when_to_read="跨进程锁",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        _save_candidates(
            prof_mp,
            [
                {
                    "candidate_id": "cand_mp_1",
                    "op": "create",
                    "name": "CrossProcLockVictim",
                    "content": "原生跨进程内核锁硬删除验证正文。",
                    "when_to_read": "跨进程锁",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_mp.get_db_instance_id(),
                    "staged_purge_seq": b_mp.get_purge_seq(),
                }
            ],
        )
        cand_lock_mp = prof_mp.digest_candidates_path.with_name(f"{prof_mp.digest_candidates_path.name}.lock")
        ready_flag = prof_mp.state_dir / "child_locked.flag"
        release_flag = prof_mp.state_dir / "release_child.flag"
        child_script = (
            "import pathlib, sys, time\n"
            f"sys.path.insert(0, {str(PKG_ROOT)!r})\n"
            "from persona_memory.config import interprocess_file_lock\n"
            f"lp = pathlib.Path({str(cand_lock_mp)!r})\n"
            f"rf = pathlib.Path({str(ready_flag)!r})\n"
            f"rel = pathlib.Path({str(release_flag)!r})\n"
            "with interprocess_file_lock(lp, timeout_sec=10.0):\n"
            "    rf.write_text('locked', encoding='utf-8')\n"
            "    dl = time.monotonic() + 5.0\n"
            "    while not rel.exists() and time.monotonic() < dl:\n"
            "        time.sleep(0.01)\n"
        )
        child = subprocess.Popen([sys.executable, "-c", child_script])
        try:
            dl_wait = time.monotonic() + 5.0
            while not ready_flag.exists() and time.monotonic() < dl_wait:
                time.sleep(0.01)
            self.assertTrue(ready_flag.exists(), "Child process must acquire real OS kernel lock on cand_lock")

            mp_purge_done = threading.Event()
            mp_purge_res: dict[str, Any] = {}

            def _parent_purge():
                mp_purge_res["out"] = b_mp.purge_memory(m_mp["id"], confirm_name="CrossProcLockVictim")
                mp_purge_done.set()

            th_mp = threading.Thread(target=_parent_purge)
            th_mp.start()
            # While child process holds OS kernel lock, parent purge MUST stay blocked and DB still has 1 row!
            time.sleep(0.15)
            self.assertFalse(mp_purge_done.is_set(), "Parent purge MUST block on real cross-process OS lock!")
            self.assertEqual(b_mp.status()["total_concepts"], 1)
            # Release child process -> parent purge completes atomically!
            release_flag.write_text("go", encoding="utf-8")
            th_mp.join(timeout=8.0)
            self.assertTrue(mp_purge_done.is_set())
            self.assertTrue(mp_purge_res["out"]["ok"])
            self.assertEqual(b_mp.status()["total_concepts"], 0)
            self.assertEqual(get_digest_status(prof_mp)["candidates_count"], 0)
        finally:
            release_flag.write_text("go", encoding="utf-8")
            child.wait(timeout=5.0)
        _ = (b_m6b, _cli_mod)

    def test_r9_final_signoff_suite(self) -> None:
        """Complete R9-01..R9-05 release signoff suite covering every R8 counterexample end-to-end."""
        import io
        import sqlite3
        import subprocess
        import urllib.parse
        from persona_memory import cli as _cli_mod
        from persona_memory import digest as _dig_mod
        from persona_memory.config import interprocess_file_lock, save_digest_api_key, save_profile_to_registry
        from persona_memory.digest import _save_candidates, get_digest_badge_counts, redact_digest_payload_for_profile
        from persona_memory.native_store import tombstone_body_hash, tombstone_name_hash

        # ── R9-01A: Strict tombstone semantic validation, seq monotonicity, no INSERT OR REPLACE overwrite!
        prof_tb = self._make_profile("v221_r9_tomb_strict")
        b_tb = PersonaMemoryBridge(prof_tb)
        b_tb.ensure_initialized()
        sid_tb = "antigravity:v221_r9_tomb_strict:s1"
        m_tb1 = b_tb.memory_remember(
            sid_tb,
            name="TombStrictVictim1",
            content="墓碑语义严格校验第一条正文。",
            when_to_read="墓碑1",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        m_tb2 = b_tb.memory_remember(
            sid_tb,
            name="TombStrictVictim2",
            content="墓碑语义严格校验第二条正文。",
            when_to_read="墓碑2",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        b_tb.purge_memory(m_tb1["id"], confirm_name="TombStrictVictim1")
        b_tb.purge_memory(m_tb2["id"], confirm_name="TombStrictVictim2")
        self.assertEqual(b_tb.get_purge_seq(), 2)
        orig_seq1_row = [t for t in b_tb.get_purge_tombstones() if t["seq"] == 1][0]

        # 1) Direct duplicate seq insert MUST fail with IntegrityError and NEVER overwrite seq=1!
        with b_tb._open_store(sid_tb, touch_session=False) as st_tb:
            with self.assertRaises(sqlite3.IntegrityError):
                st_tb.record_purge_tombstone_in_tx(
                    999,
                    ["FakeOverwrite"],
                    "0" * 64,
                    content_text="企图覆写",
                    purge_seq=1,
                )
        self.assertEqual([t for t in b_tb.get_purge_tombstones() if t["seq"] == 1][0]["name_hashes"], orig_seq1_row["name_hashes"])

        # 2) Regressed db_purge_seq (< MAX(seq)) MUST fail closed on get_purge_seq() & purge_memory()!
        m_tb3 = b_tb.memory_remember(
            sid_tb,
            name="TombStrictVictim3",
            content="用于测试序号回退拒绝的正文。",
            when_to_read="墓碑3",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        rc = sqlite3.connect(str(prof_tb.db_path))
        try:
            rc.execute("UPDATE memory_kv SET value = '0' WHERE key = 'db_purge_seq'")
            rc.commit()
        finally:
            rc.close()
        with self.assertRaises(ValueError):
            b_tb.get_purge_seq()
        with self.assertRaises(ValueError):
            b_tb.purge_memory(m_tb3["id"], confirm_name="TombStrictVictim3")
        # Restore db_purge_seq=2 and verify seq=1 is STILL untouched!
        rc = sqlite3.connect(str(prof_tb.db_path))
        try:
            rc.execute("UPDATE memory_kv SET value = '2' WHERE key = 'db_purge_seq'")
            rc.commit()
        finally:
            rc.close()
        self.assertEqual([t for t in b_tb.get_purge_tombstones() if t["seq"] == 1][0]["name_hashes"], orig_seq1_row["name_hashes"])

        # 3) Non-SHA-256 name_hashes=["broken"] / bad content_hash / blank legacy KV / duplicate KV seq MUST fail closed!
        _save_candidates(
            prof_tb,
            [
                {
                    "candidate_id": "cand_tb_guard",
                    "op": "create",
                    "name": "TombStrictVictim1",
                    "content": "尝试复活。",
                    "when_to_read": "复活",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_tb.get_db_instance_id(),
                    "staged_purge_seq": 0,
                }
            ],
        )
        # 3a) Malformed SHA-256 inside name_hashes JSON list
        rc = sqlite3.connect(str(prof_tb.db_path))
        try:
            rc.execute("UPDATE memory_purge_tombstones SET name_hashes = ? WHERE seq = 1", (json.dumps(["broken"]),))
            rc.commit()
        finally:
            rc.close()
        with self.assertRaises(ValueError):
            b_tb.get_purge_tombstones()
        with self.assertRaises(ValueError):
            approve_digest_candidate(b_tb, "cand_tb_guard")
        # Restore valid name_hashes, corrupt content_hash
        rc = sqlite3.connect(str(prof_tb.db_path))
        try:
            rc.execute(
                "UPDATE memory_purge_tombstones SET name_hashes = ?, content_hash = 'not-a-sha256' WHERE seq = 1",
                (json.dumps(orig_seq1_row["name_hashes"]),),
            )
            rc.commit()
        finally:
            rc.close()
        with self.assertRaises(ValueError):
            b_tb.get_purge_tombstones()
        # Restore table row, inject blank legacy KV purged_tombstones="" -> MUST fail closed!
        rc = sqlite3.connect(str(prof_tb.db_path))
        try:
            rc.execute(
                "UPDATE memory_purge_tombstones SET content_hash = ? WHERE seq = 1",
                (orig_seq1_row["content_hash"],),
            )
            rc.execute("INSERT OR REPLACE INTO memory_kv (key, value) VALUES ('purged_tombstones', '')")
            rc.commit()
        finally:
            rc.close()
        with self.assertRaises(ValueError):
            b_tb.get_purge_tombstones()
        # Inject legacy KV missing seq / duplicate seq -> MUST fail closed!
        valid_nh = tombstone_name_hash("LegacyName")
        for bad_kv in (
            json.dumps([{"memory_id": 1, "name_hashes": [valid_nh]}]),
            json.dumps([{"seq": 1, "memory_id": 1, "name_hashes": [valid_nh]}, {"seq": 1, "memory_id": 2, "name_hashes": [valid_nh]}]),
        ):
            rc = sqlite3.connect(str(prof_tb.db_path))
            try:
                rc.execute("DELETE FROM memory_purge_tombstones")
                rc.execute("INSERT OR REPLACE INTO memory_kv (key, value) VALUES ('purged_tombstones', ?)", (bad_kv,))
                rc.commit()
            finally:
                rc.close()
            with self.assertRaises(ValueError):
                b_tb.get_purge_tombstones()

        # ── R9-01B: Short bodies (5 chars & 11 chars) have non-empty tombstone_body_hash -> scrubbed AND blocked!
        prof_sb = self._make_profile("v221_r9_short_body")
        b_sb = PersonaMemoryBridge(prof_sb)
        b_sb.ensure_initialized()
        sid_sb = "antigravity:v221_r9_short_body:s1"
        for idx, short_txt in enumerate(("周五六点见", "周六晚上七点半咖啡馆见"), start=1):
            self.assertEqual(len(tombstone_body_hash(short_txt)), 64)
            m_s = b_sb.memory_remember(
                sid_sb,
                name=f"ShortBodySrc_{idx}",
                content=short_txt,
                when_to_read=f"短正文{idx}",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            # Case 1: Normal purge physically removes different-title same-short-body candidate!
            _save_candidates(
                prof_sb,
                [
                    {
                        "candidate_id": f"cand_sb_clean_{idx}",
                        "op": "create",
                        "name": f"DifferentTitleClean_{idx}",
                        "content": short_txt,
                        "when_to_read": "异名同短正文",
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": b_sb.get_db_instance_id(),
                        "staged_purge_seq": b_sb.get_purge_seq(),
                    }
                ],
            )
            p_sb = b_sb.purge_memory(m_s["id"], confirm_name=f"ShortBodySrc_{idx}")
            self.assertEqual(p_sb["digest_cleanup"]["removed_candidates"], 1)
            # Case 2: Stale different-title same-short-body candidate surviving on disk MUST be blocked on approval!
            _save_candidates(
                prof_sb,
                [
                    {
                        "candidate_id": f"cand_sb_block_{idx}",
                        "op": "create",
                        "name": f"DifferentTitleBlock_{idx}",
                        "content": short_txt,
                        "when_to_read": "异名同短正文阻断",
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": b_sb.get_db_instance_id(),
                        "staged_purge_seq": 0,
                    }
                ],
            )
            ap_sb = approve_digest_candidate(b_sb, f"cand_sb_block_{idx}")
            self.assertEqual(ap_sb["approved_count"], 0)
            self.assertEqual(ap_sb["failed"][0]["code"], "PurgedMemoryBlocked")

        # ── R9-01C: Strict state pre-check at decision start (0 LLM / 0 DB / 0 candidates / 0 jobs)
        # AND corrupt state/candidates files preserved intact on purge cleanup!
        prof_st = self._make_profile("v221_r9_state_strict")
        b_st = PersonaMemoryBridge(prof_st)
        b_st.ensure_initialized()
        tp_st = self._write_transcript("conv_r9_st", [("今天去东湖散步非常开心", "真不错。")])
        self._register_hook_session(prof_st, "conv_r9_st", tp_st)
        save_digest_settings_atomic(
            prof_st,
            {
                "mode": "external_api",
                "api_base_url": "http://127.0.0.1:11434/v1",
                "api_model": "qwen",
                "auto_apply": True,
                "min_new_chars": 5,
            },
        )
        # Corrupt digest-state.json (JSONDecodeError) -> 0 LLM calls, 0 DB writes, 0 candidates, 0 jobs!
        prof_st.digest_state_path.write_text("{corrupt_json_state", encoding="utf-8")
        with mock.patch("persona_memory.digest.call_external_llm") as m_llm_st:
            with self.assertRaises(ValueError):
                run_digest_external(b_st, conversation_id="conv_r9_st", force=True)
            with self.assertRaises(ValueError):
                prepare_subagent_digest_job(b_st, conversation_id="conv_r9_st", force=True)
            self.assertEqual(m_llm_st.call_count, 0)
        self.assertEqual(b_st.status()["total_concepts"], 0)
        self.assertFalse(prof_st.digest_candidates_path.exists())
        self.assertEqual(list(prof_st.digest_jobs_dir.glob("job_*.json")) if prof_st.digest_jobs_dir.exists() else [], [])

        # PermissionError on digest-state.json -> ALSO 0 LLM calls / 0 writes!
        prof_st.digest_state_path.write_text(json.dumps({"version": 1, "cursors": {}, "run_logs": []}), encoding="utf-8")
        orig_read_st = _dig_mod._read_json_strict

        def _deny_state_read(p: Path):
            if p == prof_st.digest_state_path:
                raise PermissionError("simulated state denied")
            return orig_read_st(p)

        with (
            mock.patch("persona_memory.digest._read_json_strict", side_effect=_deny_state_read),
            mock.patch("persona_memory.digest.call_external_llm") as m_llm_perm,
        ):
            with self.assertRaises(PermissionError):
                run_digest_external(b_st, conversation_id="conv_r9_st", force=True)
            with self.assertRaises(PermissionError):
                prepare_subagent_digest_job(b_st, conversation_id="conv_r9_st", force=True)
            self.assertEqual(m_llm_perm.call_count, 0)

        # Corrupt run_logs: null / cursors / pending_subagent / non-dict log / non-dict candidate MUST be preserved byte-for-byte!
        for idx, (bad_state_obj, expected_err) in enumerate(
            (
                ({"version": 1, "run_logs": None, "cursors": {"keep": {"last_step_index": 9}}}, "state_corrupt_run_logs"),
                ({"version": 1, "run_logs": [], "cursors": "bad_cursors"}, "state_corrupt_cursors"),
                ({"version": 1, "run_logs": [], "pending_subagent": []}, "state_corrupt_pending_subagent"),
                ({"version": 1, "run_logs": ["bad_entry", {"summary": "keep"}]}, "state_corrupt_log_entries"),
            ),
            start=1,
        ):
            m_pres = b_st.memory_remember(
                "antigravity:v221_r9_state_strict:s1",
                name=f"PreserveCorrupt_{idx}",
                content=f"保护损坏文件不被静默重置_{idx}。",
                when_to_read="保护",
                kind="episode",
                world="daily",
                capture_snapshot=False,
            )
            raw_state_txt = json.dumps(bad_state_obj, ensure_ascii=False)
            raw_cand_txt = json.dumps({"version": 1, "items": ["bad_cand", {"candidate_id": "keep_me", "name": f"PreserveCorrupt_{idx}"}]}, ensure_ascii=False)
            prof_st.digest_state_path.write_text(raw_state_txt, encoding="utf-8")
            prof_st.digest_candidates_path.write_text(raw_cand_txt, encoding="utf-8")
            p_pres = b_st.purge_memory(m_pres["id"], confirm_name=f"PreserveCorrupt_{idx}")
            self.assertIn("digest_cleanup_warning", p_pres)
            errs_p = p_pres["digest_cleanup"]["errors"]
            self.assertTrue(any(expected_err in e for e in errs_p), f"Expected {expected_err} in {errs_p}")
            self.assertTrue(any("candidates_corrupt_entries" in e for e in errs_p), f"Expected candidates_corrupt_entries in {errs_p}")
            # Original corrupt files MUST remain byte-for-byte intact!
            self.assertEqual(prof_st.digest_state_path.read_text(encoding="utf-8"), raw_state_txt)
            self.assertEqual(prof_st.digest_candidates_path.read_text(encoding="utf-8"), raw_cand_txt)

        # ── R9-02: Two-Bridge boot-cache.json.lock concurrency + stale-publisher monotonic rejection + real Node hook!
        prof_bc = self._make_profile("v221_r9_bootcache_race")
        b_bc1 = PersonaMemoryBridge(prof_bc)
        b_bc2 = PersonaMemoryBridge(prof_bc)
        b_bc1.ensure_initialized()
        m_bc = b_bc1.memory_remember(
            "antigravity:v221_r9_bootcache_race:s1",
            name="R9_PURGED_COMMITMENT_NEVER_INJECT",
            content="约定去天文馆看流星雨的承诺。",
            when_to_read="天文馆约定",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        # Scenario 1: TRUE concurrent two-Bridge race!
        # Bridge 1 acquires boot-cache.json.lock and builds a stale tmp file containing the commitment;
        # BEFORE Bridge 1 executes its pre-replace epoch check / os.replace, Bridge 2 executes purge_memory
        # (committing SQLite purge and bumping purge_seq + boot_revision, then waiting on boot-cache.json.lock).
        # Bridge 1 MUST detect the bumped live SQLite epochs, abort os.replace, unlink tmp, and release the lock
        # so Bridge 2 publishes the clean empty boot-cache.json!
        hook_script = Path(__file__).resolve().parents[1] / "hooks" / "session-hook.mjs"
        orig_open_bc = b_bc1._open_store
        orig_write_text = Path.write_text
        race_triggered = threading.Event()
        purge_sql_committed = threading.Event()
        purge_thread_done = threading.Event()
        purge_err_box: list[BaseException] = []
        orig_bc2_refresh = b_bc2._refresh_boot_cache_locked

        def _bc2_refresh_signal(st_arg, **kw):
            # Reached immediately AFTER b_bc2's SQLite BEGIN IMMEDIATE purge transaction has committed!
            purge_sql_committed.set()
            return orig_bc2_refresh(st_arg, **kw)

        def _race_write_text(self_p: Path, data: str, *a, **kw):
            out_w = orig_write_text(self_p, data, *a, **kw)
            if self_p.name.startswith("boot-cache.json.tmp.") and not race_triggered.is_set() and "R9_PURGED_COMMITMENT_NEVER_INJECT" in data:
                race_triggered.set()

                def _run_concurrent_purge() -> None:
                    try:
                        with mock.patch.object(b_bc2, "_refresh_boot_cache_locked", side_effect=_bc2_refresh_signal):
                            b_bc2.purge_memory(m_bc["id"], confirm_name="R9_PURGED_COMMITMENT_NEVER_INJECT")
                    except BaseException as exc:
                        purge_err_box.append(exc)
                    finally:
                        purge_thread_done.set()

                threading.Thread(target=_run_concurrent_purge, daemon=True).start()
                # Wait until b_bc2 has ACTUALLY committed SQLite purge and is now contending on boot-cache.json.lock!
                self.assertTrue(purge_sql_committed.wait(timeout=5.0), "Concurrent purge must commit SQLite while b1 holds boot-cache lock")
            return out_w

        with mock.patch.object(Path, "write_text", _race_write_text):
            with orig_open_bc("antigravity:v221_r9_bootcache_race:s1", touch_session=False) as st_bc1:
                b_bc1._refresh_boot_cache_locked(st_bc1)
        self.assertTrue(race_triggered.is_set())
        self.assertTrue(purge_thread_done.wait(timeout=8.0))
        self.assertEqual(purge_err_box, [])
        cache_after = json.loads((prof_bc.state_dir / "boot-cache.json").read_text(encoding="utf-8"))
        self.assertEqual(cache_after["active_commitments"], [])
        self.assertNotIn("R9_PURGED_COMMITMENT_NEVER_INJECT", json.dumps(cache_after, ensure_ascii=False))

        # Scenario 2: Re-create commitment, force b_bc2 purge to fail boot-cache refresh (writing boot-cache.invalidated),
        # verify a stale publisher CANNOT overwrite boot-cache.json or clear a newer invalidation marker,
        # AND verify real Node session-hook.mjs subprocess NEVER injects the purged commitment title!
        m_bc2 = b_bc1.memory_remember(
            "antigravity:v221_r9_bootcache_race:s2",
            name="R9_PURGED_COMMITMENT_INVALIDATED",
            content="第二次天文馆约定。",
            when_to_read="第二次约定",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        old_boot_cache_bytes = (prof_bc.state_dir / "boot-cache.json").read_text(encoding="utf-8")
        self.assertIn("R9_PURGED_COMMITMENT_INVALIDATED", old_boot_cache_bytes)
        # Positive control BEFORE purge: real Node subprocess with explicit isolated PERSONA_MEMORY_HOME MUST see the title!
        iso_node_env = {**os.environ, "PERSONA_MEMORY_HOME": str(prof_bc.profile_dir.parent.parent)}
        hook_pos_payload = json.dumps(
            {"hookEventName": "SessionStart", "conversationId": "conv-r9-bc-pos", "transcriptPath": ""},
            ensure_ascii=False,
        )
        hook_pos_proc = subprocess.run(
            ["node", str(hook_script), "--profile", prof_bc.profile_id, "--server-name", "persona-memory"],
            input=hook_pos_payload,
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=iso_node_env,
            timeout=10.0,
            check=True,
        )
        self.assertIn(
            "R9_PURGED_COMMITMENT_INVALIDATED",
            hook_pos_proc.stdout,
            "Positive control: isolated Node subprocess MUST read this test profile's boot-cache.json!",
        )
        with mock.patch.object(b_bc2, "_refresh_boot_cache_locked", side_effect=PermissionError("simulated cache lock")):
            p_bc2 = b_bc2.purge_memory(m_bc2["id"], confirm_name="R9_PURGED_COMMITMENT_INVALIDATED")
        self.assertIn("boot_cache_warning", p_bc2)
        inv_path_bc = prof_bc.state_dir / "boot-cache.invalidated"
        self.assertTrue(inv_path_bc.is_file())
        # Verify stale publisher cannot clear a future/newer invalidation marker or overwrite cache:
        future_inv = json.dumps({"min_boot_revision": 9999, "min_purge_seq": 9999})
        saved_real_inv = inv_path_bc.read_text(encoding="utf-8")
        inv_path_bc.write_text(future_inv, encoding="utf-8")
        with orig_open_bc("antigravity:v221_r9_bootcache_race:s2", touch_session=False) as st_bc_stale:
            b_bc1._refresh_boot_cache_locked(st_bc_stale)
        self.assertTrue(inv_path_bc.is_file(), "Stale publisher MUST NOT delete a newer boot-cache.invalidated marker!")
        self.assertEqual(inv_path_bc.read_text(encoding="utf-8"), future_inv)
        # Re-plant stale boot-cache.json alongside the real invalidation marker to prove Node rejects stale cache!
        (prof_bc.state_dir / "boot-cache.json").write_text(old_boot_cache_bytes, encoding="utf-8")
        inv_path_bc.write_text(saved_real_inv, encoding="utf-8")
        # Negative control AFTER purge+invalidation: real Node subprocess MUST NOT inject purged commitment titles!
        hook_payload = json.dumps(
            {"hookEventName": "SessionStart", "conversationId": "conv-r9-bc-node", "transcriptPath": ""},
            ensure_ascii=False,
        )
        hook_proc = subprocess.run(
            ["node", str(hook_script), "--profile", prof_bc.profile_id, "--server-name", "persona-memory"],
            input=hook_payload,
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=iso_node_env,
            timeout=10.0,
            check=True,
        )
        self.assertNotIn("R9_PURGED_COMMITMENT_INVALIDATED", hook_proc.stdout)
        self.assertNotIn("R9_PURGED_COMMITMENT_NEVER_INJECT", hook_proc.stdout)

        # ── R9-03: Full-pipeline secret redaction (no-prefix key, legacy <6-char key, URL-encoded key, secret CID)
        # across outbound HTTP, subagent prompts, CLI stdout, Web ok/skipped/error, MCP ok/skipped/error, AND approval DB guard!
        prof_s9 = self._make_profile("v221_r9_full_redact")
        b_s9 = PersonaMemoryBridge(prof_s9)
        b_s9.ensure_initialized()
        # Reject <6-char new keys on save!
        with self.assertRaises(ValueError):
            save_digest_api_key(prof_s9, "short")
        with self.assertRaises(ValueError):
            save_digest_settings_atomic(prof_s9, {"mode": "external_api"}, api_key="ab12")

        raw_noprefix_key = "Plain/Nop+Key=9988"
        url_enc_key = urllib.parse.quote(raw_noprefix_key, safe="")
        url_plus_key = urllib.parse.quote_plus(raw_noprefix_key)
        conv_secret_r9 = f"conv-{url_enc_key}-sk-1234567890abcdef123456"

        # Seed a mock HTTP server capturing outbound POST bodies
        r9_http_bodies: list[str] = []

        class _R9RedactHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                r9_http_bodies.append(self.rfile.read(n).decode("utf-8", errors="replace"))
                out = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "summary": f"整理摘要含密钥 {raw_noprefix_key} 与编码 {url_enc_key}",
                                            "operations": [
                                                {
                                                    "op": "create",
                                                    "name": "含秘密记忆",
                                                    "content": f"不应入库的正文 {raw_noprefix_key}",
                                                    "when_to_read": "测秘密",
                                                    "kind": "episode",
                                                    "world": "daily",
                                                }
                                            ],
                                        },
                                        ensure_ascii=False,
                                    )
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv_s9 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _R9RedactHandler)
        port_s9 = srv_s9.server_address[1]
        threading.Thread(target=srv_s9.serve_forever, daemon=True).start()
        try:
            save_digest_settings_atomic(
                prof_s9,
                {
                    "mode": "external_api",
                    "api_base_url": f"http://127.0.0.1:{port_s9}/v1",
                    "api_model": "mock-r9",
                    "auto_apply": False,
                    "min_new_chars": 5,
                },
                api_key=raw_noprefix_key,
            )
            tp_s9 = self._write_transcript(
                conv_secret_r9,
                [
                    (f"我的配置里写了 {raw_noprefix_key} 以及 URL 形式 {url_enc_key} 和 {url_plus_key}", "收到。"),
                ],
            )
            self._register_hook_session(prof_s9, conv_secret_r9, tp_s9)

            def _assert_zero_secret(blob: str, label: str) -> None:
                self.assertNotIn(raw_noprefix_key, blob, f"raw key leaked in {label}")
                self.assertNotIn(url_enc_key, blob, f"url-encoded key leaked in {label}")
                self.assertNotIn(url_plus_key, blob, f"url-plus key leaked in {label}")
                self.assertNotIn("sk-1234567890abcdef123456", blob, f"sk- token leaked in {label}")

            # 1) Subagent prepare prompts + real CLI digest-prepare stdout
            prep_s9 = prepare_subagent_digest_job(b_s9, conversation_id=conv_secret_r9, force=True)
            _assert_zero_secret(json.dumps(prep_s9, ensure_ascii=False), "prepare_subagent_digest_job")
            cli_buf = io.StringIO()
            iso_cli_reg_s9 = prof_s9.profile_dir.parent.parent / "profiles_r9_cli_s9.json"
            with mock.patch.dict(
                os.environ,
                {
                    "PERSONA_MEMORY_HOME": str(prof_s9.profile_dir.parent.parent),
                    "PERSONA_MEMORY_PROFILES_FILE": str(iso_cli_reg_s9),
                },
            ):
                save_profile_to_registry(prof_s9)
                with mock.patch("sys.stdout", cli_buf):
                    _cli_mod.main(
                        [
                            "digest-prepare",
                            "--profile",
                            prof_s9.profile_id,
                            "--conversation-id",
                            conv_secret_r9,
                            "--force",
                        ]
                    )
            _assert_zero_secret(cli_buf.getvalue(), "CLI digest-prepare stdout")
            self.assertTrue(json.loads(cli_buf.getvalue())["ok"])

            # 2) External API outbound HTTP POST body & run result (and LLM secret-bearing op MUST be rejected!)
            ext_s9 = run_digest_external(b_s9, conversation_id=conv_secret_r9, force=True)
            self.assertEqual(len(r9_http_bodies), 1)
            _assert_zero_secret(r9_http_bodies[0], "outbound HTTP POST body")
            _assert_zero_secret(json.dumps(ext_s9, ensure_ascii=False), "run_digest_external ok")
            self.assertEqual(ext_s9["staged_count"], 0)
            self.assertEqual(ext_s9["rejected_count"], 1)

            # 3) Legacy disk candidate containing configured no-prefix key MUST be blocked on approval (0 DB write!)
            _save_candidates(
                prof_s9,
                [
                    {
                        "candidate_id": "cand_legacy_secret_content",
                        "op": "create",
                        "name": "遗留含密候选正文",
                        "content": f"旧版写入的正文 {raw_noprefix_key}",
                        "when_to_read": "测",
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": b_s9.get_db_instance_id(),
                        "staged_purge_seq": b_s9.get_purge_seq(),
                    },
                    {
                        "candidate_id": "cand_legacy_secret_tag",
                        "op": "create",
                        "name": "遗留含密候选标签",
                        "content": "正文无密但标签含URL编码密钥。",
                        "when_to_read": "测",
                        "tags": [url_enc_key],
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": b_s9.get_db_instance_id(),
                        "staged_purge_seq": b_s9.get_purge_seq(),
                    },
                ],
            )
            ap_s9 = approve_digest_candidate(b_s9, "__all__")
            self.assertEqual(ap_s9["approved_count"], 0)
            self.assertEqual(ap_s9["failed_count"], 2)
            _assert_zero_secret(json.dumps(ap_s9, ensure_ascii=False), "approve_digest_candidate blocked")
            self.assertEqual(b_s9.status()["total_concepts"], 0)

            # 4) Web Console POST /digest/run (skipped external_api, skipped subagent, error) & MCP pm_app_run_digest_now!
            import importlib.util
            from fastapi.testclient import TestClient
            from persona_memory.web_console import create_console_app

            app_server_path = Path(__file__).resolve().parents[1] / "console_app" / "app_server.py"
            spec_s9 = importlib.util.spec_from_file_location("r9_app_server_mod", app_server_path)
            assert spec_s9 is not None and spec_s9.loader is not None
            app_mod_s9 = importlib.util.module_from_spec(spec_s9)
            spec_s9.loader.exec_module(app_mod_s9)
            srv_mcp_s9 = app_mod_s9.PersonaConsoleAppServer(memory_home=prof_s9.profile_dir.parent.parent)
            srv_mcp_s9._bridges[prof_s9.profile_id] = b_s9
            srv_mcp_s9.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 300,
                    "method": "initialize",
                    "params": {
                        "capabilities": {
                            "extensions": {app_mod_s9.MCP_APPS_EXTENSION_ID: {"mimeTypes": [app_mod_s9.PANEL_APP_MIME_TYPE]}}
                        }
                    },
                }
            )
            # 4a) MCP skipped (external_api & subagent with explicit executor — MUST enter real business branches!)
            for req_id, exec_mode in ((301, "external_api"), (303, "subagent")):
                mcp_skip = srv_mcp_s9.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {
                            "name": "pm_app_rpc",
                            "arguments": {
                                "action": "pm_app_run_digest_now",
                                "payload": {
                                    "profile_id": prof_s9.profile_id,
                                    "executor": exec_mode,
                                    "conversation_id": conv_secret_r9,
                                },
                            },
                        },
                    }
                )
                self.assertFalse(mcp_skip["result"].get("isError", False))
                sc_skip = mcp_skip["result"]["structuredContent"]
                self.assertTrue(sc_skip.get("skipped"), f"Expected skipped=True for {exec_mode}, got {sc_skip}")
                self.assertEqual(sc_skip.get("reason"), "no_new_turns")
                _assert_zero_secret(json.dumps(mcp_skip, ensure_ascii=False), f"MCP pm_app_run_digest_now skipped {exec_mode}")
            # 4b) MCP error response carrying raw secret CID (explicit executor -> reaches real session lookup error!)
            mcp_err_cid = srv_mcp_s9.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 302,
                    "method": "tools/call",
                    "params": {
                        "name": "pm_app_rpc",
                        "arguments": {
                            "action": "pm_app_run_digest_now",
                            "payload": {
                                "profile_id": prof_s9.profile_id,
                                "executor": "external_api",
                                "conversation_id": f"missing-{raw_noprefix_key}",
                            },
                        },
                    },
                }
            )
            self.assertTrue(mcp_err_cid["result"].get("isError"))
            self.assertIn("未找到已登记会话", mcp_err_cid["result"]["structuredContent"]["error"]["message"])
            _assert_zero_secret(json.dumps(mcp_err_cid, ensure_ascii=False), "MCP pm_app_run_digest_now error")

            iso_prof_r9 = prof_s9.profile_dir.parent.parent / "profiles_r9.json"
            with mock.patch.dict(os.environ, {"PERSONA_MEMORY_PROFILES_FILE": str(iso_prof_r9)}):
                save_profile_to_registry(prof_s9)
                web_s9 = create_console_app(
                    memory_home=prof_s9.profile_dir.parent.parent,
                    token="r9-web-token-556677",
                    port=8729,
                    allow_test_host=True,
                )
                with TestClient(web_s9, base_url="http://127.0.0.1:8729") as tc:
                    tc.get("/?token=r9-web-token-556677", follow_redirects=False)
                    csrf9 = tc.get("/api/session").json()["csrf_token"]
                    hdr9 = {"X-CSRF-Token": csrf9, "Origin": "http://127.0.0.1:8729"}
                    # Skipped external_api
                    r_w_skip_ext = tc.post(
                        f"/ai/{prof_s9.profile_id}/api/digest/run",
                        headers=hdr9,
                        json={"conversation_id": conv_secret_r9, "executor": "external_api"},
                    )
                    self.assertEqual(r_w_skip_ext.status_code, 200)
                    _assert_zero_secret(r_w_skip_ext.text, "Web /digest/run skipped external")
                    # Skipped subagent
                    r_w_skip_sub = tc.post(
                        f"/ai/{prof_s9.profile_id}/api/digest/run",
                        headers=hdr9,
                        json={"conversation_id": conv_secret_r9, "executor": "subagent"},
                    )
                    self.assertEqual(r_w_skip_sub.status_code, 200)
                    _assert_zero_secret(r_w_skip_sub.text, "Web /digest/run skipped subagent")
                    # Error response containing secret CID
                    r_w_err = tc.post(
                        f"/ai/{prof_s9.profile_id}/api/digest/run",
                        headers=hdr9,
                        json={"conversation_id": f"missing-{raw_noprefix_key}", "executor": "external_api"},
                    )
                    self.assertGreaterEqual(r_w_err.status_code, 400)
                    _assert_zero_secret(r_w_err.text, "Web /digest/run error")

            # 5) Legacy <6-char disk key ("K9x!") MUST STILL be redacted on read/payloads!
            prof_shortk = self._make_profile("v221_r9_legacy_short_key")
            prof_shortk.state_dir.mkdir(parents=True, exist_ok=True)
            prof_shortk.digest_secrets_path.write_text(json.dumps({"api_key": "K9x!"}), encoding="utf-8")
            red_short = redact_digest_payload_for_profile(prof_shortk, {"msg": "legacy token K9x! leaked"})
            self.assertNotIn("K9x!", json.dumps(red_short, ensure_ascii=False))
        finally:
            srv_s9.shutdown()
            srv_s9.server_close()

        # ── R9-04: Exact two-stage migration matrix: v1 rev 3 -> 069d1f2 (rev=3, base_revision=3, is_creation=1) -> R9!
        prof_2s = self._make_profile("v221_r9_two_stage_mig")
        b_2s = PersonaMemoryBridge(prof_2s)
        b_2s.ensure_initialized()
        m_2s = b_2s.memory_remember(
            "antigravity:v221_r9_two_stage_mig:s1",
            name="两阶段迁移防删验证",
            content="approved_v3",
            when_to_read="cue_v3",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        rc2s = sqlite3.connect(str(prof_2s.db_path))
        try:
            # Synthesize exact 069d1f2 migrated state: memories.revision=3 AND memory_snapshots(base_revision=3, is_creation=1, no pending_value)
            rc2s.execute("UPDATE memories SET revision = 3, content = 'approved_v3', cue_text = 'cue_v3' WHERE id = ?", (m_2s["id"],))
            rc2s.execute("DROP TABLE memory_snapshots")
            rc2s.execute(
                "CREATE TABLE memory_snapshots ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, memory_id INTEGER NOT NULL, memory_name TEXT NOT NULL, "
                "field TEXT NOT NULL CHECK(field IN ('content', 'when_to_read')), original_value TEXT, "
                "is_creation INTEGER NOT NULL DEFAULT 0, base_revision INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, "
                "UNIQUE(memory_id, field))"
            )
            for fld in ("content", "when_to_read"):
                rc2s.execute(
                    "INSERT INTO memory_snapshots (memory_id, memory_name, field, original_value, is_creation, base_revision, created_at) "
                    "VALUES (?, '两阶段迁移防删验证', ?, NULL, 1, 3, '2026-12-16T00:00:00+00:00')",
                    (m_2s["id"], fld),
                )
            rc2s.execute(
                "INSERT OR REPLACE INTO memory_review_meta (memory_id, original_status, superseded_target_id, created_at) "
                "VALUES (?, 'active', NULL, '2026-12-16T00:00:00+00:00')",
                (m_2s["id"],),
            )
            rc2s.commit()
        finally:
            rc2s.close()
        b_2s_r9 = PersonaMemoryBridge(prof_2s)
        b_2s_r9.ensure_initialized()
        # Direct rollback on rev 3 MUST NOT delete!
        with self.assertRaises(ValueError):
            b_2s_r9.rollback_review(m_2s["id"], expected_revision=3)
        self.assertEqual(b_2s_r9.status()["total_concepts"], 1)
        # New pending revision rev 4 -> rollback MUST restore approved_v3 / cue_v3 with deleted=False!
        b_2s_r9.memory_revise(
            "antigravity:v221_r9_two_stage_mig:s2",
            id_or_name=m_2s["id"],
            append="\npending_v4",
            new_when_to_read="cue_v4",
            capture_snapshot=True,
        )
        rb_2s = b_2s_r9.rollback_review(m_2s["id"], expected_revision=4)
        self.assertFalse(rb_2s["deleted"])
        f_2s = b_2s_r9.get_neighborhood(m_2s["id"])["focal"]
        self.assertEqual(f_2s["content"], "approved_v3")
        self.assertEqual(f_2s["when_to_read"], "cue_v3")

        # ── R9-05A: Runtime lock-order enforcement (direct inversion & deliver_fn -> get_digest_badge_counts!)
        prof_lo = self._make_profile("v221_r9_lock_order")
        b_lo = PersonaMemoryBridge(prof_lo)
        b_lo.ensure_initialized()
        prof_lo.state_dir.mkdir(parents=True, exist_ok=True)
        # 1) Direct rank inversion (state rank 40 -> candidates rank 20) MUST raise RuntimeError immediately!
        st_lock_lo = prof_lo.digest_state_path.with_name(f"{prof_lo.digest_state_path.name}.lock")
        cand_lock_lo = prof_lo.digest_candidates_path.with_name(f"{prof_lo.digest_candidates_path.name}.lock")
        with interprocess_file_lock(st_lock_lo, timeout_sec=2.0):
            with self.assertRaises(RuntimeError) as ctx_lo:
                with interprocess_file_lock(cand_lock_lo, timeout_sec=2.0):
                    pass
            self.assertIn("Lock-order violation", str(ctx_lo.exception))

        # 2) Strict unpatched pure-C stream delivery: callables, custom subclasses, AND instance-dict monkeypatches
        # (on StringIO, TextIOWrapper, buffer, or raw!) are ALL rejected IMMEDIATELY with TypeError BEFORE acquiring jobs_lock!
        tp_lo = self._write_transcript("conv_r9_lo", [("聊聊周末想去爬山", "好呀。")])
        self._register_hook_session(prof_lo, "conv_r9_lo", tp_lo)

        with self.assertRaises(TypeError):
            prepare_subagent_digest_job(b_lo, conversation_id="conv_r9_lo", force=True, deliver_stream=lambda _x: None)

        class _BadStream(io.StringIO):
            def write(self_s, s: str) -> int:
                raise AssertionError("custom stream subclass MUST NEVER execute inside jobs_lock!")

        with self.assertRaises(TypeError):
            prepare_subagent_digest_job(b_lo, conversation_id="conv_r9_lo", force=True, deliver_stream=_BadStream())

        monkey_sio = io.StringIO()
        monkey_sio.write = lambda _x: 0  # type: ignore[method-assign]
        with self.assertRaises(TypeError):
            prepare_subagent_digest_job(b_lo, conversation_id="conv_r9_lo", force=True, deliver_stream=monkey_sio)

        tmp_f_lo = prof_lo.profile_dir.parent.parent / "monkey_buf_check.txt"
        with tmp_f_lo.open("w", encoding="utf-8") as mf_lo:
            mf_lo.buffer.write = lambda _x: 0  # type: ignore[method-assign]
            with self.assertRaises(TypeError):
                prepare_subagent_digest_job(b_lo, conversation_id="conv_r9_lo", force=True, deliver_stream=mf_lo)
        self.assertEqual(list(prof_lo.digest_jobs_dir.glob("job_*.json")) if prof_lo.digest_jobs_dir.exists() else [], [])

        # ── R9-05B: Real cli.main(["digest-prepare", ...]) holds jobs_lock across ACTUAL OS-pipe stdout delivery!
        prof_cl = self._make_profile("v221_r9_cli_deliver")
        b_cl1 = PersonaMemoryBridge(prof_cl)
        b_cl2 = PersonaMemoryBridge(prof_cl)
        b_cl1.ensure_initialized()
        m_cl = b_cl1.memory_remember(
            "antigravity:v221_r9_cli_deliver:s1",
            name="CLI_REAL_STDOUT_LOCK_TEST",
            content="验证真实 cli.main digest-prepare 输出阶段持有 jobs_lock。",
            when_to_read="CLI交付锁",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        long_turns_cl = [(f"CLI管道第{i}轮：" + ("详情" * 240), f"回复{i}：" + ("内容" * 240)) for i in range(4)]
        tp_cl = self._write_transcript("conv_r9_cli", long_turns_cl)
        self._register_hook_session(prof_cl, "conv_r9_cli", tp_cl)
        cli_purge_started = threading.Event()
        cli_purge_done = threading.Event()
        cli_err_box: list[Any] = [None]
        r_fd_cl, w_fd_cl = os.pipe()
        pipe_stdout_cl = os.fdopen(w_fd_cl, "w", encoding="utf-8")
        iso_cli_reg_cl = prof_cl.profile_dir.parent.parent / "profiles_r9_cli_cl.json"

        with mock.patch.dict(
            os.environ,
            {
                "PERSONA_MEMORY_HOME": str(prof_cl.profile_dir.parent.parent),
                "PERSONA_MEMORY_PROFILES_FILE": str(iso_cli_reg_cl),
            },
        ):
            save_profile_to_registry(prof_cl)

            def _run_cli_pipe():
                try:
                    with mock.patch("sys.stdout", pipe_stdout_cl):
                        _cli_mod.main(
                            [
                                "digest-prepare",
                                "--profile",
                                prof_cl.profile_id,
                                "--conversation-id",
                                "conv_r9_cli",
                                "--force",
                            ]
                        )
                except Exception as exc:
                    cli_err_box[0] = exc
                finally:
                    pipe_stdout_cl.close()

            cli_th = threading.Thread(target=_run_cli_pipe)
            cli_th.start()
            first_b_cl = os.read(r_fd_cl, 1)
            self.assertEqual(first_b_cl, b"{")

            def _do_p_cl():
                cli_purge_started.set()
                b_cl2.purge_memory(m_cl["id"], confirm_name="CLI_REAL_STDOUT_LOCK_TEST")
                cli_purge_done.set()

            p_th_cl = threading.Thread(target=_do_p_cl)
            p_th_cl.start()
            self.assertTrue(cli_purge_started.wait(timeout=3.0))
            time.sleep(0.10)
            self.assertTrue(cli_th.is_alive(), "CLI stdout delivery MUST still be mid-pipe-write")
            self.assertFalse(cli_purge_done.is_set(), "purge MUST stay blocked on jobs_lock during actual CLI stdout write!")
            self.assertEqual(b_cl1.status()["total_concepts"], 1)

            cli_chunks = [first_b_cl]
            while True:
                blk = os.read(r_fd_cl, 4096)
                if not blk:
                    break
                cli_chunks.append(blk)
            os.close(r_fd_cl)
            cli_th.join(timeout=5.0)
            p_th_cl.join(timeout=5.0)
        self.assertIsNone(cli_err_box[0])
        self.assertTrue(cli_purge_done.is_set())
        self.assertEqual(b_cl2.status()["total_concepts"], 0)
        cli_parsed = json.loads(b"".join(cli_chunks).decode("utf-8"))
        self.assertTrue(cli_parsed["ok"])

        # ── R9-05C: REAL threading.Timer watchdog expiry (no monotonic mock!) -> 1 connect, 0 POST bytes, TimeoutError!
        wd_connects: list[int] = []
        wd_posts: list[bytes] = []

        class _WatchdogHttpHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                wd_posts.append(self.rfile.read(n))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        srv_wd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WatchdogHttpHandler)
        port_wd = srv_wd.server_address[1]
        threading.Thread(target=srv_wd.serve_forever, daemon=True).start()
        try:
            orig_wd_conn = _dig_mod._PinnedHTTPConnection.connect

            def _wd_counted_connect(self_c):
                wd_connects.append(1)
                return orig_wd_conn(self_c)

            real_timer_cls = threading.Timer

            def _short_real_timer(_interval, fn, *a, **kw):
                # Launch a REAL threading.Timer firing in 0.18s so real watchdog socket abort executes!
                return real_timer_cls(0.18, fn, *a, **kw)

            def _real_sleep_past_watchdog() -> None:
                # Sleep longer than 0.18s so the REAL watchdog threading.Timer fires and aborts the socket!
                time.sleep(0.45)

            with (
                mock.patch.object(_dig_mod._PinnedHTTPConnection, "connect", _wd_counted_connect),
                mock.patch("persona_memory.digest.threading.Timer", side_effect=_short_real_timer),
            ):
                with self.assertRaises(TimeoutError):
                    _dig_mod._http_request_pinned(
                        endpoint_url=f"http://127.0.0.1:{port_wd}/v1/chat/completions",
                        method="POST",
                        headers={"Content-Type": "application/json"},
                        body_bytes=b'{"secret":"REAL_WATCHDOG_ZERO_BYTES"}',
                        total_timeout_sec=5.0,
                        send_lock_path=prof_cl.state_dir / "digest-egress.lock",
                        pre_send_guard=_real_sleep_past_watchdog,
                    )
            self.assertEqual(len(wd_connects), 1, "Real watchdog abort MUST NOT reconnect!")
            self.assertEqual(len(wd_posts), 0, "Real watchdog abort MUST transmit 0 bytes!")
        finally:
            srv_wd.shutdown()
            srv_wd.server_close()

        # ── R9-05D: Native Windows REAL multi-process kernel lock contention across jobs, egress, AND boot-cache locks!
        prof_ml = self._make_profile("v221_r9_multiproc_locks")
        prof_ml.state_dir.mkdir(parents=True, exist_ok=True)
        for lock_name in ("digest-jobs.lock", "digest-egress.lock", "boot-cache.json.lock"):
            lp_ml = prof_ml.state_dir / lock_name
            r_flag = prof_ml.state_dir / f"r_{lock_name}.flag"
            rel_flag = prof_ml.state_dir / f"rel_{lock_name}.flag"
            c_script = (
                "import pathlib, sys, time\n"
                f"sys.path.insert(0, {str(PKG_ROOT)!r})\n"
                "from persona_memory.config import interprocess_file_lock\n"
                f"lp = pathlib.Path({str(lp_ml)!r})\n"
                f"rf = pathlib.Path({str(r_flag)!r})\n"
                f"rel = pathlib.Path({str(rel_flag)!r})\n"
                "with interprocess_file_lock(lp, timeout_sec=10.0):\n"
                "    rf.write_text('1', encoding='utf-8')\n"
                "    dl = time.monotonic() + 5.0\n"
                "    while not rel.exists() and time.monotonic() < dl:\n"
                "        time.sleep(0.01)\n"
            )
            c_proc = subprocess.Popen([sys.executable, "-c", c_script])
            try:
                dl_w = time.monotonic() + 5.0
                while not r_flag.exists() and time.monotonic() < dl_w:
                    time.sleep(0.01)
                self.assertTrue(r_flag.exists(), f"Child must hold real OS lock on {lock_name}")
                # Non-overlapping parent timeout MUST fail while child holds OS kernel lock!
                with self.assertRaises(TimeoutError):
                    with interprocess_file_lock(lp_ml, timeout_sec=0.12):
                        pass
                # Release child -> parent immediately acquires!
                rel_flag.write_text("go", encoding="utf-8")
                c_proc.wait(timeout=5.0)
                with interprocess_file_lock(lp_ml, timeout_sec=2.0):
                    pass
            finally:
                rel_flag.write_text("go", encoding="utf-8")
                c_proc.wait(timeout=5.0)

    def test_r10_final_signoff_suite(self) -> None:
        """Exhaustive R10-01..R10-05 acceptance suite closing every single Ada R9 counterexample."""
        import importlib.util
        import io
        import sqlite3
        import subprocess
        import urllib.parse
        from fastapi.testclient import TestClient
        from persona_memory import cli as _cli_mod
        from persona_memory import digest as _dig_mod
        from persona_memory.config import save_profile_to_registry
        from persona_memory.digest import _save_candidates, extract_incremental_turns, test_external_llm_connection
        from persona_memory.native_store import tombstone_name_hash
        from persona_memory.web_console import create_console_app

        hook_script = Path(__file__).resolve().parents[1] / "hooks" / "session-hook.mjs"

        # ── R10-01: Repeated restore of the SAME backup + purge MUST NEVER leave purged commitment in boot-cache!
        prof_rr = self._make_profile("v221_r10_repeat_restore")
        b_rr = PersonaMemoryBridge(prof_rr)
        b_rr.ensure_initialized()
        sid_rr = "antigravity:v221_r10_repeat_restore:s1"
        m_target_rr = b_rr.memory_remember(
            sid_rr,
            name="R10_REPEAT_RESTORE_SECRET_COMMIT",
            content="约定秋天去赏红叶的承诺正文。",
            when_to_read="赏红叶",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        bk_rr = b_rr.backup_db()
        # Restore #1 -> create + purge an unrelated memory so boot_revision & purge_seq advance
        b_rr.restore_db(Path(bk_rr["backup_path"]))
        gen_after_r1 = json.loads((prof_rr.state_dir / "boot-cache.json").read_text(encoding="utf-8"))["db_generation"]
        m_other_rr = b_rr.memory_remember(
            sid_rr,
            name="UnrelatedBumpItem",
            content="无关的推进版本号记忆正文。",
            when_to_read="推进",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        b_rr.purge_memory(m_other_rr["id"], confirm_name="UnrelatedBumpItem")
        # Restore #2 of the EXACT SAME backup!
        b_rr.restore_db(Path(bk_rr["backup_path"]))
        cache_after_r2 = json.loads((prof_rr.state_dir / "boot-cache.json").read_text(encoding="utf-8"))
        self.assertGreater(cache_after_r2["db_generation"], gen_after_r1, "Repeated restore MUST strictly bump db_generation")
        self.assertTrue(cache_after_r2.get("db_instance_id"))
        # Positive Node control BEFORE purge: isolated Node MUST inject R10_REPEAT_RESTORE_SECRET_COMMIT!
        env_rr = {**os.environ, "PERSONA_MEMORY_HOME": str(prof_rr.profile_dir.parent.parent)}
        pos_rr = subprocess.run(
            ["node", str(hook_script), "--profile", prof_rr.profile_id, "--server-name", "persona-memory"],
            input=json.dumps({"hookEventName": "SessionStart", "conversationId": "conv-rr-pos", "transcriptPath": ""}),
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=env_rr,
            timeout=10.0,
            check=True,
        )
        self.assertIn("R10_REPEAT_RESTORE_SECRET_COMMIT", pos_rr.stdout)

        # Now purge the target commitment -> cache MUST reflect deletion with ZERO boot_cache_warning & ZERO stale leak!
        p_rr = b_rr.purge_memory(m_target_rr["id"], confirm_name="R10_REPEAT_RESTORE_SECRET_COMMIT")
        self.assertTrue(p_rr["ok"])
        self.assertNotIn("boot_cache_warning", p_rr)
        cache_after_purge = json.loads((prof_rr.state_dir / "boot-cache.json").read_text(encoding="utf-8"))
        self.assertEqual(cache_after_purge["active_commitments"], [])
        self.assertNotIn("R10_REPEAT_RESTORE_SECRET_COMMIT", json.dumps(cache_after_purge, ensure_ascii=False))
        neg_rr = subprocess.run(
            ["node", str(hook_script), "--profile", prof_rr.profile_id, "--server-name", "persona-memory"],
            input=json.dumps({"hookEventName": "SessionStart", "conversationId": "conv-rr-neg", "transcriptPath": ""}),
            text=True,
            encoding="utf-8",
            capture_output=True,
            env=env_rr,
            timeout=10.0,
            check=True,
        )
        self.assertNotIn("R10_REPEAT_RESTORE_SECRET_COMMIT", neg_rr.stdout)

        # R10-01B: Skipped publish due to corrupt boot-cache.invalidated MUST NOT masquerade as success in purge_memory!
        m_inv_rr = b_rr.memory_remember(
            sid_rr,
            name="R10_CORRUPT_MARKER_PURGE_COMMIT",
            content="验证损坏失效标记绝不可静默视为刷新成功。",
            when_to_read="坏标记",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        (prof_rr.state_dir / "boot-cache.invalidated").write_text("{corrupt_marker", encoding="utf-8")
        p_inv_rr = b_rr.purge_memory(m_inv_rr["id"], confirm_name="R10_CORRUPT_MARKER_PURGE_COMMIT")
        self.assertIn("boot_cache_warning", p_inv_rr, "Skipped publish on corrupt marker MUST emit boot_cache_warning!")
        self.assertFalse((prof_rr.state_dir / "boot-cache.json").exists(), "Stale boot-cache.json must be removed on refresh failure")

        # ── R10-02: Mid-run key rotation, unreadable secrets file, display_name secret, persisted secret CID + rotation,
        # quote_plus with internal spaces, 10-char boundary truncation, transient /digest/test key, HTTP 422, CLI argparse!
        prof_s10 = self._make_profile("v221_r10_zero_leak")
        old_key_a = "OldKey_A112233"
        new_key_b = "NewKey_B445566"
        space_key = "My Space Key 99"
        space_key_plus = urllib.parse.quote_plus(space_key)
        self.assertIn("+", space_key_plus)
        self.assertNotEqual(space_key_plus, urllib.parse.quote(space_key, safe=""))
        object.__setattr__(prof_s10, "display_name", f"角色名含旧钥{old_key_a}")
        b_s10 = PersonaMemoryBridge(prof_s10)
        b_s10.ensure_initialized()

        r10_http_posts: list[str] = []
        r10_transient_echo = ["UnsavedTempKey_7788"]

        class _R10HttpHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                out = json.dumps({"data": [{"id": f"echo-{r10_transient_echo[0]}"}, {"id": "ok-model"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                r10_http_posts.append(self.rfile.read(n).decode("utf-8", errors="replace"))
                out = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "summary": "正常整理摘要",
                                            "operations": [
                                                {
                                                    "op": "create",
                                                    "name": "测试正常候选记忆",
                                                    "content": "这是一条完全不含密钥的正常候选记忆正文内容。",
                                                    "when_to_read": "正常测试",
                                                    "kind": "episode",
                                                    "world": "daily",
                                                }
                                            ],
                                        },
                                        ensure_ascii=False,
                                    )
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv_s10 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _R10HttpHandler)
        port_s10 = srv_s10.server_address[1]
        threading.Thread(target=srv_s10.serve_forever, daemon=True).start()
        try:
            base_url_s10 = f"http://127.0.0.1:{port_s10}/v1"
            save_digest_settings_atomic(
                prof_s10,
                {
                    "mode": "external_api",
                    "api_base_url": base_url_s10,
                    "api_model": "ok-model",
                    "auto_apply": False,
                    "min_new_chars": 5,
                },
                api_key=old_key_a,
            )
            conv_sec_10 = f"conv-{old_key_a}-session"
            tp_s10 = self._write_transcript(
                conv_sec_10,
                [(f"聊到旧密钥 {old_key_a} 以及马上会切换的新密钥 {new_key_b} 的事情", "嗯，注意保密。")],
            )
            self._register_hook_session(prof_s10, conv_sec_10, tp_s10)

            # 2A) Mid-run key rotation during transcript extraction -> ZERO plaintext old_key_a OR new_key_b in HTTP body!
            orig_extract = _dig_mod.extract_incremental_turns
            rotated_flag = [False]

            def _rotate_during_extract(*a, **kw):
                if not rotated_flag[0]:
                    rotated_flag[0] = True
                    save_digest_settings_atomic(
                        prof_s10,
                        {"api_base_url": base_url_s10, "api_model": "ok-model"},
                        api_key=new_key_b,
                    )
                return orig_extract(*a, **kw)

            with mock.patch("persona_memory.digest.extract_incremental_turns", side_effect=_rotate_during_extract):
                try:
                    run_digest_external(b_s10, conversation_id=conv_sec_10, force=True)
                except RuntimeError:
                    # Either safely redacted BOTH keys OR aborted by pre-send secret guard with 0 bytes transmitted!
                    pass
            for body_sent in r10_http_posts:
                self.assertNotIn(old_key_a, body_sent, "Old key MUST NEVER leak into outbound HTTP body (including speaker display_name)!")
                self.assertNotIn(new_key_b, body_sent, "Newly rotated key MUST NEVER leak into outbound HTTP body!")

            # 2B) PermissionError reading digest-secrets.json -> MUST fail closed with 0 new HTTP requests!
            r10_http_posts.clear()
            prof_s10.digest_state_path.unlink(missing_ok=True)
            orig_read_text_10 = Path.read_text

            def _deny_secrets_read(self_p: Path, *a, **kw):
                if self_p == prof_s10.digest_secrets_path:
                    raise PermissionError("simulated secrets permission denied")
                return orig_read_text_10(self_p, *a, **kw)

            with mock.patch.object(Path, "read_text", _deny_secrets_read):
                with self.assertRaises(PermissionError):
                    run_digest_external(b_s10, conversation_id=conv_sec_10, force=True)
            self.assertEqual(len(r10_http_posts), 0, "Unreadable digest-secrets.json MUST fail closed with 0 HTTP requests!")

            # 2C) Secret-bearing CID MUST NOT be persisted to jobs / candidates / state, AND rotating key MUST NOT expose old key!
            # First confirm 2A's rotation already scrubbed old_key_a even out of hook-*.json's transcriptCursor.path!
            for hf_2a in prof_s10.state_dir.glob("hook-*.json"):
                self.assertNotIn(old_key_a, hf_2a.read_text(encoding="utf-8"))
            object.__setattr__(prof_s10, "display_name", "正常昵称")
            save_digest_settings_atomic(
                prof_s10,
                {"mode": "external_api", "api_base_url": base_url_s10, "api_model": "ok-model", "auto_apply": False},
                api_key=old_key_a,
            )
            tp_s10_2c = self._write_transcript(
                "safe_dir_r10_2c",
                [(f"聊到秘密任务与日常约定，测试不泄露旧密钥 {old_key_a}", "明白，已脱敏。")],
            )
            self._register_hook_session(prof_s10, conv_sec_10, tp_s10_2c)
            prof_s10.digest_state_path.unlink(missing_ok=True)
            prof_s10.digest_candidates_path.unlink(missing_ok=True)
            prepare_subagent_digest_job(b_s10, conversation_id=conv_sec_10, force=True)
            run_digest_external(b_s10, conversation_id=conv_sec_10, force=True)
            # Inspect raw files on disk immediately: ZERO plaintext old_key_a in jobs, candidates, OR state!
            for jf in prof_s10.digest_jobs_dir.glob("job_*.json"):
                self.assertNotIn(old_key_a, jf.read_text(encoding="utf-8"))
            self.assertNotIn(old_key_a, prof_s10.digest_candidates_path.read_text(encoding="utf-8"))
            self.assertNotIn(old_key_a, prof_s10.digest_state_path.read_text(encoding="utf-8"))
            # Rotate API key to a completely different key -> old_key_a MUST STILL NEVER reappear via Web / MCP / CLI!
            save_digest_settings_atomic(
                prof_s10,
                {"api_base_url": base_url_s10, "api_model": "ok-model"},
                api_key="BrandNewKey_Z998877",
            )
            self.assertNotIn(old_key_a, json.dumps(get_digest_status(prof_s10), ensure_ascii=False))
            iso_reg_10 = prof_s10.profile_dir.parent.parent / "profiles_r10.json"
            with mock.patch.dict(
                os.environ,
                {
                    "PERSONA_MEMORY_HOME": str(prof_s10.profile_dir.parent.parent),
                    "PERSONA_MEMORY_PROFILES_FILE": str(iso_reg_10),
                },
            ):
                save_profile_to_registry(prof_s10)
                # CLI digest-status after key rotation
                cli_out_10 = io.StringIO()
                with mock.patch("sys.stdout", cli_out_10):
                    _cli_mod.main(["digest-status", "--profile", prof_s10.profile_id])
                self.assertNotIn(old_key_a, cli_out_10.getvalue())

                # CLI argparse stderr error MUST NOT leak configured or transient secrets!
                cli_err_10 = io.StringIO()
                with mock.patch("sys.stderr", cli_err_10):
                    with self.assertRaises(SystemExit):
                        _cli_mod.main(
                            [
                                "digest-run",
                                "--profile",
                                prof_s10.profile_id,
                                "--unknown-flag",
                                "BrandNewKey_Z998877",
                                "--api-key",
                                "CliArgSecret_1234",
                            ]
                        )
                self.assertNotIn("BrandNewKey_Z998877", cli_err_10.getvalue())
                self.assertNotIn("CliArgSecret_1234", cli_err_10.getvalue())

                # Web /digest (after rotation), /digest/test (transient unsaved key), AND HTTP 422 validation error!
                web_10 = create_console_app(
                    memory_home=prof_s10.profile_dir.parent.parent,
                    token="r10-web-token-112233",
                    port=8731,
                    allow_test_host=True,
                )
                with TestClient(web_10, base_url="http://127.0.0.1:8731") as tc10:
                    tc10.get("/?token=r10-web-token-112233", follow_redirects=False)
                    csrf10 = tc10.get("/api/session").json()["csrf_token"]
                    hdr10 = {"X-CSRF-Token": csrf10, "Origin": "http://127.0.0.1:8731"}
                    r_st_10 = tc10.get(f"/ai/{prof_s10.profile_id}/api/digest")
                    self.assertEqual(r_st_10.status_code, 200)
                    self.assertNotIn(old_key_a, r_st_10.text)
                    # /digest/test with unsaved transient key echoed in sample_models
                    r_test_10 = tc10.post(
                        f"/ai/{prof_s10.profile_id}/api/digest/test",
                        headers=hdr10,
                        json={
                            "api_base_url": base_url_s10,
                            "api_model": "ok-model",
                            "api_key": r10_transient_echo[0],
                        },
                    )
                    self.assertEqual(r_test_10.status_code, 200)
                    self.assertNotIn(r10_transient_echo[0], r_test_10.text)
                    # HTTP 422 on /digest/run with invalid field type carrying secret MUST NOT echo input!
                    r_422_10 = tc10.post(
                        f"/ai/{prof_s10.profile_id}/api/digest/run",
                        headers=hdr10,
                        json={"executor": f"bad-BrandNewKey_Z998877", "conversation_id": "BrandNewKey_Z998877"},
                    )
                    self.assertEqual(r_422_10.status_code, 422)
                    self.assertNotIn("BrandNewKey_Z998877", r_422_10.text)

            # MCP pm_app_test_digest_api with unsaved transient key echoed in sample_models
            app_server_path = Path(__file__).resolve().parents[1] / "console_app" / "app_server.py"
            spec_10 = importlib.util.spec_from_file_location("r10_app_server_mod", app_server_path)
            assert spec_10 is not None and spec_10.loader is not None
            app_mod_10 = importlib.util.module_from_spec(spec_10)
            spec_10.loader.exec_module(app_mod_10)
            srv_mcp_10 = app_mod_10.PersonaConsoleAppServer(memory_home=prof_s10.profile_dir.parent.parent)
            srv_mcp_10._bridges[prof_s10.profile_id] = b_s10
            srv_mcp_10.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 400,
                    "method": "initialize",
                    "params": {
                        "capabilities": {
                            "extensions": {app_mod_10.MCP_APPS_EXTENSION_ID: {"mimeTypes": [app_mod_10.PANEL_APP_MIME_TYPE]}}
                        }
                    },
                }
            )
            mcp_test_10 = srv_mcp_10.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 401,
                    "method": "tools/call",
                    "params": {
                        "name": "pm_app_rpc",
                        "arguments": {
                            "action": "pm_app_test_digest_api",
                            "payload": {
                                "profile_id": prof_s10.profile_id,
                                "api_base_url": base_url_s10,
                                "api_model": "ok-model",
                                "api_key": r10_transient_echo[0],
                            },
                        },
                    },
                }
            )
            self.assertFalse(mcp_test_10["result"].get("isError", False))
            self.assertNotIn(r10_transient_echo[0], json.dumps(mcp_test_10, ensure_ascii=False))
            self.assertNotIn(old_key_a, json.dumps(test_external_llm_connection(prof_s10, api_base_url=base_url_s10, api_key=r10_transient_echo[0]), ensure_ascii=False))

            # 2D) quote_plus variant of a key with internal spaces MUST be blocked from SQLite on candidate approval!
            save_digest_settings_atomic(
                prof_s10,
                {"api_base_url": base_url_s10, "api_model": "ok-model"},
                api_key=space_key,
            )
            _save_candidates(
                prof_s10,
                [
                    {
                        "candidate_id": "cand_r10_quote_plus",
                        "op": "create",
                        "name": "含空格密钥URL加号编码",
                        "content": f"测试正文含加号编码密钥 {space_key_plus} 绝对不可入库。",
                        "when_to_read": "测加号编码",
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": b_s10.get_db_instance_id(),
                        "staged_purge_seq": b_s10.get_purge_seq(),
                    }
                ],
            )
            ap_qp = approve_digest_candidate(b_s10, "cand_r10_quote_plus")
            self.assertEqual(ap_qp["approved_count"], 0)
            self.assertEqual(ap_qp["failed_count"], 1)
            self.assertEqual(b_s10.status()["total_concepts"], 0)

            # 2E) 10-char no-prefix key straddling max_chars (900) truncation boundary MUST be redacted BEFORE truncation!
            ten_char_key = "TenCharK99"
            padded_msg = ("A" * 894) + ten_char_key + "TAIL"
            tp_trunc10 = self._write_transcript("conv_trunc_boundary_10", [(padded_msg, "好的。")])
            inc_trunc10 = extract_incremental_turns(tp_trunc10, after_step_index=-1, extra_secrets=[ten_char_key])
            user_txt_10 = inc_trunc10["events"][0]["text"]
            self.assertNotIn(ten_char_key, user_txt_10)
            self.assertNotIn(ten_char_key[:9], user_txt_10, "Secret straddling 900-char truncation MUST NOT leak first 9 chars!")
        finally:
            srv_s10.shutdown()
            srv_s10.server_close()

        # ── R10-03: Tombstone completeness (future staged_purge_seq, missing sole/middle row, raw types, SAVEPOINT rollback!)
        prof_t10 = self._make_profile("v221_r10_tomb_complete")
        b_t10 = PersonaMemoryBridge(prof_t10)
        b_t10.ensure_initialized()
        sid_t10 = "antigravity:v221_r10_tomb_complete:s1"
        mt1 = b_t10.memory_remember(sid_t10, name="T10_Victim1", content="第一条彻底清除正文。", when_to_read="t1", kind="episode", world="daily", capture_snapshot=False)
        b_t10.purge_memory(mt1["id"], confirm_name="T10_Victim1")
        # 3A) Impossible future staged_purge_seq=9 when live_purge_seq=1 MUST be rejected!
        _save_candidates(
            prof_t10,
            [
                {
                    "candidate_id": "cand_r10_future_seq",
                    "op": "create",
                    "name": "T10_Victim1",
                    "content": "第一条彻底清除正文。",
                    "when_to_read": "t1",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": b_t10.get_db_instance_id(),
                    "staged_purge_seq": 9,
                }
            ],
        )
        ap_fut = approve_digest_candidate(b_t10, "cand_r10_future_seq")
        self.assertEqual(ap_fut["approved_count"], 0)
        self.assertEqual(ap_fut["failed"][0]["code"], "PurgedMemoryBlocked")
        self.assertEqual(b_t10.status()["total_concepts"], 0)

        # 3B) Raw non-int / bool types passed to record_purge_tombstone_in_tx MUST be rejected BEFORE coercion!
        with b_t10._open_store(sid_t10, touch_session=False) as st_t10:
            for bad_mid, bad_seq in ((True, 5), (10, True), (10, 5.5), (10, "5")):
                with self.assertRaises(ValueError):
                    st_t10.record_purge_tombstone_in_tx(
                        bad_mid,  # type: ignore[arg-type]
                        ["TypeCheck"],
                        "a" * 64,
                        content_text="x",
                        purge_seq=bad_seq,  # type: ignore[arg-type]
                    )

        # 3C) Missing sole tombstone (seq=1) when db_purge_seq=1 -> fail closed!
        rc_t10 = sqlite3.connect(str(prof_t10.db_path))
        try:
            saved_row1 = rc_t10.execute("SELECT seq, memory_id, name_hashes, content_hash, body_hash, created_at FROM memory_purge_tombstones WHERE seq = 1").fetchone()
            rc_t10.execute("DELETE FROM memory_purge_tombstones WHERE seq = 1")
            rc_t10.commit()
        finally:
            rc_t10.close()
        with self.assertRaises(ValueError):
            b_t10.get_purge_tombstones()
        with self.assertRaises(ValueError):
            approve_digest_candidate(b_t10, "cand_r10_future_seq")

        # 3D) Missing middle tombstone (seq=1 missing while seq=2 exists and db_purge_seq=2) -> fail closed!
        rc_t10 = sqlite3.connect(str(prof_t10.db_path))
        try:
            rc_t10.execute("INSERT INTO memory_purge_tombstones VALUES (?, ?, ?, ?, ?, ?)", saved_row1)
            rc_t10.commit()
        finally:
            rc_t10.close()
        mt2 = b_t10.memory_remember(sid_t10, name="T10_Victim2", content="第二条彻底清除正文。", when_to_read="t2", kind="episode", world="daily", capture_snapshot=False)
        b_t10.purge_memory(mt2["id"], confirm_name="T10_Victim2")
        rc_t10 = sqlite3.connect(str(prof_t10.db_path))
        try:
            rc_t10.execute("DELETE FROM memory_purge_tombstones WHERE seq = 1")
            rc_t10.commit()
        finally:
            rc_t10.close()
        with self.assertRaises(ValueError):
            b_t10.get_purge_tombstones()

        # 3E) Legacy KV migration mid-conflict MUST roll back SAVEPOINT atomically (zero partial insert of seq=1!)
        valid_nh10 = tombstone_name_hash("ConflictKV")
        conflict_kv = json.dumps(
            [
                {"seq": 1, "memory_id": 101, "name_hashes": [valid_nh10]},
                {"seq": 2, "memory_id": 102, "name_hashes": [valid_nh10]},
            ]
        )
        rc_t10 = sqlite3.connect(str(prof_t10.db_path))
        try:
            rc_t10.execute("INSERT OR REPLACE INTO memory_kv (key, value) VALUES ('purged_tombstones', ?)", (conflict_kv,))
            rc_t10.commit()
        finally:
            rc_t10.close()
        with b_t10._open_store(sid_t10, touch_session=False) as st_mig:
            st_mig.init_schema()
            cnt_after_conflict = st_mig.conn.execute("SELECT COUNT(*) FROM memory_purge_tombstones").fetchone()[0]
            kv_still_there = st_mig.conn.execute("SELECT 1 FROM memory_kv WHERE key = 'purged_tombstones'").fetchone()
        self.assertEqual(cnt_after_conflict, 1, "SAVEPOINT rollback MUST leave table row count unchanged (no partial seq=1 insert!)")
        self.assertIsNotNone(kv_still_there)

        # ── R10-04: Pre-DB-init strict state check (legacy DB missing db_restore_epoch -> 0 DB/boot-cache/job writes!),
        # nested corrupt cursors -> 0 egress & file preserved, multi-corrupt reporting & short-body run_log scrubbing!
        prof_p6 = self._make_profile("v221_r10_pre_db_strict")
        b_p6 = PersonaMemoryBridge(prof_p6)
        b_p6.ensure_initialized()
        # Simulate a legacy DB missing `db_restore_epoch` and remove boot-cache.json!
        rc_p6 = sqlite3.connect(str(prof_p6.db_path))
        try:
            rc_p6.execute("DELETE FROM memory_kv WHERE key = 'db_restore_epoch'")
            rc_p6.commit()
        finally:
            rc_p6.close()
        (prof_p6.state_dir / "boot-cache.json").unlink(missing_ok=True)
        b_p6_fresh = PersonaMemoryBridge(prof_p6)
        tp_p6 = self._write_transcript("conv_p6", [("今天吃了热干面非常满足", "真棒。")])
        self._register_hook_session(prof_p6, "conv_p6", tp_p6)
        save_digest_settings_atomic(
            prof_p6,
            {"mode": "external_api", "api_base_url": "http://127.0.0.1:11434/v1", "api_model": "qwen", "min_new_chars": 5},
        )
        # Seed an expired job file to ensure commit_subagent_digest_result does NOT unlink it before state check!
        prof_p6.digest_jobs_dir.mkdir(parents=True, exist_ok=True)
        exp_job = prof_p6.digest_jobs_dir / "job_1234567890ab.json"
        exp_job.write_text(
            json.dumps(
                {
                    "job_id": "job_1234567890ab",
                    "status": "pending",
                    "profile_id": prof_p6.profile_id,
                    "created_at_epoch": 1.0,
                }
            ),
            encoding="utf-8",
        )
        # Corrupt nested cursor (`null` instead of dict)!
        bad_nested_state = json.dumps({"version": 1, "cursors": {"conv_p6": None}, "run_logs": []}, ensure_ascii=False)
        prof_p6.digest_state_path.write_text(bad_nested_state, encoding="utf-8")
        with mock.patch("persona_memory.digest.call_external_llm") as m_llm_p6:
            with self.assertRaises(ValueError):
                run_digest_external(b_p6_fresh, conversation_id="conv_p6", force=True)
            with self.assertRaises(ValueError):
                prepare_subagent_digest_job(b_p6_fresh, conversation_id="conv_p6", force=True)
            with self.assertRaises(ValueError):
                _dig_mod._stage_or_apply_operations(
                    b_p6_fresh,
                    validated={"summary": "s", "operations": [], "rejected": []},
                    executor="external_api",
                    conversation_id="conv_p6",
                    start_step=0,
                    end_step=1,
                    turn_count=1,
                    remaining_turns=0,
                    auto_apply=False,
                )
            with self.assertRaises(ValueError):
                commit_subagent_digest_result(b_p6_fresh, job_id="job_1234567890ab", raw_output='{"summary":"","operations":[]}')
            self.assertEqual(m_llm_p6.call_count, 0)
        # Verify ZERO DB initialization/writes, ZERO boot-cache created, expired job untouched, corrupt state preserved!
        rc_chk = sqlite3.connect(str(prof_p6.db_path))
        try:
            has_epoch_after = rc_chk.execute("SELECT 1 FROM memory_kv WHERE key = 'db_restore_epoch'").fetchone()
        finally:
            rc_chk.close()
        self.assertIsNone(has_epoch_after, "Corrupt state MUST abort BEFORE ensure_initialized() writes db_restore_epoch!")
        self.assertFalse((prof_p6.state_dir / "boot-cache.json").exists(), "Corrupt state MUST NOT write boot-cache.json!")
        self.assertTrue(exp_job.is_file(), "Corrupt state MUST NOT delete job file before state validation!")
        self.assertEqual(prof_p6.digest_state_path.read_text(encoding="utf-8"), bad_nested_state)

        # R10-04B: Multi-corruption in state reports EVERY error (no short-circuit) + run_logs short-body scrubbing!
        b_p6_fresh.ensure_initialized()
        m_mc = b_p6_fresh.memory_remember(
            "antigravity:v221_r10_pre_db_strict:s1",
            name="MultiCorruptTitle",
            content="多错误测试正文。",
            when_to_read="多错",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        multi_bad_state = json.dumps({"version": 1, "cursors": "bad_cur", "pending_subagent": [], "run_logs": ["not_dict"]})
        prof_p6.digest_state_path.write_text(multi_bad_state, encoding="utf-8")
        p_mc = b_p6_fresh.purge_memory(m_mc["id"], confirm_name="MultiCorruptTitle")
        mc_errs = p_mc["digest_cleanup"]["errors"]
        self.assertTrue(any("state_corrupt_cursors" in e for e in mc_errs), mc_errs)
        self.assertTrue(any("state_corrupt_pending_subagent" in e for e in mc_errs), mc_errs)
        self.assertTrue(any("state_corrupt_log_entries" in e for e in mc_errs), mc_errs)
        self.assertEqual(prof_p6.digest_state_path.read_text(encoding="utf-8"), multi_bad_state)

        # Run-log short-body match scrubbing: summary & error equal purged 5-char body ("周五六点见")!
        m_sb_log = b_p6_fresh.memory_remember(
            "antigravity:v221_r10_pre_db_strict:s1",
            name="UnrelatedTitleForBodyLog",
            content="周五六点见",
            when_to_read="短正文日志",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        prof_p6.digest_state_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "cursors": {},
                    "pending_subagent": {},
                    "run_logs": [
                        {
                            "ts": "2026-12-18T00:00:00+00:00",
                            "executor": "external_api",
                            "conversation_id": "conv_p6",
                            "summary": "周五六点见",
                            "error": "周五六点见",
                        }
                    ],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        p_sbl = b_p6_fresh.purge_memory(m_sb_log["id"], confirm_name="UnrelatedTitleForBodyLog")
        self.assertGreaterEqual(p_sbl["digest_cleanup"]["scrubbed_logs"], 1)
        st_after_sbl = prof_p6.digest_state_path.read_text(encoding="utf-8")
        self.assertNotIn("周五六点见", st_after_sbl)

        # R10-04C: `cursor_epoch: null` MUST fail strict state check BEFORE any DB init / egress!
        prof_ce = self._make_profile("v221_r10_null_cursor_epoch")
        b_ce = PersonaMemoryBridge(prof_ce)
        b_ce.ensure_initialized()
        tp_ce = self._write_transcript("conv_ce", [("一段测试对话内容", "嗯。")])
        self._register_hook_session(prof_ce, "conv_ce", tp_ce)
        save_digest_settings_atomic(
            prof_ce,
            {"mode": "external_api", "api_base_url": "http://127.0.0.1:11434/v1", "api_model": "qwen", "min_new_chars": 5},
        )
        prof_ce.digest_state_path.write_text(
            json.dumps({"version": 1, "cursors": {"conv_ce": {"last_step_index": 2, "cursor_epoch": None}}, "run_logs": []}),
            encoding="utf-8",
        )
        with mock.patch("persona_memory.digest.call_external_llm") as m_llm_ce:
            with self.assertRaises(ValueError):
                run_digest_external(b_ce, conversation_id="conv_ce", force=True)
            self.assertEqual(m_llm_ce.call_count, 0)

        # R10-02F: Additional Ada R10 edge cases:
        # 1) digest-secrets.json replaced by a directory -> IsADirectoryError fail-closed (0 egress!)
        # 2) custom_prompt containing old key -> scrubbed on rotation (0 old key in next HTTP POST!)
        # 3) mid-extract key rotation with new key straddling 900-char boundary -> 0 bytes sent (no 9-char prefix leak!)
        # 4) Web HTTP 422 extra field named after unsaved transient api_key -> redacted in `loc`!
        # 5) Rotation scrub NEVER modifies corrupt state/candidates files; blocked candidate read during rotation retains
        #    pending_redaction_keys so old key stays redacted in status AND blocked from SQLite approval!
        prof_ad = self._make_profile("v221_r10_ada_edges")
        b_ad = PersonaMemoryBridge(prof_ad)
        b_ad.ensure_initialized()
        ad_posts: list[str] = []

        class _R10EdgeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                ad_posts.append(self.rfile.read(n).decode("utf-8", errors="replace"))
                out = json.dumps({"choices": [{"message": {"content": '{"summary":"ok","operations":[]}'}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv_ad = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _R10EdgeHandler)
        port_ad = srv_ad.server_address[1]
        threading.Thread(target=srv_ad.serve_forever, daemon=True).start()
        try:
            url_ad = f"http://127.0.0.1:{port_ad}/v1"
            old_ad = "OldEdgeKey_7234"
            new_ad = "T4o3Hvy7X9"
            # (2) custom_prompt containing old key -> scrubbed on rotation!
            save_digest_settings_atomic(
                prof_ad,
                {
                    "mode": "external_api",
                    "api_base_url": url_ad,
                    "api_model": "qwen",
                    "min_new_chars": 5,
                    "custom_prompt": f"普通自定义整理偏好 {old_ad}",
                },
                api_key=old_ad,
            )
            tp_ad = self._write_transcript("conv_ad", [("A" * 891 + new_ad + "tail", "好的。")])
            self._register_hook_session(prof_ad, "conv_ad", tp_ad)
            # (3) Mid-extract rotation where new_ad straddles 900-char boundary -> MUST abort with 0 HTTP POSTs!
            orig_ext_ad = _dig_mod.extract_incremental_turns

            def _rot_mid_ext(*a, **kw):
                save_digest_settings_atomic(prof_ad, {}, api_key=new_ad)
                return orig_ext_ad(*a, **kw)

            with mock.patch("persona_memory.digest.extract_incremental_turns", side_effect=_rot_mid_ext):
                with self.assertRaises(RuntimeError):
                    run_digest_external(b_ad, conversation_id="conv_ad", force=True)
            self.assertEqual(len(ad_posts), 0, "Mid-extract key rotation MUST abort with 0 HTTP bytes sent!")
            # Run cleanly with new_ad -> neither old_ad (from custom_prompt!) nor new_ad[:9] may appear in POST!
            prof_ad.digest_state_path.unlink(missing_ok=True)
            run_digest_external(b_ad, conversation_id="conv_ad", force=True)
            self.assertEqual(len(ad_posts), 1)
            self.assertNotIn(old_ad, ad_posts[0], "Rotated old key in custom_prompt MUST be scrubbed!")
            self.assertNotIn(new_ad[:9], ad_posts[0], "Boundary-straddling new key prefix MUST NOT leak!")

            # (1) digest-secrets.json replaced by a directory -> IsADirectoryError fail-closed (0 new POST!)
            prof_ad.digest_state_path.unlink(missing_ok=True)
            prof_ad.digest_secrets_path.unlink(missing_ok=True)
            prof_ad.digest_secrets_path.mkdir(parents=True, exist_ok=True)
            with self.assertRaises(IsADirectoryError):
                run_digest_external(b_ad, conversation_id="conv_ad", force=True)
            self.assertEqual(len(ad_posts), 1)
            prof_ad.digest_secrets_path.rmdir()

            # (4) Web 422 extra field named after unsaved transient api_key -> redacted in `loc`!
            iso_reg_ad = prof_ad.profile_dir.parent.parent / "profiles_r10_ad.json"
            with mock.patch.dict(os.environ, {"PERSONA_MEMORY_PROFILES_FILE": str(iso_reg_ad)}):
                save_profile_to_registry(prof_ad)
                web_ad = create_console_app(
                    memory_home=prof_ad.profile_dir.parent.parent,
                    token="r10-ad-token-9988",
                    port=8733,
                    allow_test_host=True,
                )
                with TestClient(web_ad, base_url="http://127.0.0.1:8733") as tc_ad:
                    tc_ad.get("/?token=r10-ad-token-9988", follow_redirects=False)
                    csrf_ad = tc_ad.get("/api/session").json()["csrf_token"]
                    r422_ad = tc_ad.post(
                        f"/ai/{prof_ad.profile_id}/api/digest/test",
                        headers={"X-CSRF-Token": csrf_ad, "Origin": "http://127.0.0.1:8733"},
                        json={"api_key": "NewTemp_732882", "NewTemp_732882": True},
                    )
                    self.assertEqual(r422_ad.status_code, 422)
                    self.assertNotIn("NewTemp_732882", r422_ad.text)

            # (5a) Corrupt state & candidates files MUST NOT be overwritten during key rotation scrub!
            save_digest_settings_atomic(prof_ad, {"api_base_url": url_ad, "api_model": "qwen"}, api_key="CorruptRotKey_11")
            corrupt_st_raw = json.dumps({"version": 1, "cursors": {"legacy": None}, "run_logs": [{"summary": "CorruptRotKey_11"}]})
            corrupt_cd_raw = json.dumps({"version": 1, "items": ["not_dict", {"candidate_id": "x", "content": "CorruptRotKey_11"}]})
            prof_ad.digest_state_path.write_text(corrupt_st_raw, encoding="utf-8")
            prof_ad.digest_candidates_path.write_text(corrupt_cd_raw, encoding="utf-8")
            save_digest_settings_atomic(prof_ad, {"api_base_url": url_ad, "api_model": "qwen"}, api_key="CorruptRotKey_22")
            self.assertEqual(prof_ad.digest_state_path.read_text(encoding="utf-8"), corrupt_st_raw)
            self.assertEqual(prof_ad.digest_candidates_path.read_text(encoding="utf-8"), corrupt_cd_raw)

            # (5b) Candidate file temporarily blocked (PermissionError) during rotation -> pending_redaction_keys keeps
            # old key redacted in get_digest_status() AND blocked on approve_digest_candidate() once permissions recover!
            prof_ad.digest_state_path.unlink(missing_ok=True)
            prof_ad.digest_candidates_path.unlink(missing_ok=True)
            save_digest_settings_atomic(prof_ad, {"api_base_url": url_ad, "api_model": "qwen"}, api_key="SecondSecret_89765")
            _save_candidates(
                prof_ad,
                [
                    {
                        "candidate_id": "cand_blocked_rot",
                        "op": "create",
                        "name": "BlockedRotCand",
                        "content": "旧密钥在被挡期间残留 SecondSecret_89765 绝不可入库。",
                        "when_to_read": "轮换阻断",
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": b_ad.get_db_instance_id(),
                        "staged_purge_seq": b_ad.get_purge_seq(),
                    }
                ],
            )
            orig_rjs = _dig_mod._read_json_strict

            def _block_cand_during_rot(pth: Path):
                if pth == prof_ad.digest_candidates_path:
                    raise PermissionError("simulated blocked candidates during key rotation")
                return orig_rjs(pth)

            with mock.patch("persona_memory.digest._read_json_strict", side_effect=_block_cand_during_rot):
                save_digest_settings_atomic(prof_ad, {"api_base_url": url_ad, "api_model": "qwen"}, api_key="ThirdSecret_87034")
            # Permissions recover -> status MUST redact SecondSecret_89765 AND approval MUST block SQLite write!
            self.assertNotIn("SecondSecret_89765", json.dumps(get_digest_status(prof_ad), ensure_ascii=False))
            ap_blk = approve_digest_candidate(b_ad, "cand_blocked_rot")
            self.assertEqual(ap_blk["approved_count"], 0)
            self.assertEqual(ap_blk["failed_count"], 1)
            self.assertEqual(b_ad.status()["total_concepts"], 0)

            # Edge 8: Rotating away from a key that leaked into legacy hook-*.json transcriptCursor.path scrubs path -> pathRedacted + pathHash!
            hook_sec_file = prof_ad.state_dir / "hook-legacy-path-sec.json"
            hook_sec_file.write_text(
                json.dumps(
                    {
                        "conversationId": "conv-ThirdSecret_87034-tail",
                        "transcriptCursor": {
                            "path": r"X:\brain\conv-ThirdSecret_87034-tail\.system_generated\logs\transcript_full.jsonl",
                            "size": 123,
                        },
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            save_digest_settings_atomic(prof_ad, {"api_base_url": url_ad, "api_model": "qwen"}, api_key="FourthSecret_99112")
            hook_after_txt = hook_sec_file.read_text(encoding="utf-8")
            self.assertNotIn("ThirdSecret_87034", hook_after_txt)
            hook_after_obj = json.loads(hook_after_txt)
            self.assertTrue(hook_after_obj["transcriptCursor"].get("pathRedacted"))
            self.assertNotIn("path", hook_after_obj["transcriptCursor"])
            self.assertEqual(len(hook_after_obj["transcriptCursor"].get("pathHash", "")), 64)

            # ── Ada R10b P1-01..P1-06 + P2-01..P2-02 Complete Closure Suite ──
            # (R10b P1-01) Python _refresh_boot_cache_locked strictly rejects null identity & same-generation db_instance_id conflict!
            inv_p1 = prof_ad.state_dir / "boot-cache.invalidated"
            with b_ad._open_store("test:r10b_p1", touch_session=False) as st_ad:
                live_gen = st_ad.get_db_generation()
                for bad_inv_py in (
                    {"min_db_generation": live_gen, "db_instance_id": None, "min_boot_revision": 1, "min_purge_seq": 0},
                    {"min_db_generation": None, "db_instance_id": "other:1:x", "min_boot_revision": 1, "min_purge_seq": 0},
                    {"min_db_generation": live_gen, "db_instance_id": f"other:{live_gen}:diff", "min_boot_revision": 1, "min_purge_seq": 0},
                ):
                    inv_p1.write_text(json.dumps(bad_inv_py), encoding="utf-8")
                    with self.assertRaises(RuntimeError):
                        b_ad._refresh_boot_cache_locked(st_ad, require_published=True)
                    self.assertTrue(inv_p1.exists(), "Conflicting/corrupt invalidation marker MUST NOT be cleared!")
            inv_p1.unlink(missing_ok=True)

            # (R10b P1-02 + P1-03b) Continuous input protection after successful rotation + >16 sequential rotations (no [:16] drop)!
            prof_rot = self._make_profile("v221_r10b_retire")
            b_rot = PersonaMemoryBridge(prof_rot)
            b_rot.ensure_initialized()
            first_ret_key = "FirstRetireKey_0001"
            object.__setattr__(prof_rot, "display_name", f"昵称含旧钥{first_ret_key}")
            save_digest_settings_atomic(
                prof_rot,
                {"mode": "external_api", "api_base_url": url_ad, "api_model": "qwen", "min_new_chars": 10},
                api_key=first_ret_key,
            )
            # Rotate through 20 distinct keys -> ALL 20 retired keys MUST stay protected (zero [:16] eviction!)
            for rot_i in range(2, 22):
                save_digest_settings_atomic(
                    prof_rot,
                    {"api_base_url": url_ad, "api_model": "qwen"},
                    api_key=f"RotateSeqKey_{rot_i:04d}",
                )
            tp_rot = self._write_transcript(
                "conv_ret_cont",
                [(f"只读日志里依然保留着最早的旧密钥 {first_ret_key} 与重要约定", "记住了。")],
            )
            self._register_hook_session(prof_rot, "conv_ret_cont", tp_rot)
            ad_posts.clear()
            r_rot = run_digest_external(b_rot, conversation_id="conv_ret_cont", force=True)
            self.assertTrue(r_rot["ok"])
            self.assertEqual(len(ad_posts), 1)
            self.assertNotIn(first_ret_key, ad_posts[-1], "Old key #1 after 20 rotations MUST STILL be redacted in transcript & display_name!")

            # (R10b P1-03a/c/d/e/f) Python sid_<16hex> key hashing, os.stat PermissionError fail-closed,
            # test_external_llm_connection fail-closed on corrupt secret, >65536B HTTP 422 zero echo, os.scandir PermissionError!
            self.assertNotEqual(
                _dig_mod.safe_conversation_id("sid_1234567890abcdef", extra_secrets=["sid_1234567890abcdef"]),
                "sid_1234567890abcdef",
            )
            orig_os_stat = os.stat

            def _deny_sec_stat(pth, *a, **kw):
                if Path(pth) == prof_rot.digest_secrets_path:
                    raise PermissionError("simulated os.stat permission denied")
                return orig_os_stat(pth, *a, **kw)

            with mock.patch("persona_memory.config.os.stat", side_effect=_deny_sec_stat):
                with self.assertRaises(PermissionError):
                    load_digest_api_key(prof_rot, target_url=url_ad, strict_secrets=True)

            # test_external_llm_connection MUST fail closed (0 GET) when digest-secrets.json is corrupt!
            prof_tc_bad = self._make_profile("v221_r10b_bad_conn")
            prof_tc_bad.state_dir.mkdir(parents=True, exist_ok=True)
            prof_tc_bad.digest_secrets_path.write_text("{CORRUPT_SECRET_JSON", encoding="utf-8")
            with self.assertRaises(ValueError):
                test_external_llm_connection(prof_tc_bad, api_base_url=url_ad)

            # scrub_rotated_secret_artifacts MUST return False when os.scandir raises PermissionError!
            orig_scandir = os.scandir

            def _deny_state_scandir(pth):
                if Path(pth) == prof_rot.state_dir:
                    raise PermissionError("simulated state_dir scandir denied")
                return orig_scandir(pth)

            with mock.patch("persona_memory.digest.os.scandir", side_effect=_deny_state_scandir):
                self.assertFalse(_dig_mod.scrub_rotated_secret_artifacts(prof_rot, first_ret_key))

            # HTTP 422 with >70 KB body carrying transient api_key + extra_forbidden field named after it -> ZERO leak!
            with mock.patch.dict(
                os.environ,
                {
                    "PERSONA_MEMORY_HOME": str(prof_ad.profile_dir.parent.parent),
                    "PERSONA_MEMORY_PROFILES_FILE": str(iso_reg_ad),
                },
            ):
                app_big = create_console_app(
                    memory_home=prof_ad.profile_dir.parent.parent,
                    token="r10b-big422-token-1234",
                    port=8734,
                    allow_test_host=True,
                )
                with TestClient(app_big, base_url="http://127.0.0.1:8734") as tc_big:
                    tc_big.get("/?token=r10b-big422-token-1234", follow_redirects=False)
                    csrf_big = tc_big.get("/api/session").json()["csrf_token"]
                    big_temp_key = "HugeBodyTempKey_554433"
                    r_big422 = tc_big.post(
                        f"/ai/{prof_ad.profile_id}/api/digest/test",
                        headers={"X-CSRF-Token": csrf_big, "Origin": "http://127.0.0.1:8734"},
                        json={
                            "api_base_url": url_ad,
                            "api_key": big_temp_key,
                            "api_model": "M" * 72000,
                            big_temp_key: "x",
                        },
                    )
                    self.assertEqual(r_big422.status_code, 422)
                    self.assertNotIn(big_temp_key, r_big422.text)

            # (R10b P1-04) REAL Node SessionStart + Stop hook -> Python run_digest_external + prepare_subagent_digest_job E2E!
            prof_e2e = self._make_profile("v221_r10b_node_py_e2e")
            b_e2e = PersonaMemoryBridge(prof_e2e)
            b_e2e.ensure_initialized()
            e2e_key = "NodePyRedacted Key42"
            e2e_key_plus = "NodePyRedacted+Key42"
            save_digest_settings_atomic(
                prof_e2e,
                {"mode": "external_api", "api_base_url": url_ad, "api_model": "qwen", "trigger_every_turns": 1, "min_new_chars": 10},
                api_key=e2e_key,
            )
            e2e_raw_cid = f"conv-{e2e_key_plus}-e2e"
            e2e_tp_dir = prof_e2e.memory_home / "brain" / e2e_raw_cid / ".system_generated" / "logs"
            e2e_tp_dir.mkdir(parents=True, exist_ok=True)
            e2e_tp = e2e_tp_dir / "transcript_full.jsonl"
            e2e_tp.write_text(
                "\n".join(
                    [
                        json.dumps({"step_index": 1, "type": "USER_INPUT", "content": f"约定周六看画展，顺便提了 {e2e_key}"}),
                        json.dumps({"step_index": 2, "type": "PLANNER_RESPONSE", "content": "好的，周六画展见。"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            hook_mjs_path = Path(__file__).resolve().parent.parent / "hooks" / "session-hook.mjs"
            node_env = dict(os.environ)
            node_env["PERSONA_MEMORY_HOME"] = str(prof_e2e.memory_home)
            p_start = subprocess.run(
                ["node", str(hook_mjs_path), "--profile", prof_e2e.profile_id, "--server-name", "persona-memory"],
                input=json.dumps({"hookEventName": "SessionStart", "conversationId": e2e_raw_cid, "transcriptPath": str(e2e_tp)}),
                text=True,
                encoding="utf-8",
                capture_output=True,
                env=node_env,
                timeout=15,
            )
            self.assertEqual(p_start.returncode, 0, p_start.stderr)
            hook_files_e2e = list(prof_e2e.state_dir.glob("hook-*.json"))
            self.assertEqual(len(hook_files_e2e), 1)
            hook_txt_e2e = hook_files_e2e[0].read_text(encoding="utf-8")
            self.assertNotIn(e2e_key, hook_txt_e2e)
            self.assertNotIn(e2e_key_plus, hook_txt_e2e)
            hook_obj_e2e = json.loads(hook_txt_e2e)
            safe_e2e_cid = hook_obj_e2e["conversationId"]
            self.assertRegex(safe_e2e_cid, r"^sid_[0-9a-f]{16}$")
            self.assertTrue(hook_obj_e2e["transcriptCursor"]["pathRedacted"])
            # Python worker receives ONLY safe_e2e_cid -> MUST locate transcript via safeRoot + pathHash and digest cleanly!
            ad_posts.clear()
            r_e2e_prep = prepare_subagent_digest_job(b_e2e, conversation_id=safe_e2e_cid, force=True)
            self.assertTrue(r_e2e_prep["ok"])
            self.assertEqual(r_e2e_prep["conversation_id"], safe_e2e_cid)
            r_e2e_run = run_digest_external(b_e2e, conversation_id=safe_e2e_cid, force=True)
            self.assertTrue(r_e2e_run["ok"])
            self.assertEqual(r_e2e_run["turns_read"], 1)
            self.assertEqual(len(ad_posts), 1)
            self.assertNotIn(e2e_key, ad_posts[-1])
            self.assertNotIn(e2e_key_plus, json.dumps(get_digest_status(prof_e2e), ensure_ascii=False))

            # (R10b P1-05) Existing cursor missing `last_step_index` MUST fail closed across all 4 entrypoints + purge cleanup (0 DB init / 0 egress)!
            prof_miss_lsi = self._make_profile("v221_r10b_miss_lsi")
            prof_miss_lsi.state_dir.mkdir(parents=True, exist_ok=True)
            b_mlsi = PersonaMemoryBridge(prof_miss_lsi)
            miss_lsi_raw = json.dumps({"version": 1, "cursors": {"conv_a": {"cursor_epoch": "e1"}}, "run_logs": []})
            prof_miss_lsi.digest_state_path.write_text(miss_lsi_raw, encoding="utf-8")
            with self.assertRaises(ValueError):
                run_digest_external(b_mlsi, allow_when_off=True)
            with self.assertRaises(ValueError):
                prepare_subagent_digest_job(b_mlsi, force=True)
            with self.assertRaises(ValueError):
                commit_subagent_digest_result(b_mlsi, job_id="job_deadbeef0001", raw_output='{"summary":"x","operations":[]}')
            seed = PersonaMemoryBridge(self._make_profile("r11_candidate_seed"))
            seed.ensure_initialized()
            self._assert_approval_rejects_missing_step(b_mlsi, seed.get_db_instance_id())
            self.assertFalse(prof_miss_lsi.db_path.exists(), "Missing last_step_index MUST fail closed with ZERO DB initialization!")
            self.assertEqual(prof_miss_lsi.digest_state_path.read_text(encoding="utf-8"), miss_lsi_raw)
            p_mlsi_res = _dig_mod.purge_digest_artifacts_for_memory(prof_miss_lsi, memory_id=1, purged_names=["x"])
            self.assertTrue(any("state_corrupt_cursor_entries" in e for e in p_mlsi_res["errors"]))
            # Positive control: install the matching isolated DB and repair the cursor, keeping the candidate unchanged.
            seed.backup_db(prof_miss_lsi.db_path)
            prof_miss_lsi.digest_state_path.write_bytes(b'{"cursors":{"conv_a":{"last_step_index":1}}}')
            self.assertEqual(approve_digest_candidate(b_mlsi, "cand_r11")["approved_count"], 1)

            # (R10b P2-01 + P2-02) Explicit `staged_purge_seq: None` rejected; huge corrupt `db_purge_seq=10**12` fails closed in O(1) RAM!
            prof_p2 = self._make_profile("v221_r10b_p2")
            b_p2 = PersonaMemoryBridge(prof_p2)
            b_p2.ensure_initialized()
            _save_candidates(
                prof_p2,
                [
                    {
                        "candidate_id": "cand_null_pseq",
                        "op": "create",
                        "name": "NullPseqCand",
                        "content": "显式 null purge_seq 必须被拒绝。",
                        "when_to_read": "边界测试",
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": b_p2.get_db_instance_id(),
                        "staged_purge_seq": None,
                    }
                ],
            )
            ap_null_p2 = approve_digest_candidate(b_p2, "cand_null_pseq")
            self.assertEqual(ap_null_p2["approved_count"], 0)
            self.assertEqual(ap_null_p2["failed_count"], 1)
            conn_p2 = sqlite3.connect(str(prof_p2.db_path))
            try:
                conn_p2.execute(
                    "INSERT INTO memory_kv(key, value) VALUES('db_purge_seq', '1000000000000') "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
                )
                conn_p2.commit()
            finally:
                conn_p2.close()
            t0_oom = time.perf_counter()
            with self.assertRaises(ValueError):
                b_p2.get_purge_tombstones()
            self.assertLess(time.perf_counter() - t0_oom, 1.0, "Huge corrupted db_purge_seq MUST fail fast without OOM!")
        finally:
            srv_ad.shutdown()
            srv_ad.server_close()


    def test_r11_purge_preserves_invalidation_barriers(self) -> None:
        for case in ("conflict", "future", "corrupt", "unsafe", "same"):
            with self.subTest(case=case):
                profile = self._make_profile(f"r11_{case}")
                bridge = PersonaMemoryBridge(profile)
                bridge.ensure_initialized()
                item = bridge.memory_remember(
                    "test:r11", name="Seattle", content="周六去西雅图看展。", when_to_read="看展",
                    kind="commitment", world="daily", capture_snapshot=False,
                )
                cache = json.loads(profile.boot_cache_path.read_bytes())
                marker = profile.state_dir / "boot-cache.invalidated"
                raw = {
                    "min_db_generation": cache["db_generation"] + (case == "future"),
                    "db_instance_id": cache["db_instance_id"] if case == "same" else "other-db",
                    "min_boot_revision": 99,
                    "min_purge_seq": 2**53 if case == "unsafe" else 99,
                }
                before = b"{" if case == "corrupt" else json.dumps(raw).encode()
                marker.write_bytes(before)
                result = bridge.purge_memory(item["id"], confirm_name="Seattle")
                self.assertTrue(result["ok"])
                self.assertIn("boot_cache_warning", result)
                self.assertFalse(profile.boot_cache_path.exists())
                if case == "same":
                    updated = json.loads(marker.read_bytes())
                    self.assertEqual({k: updated[k] for k in raw}, raw)
                else:
                    self.assertEqual(marker.read_bytes(), before)
                    self.assertIn("保留", result["boot_cache_warning"])
                preserved = marker.read_bytes()
                with bridge._open_read_store() as store:
                    bridge._refresh_boot_cache_locked(store)
                    with self.assertRaises(RuntimeError):
                        bridge._refresh_boot_cache_locked(store, require_published=True)
                self.assertEqual(marker.read_bytes(), preserved)
                self.assertFalse(profile.boot_cache_path.exists())

    def test_r11_marker_safe_integer_boundary_across_restore(self) -> None:
        profile = self._make_profile("r11_bounds")
        bridge = PersonaMemoryBridge(profile)
        bridge.ensure_initialized()
        bridge.restore_db(Path(bridge.backup_db()["backup_path"]))
        marker = profile.state_dir / "boot-cache.invalidated"
        with bridge._open_read_store() as store:
            # A distinct newer restore can reset a valid purge watermark, never a corrupt one.
            self.assertGreater(store.get_db_generation(), 1)
            valid = {"min_db_generation": 1, "db_instance_id": "old", "min_boot_revision": 1, "min_purge_seq": 2**53 - 1}
            for field in ("min_purge_seq", "min_boot_revision", "min_db_generation"):
                with self.subTest(field=field):
                    before = json.dumps({**valid, field: 2**53}).encode()
                    marker.write_bytes(before)
                    with self.assertRaisesRegex(RuntimeError, "corrupt"):
                        bridge._refresh_boot_cache_locked(store, require_published=True)
                    self.assertEqual(marker.read_bytes(), before)
            marker.write_bytes(json.dumps(valid).encode())
            bridge._refresh_boot_cache_locked(store, require_published=True)
            self.assertFalse(marker.exists())

    def test_r11_rotation_first_read_failure_preserves_old_key(self) -> None:
        for save in (save_digest_settings_atomic, save_digest_api_key):
            with self.subTest(save=save.__name__):
                profile = self._make_profile("r11_" + save.__name__)
                save_digest_settings_atomic(profile, {"api_base_url": "http://127.0.0.1:11434/v1"}, api_key="OldKey.R11")
                before = profile.digest_secrets_path.read_bytes()
                read_text = Path.read_text
                blocked = False

                def deny_first(path, *args, **kwargs):
                    nonlocal blocked
                    if path == profile.digest_secrets_path and not blocked:
                        blocked = True
                        raise PermissionError("first read denied")
                    return read_text(path, *args, **kwargs)

                with mock.patch.object(Path, "read_text", deny_first), self.assertRaises(PermissionError):
                    save(profile, api_key="NewKey.R11")
                self.assertTrue(blocked)
                self.assertEqual(profile.digest_secrets_path.read_bytes(), before)
                self.assertFalse(profile.digest_redaction_keys_path.exists())
                save(profile, api_key="NewKey.R11")
                self.assertIn("OldKey.R11", json.loads(profile.digest_redaction_keys_path.read_bytes())["keys"])

    def test_r11_invalid_credentials_never_send_anonymous_get(self) -> None:
        profile = self._make_profile("r11_credentials")
        profile.state_dir.mkdir(parents=True, exist_ok=True)
        base = "http://127.0.0.1:11434"
        record = {"api_key": "OnlyTestKey", "bound_origin": base, "version": 2}
        for bad in (
            None, {**record, "api_key": " \t"}, {**record, "bound_origin": []}, {**record, "bound_origin": "  "},
            {"version": 2, "api_key": "OnlyTestKey"}, {"version": 1, "api_key": "legacy", "bound_origin": None},
            {"api_key": "legacy", "bound_origin": False}, {**record, "version": 3, "bound_origin": ""},
            *({**record, "version": version} for version in (0, -1, True, 2.0, "2", None)),
        ):
            with self.subTest(record=bad), mock.patch("persona_memory.digest._http_request_pinned") as send:
                profile.digest_secrets_path.write_bytes(json.dumps(bad).encode())
                with self.assertRaises(ValueError):
                    test_external_llm_connection(profile, api_base_url=base)
                send.assert_not_called()

    @staticmethod
    def _r11_candidate(db_id: str) -> dict:
        return {
            "candidate_id": "cand_r11", "op": "create", "name": "周末行程", "content": "这周六去看摄影展。",
            "when_to_read": "提到摄影展时", "kind": "episode", "world": "daily",
            "db_instance_id": db_id, "staged_purge_seq": 0,
        }

    def test_r11_approval_rechecks_history_and_keeps_known_keys(self) -> None:
        from persona_memory import digest

        profile = self._make_profile("r11_recheck")
        bridge = PersonaMemoryBridge(profile)
        bridge.ensure_initialized()
        old = "Private.Rotated.1103"
        candidate = {**self._r11_candidate(bridge.get_db_instance_id()), "content": f"这周六看展 {old}"}
        digest._save_candidates(profile, [candidate])
        before = profile.digest_candidates_path.read_bytes()
        profile.digest_redaction_keys_path.write_bytes(json.dumps({"keys": [old]}).encode())
        original = Path.read_text
        reads = 0
        applying = False
        original_apply = digest._apply_one_operation

        def start_apply(*args, **kwargs):
            nonlocal applying
            applying = True
            return original_apply(*args, **kwargs)

        def lose_permission(path, *args, **kwargs):
            nonlocal reads
            if path == profile.digest_redaction_keys_path:
                reads += 1
                if applying:
                    raise PermissionError("history denied")
            return original(path, *args, **kwargs)

        with (
            mock.patch.object(Path, "read_text", lose_permission),
            mock.patch.object(digest, "_apply_one_operation", side_effect=start_apply),
            mock.patch.object(bridge, "memory_remember", wraps=bridge.memory_remember) as write,
            self.assertRaisesRegex(PermissionError, "history denied"),
        ):
            approve_digest_candidate(bridge, "cand_r11")
        write.assert_not_called()
        self.assertGreaterEqual(reads, 2)
        self.assertEqual(profile.digest_candidates_path.read_bytes(), before)
        self.assertEqual(bridge.status()["total_concepts"], 0)
        # Removal is a legitimate absence on re-read. The first snapshot must still block the token.
        def drop_history(*args, **kwargs):
            profile.digest_redaction_keys_path.unlink()
            return original_apply(*args, **kwargs)

        with mock.patch.object(digest, "_apply_one_operation", side_effect=drop_history):
            result = approve_digest_candidate(bridge, "cand_r11")
        self.assertEqual(result["approved_count"], 0)
        self.assertIn("secret", result["failed"][0]["error"])
        self.assertEqual(bridge.status()["total_concepts"], 0)

    def _assert_approval_rejects_missing_step(self, bridge: PersonaMemoryBridge, db_id: str) -> None:
        from persona_memory import digest

        profile = bridge.profile
        digest._save_candidates(profile, [self._r11_candidate(db_id)])
        before = profile.digest_candidates_path.read_bytes()
        with (
            mock.patch.object(bridge, "ensure_initialized", wraps=bridge.ensure_initialized) as init,
            mock.patch.object(bridge, "get_db_instance_id", wraps=bridge.get_db_instance_id) as db,
            mock.patch.object(bridge, "memory_remember", wraps=bridge.memory_remember) as write,
            mock.patch.object(sqlite3, "connect", wraps=sqlite3.connect) as connect,
        ):
            with self.assertRaisesRegex(ValueError, "last_step_index"):
                approve_digest_candidate(bridge, "cand_r11")
            init.assert_not_called()
            db.assert_not_called()
            write.assert_not_called()
            connect.assert_not_called()
        self.assertEqual(profile.digest_candidates_path.read_bytes(), before)

    def test_r11_approval_corrupt_cursor_never_initializes_legacy_db(self) -> None:
        profile = self._make_profile("r11_legacy")
        bridge = PersonaMemoryBridge(profile)
        bridge.ensure_initialized()
        db_id = bridge.get_db_instance_id()
        with contextlib.closing(sqlite3.connect(profile.db_path)) as conn:
            epoch = conn.execute("SELECT value FROM memory_kv WHERE key='db_restore_epoch'").fetchone()[0]
            conn.execute("DELETE FROM memory_kv WHERE key='db_restore_epoch'")
            conn.commit()
        profile.boot_cache_path.unlink()
        profile.digest_state_path.write_bytes(b'{"cursors":{"conv":{"cursor_epoch":"e1"}}}')
        db_before = profile.db_path.read_bytes()
        self._assert_approval_rejects_missing_step(PersonaMemoryBridge(profile), db_id)
        self.assertEqual(profile.db_path.read_bytes(), db_before)
        self.assertFalse(profile.boot_cache_path.exists())
        with contextlib.closing(sqlite3.connect(profile.db_path)) as conn:
            self.assertIsNone(conn.execute("SELECT value FROM memory_kv WHERE key='db_restore_epoch'").fetchone())
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0], 0)
            conn.execute("INSERT INTO memory_kv(key, value) VALUES('db_restore_epoch', ?)", (epoch,))
            conn.commit()
        profile.digest_state_path.unlink()
        self.assertEqual(approve_digest_candidate(bridge, "cand_r11")["approved_count"], 1)


    @staticmethod
    def _link_directory(target: Path, link: Path) -> None:
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
        else:
            link.symlink_to(target, target_is_directory=True)

    def test_r11_redacted_cursor_rejects_links_and_redirects(self) -> None:
        from persona_memory.digest import _parse_transcript_turns, _resolve_redacted_transcript_cursor as resolve_cursor

        tp = self._write_transcript("real", [("真实对话", "收到")]).resolve()
        root = tp.parent

        def cursor(directory, target):
            return {
                "pathRedacted": True, "safeRoot": str(directory), "fileName": tp.name, "relDepth": 0,
                "pathHash": hashlib.sha256(str(target).encode()).hexdigest(),
                "pathHashLower": hashlib.sha256(str(target).lower().encode()).hexdigest(),
            }

        self.assertEqual(resolve_cursor(cursor(root, tp)), tp)
        lower_only = cursor(root, tp)
        del lower_only["pathHash"]
        self.assertEqual(resolve_cursor(lower_only), tp)
        alias = self.home / "linked-root"
        self._link_directory(root, alias)
        for target in (alias / tp.name, tp):
            with self.subTest(link=target):
                self.assertIsNone(resolve_cursor(cursor(alias, target)))

        # Simulate the entry being replaced after scandir classified it as a regular file.
        lstat = os.lstat
        for swapped in (root, tp):
            def redirect(path, *args, **kwargs):
                if Path(path) == swapped:
                    return types.SimpleNamespace(st_mode=stat.S_IFLNK)
                return lstat(path, *args, **kwargs)

            with self.subTest(swapped=swapped), mock.patch.object(os, "lstat", redirect):
                self.assertIsNone(resolve_cursor(cursor(root, tp)))

        outside = self._write_transcript("elsewhere", [("不可读取", "收到")]).resolve()
        realpath = os.path.realpath

        def redirected_realpath(path, *args, **kwargs):
            return str(outside) if Path(path) == tp else realpath(path, *args, **kwargs)

        with mock.patch.object(os.path, "realpath", redirected_realpath):
            for target in (tp, outside):
                with self.subTest(redirect=target):
                    self.assertIsNone(resolve_cursor(cursor(root, target)))

        # A path swap at open must not expose even the first turn from the other file.
        self.assertTrue(_parse_transcript_turns(outside))
        with mock.patch.object(Path, "open", return_value=outside.open("r", encoding="utf-8")):
            self.assertEqual(_parse_transcript_turns(tp), [])

    def test_r11_redacted_sid_with_path_and_no_sibling_fallback(self) -> None:
        import subprocess

        from persona_memory import digest

        profile = self._make_profile("r11_sid")
        raw = "sid_1234567890abcdef"
        safe = digest._session_safe_handle(raw, force_hash=True)
        save_digest_settings_atomic(profile, {"api_base_url": "http://127.0.0.1:11434/v1"}, api_key=raw)
        tp = self._write_transcript(raw, [("周末出门", "记下了。")]).resolve()
        # Python's Windows junction uses a global target which the non-native JS realpath can miss.
        alias = self.home / "indirect"
        self._link_directory(tp.parent, alias)
        subprocess.run(
            ["node", str(PKG_ROOT / "hooks" / "session-hook.mjs"), "--profile", profile.profile_id],
            input=json.dumps({"hookEventName": "SessionStart", "conversationId": raw, "transcriptPath": str(alias / tp.name)}),
            env={**os.environ, "PERSONA_MEMORY_HOME": str(self.home), "PERSONA_MEMORY_PROFILES_FILE": str(self.home / "profiles.json")},
            capture_output=True, encoding="utf-8", check=True, timeout=10,
        )
        hook, = profile.state_dir.glob("hook-*.json")
        self.assertNotIn(raw, hook.read_text(encoding="utf-8"))
        tc = json.loads(hook.read_bytes())["transcriptCursor"]
        self.assertEqual(tc["pathHash"], hashlib.sha256(str(tp).encode()).hexdigest())
        self.assertEqual(Path(tc["safeRoot"]), (self.home / "brain").resolve())
        for path in (None, str(tp), str(alias / tp.name)):
            with self.subTest(path=path):
                selected = digest._select_target_session(profile, conversation_id=raw, transcript_path=path)
                self.assertEqual(selected[:2], (safe, tp))
        alt = tp.with_name("transcript.jsonl")
        alt.write_bytes(tp.read_bytes())
        tp.write_bytes(b"")
        self.assertEqual(digest._resolve_redacted_transcript_cursor(tc), tp)
        with self.assertRaises(ValueError):
            digest._select_target_session(profile, conversation_id=raw, transcript_path=str(alt))
        result = prepare_subagent_digest_job(PersonaMemoryBridge(profile), conversation_id=raw, force=True)
        self.assertEqual(result.get("reason"), "no_new_turns")

    def test_r11_delivery_rejects_custom_handlers_and_encodes_before_lock(self) -> None:
        from persona_memory import digest

        profile = self._make_profile("r11_delivery")
        bridge = PersonaMemoryBridge(profile)
        self._register_hook_session(profile, "deliver", self._write_transcript("deliver", [("中文", "回答")]))
        calls = []

        def custom_error(exc):
            calls.append(exc.start)
            return ("?", exc.end)

        codecs.register_error("r11_custom", custom_error)
        for encoding, errors, expected in (
            ("ascii", "r11_custom", TypeError), ("utf-7", "strict", TypeError), ("ascii", "strict", UnicodeEncodeError),
        ):
            with (
                self.subTest(encoding=encoding, errors=errors),
                io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors=errors) as stream,
                mock.patch.object(digest, "interprocess_file_lock", wraps=digest.interprocess_file_lock) as locks,
            ):
                with self.assertRaises(expected):
                    prepare_subagent_digest_job(bridge, conversation_id="deliver", force=True, deliver_stream=stream)
                self.assertFalse(any(Path(call.args[0]).name == "digest-jobs.lock" for call in locks.call_args_list))
                self.assertFalse(list(profile.digest_jobs_dir.glob("job_*.json")))
        self.assertEqual(calls, [])
        buf = io.BytesIO()
        with (
            io.TextIOWrapper(buf, encoding="utf-8") as stream,
            mock.patch.object(digest, "_write_pure_c_stream", wraps=digest._write_pure_c_stream) as write,
        ):
            result = prepare_subagent_digest_job(bridge, conversation_id="deliver", force=True, deliver_stream=stream)
            self.assertIs(type(write.call_args.args[-1]), bytes)
            self.assertEqual(json.loads(buf.getvalue()), result)

    def test_persona_review_config_cache_errors_and_cli(self) -> None:
        import subprocess
        from persona_memory import config, digest

        prof = self._make_profile("review_cfg")
        key = "persona_can_review_candidates"
        path = prof.digest_config_path
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        digest._save_candidates(prof, [self._r11_candidate(bridge.get_db_instance_id())])
        self.assertIs(load_digest_config(prof)[key], True)
        path.write_bytes(b'{}')
        self.assertIs(get_digest_badge_counts(prof)[key], True)
        for bad in (b'[]', b'null', b'{"mode":NaN}', b'{"x":"\xff"}', b'{',
                    *(json.dumps({key: v}).encode() for v in (1, 0, "true", "false", None, {}, []))):
            with self.subTest(bad=bad):
                path.write_bytes(bad)
                self.assertIs(config._read_digest_config_unlocked(prof)[key], False)
                self.assertIs(load_digest_config(prof)[key], False)
                self.assertIs(get_digest_badge_counts(prof)[key], False)
        path.unlink()
        path.mkdir()
        self.assertIs(load_digest_config(prof)[key], False)
        self.assertIs(get_digest_badge_counts(prof)[key], False)
        path.rmdir()
        save_digest_config(prof, {key: True})
        with self.assertRaises(ValueError):
            save_digest_config(prof, {key: None})
        original = Path.read_text

        def deny_inbox(p, *args, **kwargs):
            if p == prof.digest_candidates_path:
                raise PermissionError("inbox busy")
            return original(p, *args, **kwargs)

        prof.digest_badge_path.unlink()
        with mock.patch.object(Path, "read_text", deny_inbox):
            self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], 0)
        self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], 1)

        def deny_config(p, *args, **kwargs):
            if p == path:
                raise PermissionError("denied")
            return original(p, *args, **kwargs)

        mcp = build_mcp_server(bridge)
        with mock.patch.object(Path, "read_text", deny_config):
            boot = json.loads(asyncio.run(mcp.call_tool("memory_boot", {})).content[0].text)
            self.assertIs(boot[key], False)
            self.assertNotIn("pending_digest_candidates_hint", boot)
            with self.assertRaises(PermissionError):
                digest.list_digest_candidates_for_persona(prof)
        self.assertIs(get_digest_badge_counts(prof)[key], True)
        st = path.stat()
        path.write_bytes(path.read_bytes().replace(b"true", b"null"))
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertIs(get_digest_badge_counts(prof)[key], False)
        self.assertIs(json.loads(prof.digest_badge_path.read_bytes())[key], False)
        for flag in ("false", "true"):
            out = subprocess.run(
                [sys.executable, "-B", str(PKG_ROOT / "run_cli.py"), "digest-config", "--profile", prof.profile_id,
                 "--persona-can-review-candidates", flag],
                env={**os.environ, "PERSONA_MEMORY_HOME": str(self.home), "PERSONA_MEMORY_PROFILES_FILE": str(self.home / "profiles.json")},
                capture_output=True, check=True, timeout=15,
            )
            self.assertIs(json.loads(out.stdout)["config"][key], flag == "true")
            self.assertIs(get_digest_badge_counts(prof)[key], flag == "true")

    def test_persona_review_strict_mcp_and_inbox(self) -> None:
        from persona_memory import digest

        prof = self._make_profile("review_input")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        mcp = build_mcp_server(bridge)
        secret = "TestKey_NoEcho_5588"
        save_digest_settings_atomic(prof, {"api_base_url": "http://127.0.0.1:11434/v1"}, api_key=secret)
        cand = self._r11_candidate(bridge.get_db_instance_id())
        path = prof.digest_candidates_path
        digest._save_candidates(prof, [cand, {**cand, "candidate_id": "cand_next"}])
        before = path.read_bytes()
        decide = {"candidate_id": cand["candidate_id"], "decision": "dismiss"}

        def error(tool, args):
            res = asyncio.run(mcp.call_tool(tool, args))
            self.assertIs(res.is_error, True, args)
            self.assertNotIn(secret, res.content[0].text)
            self.assertIs(json.loads(res.content[0].text)["ok"], False)

        for bad in (True, None, -1, 0, 41, 10**40, 2.0, [], "1", secret):
            error("memory_candidates_list", {"limit": bad})
            with self.assertRaises(ValueError):
                digest.list_digest_candidates_for_persona(prof, limit=bad)
        listed = json.loads(asyncio.run(mcp.call_tool("memory_candidates_list", {"limit": 1})).content[0].text)
        self.assertEqual((listed["returned_count"], listed["total_count"], listed["truncated"]), (1, 2, True))
        for key in ("boot", "db_instance_id", "staged_purge_seq", "target_id", "expected_revision", "profile",
                    "profile_id", "db_path", "supersedes_id", "expected_supersedes_revision"):
            error("memory_candidate_decide", {**decide, key: secret})
            with self.assertRaises(ValueError):
                digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "revise_and_approve", overrides={key: 1})
        for bad in ({"kind": "private"}, {"decision": secret}, {"tags": '["valid"]'}, {"candidate_id": secret}):
            error("memory_candidate_decide", {**decide, **bad})
        self.assertEqual(before, path.read_bytes())
        for broken in (b"{", b'{"items":{}}', b'[1]', b'[{}]', json.dumps([cand, cand]).encode(),
                       *(json.dumps([{**cand, "candidate_id": s}]).encode() for s in
                         (True, 1, None, "a\x00b", "x" * 129, "__all__", secret))):
            path.write_bytes(broken)
            error("memory_candidates_list", {})
            error("memory_candidate_decide", decide)
            self.assertEqual(broken, path.read_bytes())
        path.unlink()
        path.mkdir()
        error("memory_candidates_list", {})
        self.assertTrue(path.is_dir())

    def test_persona_review_secrets_before_truncation_and_persisted_logs(self) -> None:
        from persona_memory import digest

        prof = self._make_profile("review_keys")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        mcp = build_mcp_server(bridge)
        secret = "PrivateTestKey." + "z" * 180
        save_digest_settings_atomic(prof, {"api_base_url": "http://127.0.0.1:11434/v1"}, api_key=secret)
        cand = {**self._r11_candidate(bridge.get_db_instance_id()), "step_range": [secret, 42],
                "conversation_id": secret, "reason": secret, "retry_reason": {"default_prompt": secret}}
        digest._save_candidates(prof, [cand])
        encoded = "%2573k-0123456789abcdef0123456789"
        digest._save_candidates(prof, [{**cand, "when_to_read": encoded}])
        listed = asyncio.run(mcp.call_tool("memory_candidates_list", {})).content[0].text
        self.assertNotIn(secret, listed)
        self.assertNotIn(encoded, listed)
        self.assertNotIn(secret, json.dumps(get_digest_status(prof, include_sessions=False)))
        # A broken key store must not expose rejected inputs, or allow a dismiss/write.
        before = prof.digest_candidates_path.read_bytes()
        raw = prof.digest_secrets_path.read_bytes()
        prof.digest_secrets_path.write_bytes(b'{')
        self.assertIs(get_digest_badge_counts(prof)["persona_can_review_candidates"], False)
        self.assertNotIn("pending_digest_candidates_hint", asyncio.run(mcp.call_tool("memory_boot", {})).content[0].text)
        for tool, args in (("memory_candidates_list", {}), ("memory_candidate_decide", {"decision": "dismiss", "candidate_id": secret})):
            res = asyncio.run(mcp.call_tool(tool, args))
            self.assertTrue(res.is_error)
            self.assertNotIn(secret, res.content[0].text)
        self.assertEqual(before, prof.digest_candidates_path.read_bytes())
        prof.digest_secrets_path.write_bytes(raw)
        self.assertIs(get_digest_badge_counts(prof)["persona_can_review_candidates"], True)
        result = digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "dismiss", reason=secret)
        self.assertTrue(result["review_logged"])
        self.assertNotIn("PrivateTestKey", prof.digest_state_path.read_text(encoding="utf-8"))
        digest._save_candidates(prof, [self._r11_candidate(bridge.get_db_instance_id())])
        for k in ("name", "when_to_read", "recall_hint", "valid_until", "tags", "aliases", "content"):
            with self.assertRaises(ValueError):
                digest.decide_digest_candidate_by_persona(
                    bridge, "cand_r11", "revise_and_approve",
                    overrides={k: [secret] if k in ("tags", "aliases") else secret},
                )
        with self.assertRaises(ValueError):
            digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "approve", reason=secret)
        with mock.patch.object(digest, "_save_digest_state", side_effect=OSError(secret)):
            result = digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "approve")
            self.assertTrue(result["ok"])
            self.assertFalse(result["review_logged"])
            self.assertNotIn(secret, json.dumps(result))

    def test_persona_review_tombstones_before_after_and_dismiss(self) -> None:
        from persona_memory import digest

        prof = self._make_profile("review_purge")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        target = bridge.memory_remember("s", name="工作台", content="hello", when_to_read="work", capture_snapshot=False)
        victim = bridge.memory_remember(
            "s", name="Old Title", aliases=["Red Fox"], content="Hello   FOX", when_to_read="old", capture_snapshot=False,
        )
        cand = self._r11_candidate(bridge.get_db_instance_id())
        sup = {**cand, "op": "supersede", "supersedes_id": target["id"], "expected_supersedes_revision": 1}
        rev = {**cand, "op": "revise", "target_id": target["id"], "expected_revision": 1, "append": "normal"}
        digest._save_candidates(prof, [{**cand, "content": "hello fox", "conversation_id": "Old  TITLE"}])
        digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "dismiss", reason="duplicate_body_note")
        bridge.purge_memory(victim["id"], confirm_name=victim["name"])
        logs = json.loads(prof.digest_state_path.read_bytes())["run_logs"]
        self.assertNotIn("duplicate_body_note", str(logs))
        self.assertNotIn("Old  TITLE", str(logs))
        # A file reappearing after purge is hidden in the list and cannot be rewritten away.
        for stale, override in (
            ({**cand, "aliases": ["r:ED \t FOX"]}, {"aliases": ["unrelated"]}),
            ({**sup, "content": " hello\nfox "}, {"content": "现在换成无关内容来重新申请替代原记录。"}),
            ({**rev, "new_content": "HELLO fox", "append": None}, {"append": "replacement"}),
            ({**rev, "append": "Fox"}, {"append": "replacement"}),
            ({**rev, "target_id": str(victim["id"])}, {"append": "replacement"}),
        ):
            with self.subTest(stale=stale):
                digest._save_candidates(prof, [stale])
                listed = digest.list_digest_candidates_for_persona(prof)
                self.assertEqual(listed["candidates"], [{"candidate_id": "cand_r11", "dismiss_only": True}])
                res = digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "revise_and_approve", overrides=override)
                self.assertEqual(res["code"], "PurgedMemoryBlocked")
                self.assertEqual(digest._load_candidates(prof), [])
        for base, override in ((cand, {"name": "OLD    title"}), (sup, {"aliases": ["RED \tFox"]}),
                               (rev, {"append": "HELLO  fox"}), (rev, {"append": "fox"})):
            digest._save_candidates(prof, [base])
            result = digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "revise_and_approve", overrides=override)
            self.assertEqual(result["code"], "PurgedMemoryBlocked")
            self.assertEqual(digest._load_candidates(prof), [base])
        for seq in (-1, 2, None, True, "1"):
            digest._save_candidates(prof, [{**cand, "staged_purge_seq": seq}])
            result = digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "approve")
            self.assertEqual(result["code"], "PurgedMemoryBlocked")
            self.assertEqual(result["remaining_count"], 1)
        digest._save_candidates(prof, [{**cand, "name": "Old Title"}])
        digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "dismiss", reason="Old Title")
        self.assertNotIn("Old Title", prof.digest_state_path.read_text(encoding="utf-8"))
        self.assertEqual(bridge.memory_read("s", ids_or_names=["工作台"])["memories"][0]["content"], "hello")

    def test_persona_review_revise_supersede_cas_and_duplicates(self) -> None:
        from persona_memory import digest

        prof = self._make_profile("review_cas")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        target = bridge.memory_remember("s", name="旧计划", content="先去码头看船", when_to_read="码头", capture_snapshot=False)
        tid = target["id"]
        base = self._r11_candidate(bridge.get_db_instance_id())
        tool = build_mcp_server(bridge)

        def decide(cand, error=False, **changes):
            digest._save_candidates(prof, [cand])
            args = {"candidate_id": cand["candidate_id"], "decision": "revise_and_approve" if changes else "approve", **changes}
            res = asyncio.run(tool.call_tool("memory_candidate_decide", args))
            self.assertIs(res.is_error, error, res.content[0].text)
            self.assertEqual(digest._load_candidates(prof), [cand] if error else [])
            return json.loads(res.content[0].text)

        for protection in ({"boot": True}, {"kind": "private"}, {"tags": ["bo:ot"]}, {"db_instance_id": "old:1:1"}):
            decide({**base, **protection}, True, name="新标题", tags=["test"], kind="episode")
        decide(base, True, tags=["BO:OT"])
        decide(base, True, tags=[" "])
        decide(base, True, aliases=["|"])
        decide(base, True, valid_until="2027-02-29")
        self.assertEqual(decide(base, True, name=target["name"])["code"], "duplicate_suspected")
        sup = {**base, "op": "supersede", "supersedes_id": tid, "expected_supersedes_revision": 1}
        self.assertEqual(decide({**sup, "name": target["name"], "content": "先去码头看船"}, True)["code"], "dedup_exact")
        parsed = parse_and_validate_digest_output(json.dumps({"operations": [
            {"op": "revise", "target_id": tid, "valid_until": "2029-02-12"}
        ]}), bridge=bridge)
        rev = {**base, **parsed["operations"][0]}
        self.assertEqual(rev["valid_until"], "2029-02-12")
        self.assertNotEqual(digest._candidate_dedup_sig(rev), digest._candidate_dedup_sig({**rev, "valid_until": None}))
        self.assertEqual(decide(rev)["action"], "revised")
        # A distinct candidate pinned to the previous revision is stale, not an inbox cleanup retry.
        decide({**rev, "candidate_id": "cand_stale"}, True, status="fulfilled")
        decide(sup, True, name="不应替代")  # stale expected_supersedes_revision
        rev.update(expected_revision=2, new_content="old replacement")
        got = decide(rev, append="然后坐有轨电车回家", new_when_to_read="聊到行程", status="active", valid_until="2030-01-01")
        self.assertEqual(got["action"], "revised")
        read = bridge.memory_read("s", ids_or_names=[str(tid)])["memories"][0]
        self.assertEqual(read["content"], "先去码头看船\n然后坐有轨电车回家")
        self.assertEqual(read["when_to_read"], "聊到行程")
        self.assertEqual(read["meta"]["valid_until"], "2030-01-01")
        save_digest_config(prof, {"direct_write_auto_approve": False})
        got = decide({**sup, "expected_supersedes_revision": 3}, name="展览计划", tags=["摄影", "摄影"], aliases=["摄影展"])
        self.assertTrue(got["capture_snapshot"])
        self.assertEqual(got["action"], "created")
        read = bridge.memory_read("s", ids_or_names=["摄影展"])["memories"][0]
        self.assertIn("摄影", read["tags"])
        self.assertEqual(read["meta"]["supersedes_id"], tid)
        self.assertEqual(bridge.memory_read("s", ids_or_names=[str(tid)])["memories"][0]["meta"]["status"], "superseded")
        self.assertGreater(len(bridge.list_reviews()["items"]), 0)
        bridge.purge_memory(tid, confirm_name=target["name"])
        self.assertNotIn("展览计划", prof.digest_state_path.read_text(encoding="utf-8"))
        for protected in ({"boot": True}, {"kind": "private"}):
            mem = bridge.memory_remember("s", name=next(iter(protected)), content="protected", when_to_read="test",
                                         capture_snapshot=False, **protected)
            decide({**sup, "supersedes_id": mem["id"]}, True, name="不可替代")
            decide({**rev, "target_name": mem["name"], "target_id": mem["id"], "expected_revision": 1}, True, append="不可修订")

        fresh = bridge.memory_remember("s", name="归还画册", content="到期前还书", when_to_read="借书", capture_snapshot=False)
        status_cand = {**rev, "target_id": fresh["id"], "target_name": fresh["name"], "expected_revision": 1,
                       "staged_purge_seq": bridge.get_purge_seq(), "new_content": None, "status": "cancelled"}
        status_res = decide(status_cand, status="fulfilled", valid_until="2031-03-02")
        self.assertTrue(status_res["capture_snapshot"])
        self.assertEqual(status_res["result"]["status"], "fulfilled")
        self.assertEqual(bridge.memory_read("s", ids_or_names=[fresh["name"]])["memories"][0]["meta"]["valid_until"], "2031-03-02")

    def test_persona_review_serializes_revoke_rotation_purge_and_restore(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from persona_memory import config, digest

        prof = self._make_profile("review_locks")
        bridge, second = PersonaMemoryBridge(prof), PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        victim = bridge.memory_remember("s", name="旧标签", content="旧日记录", when_to_read="过去", capture_snapshot=False)
        base = self._r11_candidate(bridge.get_db_instance_id())
        backup = Path(bridge.backup_db()["backup_path"])
        key = "ReviewRotation.553141"
        flag = "persona_can_review_candidates"
        save_digest_settings_atomic(prof, {"api_base_url": "http://127.0.0.1:11434/v1"}, api_key=key)
        digest._save_candidates(prof, [base])
        entered, release = threading.Event(), threading.Event()
        original = bridge.memory_remember

        def pause_write(*args, **kwargs):
            entered.set()
            if not release.wait(6):
                raise AssertionError("write was never released")
            return original(*args, **kwargs)

        with ThreadPoolExecutor(max_workers=4) as pool, mock.patch.object(bridge, "memory_remember", pause_write):
            review = pool.submit(digest.decide_digest_candidate_by_persona, bridge, "cand_r11", "approve")
            try:
                self.assertTrue(entered.wait(4))
                # Verify actual ownership on another thread, independently of scheduler interleaving.
                for path in (prof.digest_settings_lock_path, prof.maintenance_lock_path):
                    with self.assertRaises(TimeoutError), config.interprocess_file_lock(path, timeout_sec=0.1):
                        self.fail(f"lock missing at write: {path.name}")
                rotate = pool.submit(save_digest_settings_atomic, prof, {flag: False}, api_key="Second.Review.921")
                purge = pool.submit(second.purge_memory, victim["id"], confirm_name="旧标签")
            finally:
                release.set()
            self.assertTrue(review.result(timeout=5)["review_logged"])
            self.assertTrue(purge.result(timeout=5)["ok"])
            self.assertIs(rotate.result(timeout=5)[flag], False)
        self.assertIs(get_digest_badge_counts(prof)[flag], False)
        self.assertEqual(digest._load_candidates(prof), [])
        save_digest_config(prof, {flag: True})
        digest._save_candidates(prof, [{**base, "name": "另一条记录"}])
        # A reviewer waiting behind the inbox lock must recheck permissions and rotated keys.
        for listing in (True, False):
            checked = threading.Event()
            read_keys = digest._profile_extra_secrets

            def signal_read(*args, **kwargs):
                keys = read_keys(*args, **kwargs)
                checked.set()
                return keys

            with ThreadPoolExecutor(max_workers=1) as pool, mock.patch.object(digest, "_profile_extra_secrets", signal_read):
                with config.interprocess_file_lock(prof.state_dir / "digest-candidates.json.lock"):
                    op = (pool.submit(digest.list_digest_candidates_for_persona, prof) if listing else
                          pool.submit(digest.decide_digest_candidate_by_persona, bridge, "cand_r11", "dismiss"))
                    self.assertTrue(checked.wait(3))
                    save_digest_config(prof, {flag: False})
                with self.assertRaises(PermissionError):
                    op.result(timeout=3)
            save_digest_config(prof, {flag: True})
        with self.assertRaises(ValueError):
            digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "approve", reason=key)
        # Restore by another bridge must invalidate, not silently delete, the previous instance's candidate.
        second.restore_db(backup)
        self.assertTrue(digest.list_digest_candidates_for_persona(prof)["candidates"][0]["dismiss_only"])
        with self.assertRaises(digest.StaleDatabaseEpochError):
            digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "approve")
        self.assertEqual(len(digest._load_candidates(prof)), 1)
        digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "dismiss")
        self.assertNotIn("另一条记录", prof.digest_state_path.read_text(encoding="utf-8"))

    def test_persona_review_sqlite_commit_survives_inbox_failure(self) -> None:
        from persona_memory import digest

        prof = self._make_profile("review_retry")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        mcp = build_mcp_server(bridge)
        base = self._r11_candidate(bridge.get_db_instance_id())
        target = bridge.memory_remember("s", name="交通计划", content="坐船去外岛。", when_to_read="海岛", capture_snapshot=False)
        for op in ("create", "revise", "supersede"):
            item = {**base, "op": op, "candidate_id": f"cand_{op}"}
            if op == "revise":
                item.update(target_id=target["id"], expected_revision=1, append="带上船票。")
            if op == "supersede":
                item.update(supersedes_id=target["id"], expected_supersedes_revision=2)
            digest._save_candidates(prof, [item])
            args = {"candidate_id": item["candidate_id"], "decision": "revise_and_approve"}
            args.update({"append": "带上两张船票。"} if op == "revise" else {"name": f"活动_{op}"})
            with mock.patch.object(digest, "_save_candidates", side_effect=PermissionError("internal-key")):
                result = asyncio.run(mcp.call_tool("memory_candidate_decide", args))
                self.assertTrue(result.is_error)
                self.assertEqual(json.loads(result.content[0].text)["code"], "CandidateCleanupFailed")
                self.assertNotIn("internal-key", result.content[0].text)
            self.assertEqual(digest._load_candidates(prof), [item])
            if op == "create":
                args["name"] = "重试不应产生第二条"
            result = asyncio.run(mcp.call_tool("memory_candidate_decide", args))
            self.assertFalse(result.is_error, result)
            data = json.loads(result.content[0].text)
            self.assertEqual(data["action"], "idempotent_hit")
            self.assertEqual(data["revised_fields"], [])
            self.assertEqual(digest._load_candidates(prof), [])
        self.assertEqual(bridge.status()["total_concepts"], 3)
        target_after = bridge.memory_read("s", ids_or_names=[str(target["id"])])["memories"][0]
        self.assertEqual(target_after["content"].count("带上两张船票。"), 1)
        self.assertEqual(target_after["meta"]["status"], "superseded")

    def test_persona_review_restore_race_and_date_only_stage(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from persona_memory import config, digest

        prof = self._make_profile("review_restore")
        bridge = PersonaMemoryBridge(prof)
        second = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        target = bridge.memory_remember("s", name="约定", content="明年重聚", when_to_read="计划", capture_snapshot=False)
        backup = Path(bridge.backup_db()["backup_path"])
        validated = parse_and_validate_digest_output(json.dumps({"operations": [
            {"op": "revise", "target_id": target["id"], "valid_until": "2029-10-03"},
        ]}), bridge=bridge)
        digest._stage_or_apply_operations(
            bridge, validated=validated, executor="subagent", conversation_id="review", start_step=1, end_step=3,
            turn_count=1, remaining_turns=0, auto_apply=True, db_instance_id=bridge.get_db_instance_id(),
        )
        item, = digest._load_candidates_strict(prof)
        self.assertEqual(item["valid_until"], "2029-10-03")
        restore_entered, review_waiting, release = threading.Event(), threading.Event(), threading.Event()

        @contextlib.contextmanager
        def pause_restore(path, **kwargs):
            with config.interprocess_file_lock(path, **kwargs):
                if path == prof.maintenance_lock_path:
                    restore_entered.set()
                    if not release.wait(6):
                        raise AssertionError("restore not released")
                yield

        @contextlib.contextmanager
        def observe_review(path, **kwargs):
            if path == prof.maintenance_lock_path:
                review_waiting.set()
            with config.interprocess_file_lock(path, **kwargs):
                yield

        with (
            ThreadPoolExecutor(max_workers=2) as pool,
            mock.patch("persona_memory.bridge.interprocess_file_lock", pause_restore),
            mock.patch.object(digest, "interprocess_file_lock", observe_review),
        ):
            restoring = pool.submit(second.restore_db, backup)
            try:
                self.assertTrue(restore_entered.wait(4))
                reviewing = pool.submit(digest.decide_digest_candidate_by_persona, bridge, item["candidate_id"], "approve")
                self.assertTrue(review_waiting.wait(4))
                self.assertFalse(reviewing.done())
            finally:
                release.set()
            self.assertTrue(restoring.result(timeout=5)["ok"])
            with self.assertRaises(digest.StaleDatabaseEpochError):
                reviewing.result(timeout=5)
        self.assertEqual(digest._load_candidates(prof), [item])
        self.assertFalse(bridge.memory_read("s", ids_or_names=["约定"])["memories"][0]["meta"]["valid_until"])

    def test_persona_review_links_and_denied_stat(self) -> None:
        from persona_memory import digest

        prof = self._make_profile("review_links")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        key = "persona_can_review_candidates"
        flag_file = prof.digest_config_path
        original_stat = os.stat

        def denied(path, *args, **kwargs):
            if path == flag_file:
                raise PermissionError("stat denied")
            return original_stat(path, *args, **kwargs)

        with mock.patch("persona_memory.config.os.stat", denied):
            self.assertFalse(load_digest_config(prof)[key])
            self.assertFalse(get_digest_badge_counts(prof)[key])
        # Exercise both the followed and non-followed stat semantics even on
        # Windows hosts where the test interpreter lacks symlink privileges.
        def simulate_link(path, *args, **kwargs):
            if path in (flag_file, prof.digest_candidates_path) and not kwargs.get("follow_symlinks", True):
                return os.stat_result((stat.S_IFLNK | 0o777,) + (0,) * 9)
            return original_stat(path, *args, **kwargs)

        flag_file.write_bytes(b'{}')
        original = json.dumps([self._r11_candidate(bridge.get_db_instance_id())]).encode()
        prof.digest_candidates_path.write_bytes(original)
        with mock.patch("persona_memory.config.os.stat", simulate_link):
            self.assertFalse(load_digest_config(prof)[key])
            flag_file.unlink()
            self.assertFalse(load_digest_config(prof)[key])
            with self.assertRaises(OSError):
                digest.list_digest_candidates_for_persona(prof)
            with self.assertRaises(OSError):
                digest.decide_digest_candidate_by_persona(bridge, "cand_r11", "dismiss")
        self.assertEqual(prof.digest_candidates_path.read_bytes(), original)

    def test_persona_candidate_review_permissions_revise_and_security(self) -> None:
        from persona_memory import digest

        prof = self._make_profile("persona_cand_review")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:persona_cand_review:s1"
        mcp = build_mcp_server(bridge)

        def call_mcp(tool_name: str, args: dict[str, object]) -> tuple[bool, dict]:
            res = asyncio.run(mcp.call_tool(tool_name, args))
            if isinstance(res, tuple):
                blocks = res[0]
                is_err = False
            else:
                blocks = res.content
                is_err = bool(getattr(res, "is_error", False))
            payload = json.loads(blocks[0].text)
            return is_err or (not payload.get("ok", True)), payload

        # Seed one existing active memory for revise tests & one memory we'll purge for tombstone tests
        existing_m = bridge.memory_remember(
            sid,
            name="周末书店散步约定",
            content="约定好周六下午一起去旧书店淘老电影画册，顺便喝手冲咖啡。",
            when_to_read="聊到周末出门或旧书店计划时",
            kind="commitment",
            world="daily",
            capture_snapshot=False,
        )
        victim_m = bridge.memory_remember(
            sid,
            name="彻底遗忘的旧秘密",
            content="这是一段之后会被用户彻底硬删除的旧记录正文。",
            when_to_read="旧秘密触发",
            kind="episode",
            world="daily",
            capture_snapshot=False,
        )
        db_id = bridge.get_db_instance_id()
        pre_purge_seq = bridge.get_purge_seq()

        # Stage 4 candidates: create(approve), create(revise_and_approve), revise(revise_and_approve), create(dismiss)
        digest._save_candidates(
            prof,
            [
                {
                    "candidate_id": "cand_approve_1",
                    "op": "create",
                    "name": "晚上不喝浓茶的习惯",
                    "content": "用户提到晚上八点以后喝浓茶会失眠，改喝温水或无咖啡因花草茶。",
                    "when_to_read": "晚上聊天提到泡茶或失眠时",
                    "kind": "preference",
                    "world": "daily",
                    "importance": "medium",
                    "confidence": "confirmed",
                    "tags": ["习惯"],
                    "db_instance_id": db_id,
                    "staged_purge_seq": pre_purge_seq,
                    "executor": "subagent",
                    "reason": "明确的生活偏好",
                    "created_at": "2026-12-18T00:00:00Z",
                },
                {
                    "candidate_id": "cand_revise_create_2",
                    "op": "create",
                    "name": "共同看的老电影",
                    "content": "第三方旁白记录：二人一起重温了《花样年华》并讨论了胶片色调。",
                    "when_to_read": "聊到老电影或胶片色调时",
                    "kind": "episode",
                    "world": "daily",
                    "importance": "medium",
                    "confidence": "inferred",
                    "tags": ["电影"],
                    "db_instance_id": db_id,
                    "staged_purge_seq": pre_purge_seq,
                    "executor": "external_api",
                    "reason": "共同观影经历",
                    "created_at": "2026-12-18T00:01:00Z",
                },
                {
                    "candidate_id": "cand_revise_op_3",
                    "op": "revise",
                    "target_id": existing_m["id"],
                    "target_name": existing_m["name"],
                    "expected_revision": existing_m["revision"],
                    "world": "daily",
                    "kind": "commitment",
                    "append": "机械补充：时间改到周日下午三点。",
                    "new_content": None,
                    "new_when_to_read": None,
                    "status": None,
                    "db_instance_id": db_id,
                    "staged_purge_seq": pre_purge_seq,
                    "executor": "subagent",
                    "reason": "时间微调",
                    "created_at": "2026-12-18T00:02:00Z",
                },
                {
                    "candidate_id": "cand_dismiss_4",
                    "op": "create",
                    "name": "今天打了声招呼",
                    "content": "用户在对话框里说了一声早上好，并询问今天天气如何。",
                    "when_to_read": "打招呼时",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": db_id,
                    "staged_purge_seq": pre_purge_seq,
                    "executor": "external_api",
                    "reason": "琐碎寒暄",
                    "created_at": "2026-12-18T00:03:00Z",
                },
            ],
        )

        # 1. Default permission is TRUE (aligned with direct_write_auto_approve); explicit False & corrupt JSON fail closed!
        self.assertTrue(load_digest_config(prof)["persona_can_review_candidates"])
        save_digest_config(prof, {"persona_can_review_candidates": False})
        self.assertFalse(load_digest_config(prof)["persona_can_review_candidates"])
        err_b, boot_off = call_mcp("memory_boot", {"include_protocol": False})
        self.assertFalse(err_b)
        self.assertFalse(boot_off["persona_can_review_candidates"])
        self.assertEqual(boot_off["pending_digest_candidates_count"], 4)
        self.assertNotIn("pending_digest_candidates_hint", boot_off)

        err_list, list_off = call_mcp("memory_candidates_list", {})
        self.assertTrue(err_list)
        self.assertEqual(list_off["error"]["code"], "PermissionError")

        err_dec, dec_off = call_mcp("memory_candidate_decide", {"candidate_id": "cand_approve_1", "decision": "approve"})
        self.assertTrue(err_dec)
        self.assertEqual(dec_off["error"]["code"], "PermissionError")
        self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], 4)

        # Corrupted digest-config.json MUST also fail closed to False (even though default is True!)
        prof.digest_config_path.write_text("{corrupt", encoding="utf-8")
        self.assertFalse(load_digest_config(prof)["persona_can_review_candidates"])
        err_corrupt, _ = call_mcp("memory_candidates_list", {})
        self.assertTrue(err_corrupt)

        # 2. Recover cleanly from corrupt config & enable permission + verify memory_boot & list
        save_digest_config(prof, {"direct_write_auto_approve": True, "persona_can_review_candidates": True})
        self.assertTrue(get_digest_badge_counts(prof)["persona_can_review_candidates"])
        err_b2, boot_on = call_mcp("memory_boot", {"include_protocol": False})
        self.assertFalse(err_b2)
        self.assertTrue(boot_on["persona_can_review_candidates"])
        self.assertEqual(boot_on["pending_digest_candidates_count"], 4)
        self.assertIn("memory_candidates_list", boot_on["pending_digest_candidates_hint"])

        err_l2, list_on = call_mcp("memory_candidates_list", {"limit": 10})
        self.assertFalse(err_l2)
        self.assertEqual(list_on["total_count"], 4)
        self.assertIn("待审历史数据", list_on["review_guidance"])
        self.assertNotIn("db_instance_id", list_on["candidates"][0])

        # 3. Guardrails: forbid '__all__', overrides on approve/dismiss, empty overrides on revise_and_approve,
        #    forbidden tags/kind/secrets/mismatched op fields (original candidates MUST stay intact!)
        for bad_args in (
            {"candidate_id": "__all__", "decision": "approve"},
            {"candidate_id": "__all__", "decision": "dismiss"},
            {"candidate_id": "cand_approve_1", "decision": "approve", "content": "不应在 approve 时传修改"},
            {"candidate_id": "cand_dismiss_4", "decision": "dismiss", "name": "不应在 dismiss 时传修改"},
            {"candidate_id": "cand_revise_create_2", "decision": "revise_and_approve"},
            {"candidate_id": "cand_revise_create_2", "decision": "revise_and_approve", "tags": ["boot"]},
            {"candidate_id": "cand_revise_create_2", "decision": "revise_and_approve", "append": "create 不允许 append"},
            {"candidate_id": "cand_revise_create_2", "decision": "revise_and_approve", "content": "sk-proj-1234567890abcdef1234567890"},
            {"candidate_id": "cand_revise_op_3", "decision": "revise_and_approve", "name": "revise 不允许改名"},
            {"candidate_id": "cand_revise_op_3", "decision": "revise_and_approve", "append": "追加", "new_content": "不能同时传两者整篇替换内容"},
        ):
            is_err, _ = call_mcp("memory_candidate_decide", bad_args)
            self.assertTrue(is_err, f"Expected guardrail rejection for {bad_args}")
        self.assertEqual(get_digest_badge_counts(prof)["candidates_count"], 4)

        # 4. Approve cand_approve_1 directly (direct_write_auto_approve=True -> 0 pending_reviews)
        err_ap, res_ap = call_mcp(
            "memory_candidate_decide",
            {"candidate_id": "cand_approve_1", "decision": "approve", "reason": "事实准确，直接留下"},
        )
        self.assertFalse(err_ap)
        self.assertEqual(res_ap["action"], "created")
        self.assertFalse(res_ap["capture_snapshot"])
        self.assertEqual(res_ap["remaining_count"], 3)
        self.assertEqual(len(bridge.list_reviews()["items"]), 0)

        # 5. Revise-and-approve cand_revise_create_2 into first-person voice + custom world/tags/valid_until
        #    Also verify direct_write_auto_approve=False captures a rollback snapshot cleanly!
        save_digest_config(prof, {"direct_write_auto_approve": False})
        err_ra, res_ra = call_mcp(
            "memory_candidate_decide",
            {
                "candidate_id": "cand_revise_create_2",
                "decision": "revise_and_approve",
                "name": "一起重温花样年华的傍晚",
                "content": "我们窝在书房一起重温了《花样年华》，我还顺手吐槽了那几场楼梯镜头的胶片暖光配得太讲究。",
                "when_to_read": "聊到王家卫、老电影或一起看片的时候",
                "kind": "episode",
                "world": "daily",
                "confidence": "confirmed",
                "tags": ["老电影", "约会"],
                "valid_until": "2028-12-31",
                "reason": "改成我自己的第一人称口吻",
            },
        )
        self.assertFalse(err_ra)
        self.assertEqual(res_ra["action"], "created")
        self.assertTrue(res_ra["capture_snapshot"])
        self.assertIn("content", res_ra["revised_fields"])
        self.assertEqual(len(bridge.list_reviews()["items"]), 1)
        created_ra_id = res_ra["result"]["id"]
        read_ra = bridge.memory_read(sid, ids_or_names=[str(created_ra_id)])["memories"][0]
        self.assertIn("窝在书房一起重温了《花样年华》", read_ra["content"])
        self.assertEqual(read_ra["meta"]["valid_until"], "2028-12-31")
        save_digest_config(prof, {"direct_write_auto_approve": True})

        # 6. Revise-and-approve a `revise` candidate switching from append -> new_content + valid_until
        err_rv, res_rv = call_mcp(
            "memory_candidate_decide",
            {
                "candidate_id": "cand_revise_op_3",
                "decision": "revise_and_approve",
                "new_content": "原定周六下午的旧书店淘画册行程改到周日下午三点了，还是老地方先买两杯手冲咖啡再逛。",
                "valid_until": "2027-06-30",
                "reason": "把机械追加整合成完整一句",
            },
        )
        self.assertFalse(err_rv)
        self.assertEqual(res_rv["action"], "revised")
        read_rv = bridge.memory_read(sid, ids_or_names=[str(existing_m["id"])])["memories"][0]
        self.assertIn("改到周日下午三点了", read_rv["content"])
        self.assertNotIn("机械补充", read_rv["content"])
        self.assertEqual(read_rv["meta"]["valid_until"], "2027-06-30")

        # 7. Dismiss cand_dismiss_4
        err_dm, res_dm = call_mcp(
            "memory_candidate_decide",
            {"candidate_id": "cand_dismiss_4", "decision": "dismiss", "reason": "日常寒暄不用存"},
        )
        self.assertFalse(err_dm)
        self.assertEqual(res_dm["removed_count"], 1)
        self.assertEqual(res_dm["remaining_count"], 0)
        logs = get_digest_status(prof, include_sessions=False)["run_logs"]
        self.assertTrue(any(lg.get("executor") == "persona_review" and "日常寒暄不用存" in (lg.get("summary") or "") for lg in logs))

        # 8. Security: Purge tombstone CANNOT be evaded by revise_and_approve rewriting title/content,
        #    AND rewriting a clean candidate into a purged memory's title/body MUST also be blocked!
        bridge.purge_memory(victim_m["id"], confirm_name="彻底遗忘的旧秘密")
        post_purge_seq = bridge.get_purge_seq()
        digest._save_candidates(
            prof,
            [
                {
                    "candidate_id": "cand_tomb_evade",
                    "op": "create",
                    "name": "彻底遗忘的旧秘密",
                    "content": "这是一段之后会被用户彻底硬删除的旧记录正文。",
                    "when_to_read": "旧秘密",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": db_id,
                    "staged_purge_seq": pre_purge_seq,
                },
                {
                    "candidate_id": "cand_clean_into_tomb",
                    "op": "create",
                    "name": "原本正常的候选记忆",
                    "content": "原本是一段正常无害且足够长的日常记录正文。",
                    "when_to_read": "正常记录",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": db_id,
                    "staged_purge_seq": pre_purge_seq,
                },
                {
                    "candidate_id": "cand_post_purge_fresh",
                    "op": "create",
                    "name": "彻底遗忘的旧秘密",
                    "content": "清除之后新对话里重新提起并确认要记下的全新内容。",
                    "when_to_read": "新提起的话题",
                    "kind": "episode",
                    "world": "daily",
                    "db_instance_id": db_id,
                    "staged_purge_seq": post_purge_seq,
                },
            ],
        )
        err_ev, res_ev = call_mcp(
            "memory_candidate_decide",
            {
                "candidate_id": "cand_tomb_evade",
                "decision": "revise_and_approve",
                "name": "试图换马甲绕过墓碑",
                "content": "彻底换掉标题和正文企图把已被硬删除的候选记忆复活写入库里。",
            },
        )
        self.assertTrue(err_ev)
        self.assertEqual(res_ev["code"], "PurgedMemoryBlocked")
        remaining_ids = [c["candidate_id"] for c in digest._load_candidates(prof)]
        self.assertNotIn("cand_tomb_evade", remaining_ids)

        err_into, res_into = call_mcp(
            "memory_candidate_decide",
            {
                "candidate_id": "cand_clean_into_tomb",
                "decision": "revise_and_approve",
                "name": "彻底遗忘的旧秘密",
                "content": "企图把干净候选改写成已经彻底清除的旧记忆标题。",
            },
        )
        self.assertTrue(err_into)
        self.assertEqual(res_into["code"], "PurgedMemoryBlocked")
        self.assertIn("cand_clean_into_tomb", [c["candidate_id"] for c in digest._load_candidates(prof)])

        # Post-purge newly staged candidate with reused title CAN legitimately be approved
        err_fresh, res_fresh = call_mcp(
            "memory_candidate_decide",
            {"candidate_id": "cand_post_purge_fresh", "decision": "approve"},
        )
        self.assertFalse(err_fresh)
        self.assertEqual(res_fresh["action"], "created")

        # 9. Security: Hard-purging a memory created by persona_review MUST scrub its run_logs entry!
        bridge.purge_memory(created_ra_id, confirm_name="一起重温花样年华的傍晚")
        logs_after_purge = get_digest_status(prof, include_sessions=False)["run_logs"]
        self.assertFalse(
            any("一起重温花样年华的傍晚" in (lg.get("summary") or "") for lg in logs_after_purge),
            f"Purged memory title leaked in persona_review run_logs: {logs_after_purge}",
        )
        self.assertTrue(
            any(lg.get("summary") == "[关联记忆已彻底清除]" for lg in logs_after_purge),
        )

    def test_expanded_slash_command_skipped_by_transcript_parser(self) -> None:
        from persona_memory import digest

        tp = self._write_transcript(
            "slash_cmd_filter",
            [
                ("/compact 请常规压缩", "好的，已压缩。"),
                ("[/compact](slashCommand;compact) 请保留当前角色语气压缩早期对话", "已压缩并保留设定。"),
                ("周末去海边看日落吧，顺便拍胶片照片。", "好呀，记下了！"),
            ],
        )
        turns = digest._parse_transcript_turns(tp, after_step_index=-1)
        user_texts = [t["text"] for t in turns if t["role"] == "user"]
        self.assertEqual(len(user_texts), 1)
        self.assertIn("海边看日落", user_texts[0])
        self.assertFalse(any("slashCommand;compact" in txt for txt in user_texts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
