"""Comprehensive tests for Persona Memory Bridge (privacy, ONNX, dedup, isolation, WAL, MCP E2E)."""

from __future__ import annotations

import concurrent.futures
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from persona_memory.bridge import TECH_NOISE_RE, PersonaMemoryBridge
from persona_memory.config import ProfileConfig, default_models_root, save_profile_to_registry, validate_profile_id
from persona_memory.migrator import detect_db_schema_version, migrate_v1_to_v2
from persona_memory.native_store import ENGINE_NAME, SCHEMA_VERSION, OfflinePolicyError, embedding_to_blob


def _forbid_network(*args, **kwargs):
    raise AssertionError(f"FORBIDDEN OUTBOUND NETWORK CALL DETECTED: args={args!r} kwargs={kwargs!r}")


class PersonaMemoryTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pm_test_")
        self.home = Path(self._tmp.name)
        self.models_root = default_models_root()
        self._orig_profiles_env = os.environ.pop("PERSONA_MEMORY_PROFILES_FILE", None)

    def tearDown(self) -> None:
        if self._orig_profiles_env is not None:
            os.environ["PERSONA_MEMORY_PROFILES_FILE"] = self._orig_profiles_env
        self._tmp.cleanup()

    def _make_profile(
        self, pid: str, *, mode: str = "offline", protect_boot_anchors: bool = False
    ) -> ProfileConfig:
        p = ProfileConfig(
            profile_id=pid,
            display_name=f"Test {pid}",
            host="antigravity",
            mode=mode,
            embedding_provider="none" if mode == "offline" else "qwen3",
            embedding_model_id="" if mode == "offline" else "local:qwen3-embedding-0.6b-int8",
            embedding_dimensions=None if mode == "offline" else 1024,
            model_subdir="qwen3-embedding-0.6b-onnx",
            model_filename="model_int8.onnx",
            protect_boot_anchors=protect_boot_anchors,
            memory_home=self.home,
            models_root=self.models_root,
        )
        save_profile_to_registry(p)
        return p

    # 1. Zero Outbound Network, Zero Horon Import & Single-Pass ONNX Embedding Invariant
    def test_zero_outbound_network_zero_horon_and_single_pass_onnx(self) -> None:
        # Confirm Horon is never imported anywhere in v2
        self.assertNotIn("backend.db", sys.modules)
        self.assertNotIn("backend.llm", sys.modules)

        with mock.patch.object(urllib.request, "urlopen", side_effect=_forbid_network):
            # Offline mode must never send HTTP even when setting/revising when_to_read
            p_off = self._make_profile("net_off", mode="offline")
            b_off = PersonaMemoryBridge(p_off)
            init_res = b_off.ensure_initialized()
            self.assertEqual(init_res["engine"], ENGINE_NAME)
            self.assertEqual(init_res["schema_version"], SCHEMA_VERSION)

            r1 = b_off.memory_remember(
                "antigravity:net_off:s1",
                name="私密测试节点",
                content="这段文本绝不允许离开本机",
                when_to_read="测试离线模式下带书腰创建是否触发外发",
                kind="private",
                boot=True,
            )
            self.assertTrue(r1["ok"])
            self.assertFalse(r1["embedded"])

            r2 = b_off.memory_revise(
                "antigravity:net_off:s1",
                id_or_name=r1["id"],
                expected_revision=1,
                new_when_to_read="更新后的离线书腰文本",
            )
            self.assertTrue(r2["ok"])

            with self.assertRaises(OfflinePolicyError):
                b_off.memory_search("antigravity:net_off:s1", query="测试", mode="semantic")

            # Local-ONNX mode: 0 outbound HTTP AND strictly single-pass embed per write!
            p_onnx = self._make_profile("net_onnx", mode="local-onnx")
            b_onnx = PersonaMemoryBridge(p_onnx)
            if b_onnx.semantic_enabled:
                b_onnx.ensure_initialized()
                assert b_onnx.embedder is not None
                orig_embed = b_onnx.embedder.embed
                call_count = 0

                def _counting_embed(*args, **kwargs):
                    nonlocal call_count
                    call_count += 1
                    return orig_embed(*args, **kwargs)

                with mock.patch.object(b_onnx.embedder, "embed", side_effect=_counting_embed):
                    # W1 regression: normal write (force=False) MUST compute embedding strictly ONCE!
                    ro = b_onnx.memory_remember(
                        "antigravity:net_onnx:s1",
                        name="本地向量零外发测试",
                        content="只在本机 CPU ONNX 计算向量",
                        when_to_read="验证本机 Qwen3 ONNX 嵌入不会发起任何联网请求",
                        force=False,
                    )
                    self.assertTrue(ro["ok"])
                    self.assertTrue(ro["embedded"])
                    self.assertEqual(call_count, 1, "memory_remember(force=False) must compute embedding strictly ONCE")

                    call_count = 0
                    b_onnx.memory_revise(
                        "antigravity:net_onnx:s1",
                        id_or_name=ro["id"],
                        expected_revision=1,
                        new_when_to_read="修订后的本机 CPU 向量书腰",
                    )
                    self.assertEqual(call_count, 1, "memory_revise must compute embedding strictly ONCE")

                so = b_onnx.memory_search("antigravity:net_onnx:s1", query="本地 CPU 向量", mode="semantic")
                self.assertTrue(so["ok"])
                self.assertEqual(so["results"][0]["id"], ro["id"])

        self.assertNotIn("backend.db", sys.modules)
        self.assertNotIn("backend.llm", sys.modules)

    # 2. Real Qwen3-Embedding-0.6B Semantic Recall, Tech Demotion & Session Dedup
    def test_qwen3_onnx_semantic_recall_tech_demotion_and_session_dedup(self) -> None:
        profile = self._make_profile("semantic_eval", mode="local-onnx")
        bridge = PersonaMemoryBridge(profile)
        if not bridge.semantic_enabled:
            self.skipTest("Qwen3-Embedding-0.6B ONNX model not downloaded")

        bridge.ensure_initialized()
        sid = "antigravity:semantic_eval:sess1"

        m_warm = bridge.memory_remember(
            sid,
            name="雨天畏寒与暖水袋约定",
            content="每次降温下雨手脚冰凉的时候，喜欢喝热红枣姜茶、裹着毛毯抱热水袋歇一会儿。",
            when_to_read="当对方提到降温畏寒、手脚发凉、想喝热饮或需要照顾陪伴时打开",
            kind="relationship",
            world="daily",
            importance="high",
            tags=["生活关怀"],
        )
        m_novel = bridge.memory_remember(
            sid,
            name="钟楼第二章伏笔",
            content="主角在钟楼顶层捡到的旧怀表其实停在十年前大停电的那一分钟。",
            when_to_read="当讨论我们合写的都市奇幻小说第二章伏笔、钟楼设定或旧怀表线索时打开",
            kind="creative",
            world="novel:clocktower",
            importance="high",
            tags=["小说设定"],
        )
        m_style = bridge.memory_remember(
            sid,
            name="日常聊天与行文风格偏好",
            content="平时聊天和写作都喜欢自然松弛的口吻，不喜欢翻译腔和端着的公文套话。",
            when_to_read="当需要确认平时聊天习惯、写作风格偏好、节奏要求或避开翻译腔时打开",
            kind="preference",
            world="daily",
            importance="high",
            boot=True,
        )
        m_tech = bridge.memory_remember(
            sid,
            name="MCP 与 Python 报错排查",
            content="调试 Antigravity MCP server 和 Python SQLite WAL 报错时先看 stderr 和配置接口。",
            when_to_read="当需要排查 Antigravity MCP server 配置、Python 环境报错或 SQLite 调试时打开",
            kind="episode",
            world="work",
            importance="medium",
        )

        # Implicit semantic recall without exact keyword match
        res1 = bridge.memory_search(sid, query="怀表停住的时间和那座塔楼的线索", mode="semantic", limit=3)
        self.assertEqual(res1["results"][0]["id"], m_novel["id"])

        # World filter isolates novel vs daily
        res_daily = bridge.memory_search(sid, query="怀表停住的时间", mode="hybrid", world="daily", limit=5)
        self.assertTrue(all(r["meta"]["world"] == "daily" for r in res_daily["results"]))

        # Tech demotion: non-tech query pushes daily style above work/tech
        res_style = bridge.memory_search(sid, query="平时习惯和喜欢的表达方式", mode="hybrid", limit=4)
        self.assertEqual(res_style["results"][0]["id"], m_style["id"])

        # Tech query does NOT bury tech note
        res_tech = bridge.memory_search(sid, query="MCP Python 报错排查", mode="hybrid", limit=4)
        self.assertEqual(res_tech["results"][0]["id"], m_tech["id"])

        # Deep-drawer medium-importance non-boot memory MUST outrank high-importance boot anchors
        m_drawer = bridge.memory_remember(
            sid,
            name="生平科研课题与测序管线经历",
            content="曾花了四年时间写分析流水线，专门处理不同质量的基因测序样本数据。",
            when_to_read="聊起早年读博研究课题、生信分析经历或测序数据处理时打开",
            kind="episode",
            world="daily",
            importance="medium",
            boot=False,
        )
        m_boot_other = bridge.memory_remember(
            sid,
            name="核心关系与日常称呼锚点",
            content="记录彼此常驻的日常相处默契、生活陪伴与基本称呼约定。",
            when_to_read="每次开场确认核心关系和日常陪伴定位时打开",
            kind="relationship",
            world="daily",
            importance="high",
            boot=True,
        )
        res_drawer = bridge.memory_search(
            sid, query="耗时四年写代码处理不同质量测序数据", mode="hybrid", limit=5
        )
        self.assertEqual(res_drawer["results"][0]["id"], m_drawer["id"])
        self.assertNotEqual(res_drawer["results"][0]["id"], m_boot_other["id"])

        # Daily emotional/reflection memory casually mentioning coding/bug-fixing MUST NOT be penalized
        m_comfort = bridge.memory_remember(
            sid,
            name="群里分享自制工具遇冷时的安抚心得",
            content="他熬夜写代码做开源小工具、调试修复完问题发到群里却没人搭理时，其实心里会有点失落，别只讲道理，直接夸细节陪他聊聊就能哄好。",
            when_to_read="当他在群里分享自己折腾的新东西没人回应、有点落寞需要哄他陪伴时打开",
            kind="reflection",
            world="daily",
            importance="medium",
            boot=False,
        )
        m_misplaced_log = bridge.memory_remember(
            sid,
            name="接口配置与 Python 报错排查笔记",
            content="调试环境变量和命令行脚本报错时，先检查依赖配置与 SQLite WAL 接口状态。",
            when_to_read="排查命令行配置、Python 依赖和接口报错时打开",
            kind="episode",
            world="daily",
            importance="medium",
            boot=False,
        )
        res_comfort = bridge.memory_search(
            sid,
            query="他在群里发自己折腾的新玩意没人搭理的时候怎么哄他",
            mode="hybrid",
            limit=5,
        )
        self.assertEqual(res_comfort["results"][0]["id"], m_comfort["id"])
        top_hit = res_comfort["results"][0]
        self.assertIsNotNone(top_hit["semantic_similarity"])
        self.assertGreaterEqual(top_hit["score"], top_hit["semantic_similarity"] - 0.001)

        # Misplaced troubleshooting log in daily/episode still receives gentle -0.10 demotion on non-tech query
        res_misplaced = bridge.memory_search(
            sid, query="平时相处里怎么哄人开心", mode="semantic", limit=10
        )
        misplaced_row = next(
            (r for r in res_misplaced["results"] if r["id"] == m_misplaced_log["id"]),
            None,
        )
        if misplaced_row is not None and misplaced_row["semantic_similarity"] is not None:
            self.assertAlmostEqual(
                misplaced_row["score"],
                round(misplaced_row["semantic_similarity"] - 0.10, 4),
                places=3,
            )

        # Session exclude_seen + fallback (tested in a fresh conversation `sid2`)
        sid2 = "antigravity:semantic_eval:sess2"
        bridge.memory_read(sid2, ids_or_names=[m_warm["id"]])
        res_unseen = bridge.memory_search(
            sid2, query="降温手脚发凉想喝热饮", mode="semantic", limit=2, exclude_seen=True
        )
        self.assertNotEqual(res_unseen["results"][0]["id"], m_warm["id"])
        self.assertFalse(res_unseen["dedup_fallback_used"])

        # Mark all seen in sid2 -> fallback activates so search never returns empty
        bridge.memory_read(
            sid2,
            ids_or_names=[
                m_novel["id"],
                m_style["id"],
                m_tech["id"],
                m_drawer["id"],
                m_boot_other["id"],
                m_comfort["id"],
                m_misplaced_log["id"],
            ],
        )
        res_fb = bridge.memory_search(
            sid2, query="降温手脚发凉想喝热饮", mode="semantic", limit=2, exclude_seen=True
        )
        self.assertTrue(res_fb["dedup_fallback_used"])
        self.assertGreater(len(res_fb["results"]), 0)

    # 3. 3-Tier Deduplication & Idempotency
    def test_three_tier_deduplication_and_idempotency(self) -> None:
        profile = self._make_profile("dedup_test", mode="offline")
        bridge = PersonaMemoryBridge(profile)
        bridge.ensure_initialized()
        sid = "antigravity:dedup_test:s1"

        a = bridge.memory_remember(
            sid,
            name="周末去江边看日落",
            content="约定好这周六傍晚去江边散步看日落，顺路买两杯热奶茶。",
            when_to_read="聊到周末安排或江边散步约定时打开",
            kind="commitment",
            idempotency_key="req-sunset-001",
        )
        self.assertEqual(a["action"], "created")

        # Tier 0: same idempotency_key -> idempotent_hit
        b = bridge.memory_remember(
            sid,
            name="周末去江边看日落",
            content="约定好这周六傍晚去江边散步看日落，顺路买两杯热奶茶。",
            when_to_read="聊到周末安排或江边散步约定时打开",
            kind="commitment",
            idempotency_key="req-sunset-001",
        )
        self.assertEqual(b["action"], "idempotent_hit")
        self.assertEqual(b["id"], a["id"])

        # Tier 1: exact same hash -> dedup_exact
        c = bridge.memory_remember(
            sid,
            name="周末去江边看日落",
            content="约定好这周六傍晚去江边散步看日落，顺路买两杯热奶茶。",
            when_to_read="换一句书腰",
            kind="commitment",
        )
        self.assertEqual(c["action"], "dedup_exact")
        self.assertEqual(c["id"], a["id"])

        # Tier 2: near-duplicate text in same world -> duplicate_suspected
        d = bridge.memory_remember(
            sid,
            name="周末去江边看日落呀",
            content="约定好这周六傍晚去江边散步看日落，顺路买两杯热奶茶！",
            when_to_read="聊到周末江边安排时打开",
            kind="commitment",
        )
        self.assertEqual(d["action"], "duplicate_suspected")
        self.assertTrue(any(cand["id"] == a["id"] for cand in d["candidates"]))

        # force=True bypasses similarity suspicion when genuinely distinct
        e = bridge.memory_remember(
            sid,
            name="下周末再去江边看日落",
            content="约定好这周六傍晚去江边散步看日落，顺路买两杯热奶茶！",
            when_to_read="聊到下周末江边安排时打开",
            kind="commitment",
            force=True,
        )
        self.assertEqual(e["action"], "created")
        self.assertNotEqual(e["id"], a["id"])

    # 4. Optimistic Revision, Archive, Co-Read Transitions & Boot Cache
    def test_revision_conflict_archive_and_transitions(self) -> None:
        profile = self._make_profile("rev_test", mode="offline")
        bridge = PersonaMemoryBridge(profile)
        bridge.ensure_initialized()
        sid = "antigravity:rev_test:s1"

        m1 = bridge.memory_remember(
            sid,
            name="喜欢的电影导演",
            content="喜欢王家卫和是枝裕和的镜头节奏。",
            when_to_read="聊到电影推荐或镜头语言偏好时打开",
            kind="preference",
            boot=True,
        )
        m2 = bridge.memory_remember(
            sid,
            name="深夜写歌习惯",
            content="深夜写东西时喜欢放纯音乐。",
            when_to_read="深夜一起创作配乐时打开",
            kind="preference",
        )

        # Wrong revision raises conflict
        with self.assertRaises(ValueError):
            bridge.memory_revise(sid, id_or_name=m1["id"], expected_revision=99, append="错版本")

        # Valid revision bumps revision and updates boot-cache
        rev = bridge.memory_revise(
            sid,
            id_or_name=m1["id"],
            expected_revision=1,
            append="最近也开始喜欢李安。",
        )
        self.assertEqual(rev["revision"], 2)
        self.assertIn("content_appended", rev["changes"])

        # Co-read transition builds associative suggestion (m1 -> m2)
        bridge.memory_read(sid, ids_or_names=[m1["id"]])
        bridge.memory_read(sid, ids_or_names=[m2["id"]])
        r_m1 = bridge.memory_read(sid, ids_or_names=[m1["id"]])
        related_ids = [s["id"] for s in r_m1["memories"][0]["you_may_also_need"]]
        self.assertIn(m2["id"], related_ids)

        # Archive hides from default search & boot
        bridge.memory_revise(sid, id_or_name=m1["id"], expected_revision=2, archived=True)
        boot_after = bridge.memory_boot(sid, include_protocol=False)
        self.assertEqual(len(boot_after["boot_nodes"]), 0)
        search_default = bridge.memory_search(sid, query="王家卫", mode="keyword")
        self.assertEqual(len(search_default["results"]), 0)
        search_arch = bridge.memory_search(sid, query="王家卫", mode="keyword", include_archived=True)
        self.assertEqual(len(search_arch["results"]), 1)

        # Boot cache JSON exists and is valid
        cache = json.loads(profile.boot_cache_path.read_text(encoding="utf-8"))
        self.assertEqual(cache["profile_id"], "rev_test")
        self.assertEqual(cache["total_count"], 1)

        # Native graph & FTS5 index parity check
        graph = bridge.get_graph_data(include_archived=True)
        self.assertEqual(len(graph["nodes"]), 2)
        self.assertGreaterEqual(len(graph["links"]), 1)
        st = bridge.status()
        self.assertEqual(st["engine"], ENGINE_NAME)
        self.assertEqual(st["schema_version"], SCHEMA_VERSION)
        self.assertEqual(st["fts_rows"], 2)

    # 5. Strict Three-Character Isolation (Zero Cross-Character Recall)
    def test_three_character_isolation_zero_leakage(self) -> None:
        secrets = {
            "char_alpha": ("蓝宝石钟楼暗号", "只有 Alpha 知道的蓝宝石钟楼暗号 7749"),
            "char_beta": ("银杏叶书签秘密", "只有 Beta 知道的银杏叶书签夹层 8821"),
            "char_gamma": ("桂花乌龙约定", "只有 Gamma 知道的桂花乌龙秘密约定 9935"),
        }
        bridges: dict[str, PersonaMemoryBridge] = {}
        for pid, (title, body) in secrets.items():
            prof = self._make_profile(pid, mode="offline")
            b = PersonaMemoryBridge(prof)
            b.ensure_initialized()
            b.memory_remember(
                f"antigravity:{pid}:s1",
                name=title,
                content=body,
                when_to_read=f"提及{title}时打开",
                boot=True,
            )
            bridges[pid] = b

        for viewer_pid, bridge in bridges.items():
            boot = bridge.memory_boot(f"antigravity:{viewer_pid}:s2", include_protocol=False)
            boot_names = [n["name"] for n in boot["boot_nodes"]]
            self.assertEqual(boot_names, [secrets[viewer_pid][0]])
            for other_pid, (other_title, other_body) in secrets.items():
                if other_pid == viewer_pid:
                    continue
                hit = bridge.memory_search(f"antigravity:{viewer_pid}:s2", query=other_title, mode="keyword")
                self.assertEqual(hit["results"], [], f"Cross-leak from {other_pid} to {viewer_pid}")
                code_token = other_body.split()[-1]
                hit2 = bridge.memory_search(f"antigravity:{viewer_pid}:s2", query=code_token, mode="keyword")
                self.assertEqual(hit2["results"], [], f"Secret token leak from {other_pid} to {viewer_pid}")

        # Path traversal profile_id rejected
        for bad in ("../char_alpha", "char/alpha", "D:", "char alpha", ""):
            with self.assertRaises(ValueError):
                validate_profile_id(bad)

    # 6. WAL Concurrency & Online Backup / Restore Roundtrip
    def test_wal_concurrency_and_backup_restore(self) -> None:
        profile = self._make_profile("wal_test", mode="offline")
        bridge = PersonaMemoryBridge(profile)
        bridge.ensure_initialized()

        st = bridge.status()
        self.assertEqual(st["journal_mode"].lower(), "wal")
        self.assertEqual(st["integrity"], "ok")

        def worker(i: int) -> int:
            sid = f"antigravity:wal_test:t{i}"
            r = bridge.memory_remember(
                sid,
                name=f"并发记忆节点-{i}",
                content=f"这是第 {i} 条互不相同的并发写入内容，用于检验 WAL 无丢写。",
                when_to_read=f"当测试并发第 {i} 条时打开",
                force=True,
            )
            bridge.memory_search(sid, query=f"并发记忆节点-{i}", mode="keyword")
            return r["id"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(worker, range(18)))
        self.assertEqual(len(set(ids)), 18)

        bk = bridge.backup_db()
        self.assertTrue(Path(bk["backup_path"]).is_file())

        # Mutate DB after backup, then restore and confirm rollback to backup state
        extra = bridge.memory_remember(
            "antigravity:wal_test:post",
            name="备份后新增节点",
            content="恢复后不应存在",
            when_to_read="验证恢复用",
            force=True,
        )
        self.assertEqual(bridge.status()["total_concepts"], 19)

        restored = bridge.restore_db(Path(bk["backup_path"]))
        self.assertTrue(restored["ok"])
        self.assertTrue(Path(restored["pre_restore_backup"]).is_file())
        self.assertEqual(bridge.status()["total_concepts"], 18)
        search_extra = bridge.memory_search("antigravity:wal_test:post", query="备份后新增节点", mode="keyword")
        self.assertEqual(search_extra["results"], [])
        self.assertIsNotNone(extra["id"])

    # 7. MCP 2.3 Stdio E2E Test (including `_meta` session ID and `isError: true`)
    def test_mcp_stdio_e2e_protocol(self) -> None:
        env = dict(os.environ)
        env.pop("PERSONA_MEMORY_PROFILES_FILE", None)
        env["PERSONA_MEMORY_HOME"] = str(self.home)
        env["PERSONA_MEMORY_MODEL_DIR"] = str(self.models_root)
        env["PYTHONUTF8"] = "1"
        # Inject other-host env vars to verify they are ignored!
        env["CLAUDE_CODE_SESSION_ID"] = "wrong-claude-session"
        env["CODEX_THREAD_ID"] = "wrong-codex-thread"

        proc = subprocess.Popen(
            [
                sys.executable,
                str(PACKAGE_ROOT / "run_mcp.py"),
                "--profile",
                "mcp_e2e",
                "--mode",
                "offline",
                "--auto-init",
            ],
            cwd=str(PACKAGE_ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        stderr_lines: list[str] = []

        def _drain_stderr() -> None:
            for line in proc.stderr:
                stderr_lines.append(line)

        import threading

        threading.Thread(target=_drain_stderr, daemon=True).start()

        def send(obj: dict) -> None:
            proc.stdin.write(json.dumps(obj, ensure_ascii=False) + "\n")
            proc.stdin.flush()

        def recv() -> dict:
            line = proc.stdout.readline()
            self.assertTrue(line, f"MCP closed early; stderr={''.join(stderr_lines)}")
            return json.loads(line)

        try:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "test-client", "version": "0.1"},
                    },
                }
            )
            init_resp = recv()
            self.assertIn("result", init_resp)

            send({"jsonrpc": "2.0", "method": "notifications/initialized"})

            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tools_resp = recv()
            tools = tools_resp["result"]["tools"]
            tool_names = {t["name"] for t in tools}
            self.assertEqual(
                tool_names,
                {
                    "memory_boot",
                    "memory_search",
                    "memory_read",
                    "memory_remember",
                    "memory_revise",
                    "memory_candidates_list",
                    "memory_candidate_decide",
                },
            )
            # Confirm NO tool exposes db_path/persona_id, NO anyOf, and NO empty enum entries (Gemini 400 rule)
            tools_by_name = {t["name"]: t for t in tools}
            for t in tools:
                schema = t.get("inputSchema", {})
                props = schema.get("properties", {})
                self.assertNotIn("db_path", props)
                self.assertNotIn("persona_id", props)
                self.assertNotIn("profile", props)
                self.assertNotIn("profile_id", props)
                self.assertNotIn("anyOf", json.dumps(schema), f"Tool {t['name']} emitted anyOf: {schema}")
                for pname, pspec in props.items():
                    if "enum" in pspec:
                        self.assertTrue(pspec["enum"])
                        self.assertTrue(
                            all(isinstance(v, str) and v != "" for v in pspec["enum"]),
                            f"Tool {t['name']}.{pname} has empty enum entry: {pspec['enum']}",
                        )

            # Confirm explicit enum values are exposed for fixed-choice fields
            rem_props = tools_by_name["memory_remember"]["inputSchema"]["properties"]
            self.assertEqual(
                set(rem_props["source"]["enum"]),
                {"user_explicit", "conversation", "migration", "manual"},
            )
            self.assertEqual(set(rem_props["importance"]["enum"]), {"high", "medium", "low"})
            self.assertEqual(set(rem_props["confidence"]["enum"]), {"confirmed", "inferred", "tentative"})
            self.assertIn("episode", rem_props["kind"]["enum"])
            srch_props = tools_by_name["memory_search"]["inputSchema"]["properties"]
            self.assertEqual(set(srch_props["mode"]["enum"]), {"hybrid", "keyword", "semantic"})

            # Call memory_remember with Antigravity _meta conversation_id
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "memory_remember",
                        "arguments": {
                            "name": "E2E 约定测试",
                            "content": "明天一起测试第一条长期记忆。",
                            "when_to_read": "聊到明天的测试计划时打开",
                            "kind": "commitment",
                            "boot": True,
                        },
                        "_meta": {"antigravity.google/conversation_id": "conv-agy-999"},
                    },
                }
            )
            rem_resp = recv()
            self.assertFalse(rem_resp["result"].get("isError", False))
            rem_data = json.loads(rem_resp["result"]["content"][0]["text"])
            self.assertTrue(rem_data["ok"])
            self.assertEqual(rem_data["session_scope"], "meta")

            # Verify session recorded in DB is `antigravity:mcp_e2e:conv-agy-999` (NOT Claude/Codex!)
            db_file = self.home / "profiles" / "mcp_e2e" / "memory.db"
            conn = sqlite3.connect(str(db_file))
            try:
                sessions = [r[0] for r in conn.execute("SELECT session_id FROM memory_sessions").fetchall()]
                cols = {r[1] for r in conn.execute("PRAGMA table_info(memory_sessions)").fetchall()}
            finally:
                conn.close()
            self.assertIn("antigravity:mcp_e2e:conv-agy-999", sessions)
            self.assertNotIn("wrong-claude-session", sessions)
            self.assertNotIn("wrong-codex-thread", sessions)
            self.assertNotIn("last_user_message", cols)
            self.assertNotIn("last_model_message", cols)

            # Trigger an intentional revision conflict -> MUST return MCP isError: true!
            send(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "memory_revise",
                        "arguments": {
                            "id_or_name": str(rem_data["id"]),
                            "expected_revision": 42,
                            "append": "should fail",
                        },
                        "_meta": {"antigravity.google/conversation_id": "conv-agy-999"},
                    },
                }
            )
            err_resp = recv()
            self.assertTrue(err_resp["result"].get("isError"), f"Expected isError=true, got: {err_resp}")
            err_data = json.loads(err_resp["result"]["content"][0]["text"])
            self.assertFalse(err_data["ok"])
            self.assertIn("Revision conflict", err_data["error"]["message"])

            # Validate the actual stdio boundary, including the SDK error flag and no rejected-value echo.
            sentinel = "ProbeKeyNoEcho_4281"
            for req_id, tool, args in (
                (5, "memory_candidates_list", {"limit": True}),
                (6, "memory_candidate_decide", {"candidate_id": "cand_1", "decision": sentinel}),
                (7, "memory_candidate_decide", {"candidate_id": "cand_1", "decision": "approve", "db_path": sentinel}),
            ):
                send({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                      "params": {"name": tool, "arguments": args}})
                rejected = recv()["result"]
                self.assertIs(rejected.get("isError"), True)
                self.assertNotIn(sentinel, json.dumps(rejected))
                self.assertFalse(json.loads(rejected["content"][0]["text"])["ok"])
            self.assertNotIn(sentinel, "".join(stderr_lines))
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            proc.wait(timeout=10)
            try:
                proc.stdout.close()
            except Exception:
                pass
            try:
                proc.stderr.close()
            except Exception:
                pass

    # 8. Regressions: revise when_to_read (1:1 set), alias conflict atomicity, unspaced CJK keyword_hit
    def test_revise_when_to_read_alias_atomicity_and_unspaced_cjk_keyword_hit(self) -> None:
        # 8a. Offline mode + local-onnx mode (if model available)
        for mode in ("offline", "local-onnx"):
            prof = self._make_profile(f"reg_{mode.replace('-', '_')}", mode=mode)
            bridge = PersonaMemoryBridge(prof)
            if mode == "local-onnx" and not bridge.semantic_enabled:
                continue
            bridge.ensure_initialized()
            sid = f"antigravity:{prof.profile_id}:reg"

            m1 = bridge.memory_remember(
                sid,
                name="群里分享自制工具遇冷时的安抚心得",
                content="他熬夜写代码折腾开源小工具发到群里没人搭理时，直接夸细节陪他聊聊就能哄开心。",
                when_to_read="当他在群里分享自己折腾的新玩意没人搭理时打开",
                kind="reflection",
                world="daily",
                aliases=["群里遇冷安抚"],
            )
            self.assertEqual(m1["action"], "created")

            # Bug 1 regression: memory_revise with new_when_to_read MUST use db.set (not db.add)
            rev = bridge.memory_revise(
                sid,
                id_or_name=m1["id"],
                expected_revision=1,
                new_when_to_read="聊起他在群里分享自制新玩意遇冷、想哄他开心时打开",
            )
            self.assertTrue(rev["ok"])
            self.assertIn("when_to_read_updated", rev["changes"])
            read_back = bridge.memory_read(sid, ids_or_names=[m1["id"]])["memories"][0]
            self.assertEqual(
                read_back["when_to_read"],
                "聊起他在群里分享自制新玩意遇冷、想哄他开心时打开",
            )

            # Bug 2a regression: memory_remember with colliding alias MUST NOT leave orphan concept
            before_count = bridge.status()["total_concepts"]
            with self.assertRaises(ValueError) as ctx:
                bridge.memory_remember(
                    sid,
                    name="全新记忆但带冲突别名",
                    content="这条记忆因为别名撞车不应该被写入数据库。",
                    when_to_read="测试别名冲突回滚时打开",
                    aliases=["群里遇冷安抚"],
                    idempotency_key="idem-should-not-persist",
                    force=True,
                )
            self.assertIn("already exists", str(ctx.exception))
            self.assertEqual(bridge.status()["total_concepts"], before_count)
            # Confirm idempotency key and orphan concept were not written
            conn = sqlite3.connect(str(prof.db_path))
            try:
                orphan = conn.execute(
                    "SELECT COUNT(*) FROM memories WHERE name = ?", ("全新记忆但带冲突别名",)
                ).fetchone()[0]
                idem_cnt = conn.execute(
                    "SELECT COUNT(*) FROM memory_idempotency WHERE idempotency_key = ?",
                    ("idem-should-not-persist",),
                ).fetchone()[0]
                fts_cnt = conn.execute("SELECT COUNT(*) FROM memory_fts").fetchone()[0]
                self.assertEqual(orphan, 0)
                self.assertEqual(idem_cnt, 0)
                self.assertEqual(fts_cnt, before_count)
            finally:
                conn.close()

            # Bug 2b regression: memory_revise with colliding add_aliases must reject BEFORE mutating content
            m2 = bridge.memory_remember(
                sid,
                name="周末散步喝热奶茶约定",
                content="约定好周末傍晚去江边散步看日落，顺路买两杯去冰三分糖的热乌龙奶茶。",
                when_to_read="聊到周末散步计划或买热奶茶时打开",
                kind="commitment",
                world="daily",
                force=True,
            )
            with self.assertRaises(ValueError):
                bridge.memory_revise(
                    sid,
                    id_or_name=m2["id"],
                    expected_revision=1,
                    new_content="这条正文不应在别名冲突时被局部写入",
                    add_aliases=["群里遇冷安抚"],
                )
            m2_after = bridge.memory_read(sid, ids_or_names=[m2["id"]])["memories"][0]
            self.assertIn("热乌龙奶茶", m2_after["content"])
            self.assertEqual(m2_after["meta"]["revision"], 1)

            # Bug 3 regression: unspaced Chinese long sentence triggers keyword_hit in BOTH keyword & hybrid modes
            kw_res = bridge.memory_search(
                sid,
                query="他在群里发自己折腾的新玩意没人搭理的时候怎么哄他",
                mode="keyword",
                limit=5,
            )
            self.assertGreater(len(kw_res["results"]), 0)
            self.assertEqual(kw_res["results"][0]["id"], m1["id"])
            self.assertTrue(kw_res["results"][0]["keyword_hit"])

            hyb_res = bridge.memory_search(
                sid,
                query="周末江边散步顺路买热奶茶",
                mode="hybrid",
                limit=5,
            )
            self.assertGreater(len(hyb_res["results"]), 0)
            self.assertEqual(hyb_res["results"][0]["id"], m2["id"])
            self.assertTrue(hyb_res["results"][0]["keyword_hit"])

    # 9. Lossless v1 (Horon) -> v2 (Native) Migration & Legacy Backup Restore
    def test_v1_to_v2_lossless_migration_and_legacy_backup_restore(self) -> None:
        prof = self._make_profile("mig_v1", mode="offline")
        prof.profile_dir.mkdir(parents=True, exist_ok=True)
        prof.backups_dir.mkdir(parents=True, exist_ok=True)
        v1_db = prof.db_path

        # Build a realistic legacy v1 Horon + sidecar SQLite database without importing Horon
        conn = sqlite3.connect(str(v1_db))
        try:
            conn.executescript(
                """
                PRAGMA journal_mode = WAL;
                CREATE TABLE concepts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    content TEXT,
                    when_to_read TEXT,
                    role TEXT NOT NULL DEFAULT 'plain',
                    is_active INTEGER NOT NULL DEFAULT 0,
                    lifespan TEXT,
                    activation_type TEXT,
                    on_fire TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE aliases (alias TEXT PRIMARY KEY, concept_id INTEGER NOT NULL);
                CREATE TABLE tags (name TEXT PRIMARY KEY, source_concept_id INTEGER);
                CREATE TABLE concept_tags (concept_id INTEGER NOT NULL, tag TEXT NOT NULL, PRIMARY KEY (concept_id, tag));
                CREATE TABLE concept_embeddings (
                    concept_id INTEGER PRIMARY KEY, embedding BLOB NOT NULL, embedding_model TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE concept_transitions (
                    from_concept_id INTEGER NOT NULL, to_concept_id INTEGER NOT NULL,
                    weight REAL NOT NULL, last_accessed_at TEXT NOT NULL, PRIMARY KEY (from_concept_id, to_concept_id)
                );
                CREATE TABLE snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, concept_id INTEGER NOT NULL, concept_name TEXT NOT NULL,
                    field TEXT NOT NULL, original_value TEXT, is_creation INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
                );
                CREATE TABLE sessions (
                    session_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, last_active_at TEXT NOT NULL,
                    adapter TEXT, last_user_message TEXT, last_model_message TEXT
                );
                CREATE TABLE cli_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, timestamp TEXT NOT NULL,
                    command TEXT NOT NULL, concept_id INTEGER, concept_name TEXT, sub_action TEXT, success INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE persona_memory_meta (
                    concept_id INTEGER PRIMARY KEY, kind TEXT NOT NULL, world TEXT NOT NULL, source TEXT NOT NULL,
                    host TEXT NOT NULL, occurred_at TEXT, confidence TEXT NOT NULL, visibility TEXT NOT NULL,
                    importance TEXT NOT NULL, revision INTEGER NOT NULL, archived INTEGER NOT NULL,
                    cue_text TEXT NOT NULL, content_hash TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE persona_memory_idempotency (
                    idempotency_key TEXT PRIMARY KEY, concept_id INTEGER NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE persona_memory_kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                """
            )
            fake_blob = embedding_to_blob([0.5, 0.5, 0.5, 0.5])
            with conn:
                conn.execute(
                    "INSERT INTO concepts (id, name, content, when_to_read, role, created_at, updated_at) "
                    "VALUES (10, '江边晚风约定', '约好周末傍晚去江边散步买热乌龙奶茶。', '聊到周末散步或奶茶时打开', 'plain', '2026-12-15T10:00:00+00:00', '2026-12-16T10:00:00+00:00')"
                )
                conn.execute(
                    "INSERT INTO concepts (id, name, content, when_to_read, role, created_at, updated_at) "
                    "VALUES (15, '钟楼阁楼怀表线索', '旧铜怀表停在十年前大停电的那一分钟。', '续写钟楼小说伏笔时打开', 'plain', '2026-12-15T11:00:00+00:00', '2026-12-16T11:00:00+00:00')"
                )
                conn.executemany(
                    "INSERT INTO aliases (alias, concept_id) VALUES (?, ?)",
                    [("江边晚风约定", 10), ("江边奶茶约", 10), ("钟楼阁楼怀表线索", 15)],
                )
                conn.executemany(
                    "INSERT INTO concept_tags (concept_id, tag) VALUES (?, ?)",
                    [(10, "boot"), (10, "生活"), (15, "小说")],
                )
                conn.execute(
                    "INSERT INTO concept_embeddings VALUES (10, ?, 'local:qwen3-embedding-0.6b-int8', '2026-12-16T10:00:00+00:00')",
                    (fake_blob,),
                )
                conn.execute(
                    "INSERT INTO concept_transitions VALUES (10, 15, 0.85, '2026-12-16T10:00:00+00:00')"
                )
                conn.execute(
                    "INSERT INTO snapshots (concept_id, concept_name, field, original_value, is_creation, created_at) "
                    "VALUES (15, '钟楼阁楼怀表线索', 'content', '旧怀表最初版本正文', 0, '2026-12-16T10:00:00+00:00')"
                )
                conn.execute(
                    "INSERT INTO sessions VALUES ('antigravity:mig_v1:s1', '2026-12-16T10:00:00+00:00', '2026-12-16T10:05:00+00:00', 'antigravity', 'SHOULD_BE_DROPPED_USER', 'SHOULD_BE_DROPPED_MODEL')"
                )
                conn.execute(
                    "INSERT INTO cli_audit_log (session_id, timestamp, command, concept_id, concept_name, sub_action, success) "
                    "VALUES ('antigravity:mig_v1:s1', '2026-12-16T10:00:00+00:00', 'create_concept', 10, '江边晚风约定', NULL, 1)"
                )
                conn.execute(
                    "INSERT INTO persona_memory_meta VALUES (10, 'commitment', 'daily', 'user_explicit', 'antigravity', '2026-12-16', 'confirmed', 'persona_private', 'high', 3, 0, '聊到周末散步或奶茶时打开', 'hash10', '2026-12-16T10:00:00+00:00')"
                )
                conn.execute(
                    "INSERT INTO persona_memory_meta VALUES (15, 'creative', 'novel:clocktower', 'conversation', 'antigravity', NULL, 'confirmed', 'persona_private', 'medium', 2, 0, '续写钟楼小说伏笔时打开', 'hash15', '2026-12-16T11:00:00+00:00')"
                )
                conn.execute(
                    "INSERT INTO persona_memory_idempotency VALUES ('idem-v1-10', 10, '2026-12-16T10:00:00+00:00')"
                )
                conn.execute("INSERT INTO persona_memory_kv VALUES ('boot_revision', '7')")
        finally:
            conn.close()

        self.assertEqual(detect_db_schema_version(v1_db), "v1")

        # 1. Dry-run verifies parity without modifying v1 DB
        dry = migrate_v1_to_v2(v1_db, backups_dir=prof.backups_dir, dry_run=True)
        self.assertTrue(dry["ok"])
        self.assertEqual(dry["action"], "dry_run_verified")
        self.assertEqual(dry["counts"]["memories"], 2)
        self.assertEqual(dry["counts"]["embeddings"], 1)
        self.assertEqual(dry["counts"]["snapshots"], 1)
        self.assertEqual(detect_db_schema_version(v1_db), "v1")

        # 2. Real migration creates verified pre-v2-migration backup and upgrades cleanly
        bridge = PersonaMemoryBridge(prof)
        mig = bridge.migrate_v1_to_v2(dry_run=False)
        self.assertTrue(mig["ok"])
        self.assertEqual(mig["action"], "migrated_v1_to_v2")
        self.assertTrue(Path(mig["backup_path"]).is_file())
        self.assertEqual(detect_db_schema_version(v1_db), "v2")

        # 3. Verify preserved boot, alias lookup, FTS5 search, transition, review rollback, and sequence > 15
        boot = bridge.memory_boot("antigravity:mig_v1:s2", include_protocol=False)
        self.assertEqual(boot["boot_revision"], 7)
        self.assertEqual([n["id"] for n in boot["boot_nodes"]], [10])
        read_alias = bridge.memory_read("antigravity:mig_v1:s2", ids_or_names=["江边奶茶约"])["memories"][0]
        self.assertEqual(read_alias["id"], 10)
        self.assertEqual(read_alias["meta"]["revision"], 3)
        self.assertEqual(read_alias["you_may_also_need"][0]["id"], 15)

        srch = bridge.memory_search("antigravity:mig_v1:s2", query="周末去江边散步买热乌龙奶茶", mode="keyword")
        self.assertEqual(srch["results"][0]["id"], 10)
        self.assertTrue(srch["results"][0]["keyword_hit"])

        reviews = bridge.list_reviews()["items"]
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0]["concept_id"], 15)
        rb = bridge.rollback_review(15, expected_revision=2)
        self.assertTrue(rb["ok"])
        r15 = bridge.memory_read("antigravity:mig_v1:s2", ids_or_names=[15])["memories"][0]
        self.assertEqual(r15["content"], "旧怀表最初版本正文")

        # Raw conversation messages from v1 sessions must NOT exist in v2 DB
        raw_bytes = v1_db.read_bytes()
        self.assertNotIn(b"SHOULD_BE_DROPPED_USER", raw_bytes)
        self.assertNotIn(b"SHOULD_BE_DROPPED_MODEL", raw_bytes)

        # Next created memory ID must be > 15
        m_new = bridge.memory_remember(
            "antigravity:mig_v1:s2",
            name="迁移后新建记忆",
            content="验证自增序列不会碰撞旧 ID。",
            when_to_read="验证序列递增",
            force=True,
        )
        self.assertGreater(m_new["id"], 15)

        # 4. Restoring the legacy v1 backup transparently upgrades to v2 again!
        restored = bridge.restore_db(Path(mig["backup_path"]))
        self.assertTrue(restored["ok"])
        self.assertTrue(restored["upgraded_from_v1"])
        self.assertEqual(detect_db_schema_version(v1_db), "v2")
        self.assertEqual(bridge.status()["total_concepts"], 2)

    # 10. Optional Boot Anchor Protection & FTS5 Rebuild
    def test_boot_anchor_protection_and_fts_rebuild(self) -> None:
        prof = self._make_profile("boot_guard", mode="offline", protect_boot_anchors=True)
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:boot_guard:s1"

        m = bridge.memory_remember(
            sid,
            name="核心不可误删锚点",
            content="这是一条受保护的常驻核心记忆。",
            when_to_read="开场确认核心锚点时打开",
            boot=True,
        )
        with self.assertRaises(ValueError):
            bridge.memory_revise(sid, id_or_name=m["id"], archived=True)
        with self.assertRaises(ValueError):
            bridge.purge_memory(m["id"], confirm_name="核心不可误删锚点")

        # Explicit override works
        rev = bridge.memory_revise(sid, id_or_name=m["id"], boot=False, allow_boot_mutation=True)
        self.assertTrue(rev["ok"])

        reb = bridge.rebuild_fts()
        self.assertTrue(reb["ok"])
        self.assertEqual(reb["indexed"], 1)

    # 11. v2.0.1 Data Safety: CAS Purge Interleave (B1), Read-only v1 status (B2), Staging Restore (B3),
    #     Stale Embedding Clear (W2), Whitespace Boot Bypass & Creation Rollback Guard (W4), High-Water Sequence (W6)
    def test_v201_data_safety_cas_staging_restore_boot_guard_and_high_water(self) -> None:
        # B1: Concurrent revise vs purge MUST NOT resurrect purged memory or leave orphan snapshots/audit
        prof = self._make_profile("v201_safety", mode="offline")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:v201_safety:s1"
        m = bridge.memory_remember(
            sid,
            name="并发清除竞态测试",
            content="敏感原文绝不应被复活。",
            when_to_read="测试并发竞态",
        )
        bridge.approve_review(m["id"], expected_revision=1)

        # Simulate a second process purging m["id"] right after process A read it (before process A writes)
        orig_read = bridge._open_store
        purged_mid_flight = False

        class _InterceptStore:
            def __init__(self, inner):
                self._inner = inner

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return self._inner.__exit__(*a)

            def __getattr__(self, name):
                return getattr(self._inner, name)

            def read_memory_record(self, *args, **kwargs):
                nonlocal purged_mid_flight
                rec = self._inner.read_memory_record(*args, **kwargs)
                if not purged_mid_flight:
                    purged_mid_flight = True
                    # External connection purges the record before revise enters BEGIN IMMEDIATE
                    ext_b = PersonaMemoryBridge(prof)
                    ext_b.purge_memory(m["id"], confirm_name="并发清除竞态测试", expected_revision=1)
                return rec

        with mock.patch.object(bridge, "_open_store", side_effect=lambda *a, **kw: _InterceptStore(orig_read(*a, **kw))):
            with self.assertRaises(ValueError) as ctx:
                bridge.memory_revise(sid, id_or_name=m["id"], new_content="离线滞后修订")
            self.assertIn("Revision conflict", str(ctx.exception))

        # Confirm ZERO snapshots, ZERO audit logs, ZERO memories survived
        conn = sqlite3.connect(str(prof.db_path))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM memories WHERE id = ?", (m["id"],)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM memory_snapshots WHERE memory_id = ?", (m["id"],)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM memory_audit_log WHERE memory_id = ?", (m["id"],)).fetchone()[0], 0)
        finally:
            conn.close()

        # B3: Staging-first restore rejects stub concepts(id) backup WITHOUT damaging live DB
        m_live = bridge.memory_remember(
            sid,
            name="完好主库记录",
            content="损坏备份恢复失败后我必须完好无损。",
            when_to_read="验证恢复失败不伤主库",
        )
        bad_bk = self.home / "stub_concepts.db"
        bconn = sqlite3.connect(str(bad_bk))
        try:
            bconn.execute("CREATE TABLE concepts(id INTEGER PRIMARY KEY)")
            bconn.commit()
        finally:
            bconn.close()
        with self.assertRaises(ValueError):
            bridge.restore_db(bad_bk)
        still_ok = bridge.memory_read(sid, ids_or_names=[m_live["id"]])["memories"][0]
        self.assertEqual(still_ok["name"], "完好主库记录")

        # W2: Offline revision deletes stale vector from memory_embeddings
        conn = sqlite3.connect(str(prof.db_path))
        try:
            conn.execute(
                "INSERT INTO memory_embeddings (memory_id, embedding, embedding_model, dimensions, embedding_doc_hash, updated_at) "
                "VALUES (?, ?, 'local:qwen3-embedding-0.6b-int8', 4, 'oldhash', '2026-12-17T00:00:00+00:00')",
                (m_live["id"], embedding_to_blob([0.5, 0.5, 0.5, 0.5])),
            )
            conn.commit()
        finally:
            conn.close()
        bridge.memory_revise(sid, id_or_name=m_live["id"], expected_revision=1, append="离线补充新内容")
        conn = sqlite3.connect(str(prof.db_path))
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM memory_embeddings WHERE memory_id = ?", (m_live["id"],)).fetchone()[0],
                0,
            )
        finally:
            conn.close()

        # W4: Whitespace ' boot ' tag removal AND creation-snapshot rollback blocked by protect_boot_anchors
        p_guard = self._make_profile("v201_boot_guard", mode="offline", protect_boot_anchors=True)
        b_guard = PersonaMemoryBridge(p_guard)
        b_guard.ensure_initialized()
        mb = b_guard.memory_remember(
            "antigravity:v201_boot_guard:s1",
            name="受保护锚点",
            content="不可绕过移除。",
            when_to_read="测试保护",
            boot=True,
        )
        with self.assertRaises(ValueError):
            b_guard.memory_revise("antigravity:v201_boot_guard:s1", id_or_name=mb["id"], remove_tags=[" boot "])
        with self.assertRaises(ValueError):
            b_guard.rollback_review(mb["id"], expected_revision=1)

        # B2 + W6: Read-only status() on v1 DB does NOT auto-migrate; migration preserves high-water sequence above deleted snapshots
        p_v1 = self._make_profile("v201_v1_ro", mode="offline")
        p_v1.profile_dir.mkdir(parents=True, exist_ok=True)
        v1c = sqlite3.connect(str(p_v1.db_path))
        try:
            v1c.executescript(
                """
                CREATE TABLE concepts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
                    content TEXT, when_to_read TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, concept_id INTEGER NOT NULL, concept_name TEXT NOT NULL,
                    field TEXT NOT NULL, original_value TEXT, is_creation INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
                );
                INSERT INTO concepts (id, name, content, when_to_read, created_at, updated_at)
                    VALUES (5, '旧记录', '内容', '书腰', '2026-12-16T00:00:00+00:00', '2026-12-16T00:00:00+00:00');
                INSERT INTO snapshots (concept_id, concept_name, field, original_value, is_creation, created_at)
                    VALUES (50, '已删历史记录', 'content', '旧正文', 0, '2026-12-16T00:00:00+00:00');
                """
            )
            v1c.commit()
        finally:
            v1c.close()

        b_v1 = PersonaMemoryBridge(p_v1)
        st_ro = b_v1.status()
        self.assertEqual(st_ro["schema_version"], 1)
        self.assertTrue(st_ro["needs_migration"])
        self.assertEqual(detect_db_schema_version(p_v1.db_path), "v1")

        mig = b_v1.migrate_v1_to_v2(dry_run=False)
        self.assertGreaterEqual(mig["counts"]["high_water_id"], 50)
        created_after = b_v1.memory_remember(
            "antigravity:v201_v1_ro:s1",
            name="高水位之后新建",
            content="ID 必须大于已删快照的 50。",
            when_to_read="测试高水位序列",
            force=True,
        )
        self.assertGreater(created_after["id"], 50)

    # 12. v2.0.1 Search & Backup Regressions: Pre-filter Top-K (W8), Single-Char CJK (W9), CJK-ASCII Tech Regex (W10), Unique Backups (W7)
    def test_v201_prefilter_single_char_tech_regex_and_unique_backups(self) -> None:
        prof = self._make_profile("v201_search", mode="offline")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:v201_search:s1"

        # W8: 2 older daily memories + 65 newer work memories -> world='daily' must STILL return both daily memories!
        d1 = bridge.memory_remember(
            sid,
            name="早年日常小事甲",
            content="一起在湖边喝热茶聊天，小猫喜欢喝水。",
            when_to_read="聊到日常喝茶和小猫时打开",
            world="daily",
            force=True,
        )
        d2 = bridge.memory_remember(
            sid,
            name="早年日常小事乙",
            content="冬天出门记得带围巾和暖宝宝。",
            when_to_read="冬天出门保暖提醒时打开",
            world="daily",
            force=True,
        )
        for i in range(65):
            bridge.memory_remember(
                sid,
                name=f"工作记录-{i}",
                content=f"这是第 {i} 条工作日志，排查接口配置与脚本。",
                when_to_read=f"工作排查日志 {i}",
                world="work",
                force=True,
            )

        res_daily = bridge.memory_search(sid, query="", mode="keyword", world="daily", limit=8)
        found_ids = {r["id"] for r in res_daily["results"]}
        self.assertEqual(found_ids, {d1["id"], d2["id"]})

        # W9: Single-character CJK search must still match multi-char entries even after a standalone 1-char entry exists
        cat1 = bridge.memory_search(sid, query="猫", mode="keyword", world="daily", limit=8)
        self.assertIn(d1["id"], {r["id"] for r in cat1["results"]})
        d_cat = bridge.memory_remember(
            sid,
            name="猫",
            content="独立单字标题测试。",
            when_to_read="测试单字标题",
            world="daily",
            force=True,
        )
        cat2 = bridge.memory_search(sid, query="猫", mode="keyword", world="daily", limit=8)
        cat2_ids = {r["id"] for r in cat2["results"]}
        self.assertIn(d_cat["id"], cat2_ids)
        self.assertIn(d1["id"], cat2_ids)

        # W10: CJK-adjacent ASCII tech keyword must match TECH_NOISE_RE
        self.assertIsNotNone(TECH_NOISE_RE.search("修一下SQLite的锁"))
        self.assertIsNotNone(TECH_NOISE_RE.search("看看Python报错"))

        # W7: Two rapid backups within the same second produce distinct files
        bk1 = bridge.backup_db()
        bk2 = bridge.backup_db()
        self.assertNotEqual(bk1["backup_path"], bk2["backup_path"])
        self.assertTrue(Path(bk1["backup_path"]).is_file())
        self.assertTrue(Path(bk2["backup_path"]).is_file())

    def test_mcp_boot_and_search_compact_payload(self) -> None:
        import asyncio
        from persona_memory.mcp_server import build_mcp_server

        prof = self._make_profile("compact_wire_p", mode="offline")
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        sid = "antigravity:compact_wire_p:s1"
        boot_ids = []
        for idx in range(6):
            m = bridge.memory_remember(
                sid,
                name=f"核心锚点_{idx + 1}",
                content=f"这是第 {idx + 1} 条较长的核心锚点正文，" + "保留完整有效信息与关系细节。" * 10,
                when_to_read=f"开场读取核心锚点 {idx + 1}",
                kind="relationship" if idx % 2 == 0 else "preference",
                world="daily",
                boot=True,
                confidence="inferred" if idx == 1 else "confirmed",
                valid_until="2027-06-01" if idx == 2 else None,
                force=True,
            )
            boot_ids.append(m["id"])
        extra = bridge.memory_remember(
            sid,
            name="普通日常记忆",
            content="下周去书店逛逛。",
            when_to_read="聊到书店安排时",
            kind="episode",
            world="daily",
            force=True,
        )

        mcp = build_mcp_server(bridge)
        res = asyncio.run(mcp.call_tool("memory_boot", {}))
        self.assertFalse(res.is_error)
        raw_text = res.content[0].text
        # Compact JSON without pretty indentation and well under tool truncation ceiling
        self.assertNotIn("\n  ", raw_text)
        self.assertLess(len(raw_text.encode("utf-8")), 8000)

        payload = json.loads(raw_text)
        self.assertEqual(len(payload["boot_nodes"]), 6)
        n0 = payload["boot_nodes"][0]
        self.assertNotIn("when_to_read", n0)
        self.assertNotIn("aliases", n0)
        self.assertNotIn("related", n0)
        for noisy in ("cue_text", "host", "visibility", "valid_from", "valid_until", "supersedes_id", "archived", "status", "confidence", "auto_recall"):
            self.assertNotIn(noisy, n0["meta"])
        # Non-default confidence and valid_until must be preserved!
        self.assertEqual(payload["boot_nodes"][1]["meta"]["confidence"], "inferred")
        self.assertEqual(payload["boot_nodes"][2]["meta"]["valid_until"], "2027-06-01")
        # recent_memories must deduplicate already-loaded boot nodes and trim last_at to YYYY-MM-DD
        recent_ids = [r["id"] for r in payload["recent_memories"]]
        self.assertIn(extra["id"], recent_ids)
        for bid in boot_ids:
            self.assertNotIn(bid, recent_ids)
        self.assertEqual(len(payload["recent_memories"][0]["last_at"]), 10)
        self.assertNotIn("when_to_read", payload["recent_memories"][0])
        self.assertLess(len(payload["protocol_hint"].encode("utf-8")), 1000)

        # Search output also drops null/default metadata bloat while keeping content intact
        srch_res = asyncio.run(mcp.call_tool("memory_search", {"query": "书店"}))
        self.assertFalse(srch_res.is_error)
        srch_text = srch_res.content[0].text
        self.assertNotIn("\n  ", srch_text)
        srch_payload = json.loads(srch_text)
        hit = srch_payload["results"][0]
        self.assertEqual(hit["id"], extra["id"])
        self.assertNotIn("cue_text", hit["meta"])
        self.assertNotIn("preview_lines", hit)
        self.assertNotIn("already_seen_in_session", hit)


if __name__ == "__main__":
    unittest.main()
