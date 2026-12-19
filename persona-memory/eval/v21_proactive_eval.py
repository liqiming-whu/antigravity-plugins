"""Expanded v2.1 benchmark: spoken Chinese long queries, chitchat rejection, superseded preferences,
privacy/world isolation, 1,000-memory Resident NumPy Matrix Cache latency, and real local IPC latency.

Run via trusted system python:
    python eval/v21_proactive_eval.py
"""

from __future__ import annotations

import json
import os
import site
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENV_SITE = ROOT / ".venv" / "Lib" / "site-packages"
if VENV_SITE.is_dir():
    site.addsitedir(str(VENV_SITE))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from persona_memory.bridge import PersonaMemoryBridge  # noqa: E402
from persona_memory.config import ProfileConfig, default_models_root, save_proactive_config, save_profile_to_registry  # noqa: E402
from persona_memory.ipc_bridge import ProfileReadOnlyIpcServer  # noqa: E402
from persona_memory.native_store import begin_immediate, embedding_to_blob, utc_now  # noqa: E402


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * p))))
    return round(s[idx], 2)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    os.environ.pop("PERSONA_MEMORY_PROFILES_FILE", None)
    with tempfile.TemporaryDirectory(prefix="pm_v21_eval_") as td:
        home = Path(td)
        prof = ProfileConfig(
            profile_id="v21-eval",
            display_name="v2.1 评测角色",
            mode="local-onnx",
            memory_home=home,
            models_root=default_models_root(),
        )
        save_profile_to_registry(prof)
        bridge = PersonaMemoryBridge(prof)
        bridge.ensure_initialized()
        if not bridge.semantic_enabled:
            print(json.dumps({"ok": False, "error": "Local ONNX model not available"}, ensure_ascii=False))
            return 1

        sid = "antigravity:v21-eval:seed"

        # 1. Seed realistic companion + creative + lifecycle + private corpus
        m_old_coffee = bridge.memory_remember(
            sid,
            name="以前晚上爱喝咖啡",
            content="前年还经常熬夜写东西，晚上十点还会冲一杯黑咖啡。",
            when_to_read="谈到喝咖啡或熬夜习惯时",
            kind="preference",
            world="daily",
        )
        m_new_coffee = bridge.memory_remember(
            sid,
            name="下午四点后戒咖啡",
            content="现在因为容易失眠，下午四点以后绝对不喝咖啡，改喝温水或淡乌龙。",
            when_to_read="傍晚或晚上想点咖啡提神时",
            kind="preference",
            world="daily",
            supersedes_id=m_old_coffee["id"],
            recall_hint="下午四点后因失眠不再喝咖啡，改喝温水/淡乌龙",
            force=True,
        )
        m_rain_movie = bridge.memory_remember(
            sid,
            name="雨夜窝沙发重看老电影",
            content="外面下大雨不想出门时，最喜欢拉上窗帘泡壶热茶重看九十年代老港片。",
            when_to_read="下雨天不想出门在家打发时间或挑电影时",
            kind="preference",
            world="daily",
            recall_hint="雨天不出门时习惯窝家看老港片配热茶",
        )
        m_ferryman = bridge.memory_remember(
            sid,
            name="码头摆渡人伏笔",
            content="渡口提青铜灯、左耳缺一角的沉默老人，其实是钟楼最后一位守钟人。",
            when_to_read="小说讨论码头人物或钟楼伏笔时",
            kind="creative",
            world="novel:clocktower",
            aliases=["提灯老人", "守钟人"],
            recall_hint="码头提青铜灯缺耳老人实为钟楼守钟人",
        )
        m_private = bridge.memory_remember(
            sid,
            name="私密体检细节",
            content="去年冬天做胃镜检查的私密病历记录，不应在普通聊天自动弹出。",
            when_to_read="胃不舒服或体检时",
            kind="private",
            world="daily",
        )
        m_boot = bridge.memory_remember(
            sid,
            name="常驻核心相处准则",
            content="日常聊天自然真诚，拒绝公文腔，下雨天也喜欢温柔陪伴。",
            when_to_read="开场核心设定",
            kind="relationship",
            world="daily",
            boot=True,
        )
        m_tentative = bridge.memory_remember(
            sid,
            name="暂定猜想偏好",
            content="也许喜欢吃香菜，但还没有当面确认过。",
            when_to_read="点菜聊到香菜时",
            kind="preference",
            world="daily",
            confidence="tentative",
        )

        # Warm ONNX embedder (memory_remember already loaded it!)
        assert bridge.embedder is not None and bridge.embedder.is_loaded

        # 2. Evaluate positive spoken-Chinese / tail-entity / superseded-aware proactive recall
        pos_cases = [
            ("外面又下大雨了不想出门，今晚窝在家里干点什么好", "daily", m_rain_movie["id"]),
            ("天都黑了，我现在能不能再点一杯冰美式提提神呀", "daily", m_new_coffee["id"]),
            ("上次我们聊了半天那本小说的世界观，就是那个提灯老人到底是什么身份来着？", "novel:clocktower", m_ferryman["id"]),
        ]
        pos_hits = 0
        superseded_leaks = 0
        for q, w, expected_id in pos_cases:
            res = bridge.peek_related(query=q, world=w, max_cards=2, min_score=0.48, min_semantic=0.43, budget_ms=180)
            ids = [c["id"] for c in res["cards"]]
            if ids and ids[0] == expected_id:
                pos_hits += 1
            if m_old_coffee["id"] in ids:
                superseded_leaks += 1

        # 3. Evaluate negative / irrelevant chitchat rejection + privacy/world/boot/tentative guards
        neg_queries = [
            "今天快递送到驿站了吗，我待会儿顺路去拿一下",
            "帮我算一下三乘以七加上十五等于多少",
            "把这段 JSON 里的字段按字母顺序重新排一下版",
            "嗯嗯好的我知道了",
            "明天下午三点半有个例会记得提醒我准备材料",
            "这把键盘的轴体敲起来手感还挺脆的",
        ]
        false_triggers = 0
        for q in neg_queries:
            res = bridge.peek_related(query=q, world="daily", max_cards=2, min_score=0.48, min_semantic=0.43, budget_ms=180)
            if res["cards"]:
                false_triggers += 1

        # Cross-world check: asking about ferryman inside world='daily' must yield 0 novel cards
        cw_res = bridge.peek_related(query="码头提灯老人和钟楼守钟人到底是谁", world="daily", max_cards=2, min_score=0.40, min_semantic=0.30, budget_ms=180)
        cross_world_leaks = sum(1 for c in cw_res["cards"] if c["id"] == m_ferryman["id"])

        # Privacy + tentative + boot leak check
        priv_res = bridge.peek_related(query="去年冬天胃镜检查私密病历", world="daily", max_cards=2, min_score=0.35, min_semantic=0.30, budget_ms=180)
        priv_leaks = sum(1 for c in priv_res["cards"] if c["id"] in (m_private["id"], m_boot["id"], m_tentative["id"]))

        # 4. Real end-to-end Windows Named Pipe / POSIX AF_UNIX IPC round-trip (Node.js hook -> Python MCP)
        ipc = ProfileReadOnlyIpcServer(bridge)
        ipc_info = ipc.start()
        ipc_latencies: list[float] = []
        ipc_card_hits = 0
        try:
            save_proactive_config(prof, {"mode": "shadow", "min_score": 0.52, "min_semantic": 0.42, "default_world": "daily", "budget_ms": 150, "hard_timeout_ms": 220})
            transcript = home / "eval-transcript.jsonl"
            transcript.write_text('{"type":"USER_INPUT","step_index":0}\n', encoding="utf-8")
            hook_script = ROOT / "hooks" / "session-hook.mjs"
            env = dict(os.environ)
            env["PERSONA_MEMORY_HOME"] = str(home)
            # Prime session state
            subprocess.run(
                ["node", str(hook_script), "--profile", "v21-eval"],
                input=json.dumps({"hookEventName": "SessionStart", "conversationId": "eval-conv", "transcriptPath": str(transcript)}),
                capture_output=True, text=True, encoding="utf-8", env=env, timeout=10,
            )
            subprocess.run(
                ["node", str(hook_script), "--profile", "v21-eval"],
                input=json.dumps({"hookEventName": "PreInvocation", "invocationNum": 0, "initialNumSteps": 1, "conversationId": "eval-conv", "transcriptPath": str(transcript), "lastUserInput": "你好"}),
                capture_output=True, text=True, encoding="utf-8", env=env, timeout=10,
            )

            for i in range(5):
                t0 = time.perf_counter()
                r = subprocess.run(
                    ["node", str(hook_script), "--profile", "v21-eval"],
                    input=json.dumps({
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "initialNumSteps": 6 + i,
                        "conversationId": "eval-conv",
                        "transcriptPath": str(transcript),
                        "lastUserInput": "外面下大雨了今晚不想出门窝在家看点啥好",
                    }),
                    capture_output=True, text=True, encoding="utf-8", env=env, timeout=10,
                )
                ipc_latencies.append((time.perf_counter() - t0) * 1000.0)
                assert r.returncode == 0, r.stderr
                assert json.loads(r.stdout.strip()) == {}

            stats = json.loads(prof.shadow_stats_path.read_text(encoding="utf-8"))
            ipc_card_hits = int(stats.get("would_inject_turns", 0))
        finally:
            ipc.stop()

        # 5. 1,000-memory Resident NumPy Matrix Cache scale benchmark
        import numpy as np

        rng = np.random.default_rng(42)
        dims = prof.embedding_dimensions or 1024
        synth_mat = rng.standard_normal((1000, dims)).astype(np.float32)
        synth_mat /= np.clip(np.linalg.norm(synth_mat, axis=1, keepdims=True), 1e-12, None)
        now = utc_now()
        with bridge._open_store("antigravity:v21-eval:scale", touch_session=False) as store:
            with begin_immediate(store.conn):
                for idx in range(1000):
                    cur = store.conn.execute(
                        "INSERT INTO memories (name, content, cue_text, kind, world, source, host, confidence, visibility, importance, revision, archived, is_boot, status, auto_recall, content_hash, created_at, updated_at) "
                        "VALUES (?, ?, ?, 'episode', 'daily', 'migration', 'antigravity', 'confirmed', 'persona_private', 'medium', 1, 0, 0, 'active', 1, ?, ?, ?)",
                        (f"规模测试记忆-{idx:04d}", f"合成压测内容条目编号 {idx}", f"压测条目 {idx}", f"h{idx}", now, now),
                    )
                    mid = int(cur.lastrowid)
                    store.conn.execute(
                        "INSERT INTO memory_embeddings (memory_id, embedding, embedding_model, dimensions, embedding_doc_hash, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (mid, embedding_to_blob(synth_mat[idx].tolist()), prof.embedding_model_id, dims, f"d{idx}", now),
                    )
                store.bump_index_generation_in_tx()

        # Cold load of 1,000-row matrix vs warm cached dot-product (excluding ONNX query encode)
        q_vec = synth_mat[123].tolist()
        with bridge._open_read_store() as ro:
            t_cold0 = time.perf_counter()
            hits_cold = bridge._semantic_candidates_from_vec_locked(ro, q_vec, world="daily", active_only=True, limit=10)
            cold_matrix_ms = round((time.perf_counter() - t_cold0) * 1000.0, 2)

            warm_times: list[float] = []
            for _ in range(30):
                tw0 = time.perf_counter()
                hits_warm = bridge._semantic_candidates_from_vec_locked(ro, q_vec, world="daily", active_only=True, limit=10)
                warm_times.append((time.perf_counter() - tw0) * 1000.0)
            assert hits_cold and hits_warm and hits_cold[0][0] == hits_warm[0][0]

        report = {
            "ok": (
                pos_hits == len(pos_cases)
                and superseded_leaks == 0
                and false_triggers == 0
                and cross_world_leaks == 0
                and priv_leaks == 0
                and ipc_card_hits == 5
            ),
            "positive_proactive_top1": f"{pos_hits}/{len(pos_cases)}",
            "superseded_leaks": superseded_leaks,
            "chitchat_rejection": f"{len(neg_queries) - false_triggers}/{len(neg_queries)}",
            "false_triggers": false_triggers,
            "cross_world_leaks": cross_world_leaks,
            "privacy_boot_tentative_leaks": priv_leaks,
            "ipc_transport": ipc_info["transport"],
            "ipc_shadow_e2e_hits": f"{ipc_card_hits}/5",
            "ipc_hook_full_spawn_p50_ms": percentile(ipc_latencies, 0.50),
            "ipc_hook_full_spawn_p95_ms": percentile(ipc_latencies, 0.95),
            "scale_1000_matrix_cold_load_ms": cold_matrix_ms,
            "scale_1000_matrix_cached_p50_ms": percentile(warm_times, 0.50),
            "scale_1000_matrix_cached_p95_ms": percentile(warm_times, 0.95),
            "scale_1000_matrix_cached_p99_ms": percentile(warm_times, 0.99),
            "scale_1000_speedup_x": round(cold_matrix_ms / max(0.01, statistics.median(warm_times)), 1),
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
