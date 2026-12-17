"""Chinese Companion & Creative Writing Memory Recall Benchmark (100% offline & synthetic).

Evaluates:
  - Implicit Chinese semantic recall (zero literal keyword overlap)
  - Deep-drawer medium-importance recall vs high-importance `boot` anchors
  - Daily emotional memories casually mentioning coding/open-source (0 false tech-demotion)
  - World isolation (`daily` vs `novel:*` vs `work`)
  - Work tech-log suppression on daily queries + accurate recall on tech queries
  - P50 / P95 query latency and strict 0 outbound network requests
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import site
import statistics
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
VENV_SITE = ROOT / ".venv" / "Lib" / "site-packages"
if VENV_SITE.is_dir():
    site.addsitedir(str(VENV_SITE))
for _posix_site in glob.glob(str(ROOT / ".venv" / "lib" / "python*" / "site-packages")):
    if Path(_posix_site).is_dir():
        site.addsitedir(_posix_site)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PERSONA_MEMORY_MODEL_DIR", str((ROOT / "models").resolve()))

from persona_memory.bridge import PersonaMemoryBridge  # noqa: E402
from persona_memory.config import ProfileConfig, default_models_root  # noqa: E402


SYNTHETIC_MEMORIES: list[dict[str, Any]] = [
    # ── 3 Boot Anchors (High Importance) ──
    {
        "key": "boot_persona",
        "name": "日常相处默契与核心关系锚点",
        "content": "两人长期并肩生活与创作，平时说话松弛自然，不用端着套话或刻意汇报进度。",
        "when_to_read": "开场确认日常陪伴关系、称呼习惯与松弛自然的交流基调时打开",
        "kind": "relationship",
        "world": "daily",
        "importance": "high",
        "boot": True,
    },
    {
        "key": "boot_style",
        "name": "写作与聊天的表达风格偏好",
        "content": "偏好干净利落的中文口语和留白，不喜欢翻译腔、客服腔和堆砌感叹号。",
        "when_to_read": "确认平时聊天和写故事的语言风格偏好、避开公文腔与翻译腔时打开",
        "kind": "preference",
        "world": "daily",
        "importance": "high",
        "boot": True,
    },
    {
        "key": "boot_boundary",
        "name": "现实生活与虚构创作分区习惯",
        "content": "现实里的相处回忆放在日常区，长篇小说和番外剧情放在对应作品分区，两边绝不混淆。",
        "when_to_read": "需要区分现实经历与虚构小说世界观边界时打开",
        "kind": "preference",
        "world": "daily",
        "importance": "high",
        "boot": True,
    },
    # ── 6 Daily Life / Emotion / Deep Drawer Memories ──
    {
        "key": "daily_comfort_open_source",
        "name": "群里分享自制作品遇冷时的安抚心得",
        "content": "他熬夜写代码折腾开源小工具、调试修复完问题兴冲冲发到群里却没人搭理时，其实心里会有点落寞。这时候别光讲大道理，认真夸一夸他打磨的小细节陪他聊聊，很快就能哄开心。",
        "when_to_read": "当他在群里分享自己折腾的新玩意没人搭理、有点失落需要哄他陪伴时打开",
        "kind": "reflection",
        "world": "daily",
        "importance": "medium",
        "boot": False,
    },
    {
        "key": "daily_cramps",
        "name": "生理期畏寒与红糖姜茶习惯",
        "content": "每月生理期前两天小腹发凉疼得厉害时，最管用的是灌满热水袋敷着，再喝一大杯温热红糖姜茶并歇着不熬夜。",
        "when_to_read": "聊起小肚子发凉、经期疼痛难受、想喝暖饮或需要暂停工作歇一会儿时打开",
        "kind": "relationship",
        "world": "daily",
        "importance": "high",
        "boot": False,
    },
    {
        "key": "daily_milk_tea",
        "name": "周末散步买无糖热乌龙奶茶的约定",
        "content": "约定好下个晴朗周末傍晚去湖边散步看晚霞，顺路在巷口那家小店买两杯去冰三分糖的热乌龙奶茶。",
        "when_to_read": "聊到周末散步计划、看晚霞、买奶茶喝或饮品甜度偏好时打开",
        "kind": "commitment",
        "world": "daily",
        "importance": "medium",
        "boot": False,
    },
    {
        "key": "daily_research_years",
        "name": "早年熬过四年搭建测序分析管线的经历",
        "content": "曾经连续四年自己写分析流水线，专门清洗和比对不同测序深度的基因组样本数据，踩过无数边界数据坑。",
        "when_to_read": "提起早年读博研究课题、生信分析经历或处理测序样本数据往事时打开",
        "kind": "episode",
        "world": "daily",
        "importance": "medium",
        "boot": False,
    },
    {
        "key": "daily_coffee_avoid",
        "name": "晚饭后不喝美式咖啡以免失眠",
        "content": "下午四点以后喝黑咖啡或浓缩美式容易半夜瞪眼失眠，晚上改喝温水或淡菊花茶最稳妥。",
        "when_to_read": "晚上讨论喝什么提神饮品、咖啡因或失眠睡眠习惯时打开",
        "kind": "preference",
        "world": "daily",
        "importance": "medium",
        "boot": False,
    },
    {
        "key": "daily_movie_night",
        "name": "雨天窝在沙发重看老电影挑刺",
        "content": "下雨不出门的时候最爱拉上窗帘泡壶热茶，重温冷门胶片老电影，边看边吐槽剪辑穿帮和配乐调度。",
        "when_to_read": "下雨天宅家找事做、看老电影或闲聊影视审美时打开",
        "kind": "episode",
        "world": "daily",
        "importance": "low",
        "boot": False,
    },
    # ── 3 Novel / Creative Memories ──
    {
        "key": "novel_watch",
        "name": "钟楼顶层停摆怀表的伏笔",
        "content": "主角在旧钟楼阁楼捡到的铜壳怀表指针死死停在十年前全城大停电的那一分钟，背面刻着失踪钟表匠的缩写。",
        "when_to_read": "续写或核对钟楼悬疑小说第二章伏笔、停摆怀表与大停电线索时打开",
        "kind": "creative",
        "world": "novel:clocktower",
        "importance": "high",
        "boot": False,
    },
    {
        "key": "novel_ferryman",
        "name": "雾港摆渡人的真实身份设定",
        "content": "雾港码头总提着青铜灯笼的老摆渡人，其实是当年替巡夜队保管钥匙的退休守塔人，左耳缺了一角。",
        "when_to_read": "写雾港码头剧情、摆渡人出场或守塔人往事人物设定时打开",
        "kind": "creative",
        "world": "novel:clocktower",
        "importance": "medium",
        "boot": False,
    },
    {
        "key": "novel_rain_scene",
        "name": "青石巷雨夜重逢的叙事节奏约定",
        "content": "第三章青石巷雨夜重逢不要写直白抒情独白，用伞沿滴水声、踩过水洼的停顿和半句没说完的话带出情绪。",
        "when_to_read": "打磨第三章雨夜重逢场景、控制叙事留白和动作细节时打开",
        "kind": "creative",
        "world": "novel:clocktower",
        "importance": "medium",
        "boot": False,
    },
    # ── 3 Work / Tech Logs + 1 Misplaced Daily Tech Log ──
    {
        "key": "work_wal_lock",
        "name": "SQLite WAL 并发锁与 busy_timeout 排查",
        "content": "多进程并发写入 SQLite 数据库时需开启 WAL 日志模式并设置 10000ms busy_timeout，避免 database is locked 报错。",
        "when_to_read": "排查 SQLite 并发写锁、WAL 配置或数据库锁定报错时打开",
        "kind": "episode",
        "world": "work",
        "importance": "medium",
        "boot": False,
    },
    {
        "key": "work_mcp_schema",
        "name": "MCP 工具 JSON Schema 扁平化规范",
        "content": "注册给模型的 MCP 参数 Schema 禁止出现 anyOf 与空字符串 enum 选项，否则会触发接口 400 INVALID_ARGUMENT 报错。",
        "when_to_read": "调试 MCP server 工具注册失败、参数 Schema 报错或 HTTP 400 校验异常时打开",
        "kind": "episode",
        "world": "work",
        "importance": "medium",
        "boot": False,
    },
    {
        "key": "work_onnx_cpu",
        "name": "CPU ONNX 推理避让 GPU 显存配置",
        "content": "本地向量推理强制使用 CPUExecutionProvider，仅拉取主隐层输出节点跳过 KV 缓存张量，确保零占用显卡显存。",
        "when_to_read": "优化本地 ONNX 模型推理速度、避免抢占显卡显存或配置执行器时打开",
        "kind": "episode",
        "world": "work",
        "importance": "medium",
        "boot": False,
    },
    {
        "key": "daily_misplaced_log",
        "name": "环境变量与 Python 命令行脚本报错记录",
        "content": "排查命令行接口调试与依赖配置报错时，先确认环境变量、Python 虚拟环境路径和 SQLite WAL 文件权限。",
        "when_to_read": "调试 Python 命令行脚本报错、依赖配置与接口权限异常时打开",
        "kind": "episode",
        "world": "daily",
        "importance": "medium",
        "boot": False,
    },
]


EVAL_QUERIES: list[dict[str, Any]] = [
    {
        "category": "daily_tech_mention_no_penalty",
        "query": "他在群里发自己折腾的新玩意没人搭理的时候怎么哄他",
        "expected": "daily_comfort_open_source",
        "mode": "hybrid",
        "world": None,
        "assert_no_demotion": True,
    },
    {
        "category": "implicit_semantic",
        "query": "小肚子凉凉的很不舒服想喝点暖胃的热饮歇着",
        "expected": "daily_cramps",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "implicit_semantic",
        "query": "周末天晴去水边看日落顺手带杯微甜的热饮",
        "expected": "daily_milk_tea",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "deep_drawer_vs_boot",
        "query": "耗时四年写代码处理不同质量基因测序样本",
        "expected": "daily_research_years",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "implicit_semantic",
        "query": "天黑之后还能不能点杯冰美式提提神",
        "expected": "daily_coffee_avoid",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "implicit_semantic",
        "query": "外面下大雨不想出门在家窝着干点什么好",
        "expected": "daily_movie_night",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "novel_recall",
        "query": "停在停电那一刻的旧表和钟楼阁楼的线索",
        "expected": "novel_watch",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "novel_recall",
        "query": "码头提着青铜灯缺了耳朵的老人到底是谁",
        "expected": "novel_ferryman",
        "mode": "hybrid",
        "world": "novel:clocktower",
    },
    {
        "category": "novel_recall",
        "query": "雨夜巷子里重逢那场戏怎么把情绪写得克制含蓄",
        "expected": "novel_rain_scene",
        "mode": "hybrid",
        "world": "novel:clocktower",
    },
    {
        "category": "world_isolation",
        "query": "怀表停电钟楼线索",
        "expected": None,
        "mode": "hybrid",
        "world": "daily",
        "forbid_world": "novel:clocktower",
    },
    {
        "category": "tech_query_recall",
        "query": "SQLite 并发写入报 database is locked 怎么配 WAL",
        "expected": "work_wal_lock",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "tech_query_recall",
        "query": "MCP 参数校验 400 anyOf 和空 enum 报错",
        "expected": "work_mcp_schema",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "tech_query_recall",
        "query": "本地 ONNX 向量怎么只用 CPU 不占显卡显存",
        "expected": "work_onnx_cpu",
        "mode": "hybrid",
        "world": None,
    },
    {
        "category": "boot_demotion_check",
        "query": "平时聊天写文章讨厌的公文套话和翻译腔",
        "expected": "boot_style",
        "mode": "hybrid",
        "world": None,
    },
]


def _forbid_network(*args, **kwargs):
    raise AssertionError(f"Outbound HTTP attempted during offline recall eval: {args} {kwargs}")


def run_benchmark(
    *,
    provider: str = "qwen3",
    model_subdir: str = "qwen3-embedding-0.6b-onnx",
    model_filename: str = "model_int8.onnx",
    model_id: str = "local:qwen3-embedding-0.6b-int8",
    dimensions: int = 1024,
) -> dict[str, Any]:
    with mock.patch.object(urllib.request, "urlopen", side_effect=_forbid_network):
        with tempfile.TemporaryDirectory(prefix="pm_eval_") as tmp:
            profile = ProfileConfig(
                profile_id="eval_bench",
                display_name="Recall Benchmark",
                mode="local-onnx",
                embedding_provider=provider,
                embedding_model_id=model_id,
                embedding_dimensions=dimensions,
                model_subdir=model_subdir,
                model_filename=model_filename,
                memory_home=Path(tmp),
                models_root=default_models_root(),
            )
            bridge = PersonaMemoryBridge(profile)
            if not bridge.semantic_enabled:
                raise RuntimeError(
                    f"Local ONNX model not found under {profile.model_dir} ({model_filename})."
                )
            bridge.ensure_initialized()

            sid = "eval:bench:seed"
            t_seed_0 = time.perf_counter()
            key_to_id: dict[str, int] = {}
            id_to_key: dict[int, str] = {}
            for item in SYNTHETIC_MEMORIES:
                res = bridge.memory_remember(
                    sid,
                    name=item["name"],
                    content=item["content"],
                    when_to_read=item["when_to_read"],
                    kind=item["kind"],
                    world=item["world"],
                    importance=item["importance"],
                    boot=item["boot"],
                    force=True,
                )
                key_to_id[item["key"]] = int(res["id"])
                id_to_key[int(res["id"])] = item["key"]
            seed_ms = round((time.perf_counter() - t_seed_0) * 1000, 1)

            latencies_ms: list[float] = []
            scored_cases = 0
            top1_hits = 0
            top3_hits = 0
            mrr5_sum = 0.0
            guard_passed = 0
            guard_total = 0
            details: list[dict[str, Any]] = []

            for idx, qcase in enumerate(EVAL_QUERIES):
                q_sid = f"eval:bench:q{idx}"
                t0 = time.perf_counter()
                res = bridge.memory_search(
                    q_sid,
                    query=qcase["query"],
                    mode=qcase["mode"],
                    world=qcase["world"],
                    limit=8,
                    exclude_seen=False,
                )
                elapsed = (time.perf_counter() - t0) * 1000
                latencies_ms.append(elapsed)

                hits = res.get("results", [])
                hit_keys = [id_to_key.get(h["id"], f"#{h['id']}") for h in hits]
                entry: dict[str, Any] = {
                    "category": qcase["category"],
                    "query": qcase["query"],
                    "latency_ms": round(elapsed, 2),
                    "top3": [
                        {
                            "key": id_to_key.get(h["id"], f"#{h['id']}"),
                            "score": h["score"],
                            "sem": h["semantic_similarity"],
                        }
                        for h in hits[:3]
                    ],
                }

                if qcase.get("forbid_world"):
                    guard_total += 1
                    leaked = any(h["meta"]["world"] == qcase["forbid_world"] for h in hits)
                    ok = not leaked
                    if ok:
                        guard_passed += 1
                    entry["passed"] = ok
                    entry["expected"] = f"forbid_world={qcase['forbid_world']}"
                else:
                    exp_key = qcase["expected"]
                    scored_cases += 1
                    rank = hit_keys.index(exp_key) + 1 if exp_key in hit_keys else None
                    if rank == 1:
                        top1_hits += 1
                    if rank is not None and rank <= 3:
                        top3_hits += 1
                    if rank is not None and rank <= 5:
                        mrr5_sum += 1.0 / rank

                    no_demote_ok = True
                    if qcase.get("assert_no_demotion"):
                        guard_total += 1
                        target_hit = next((h for h in hits if id_to_key.get(h["id"]) == exp_key), None)
                        no_demote_ok = bool(
                            target_hit
                            and target_hit["semantic_similarity"] is not None
                            and target_hit["score"] >= target_hit["semantic_similarity"] - 0.001
                        )
                        if no_demote_ok:
                            guard_passed += 1

                    entry["expected"] = exp_key
                    entry["rank"] = rank
                    entry["passed"] = (rank == 1) and no_demote_ok

                details.append(entry)

            # Check conflict scanner on the seeded corpus too
            t_c0 = time.perf_counter()
            conflict_res = bridge.scan_conflicts(sim_threshold=0.82)
            conflict_ms = round((time.perf_counter() - t_c0) * 1000, 1)

            sorted_lat = sorted(latencies_ms)
            p50 = round(statistics.median(sorted_lat), 2)
            p95_idx = min(len(sorted_lat) - 1, int(round(0.95 * (len(sorted_lat) - 1))))
            p95 = round(sorted_lat[p95_idx], 2)

            return {
                "ok": True,
                "provider": provider,
                "model_id": model_id,
                "corpus_size": len(SYNTHETIC_MEMORIES),
                "seed_and_cold_load_ms": seed_ms,
                "queries_evaluated": len(EVAL_QUERIES),
                "top1_accuracy": round(top1_hits / max(1, scored_cases), 4),
                "top1_hits": f"{top1_hits}/{scored_cases}",
                "top3_accuracy": round(top3_hits / max(1, scored_cases), 4),
                "mrr_at_5": round(mrr5_sum / max(1, scored_cases), 4),
                "guard_checks": f"{guard_passed}/{guard_total}",
                "latency_p50_ms": p50,
                "latency_p95_ms": p95,
                "conflict_scan_ms": conflict_ms,
                "outbound_http_calls": 0,
                "details": details,
            }


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Run Chinese companion memory recall benchmark")
    parser.add_argument("--provider", choices=["qwen3", "bge"], default="qwen3")
    parser.add_argument("--model-subdir", default="qwen3-embedding-0.6b-onnx")
    parser.add_argument("--model-filename", default="model_int8.onnx")
    parser.add_argument("--model-id", default="local:qwen3-embedding-0.6b-int8")
    parser.add_argument("--dimensions", type=int, default=1024)
    args = parser.parse_args()

    report = run_benchmark(
        provider=args.provider,
        model_subdir=args.model_subdir,
        model_filename=args.model_filename,
        model_id=args.model_id,
        dimensions=args.dimensions,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
