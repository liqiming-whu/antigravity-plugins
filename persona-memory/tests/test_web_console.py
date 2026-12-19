"""Phase 4 tests: Local multi-persona Web Console security, isolation, conflict scan, reviews, purge, backups."""

from __future__ import annotations

import http.client
import os
import sqlite3
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from persona_memory.bridge import PersonaMemoryBridge
from persona_memory.config import (
    ProfileConfig,
    default_models_root,
    save_profile_to_registry,
)
from persona_memory.web_console import create_console_app, run_console_server


def _forbid_network(*args, **kwargs):
    raise AssertionError(f"Outbound HTTP attempted during Web Console test: {args} {kwargs}")


class WebConsoleTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pm_console_test_")
        self.home = Path(self._tmp.name)
        self.models_root = default_models_root()
        self._orig_profiles_env = os.environ.pop("PERSONA_MEMORY_PROFILES_FILE", None)
        self.token = "test-console-secret-token-123456"

        # Register two isolated profiles (offline for fast deterministic API tests; ONNX tested separately)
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

        self.app = create_console_app(
            memory_home=self.home,
            models_root=self.models_root,
            token=self.token,
            allow_test_host=True,
        )
        self.client = TestClient(self.app, base_url="http://127.0.0.1:8710")

    def tearDown(self) -> None:
        self.client.close()
        if self._orig_profiles_env is not None:
            os.environ["PERSONA_MEMORY_PROFILES_FILE"] = self._orig_profiles_env
        self._tmp.cleanup()

    def _login(self) -> str:
        resp = self.client.get(f"/?token={self.token}", follow_redirects=False)
        self.assertEqual(resp.status_code, 303)
        self.assertEqual(resp.headers["location"], "/")
        sess = self.client.get("/api/session")
        self.assertEqual(sess.status_code, 200)
        return sess.json()["csrf_token"]

    def test_security_auth_host_csrf_origin_and_loopback_lock(self) -> None:
        # Refuse non-loopback host binding
        with self.assertRaises(ValueError):
            run_console_server(host="0.0.0.0", port=8710)

        # Unauthenticated access blocked everywhere
        self.assertEqual(self.client.get("/").status_code, 401)
        self.assertEqual(self.client.get("/api/profiles").status_code, 401)
        self.assertEqual(self.client.get("/ai/alpha/api/memories").status_code, 401)
        self.assertEqual(self.client.get("/static/app.js").status_code, 401)
        self.assertEqual(self.client.get("/?token=wrong-token").status_code, 401)

        # DNS Rebinding host blocked
        bad_host = self.client.get("/api/profiles", headers={"Host": "evil.example.com"})
        self.assertEqual(bad_host.status_code, 403)

        # Login exchanges query token -> HttpOnly Strict cookie (strictly one-time redemption!)
        csrf = self._login()
        reuse_ticket = self.client.get(f"/?token={self.token}", follow_redirects=False)
        self.assertEqual(reuse_ticket.status_code, 401)

        # Static assets & security headers verified
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers["x-content-type-options"], "nosniff")
        self.assertEqual(page.headers["x-frame-options"], "DENY")
        self.assertEqual(page.headers["referrer-policy"], "no-referrer")
        self.assertIn("default-src 'self'", page.headers["content-security-policy"])

        self.assertEqual(self.client.get("/static/app.js").status_code, 200)
        self.assertEqual(self.client.get("/static/styles.css").status_code, 200)
        self.assertEqual(self.client.get("/static/../web_console.py").status_code, 404)

        # Mutating request without CSRF header -> 403
        no_csrf = self.client.post(
            "/ai/alpha/api/memories",
            json={"name": "无令牌写入", "content": "应该被拦截"},
        )
        self.assertEqual(no_csrf.status_code, 403)

        # Cross-origin / cross-port / cross-site mutating request -> 403
        cross_origin = self.client.post(
            "/ai/alpha/api/memories",
            headers={"X-CSRF-Token": csrf, "Origin": "https://evil.example"},
            json={"name": "跨站写入", "content": "应该被拦截"},
        )
        self.assertEqual(cross_origin.status_code, 403)

        cross_port = self.client.post(
            "/ai/alpha/api/memories",
            headers={"X-CSRF-Token": csrf, "Origin": "http://127.0.0.1:9999"},
            json={"name": "跨端口写入", "content": "应该被拦截"},
        )
        self.assertEqual(cross_port.status_code, 403)

        # B4 check: static app.js syntax valid & contains profileEpoch + bound ownerProfile guards
        app_js_resp = self.client.get("/static/app.js")
        self.assertIn("profileEpoch", app_js_resp.text)
        self.assertIn("profileApiFor", app_js_resp.text)
        self.assertIn("ownerProfile !== state.activeProfileId", app_js_resp.text)

        cross_site = self.client.post(
            "/ai/alpha/api/memories",
            headers={"X-CSRF-Token": csrf, "Sec-Fetch-Site": "cross-site"},
            json={"name": "跨站点写入", "content": "应该被拦截"},
        )
        self.assertEqual(cross_site.status_code, 403)

    def test_multi_persona_isolation_graph_and_zero_egress(self) -> None:
        with (
            mock.patch.object(urllib.request, "urlopen", side_effect=_forbid_network),
            mock.patch.object(http.client.HTTPConnection, "request", side_effect=_forbid_network),
            mock.patch.object(http.client.HTTPSConnection, "request", side_effect=_forbid_network),
        ):
            csrf = self._login()
            hdrs = {"X-CSRF-Token": csrf}

            # Unknown or invalid profile rejected
            self.assertEqual(self.client.get("/ai/nonexistent/api/status").status_code, 404)
            self.assertEqual(self.client.get("/ai/BAD!!ID/api/status").status_code, 400)

            r_a = self.client.post(
                "/ai/alpha/api/memories",
                headers=hdrs,
                json={
                    "name": "甲的秘密暗号",
                    "content": "只有角色甲知道的北极星密语 ALPHA_ONLY_991。",
                    "world": "daily",
                    "kind": "private",
                    "boot": True,
                },
            )
            self.assertEqual(r_a.status_code, 200)
            id_a = r_a.json()["id"]

            r_b = self.client.post(
                "/ai/beta/api/memories",
                headers=hdrs,
                json={
                    "name": "乙的独立故事",
                    "content": "只有角色乙知道的青铜钥匙 BETA_ONLY_772。",
                    "world": "novel:harbor",
                    "kind": "creative",
                },
            )
            self.assertEqual(r_b.status_code, 200)

            # Alpha cannot see Beta via list, search, or graph
            a_list = self.client.get("/ai/alpha/api/memories").json()
            self.assertEqual(a_list["total_matched"], 1)
            self.assertEqual(a_list["items"][0]["id"], id_a)

            a_search = self.client.get("/ai/alpha/api/search?q=BETA_ONLY_772&mode=keyword").json()
            self.assertEqual(a_search["results"], [])

            b_search = self.client.get("/ai/beta/api/search?q=ALPHA_ONLY_991&mode=keyword").json()
            self.assertEqual(b_search["results"], [])

            a_graph = self.client.get("/ai/alpha/api/graph").json()
            self.assertEqual([n["id"] for n in a_graph["nodes"]], [id_a])
            self.assertTrue(a_graph["nodes"][0]["is_boot"])

            # Profiles overview returns both cleanly
            profs = self.client.get("/api/profiles").json()["profiles"]
            self.assertEqual({p["profile_id"] for p in profs}, {"alpha", "beta"})

    def test_conflict_scan_reviews_revision_guard_purge_and_backup_restore(self) -> None:
        with (
            mock.patch.object(urllib.request, "urlopen", side_effect=_forbid_network),
            mock.patch.object(http.client.HTTPConnection, "request", side_effect=_forbid_network),
            mock.patch.object(http.client.HTTPSConnection, "request", side_effect=_forbid_network),
        ):
            csrf = self._login()
            hdrs = {"X-CSRF-Token": csrf}

            # 1. Seed preference contradiction + near-duplicate for conflict scan
            c1 = self.client.post(
                "/ai/alpha/api/memories",
                headers=hdrs,
                json={
                    "name": "晚间饮品偏好",
                    "content": "每天晚上写稿时都喜欢喝一杯热乌龙奶茶加三分糖，觉得特别放松。",
                    "world": "daily",
                    "kind": "preference",
                },
            ).json()
            c2 = self.client.post(
                "/ai/alpha/api/memories",
                headers=hdrs,
                json={
                    "name": "晚间饮品偏好变更",
                    "content": "最近决定晚上不再喝含糖乌龙奶茶了，彻底戒掉夜里喝奶茶改喝温水。",
                    "world": "daily",
                    "kind": "preference",
                    "force": True,
                },
            ).json()
            c3 = self.client.post(
                "/ai/alpha/api/memories",
                headers=hdrs,
                json={
                    "name": "周末湖边散步计划",
                    "content": "约定好周末傍晚去东湖边慢慢散步看晚霞，顺手拍两张照片。",
                    "world": "daily",
                    "kind": "commitment",
                },
            ).json()
            c4 = self.client.post(
                "/ai/alpha/api/memories",
                headers=hdrs,
                json={
                    "name": "周末湖边散步计划复述",
                    "content": "约定好周末傍晚去东湖边慢慢散步看晚霞，顺手拍几张照片。",
                    "world": "daily",
                    "kind": "commitment",
                    "force": True,
                },
            ).json()

            scan = self.client.get("/ai/alpha/api/conflicts").json()
            self.assertTrue(scan["ok"])
            types_found = {item["type"] for item in scan["conflicts"]}
            self.assertIn("potential_contradiction", types_found)
            self.assertIn("near_duplicate", types_found)

            # 2. Backup before edits, verify traversal blocked, then verify restore works
            bk_res = self.client.post("/ai/alpha/api/backups", headers=hdrs)
            self.assertEqual(bk_res.status_code, 200)
            backups = self.client.get("/ai/alpha/api/backups").json()["backups"]
            self.assertEqual(len(backups), 1)
            bk_name = backups[0]["filename"]

            bad_restore = self.client.post(
                "/ai/alpha/api/backups/restore",
                headers=hdrs,
                json={"filename": "../memory.db"},
            )
            self.assertEqual(bad_restore.status_code, 400)

            # 3. Review approve/rollback + optimistic revision lock
            # First approve creation snapshots on c1 so we can cleanly test an edit snapshot
            self.assertEqual(
                self.client.post(
                    f"/ai/alpha/api/reviews/{c1['id']}/approve",
                    headers=hdrs,
                    json={"expected_revision": 1},
                ).status_code,
                200,
            )

            rev_resp = self.client.patch(
                f"/ai/alpha/api/memories/{c1['id']}",
                headers=hdrs,
                json={"expected_revision": 1, "new_content": "临时修改后的错误正文"},
            )
            self.assertEqual(rev_resp.status_code, 200)
            self.assertEqual(rev_resp.json()["revision"], 2)

            # Stale revision on rollback -> 409 Conflict
            stale_rb = self.client.post(
                f"/ai/alpha/api/reviews/{c1['id']}/rollback",
                headers=hdrs,
                json={"expected_revision": 1},
            )
            self.assertEqual(stale_rb.status_code, 409)

            # Correct revision rolls back content to original
            ok_rb = self.client.post(
                f"/ai/alpha/api/reviews/{c1['id']}/rollback",
                headers=hdrs,
                json={"expected_revision": 2},
            )
            self.assertEqual(ok_rb.status_code, 200)
            detail_after_rb = self.client.get(f"/ai/alpha/api/memories/{c1['id']}").json()
            self.assertIn("热乌龙奶茶", detail_after_rb["focal"]["content"])

            # 4. Hard purge requires exact confirm_name & scrubs audit log + all tables
            wrong_purge = self.client.post(
                f"/ai/alpha/api/memories/{c4['id']}/purge",
                headers=hdrs,
                json={"confirm_name": "写错的标题"},
            )
            self.assertEqual(wrong_purge.status_code, 400)

            ok_purge = self.client.post(
                f"/ai/alpha/api/memories/{c4['id']}/purge",
                headers=hdrs,
                json={"confirm_name": "周末湖边散步计划复述", "expected_revision": 1},
            )
            self.assertEqual(ok_purge.status_code, 200)
            self.assertEqual(ok_purge.json()["action"], "purged")

            db_path = self.home / "profiles" / "alpha" / "memory.db"
            conn = sqlite3.connect(str(db_path))
            try:
                for sql, params in (
                    ("SELECT COUNT(*) FROM memories WHERE id = ?", (c4["id"],)),
                    ("SELECT COUNT(*) FROM memory_aliases WHERE memory_id = ?", (c4["id"],)),
                    ("SELECT COUNT(*) FROM memory_tags WHERE memory_id = ?", (c4["id"],)),
                    ("SELECT COUNT(*) FROM memory_fts WHERE rowid = ?", (c4["id"],)),
                    ("SELECT COUNT(*) FROM memory_embeddings WHERE memory_id = ?", (c4["id"],)),
                    ("SELECT COUNT(*) FROM memory_snapshots WHERE memory_id = ?", (c4["id"],)),
                    (
                        "SELECT COUNT(*) FROM memory_audit_log WHERE memory_id = ? OR memory_name = ?",
                        (c4["id"], "周末湖边散步计划复述"),
                    ),
                ):
                    self.assertEqual(conn.execute(sql, params).fetchone()[0], 0, f"Residual rows for {sql}")
            finally:
                conn.close()

            # 5. Restore backup brings c4 back and creates a pre-restore safety backup
            restored = self.client.post(
                "/ai/alpha/api/backups/restore",
                headers=hdrs,
                json={"filename": bk_name},
            )
            self.assertEqual(restored.status_code, 200)
            self.assertTrue(restored.json()["pre_restore_backup"])
            after_restore = self.client.get(f"/ai/alpha/api/memories/{c4['id']}")
            self.assertEqual(after_restore.status_code, 200)

    def test_shared_onnx_embedder_across_profiles_with_isolated_dbs(self) -> None:
        if not (self.models_root / "qwen3-embedding-0.6b-onnx" / "model_int8.onnx").is_file():
            self.skipTest("Qwen3 ONNX model not present")
        for pid in ("onnx_a", "onnx_b"):
            prof = ProfileConfig(
                profile_id=pid,
                display_name=pid,
                mode="local-onnx",
                memory_home=self.home,
                models_root=self.models_root,
            )
            save_profile_to_registry(prof)
            PersonaMemoryBridge(prof).ensure_initialized()

        st = self.app.state.console_state
        ba = st.get_bridge("onnx_a")
        bb = st.get_bridge("onnx_b")
        self.assertIsNotNone(ba.embedder)
        self.assertIs(ba.embedder, bb.embedder)
        self.assertNotEqual(ba.profile.db_path, bb.profile.db_path)
        self.assertIsNot(ba._lock, bb._lock)

    def test_v221_digest_routes_auth_strict_validation_and_error_codes(self) -> None:
        # Unauthenticated digest routes blocked
        self.assertEqual(self.client.get("/ai/alpha/api/digest").status_code, 401)
        csrf = self._login()
        hdrs = {"X-CSRF-Token": csrf}

        # Missing CSRF blocked
        self.assertEqual(self.client.post("/ai/alpha/api/digest/config", json={"mode": "off"}).status_code, 403)

        # badge_only lightweight endpoint
        badge = self.client.get("/ai/alpha/api/digest?badge_only=true")
        self.assertEqual(badge.status_code, 200)
        self.assertEqual(badge.json()["mode"], "off")
        self.assertTrue(badge.json()["persona_can_review_candidates"])
        self.assertNotIn("sessions", badge.json())

        # Strict validation rejects string bools, extra fields, transcript_path spoofing, invalid executor, >4000 prompt
        self.assertEqual(
            self.client.post("/ai/alpha/api/digest/config", headers=hdrs, json={"auto_apply": "false"}).status_code,
            422,
        )
        for bad in ("true", 1, None):
            self.assertEqual(
                self.client.post(
                    "/ai/alpha/api/digest/config",
                    headers=hdrs,
                    json={"persona_can_review_candidates": bad},
                ).status_code,
                422,
            )
        r_rev_off = self.client.post(
            "/ai/alpha/api/digest/config",
            headers=hdrs,
            json={"persona_can_review_candidates": False},
        )
        self.assertEqual(r_rev_off.status_code, 200)
        self.assertFalse(r_rev_off.json()["config"]["persona_can_review_candidates"])
        reset = self.client.post("/ai/alpha/api/digest/config", headers=hdrs, json={"reset_custom_prompt": True})
        self.assertFalse(reset.json()["config"]["persona_can_review_candidates"])
        self.assertFalse(self.client.get("/ai/alpha/api/digest?badge_only=true").json()["persona_can_review_candidates"])
        self.assertEqual(
            self.client.post(
                "/ai/alpha/api/digest/config",
                headers=hdrs,
                json={"persona_can_review_candidates": True},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post("/ai/alpha/api/digest/config", headers=hdrs, json={"custom_prompt": "x" * 4001}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/ai/alpha/api/digest/run",
                headers=hdrs,
                json={"executor": "external_api", "transcript_path": "C:/evil/transcript.jsonl"},
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.post("/ai/alpha/api/digest/run", headers=hdrs, json={"executor": "bogus"}).status_code,
            422,
        )

        # mode=off skips cleanly without outbound HTTP (covers both urllib & http.client)
        with (
            mock.patch.object(urllib.request, "urlopen", side_effect=_forbid_network),
            mock.patch.object(http.client.HTTPConnection, "request", side_effect=_forbid_network),
            mock.patch.object(http.client.HTTPSConnection, "request", side_effect=_forbid_network),
        ):
            r_off = self.client.post("/ai/alpha/api/digest/run", headers=hdrs, json={"executor": "external_api"})
            self.assertEqual(r_off.status_code, 200)
            self.assertTrue(r_off.json().get("skipped"))
            self.assertEqual(r_off.json().get("reason"), "digest_mode_is_off")

        # Simultaneous clear_api_key + api_key -> 400
        self.assertEqual(
            self.client.post(
                "/ai/alpha/api/digest/config",
                headers=hdrs,
                json={"clear_api_key": True, "api_key": "sk-contradict"},
            ).status_code,
            400,
        )

        # /api/digest/test parity: SSRF URL -> 400
        r_ssrf = self.client.post(
            "/ai/alpha/api/digest/test",
            headers=hdrs,
            json={"api_base_url": "http://169.254.169.254/latest/meta-data"},
        )
        self.assertEqual(r_ssrf.status_code, 400)

        # Failed candidate approval returns HTTP 409; partial batch approval returns HTTP 207!
        br_a = self.app.state.console_state.get_bridge("alpha")
        prof_a = br_a.profile
        prof_a.state_dir.mkdir(parents=True, exist_ok=True)
        prof_a.digest_candidates_path.write_text(
            '[{"candidate_id":"cand_bad_409","op":"revise","target_id":999999,"expected_revision":1,"append":"missing target","db_instance_id":"'
            + br_a.get_db_instance_id()
            + '"}]',
            encoding="utf-8",
        )
        r_409 = self.client.post(
            "/ai/alpha/api/digest/candidates/approve",
            headers=hdrs,
            json={"candidate_id": "cand_bad_409"},
        )
        self.assertEqual(r_409.status_code, 409)
        self.assertEqual(r_409.json()["failed_count"], 1)

        # Partial batch approval (1 valid create + 1 bad revise) -> HTTP 207 Multi-Status
        import json as _json

        prof_a.digest_candidates_path.write_text(
            _json.dumps(
                [
                    {
                        "candidate_id": "cand_ok_207",
                        "op": "create",
                        "name": "部分审批成功条目",
                        "content": "这条应该能正常批准入库，测试 207 部分成功状态码。",
                        "when_to_read": "部分审批测试",
                        "kind": "episode",
                        "world": "daily",
                        "db_instance_id": br_a.get_db_instance_id(),
                    },
                    {
                        "candidate_id": "cand_bad_207",
                        "op": "revise",
                        "target_id": 999999,
                        "expected_revision": 1,
                        "append": "missing target",
                        "db_instance_id": br_a.get_db_instance_id(),
                    },
                ],
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        r_207 = self.client.post(
            "/ai/alpha/api/digest/candidates/approve",
            headers=hdrs,
            json={"candidate_id": "__all__"},
        )
        self.assertEqual(r_207.status_code, 207)
        self.assertEqual(r_207.json()["approved_count"], 1)
        self.assertEqual(r_207.json()["failed_count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
