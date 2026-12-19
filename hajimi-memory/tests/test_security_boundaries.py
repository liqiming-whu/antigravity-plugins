"""Negative cases use only synthetic secrets, profiles, backups and path fixtures."""

import concurrent.futures
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_hajimi_memory import _call_tool, _init_ui, _make_service
from server.app_server import (APP_RPC_ACTIONS, APP_ONLY_TOOLS, PANEL_APP_MIME_TYPE, PUBLIC_TOOLS_WITH_UI,
                               HajimiAppServer, detect_client_ui_support)
from server.jobs import HajimiReadOnlyIpcServer
from server.policy import (ConfirmTokenStore, PolicyError, assert_model_may_use_external_endpoint,
                           load_authorized_endpoint_manifest)
from server.runtime_config import (RuntimeConfigError, build_hajimi_runtime_config, resolve_hajimi_memory_home,
                                   resolve_verified_workspace_file)
from server.service import HajimiMemoryService
from persona_memory.config import load_digest_api_key, load_digest_config


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.s, self.app = _make_service(self.root)
        self.rt = self.s.runtime
        self.db = self.rt.profile.db_path
        _init_ui(self.app)

    def rpc(self, action, **kwargs):
        return _call_tool(self.app, "hajimi_app_rpc", {"action": action, "payload": kwargs})

    def create(self, name="fixture", **kwargs):
        return self.s.memory_remember("test", name=name, content="Body " + name, when_to_read="cue " + name,
                                      force=True, **kwargs)["id"]

    def purge(self, mid, svc=None):
        svc = svc or self.s
        args = {"id_or_name": str(mid)}
        token = svc.memory_purge(**args)["confirm_token"]
        return svc.memory_purge(**args, confirm_token=token)

    def restore(self, filename):
        spec = {"action": "backup_restore", "backup_filename": filename}
        return self.s.maintain(**spec, confirm_token=self.s.maintain(**spec)["confirm_token"])

    def test_isolation_registry_and_aliases(self):
        fake = self.root / "decoy"
        env = {"PERSONA_MEMORY_HOME": str(fake), "PERSONA_MEMORY_PROFILES_FILE": str(fake / "profiles.json"),
               "PLUGIN_DATA": str(self.root / "inert")}
        with patch.dict(os.environ, env):
            rt = build_hajimi_runtime_config(explicit_home=self.root / "exclusive", mode_override="offline")
            rt.ensure_dirs_and_registry()
            self.assertTrue((rt.memory_home / "profiles.json").is_file())
            self.assertFalse(fake.exists())
            self.assertEqual(os.environ["PERSONA_MEMORY_PROFILES_FILE"], env["PERSONA_MEMORY_PROFILES_FILE"])
        for bad in ("", "relative", str(fake / "nested"), str(fake), str(self.root / "AGENT-~1" / "x"),
                    str(self.root / "part." / "x"), str(self.root / "data:ads"), str(self.root / "CON.txt"),
                    str(self.root / ".GEMINI" / "CONFIG" / "Agent-Data" / "x")):
            with self.subTest(path=bad), self.assertRaises(RuntimeConfigError):
                resolve_hajimi_memory_home(env={**env, "HAJIMI_MEMORY_HOME": bad}, home_dir=self.root)
        cfg = self.rt.memory_home / "profiles.json"
        other = self.root / "link.json"
        os.link(cfg, other)
        with self.assertRaises(RuntimeConfigError):
            resolve_hajimi_memory_home(explicit_home=self.rt.memory_home)

    def test_workspace_syntax_and_physical_links(self):
        ws, other = self.root / "ws", self.root / "other"
        ws.mkdir()
        other.mkdir()
        good = ws / "中文 space.py"
        good.write_bytes(b"pass")
        outside = other / "outside.py"
        outside.write_bytes(b"pass")
        alias = ws / "alias"
        if os.name == "nt":
            # NTFS junctions need no developer-mode symlink privilege.
            subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                            "New-Item -ItemType Junction -Path $env:HJM_LINK -Target $env:HJM_OUT | Out-Null"],
                           env={**os.environ, "HJM_LINK": str(alias), "HJM_OUT": str(other)}, check=True)
            self.assertTrue(alias.is_junction())
        else:
            alias.symlink_to(other, target_is_directory=True)
        self.assertTrue(resolve_verified_workspace_file(good.as_uri(), (ws,))["openable"])
        with self.assertRaises(RuntimeConfigError):
            resolve_hajimi_memory_home(explicit_home=alias / "new", env={})
        os.link(outside, ws / "hard.py")
        cases = ["alias/outside.py", "hard.py", "alias", "file:////server/share/x", "x%252e%252e/x", "a%00b",
                 "C:relative", r"\\?\C:\test", "CON", "x:stream", str(other), str(other / "outside.py")]
        try:
            (ws / "sym.py").symlink_to(outside)
            cases.append("sym.py")
        except OSError:
            pass
        for value in cases:
            res = resolve_verified_workspace_file(value, (ws,))
            self.assertFalse(res["openable"], value)
            self.assertIsNone(res["uri"])

    def test_protected_rotation_no_key_or_status_oracle(self):
        url = "http://127.0.0.1:19320/v1"
        old, new = "localFixture85-supersecret-A91Z", "localFixture42-rotated-Z99Y"
        for key in (old, new):
            err, result = self.rpc("config_set_digest", mode="external_api", api_base_url=url, api_key=key)
            self.assertFalse(err, result)
            self.assertNotIn(key, str(result))
        self.assertEqual(load_digest_api_key(self.rt.profile, target_url=url), new)
        for file in (self.rt.profile.digest_secrets_path, self.rt.profile.digest_redaction_keys_path, self.rt.auth_manifest_path):
            if os.name == "nt":
                physical = Path(str(file)).read_text(encoding="utf8")
                self.assertIn("dpapi_blob", physical)
                self.assertNotIn(old, physical)
                self.assertNotIn(new, physical)
                check = (
                    "$ErrorActionPreference=\x27Stop\x27; $acl=[IO.File]::GetAccessControl($env:HJM_FILE); "
                    "$user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
                    "if (!$acl.AreAccessRulesProtected -or $acl.Access.Count -ne 1 -or "
                    "$acl.Access[0].IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $user) "
                    "{exit 1}"
                )
                subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check],
                               env={**os.environ, "HJM_FILE": str(file)}, check=True)
        for name in ("api_key", "clear_api_key", "API_KEY", "api_base_url", "secrets", "apiKey", "api_key_masked"):
            bad, body = _call_tool(self.app, "hajimi_memory_config", dict(action="set_digest", **{name: ""}))
            self.assertTrue(bad, str(body))
        with self.assertRaises(PolicyError):
            self.s.config_set_digest({"api_base_url": ""}, from_ui=False)
        for bad_url in (url + "/other", url.replace("19320", "19321")):
            with self.assertRaises(PolicyError):
                assert_model_may_use_external_endpoint(self.rt, bad_url)
        for args in (dict(action="get"), dict(action="set_digest", trigger_turns=4, max_ops=2)):
            err, status = _call_tool(self.app, "hajimi_memory_config", args)
            self.assertFalse(err, status)
            self.assertNotIn("api_key", json.dumps(status))
            self.assertNotIn("Z99Y", json.dumps(status))
        self.assertEqual(load_digest_config(self.rt.profile)["trigger_every_turns"], 4)
        self.assertEqual(load_digest_config(self.rt.profile)["max_ops_per_run"], 2)
        self.assertEqual(load_digest_api_key(self.rt.profile, target_url=url), new)
        text = f"{old} {new}"
        self.create(text)
        err, sync = self.rpc("sync_view_state", query=text, view_revision=5)
        self.assertFalse(err, sync)
        ipc = HajimiReadOnlyIpcServer(self.s.bridge, self.rt)
        with patch.object(self.s.bridge, "peek_related", return_value={"ok": True, "cards": [{"name": text}]}):
            wire = ipc.dispatch_request(json.dumps(dict(op="peek_related", query="x", auth_token=ipc.auth_token,
                                                        profile_id="hajimi")).encode())
        self.assertTrue(json.loads(wire)["ok"])
        for item in (self.s.export_markdown(), self.rt.view_state_path.read_text(encoding="utf8"), sync,
                     self.s.open_panel("test"), self.app._safe_error(ValueError(text)), wire):
            self.assertNotIn(old, str(item))
            self.assertNotIn(new, str(item))
        history = Path(str(self.rt.profile.digest_redaction_keys_path))
        history.unlink()
        with self.assertRaises(PolicyError):
            self.s.export_markdown()
        history.write_bytes(b"broken")
        for check in (self.s.export_markdown, lambda: self.s.sync_view_state("test", {"query": text})):
            with self.assertRaises(Exception):
                check()
        self.assertNotIn(old, str(self.app._safe_error(ValueError(text))))
        self.assertNotIn(new, str(self.app._safe_error(ValueError(text))))

    @unittest.skipUnless(os.name == "nt", "DPAPI and Windows ACL")
    def test_dpapi_and_acl_failure_never_publish_plaintext(self):
        url = "http://127.0.0.1:17777"
        for where, kwargs in (("server.policy.dpapi_protect_bytes", {"return_value": None}),
                              ("server.runtime_config.dpapi_protect_bytes", {"return_value": None}),
                              ("server.runtime_config.restrict_secret_file_acl", {"side_effect": OSError}),
                              ("server.policy.restrict_secret_file_acl", {"side_effect": OSError})):
            with self.subTest(where=where), patch(where, **kwargs):
                self.assertTrue(self.rpc("config_set_digest", mode="external_api", api_base_url=url,
                                         api_key="synthetic-credential")[0])
                self.assertFalse(self.rt.auth_manifest_path.exists())
                self.assertFalse(self.rt.profile.digest_secrets_path.exists())
                self.assertFalse(list(self.rt.state_dir.glob("*.tmp.*")))
        self.rt.auth_manifest_path.write_text(json.dumps({"authorized_origin": url, "authorized_base_url": url}))
        with self.assertRaises(PolicyError):
            load_authorized_endpoint_manifest(self.rt)

    def test_handshake_cannot_upgrade_or_forge_panel(self):
        for ext in ({}, {"mimeTypes": ["text/html"]}, {"mimeTypes": "text/html"}, {"mimeTypes": [None]}):
            self.assertFalse(detect_client_ui_support({"capabilities": {"extensions": {"io.modelcontextprotocol/ui": ext}}}))
        params = {"clientInfo": {"name": "agy CLI"}, "capabilities": {
            "extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": [PANEL_APP_MIME_TYPE]}}}}
        self.assertFalse(detect_client_ui_support(params))
        cli = HajimiAppServer(self.s)
        _init_ui(cli, with_ui=False)
        params.pop("clientInfo")
        self.assertIn("error", cli.handle_message({"jsonrpc": "2.0", "method": "initialize", "id": 3, "params": params}))
        for app in (self.app, cli):
            err, body = _call_tool(app, "hajimi_app_rpc", {"action": "config_set_digest", "panel_token": "wrong",
                                                          "payload": {"api_base_url": "http://127.0.0.1"}})
            self.assertTrue(err)
            self.assertEqual(body["error"]["code"], "UiCapabilityRequired")
        self.assertFalse(self.rt.auth_manifest_path.exists())

    def test_all_action_fields_types_and_bounds(self):
        payload = APP_ONLY_TOOLS[0]["inputSchema"]["properties"]["payload"]
        self.assertIs(payload["additionalProperties"], False)
        self.assertEqual(payload["properties"]["file_refs"]["items"]["type"], "string")
        self.assertGreater(payload["properties"]["expected_revision"]["maximum"], 200)
        for tool in PUBLIC_TOOLS_WITH_UI:
            schema = tool["inputSchema"]
            for action in schema["properties"].get("action", {}).get("enum", [None]):
                args = {"unknown": True}
                if action:
                    args["action"] = action
                self.assertTrue(_call_tool(self.app, tool["name"], args)[0], (tool["name"], action))
        for action in APP_RPC_ACTIONS:
            self.assertTrue(self.rpc(action, unknown=True)[0], action)
        for action, payload in [
            ("revise_memory", {"memory_id": 1, "expected_revision": True}),
            ("sync_view_state", {"selected_ids": [True]}), ("build_handoff_prompt", {"memory_ids": [-1]}),
            ("list_memories", {"kind": "unknown"}), ("list_memories", {"offset": -1}), ("search", {"limit": 31}),
            ("reindex", {"force": "false"}), ("config_set_proactive", {"min_score": float("nan")}),
            ("config_set_proactive", {"max_cards": True}), ("config_set_digest", {"clear_api_key": 1}),
            ("config_set_digest", {"max_ops": 9}), ("config_set_digest", {"trigger_turns": 41}),
            ("candidates_decide", {"candidate_id": "one", "decision": "approve", "overrides": {"boot": True}}),
            ("purge_memory", {"id_or_name": "1", "memory_id": 1}), ("get_memory", {"memory_id": 2**64}),
        ]:
            self.assertTrue(self.rpc(action, **payload)[0], (action, payload))
        for tool, args in [
            ("config", {"action": "set_proactive", "min_score": -1}),
            ("config", {"action": "set_digest", "api_timeout_sec": 9}),
            ("config", {"action": "set_digest", "subagent_model": "pro"}),
            ("config", {"action": "set_digest", "min_score": .5}),
            ("maintain", {"action": "reindex", "world": "x"}), ("search", {"mode": "broken"}),
            ("read", {"ids_or_names": ["x"] * 16}), ("purge", {"id_or_name": "1", "expected_revision": True}),
        ]:
            self.assertTrue(_call_tool(self.app, "hajimi_memory_" + tool, args)[0], args)

    def test_trigger_startup_and_candidate_tampering(self):
        mid = self.create()
        db = sqlite3.connect(self.db, isolation_level=None)
        try:
            for bad in (" PRIVATE ", "\tprivate\n", "PrIvAtE", "\u3000private\u3000", "private\x00", b"private"):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("UPDATE memories SET kind=? WHERE id=?", (bad, mid))
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("INSERT INTO memories(name,kind,created_at,updated_at) VALUES('raw',?,'a','b')", (bad,))
            self.assertFalse(self.rpc("candidates_list")[0])
            row = {"candidate_id": "c1", "kind": " PrIvAtE ", "name": "hidden-fixture",
                   "content": "forbidden", "op": "create", "db_instance_id": self.s.bridge.get_db_instance_id()}
            self.rt.profile.digest_candidates_path.write_text(json.dumps({"items": [row]}))
            for action, kwargs in [("candidates_list", {}), ("config_get", {}),
                                   ("candidates_decide", {"candidate_id": "c1", "decision": "approve"})]:
                error, res = self.rpc(action, **kwargs)
                if action != "config_get":
                    self.assertTrue(error, res)
                self.assertNotIn("hidden-fixture", str(res))
            for action in ("config_set_proactive", "config_reset_shadow_stats"):
                err, res = self.rpc(action)
                self.assertFalse(err, res)
                self.assertNotIn("allow_private", str(res))
            db.execute("DROP TRIGGER trg_hajimi_no_private_update")
            db.execute("UPDATE memories SET kind=' private ', is_boot=1")
            self.rt.profile.boot_cache_path.unlink(missing_ok=True)
            with self.assertRaises(PolicyError):
                HajimiMemoryService(self.rt)
            self.assertFalse(self.rt.profile.boot_cache_path.exists())
        finally:
            db.close()

    def test_view_sessions_and_ext_prevalidation(self):
        mid = self.create(world="work", kind="reflection", project="fixture", boot=True)
        self.s.sync_view_state("a", dict(view_revision=2, query="latest"))
        self.s.sync_view_state("a", dict(view_revision=1, query="stale"))
        a = self.s.open_panel("a", memory_id=mid)
        self.assertEqual(a["panel_view_state"]["query"], "latest")
        self.assertEqual(a["db_state"]["active_memories"], 1)
        self.assertEqual(a["db_state"]["boot_count"], 1)
        self.assertTrue(a["db_state"]["db_instance_id"])
        self.assertEqual(self.s.open_panel("b")["panel_view_state"]["status"], "pending")
        self.assertEqual(HajimiMemoryService(self.rt).open_panel("a")["panel_view_state"]["status"], "pending")
        for kwargs in ({"git_commit": "invalid!"}, {"verified_at": "2026-02-30"}, {"file_refs": ["a" * 321]}):
            with self.assertRaises(ValueError):
                self.s.memory_revise("a", id_or_name=str(mid), new_content="must roll back", **kwargs)
        self.assertEqual(self.s.panel_get_memory(mid)["memory"]["content"], "Body fixture")
        md = self.s.export_markdown()["markdown"]
        self.assertIn("world=work", md)
        self.assertIn("kind=reflection", md)
        self.assertTrue(self.s.maintain(action="conflicts")["ok"])
        self.s.memory_revise("a", id_or_name=str(mid), new_content="review target")
        review = self.s.maintain(action="reviews")["items"][0]
        self.assertEqual(review["concept_id"], mid)
        self.assertTrue(review["changes"])

    def test_project_pagination_past_200(self):
        mid = self.create(project="wanted")
        db = sqlite3.connect(self.db)
        try:
            db.execute("UPDATE memories SET updated_at='1999-01-01' WHERE id=?", (mid,))
            db.executemany("INSERT INTO memories(name,content_hash,created_at,updated_at) VALUES (?,?,'2026','2026')",
                           [(f"new-{i}", f"h{i}") for i in range(202)])
            db.commit()
        finally:
            db.close()
        result = self.s.maintain(action="list", project="wanted")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["items"][0]["id"], mid)
        self.assertEqual(self.s.maintain(action="list", limit=10)["total"], 203)

    def test_concurrent_purge_repeated_restore_and_identity_reuse(self):
        early = self.s.maintain(action="backup_create")["filename"]
        ids = [self.create("record-" + str(i), aliases=[f"alias-{i}"]) for i in range(4)]
        backup = self.s.maintain(action="backup_create")["filename"]
        other = HajimiMemoryService(self.rt)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda pair: self.purge(*pair), ((ids[0], self.s), (ids[1], other))))
        self.assertEqual(sorted(r["external_tombstone_max_seq"] for r in results), [1, 2])
        self.restore(backup)
        self.purge(ids[2], other)
        for _ in range(2):
            restored = self.restore(backup)
            self.assertEqual(set(restored["tombstone_replay"]["suppressed_resurrected_ids"]), set(ids[:3]))
            self.assertEqual([r["id"] for r in other.maintain(action="list")["items"]], ids[3:])
            rows = self.s.bridge.get_purge_tombstones()
            log = json.loads(self.rt.tombstone_log_path.read_text())
            self.assertEqual(log["max_seq"], 3)
            for dbrow, entry in zip(reversed(rows), log["entries"], strict=True):
                self.assertEqual(dbrow, {k: entry[k] for k in dbrow})
        self.restore(early)
        new = self.create("not recycled")
        self.assertGreater(new, max(ids[:3]))
        self.assertEqual(self.s.bridge.get_purge_seq(), 3)

    def test_restore_alias_body_snapshot_and_audit_replay(self):
        mid = self.create("gone", aliases=["old-name"])
        backup = self.s.maintain(action="backup_create")["filename"]
        self.purge(mid)
        db = sqlite3.connect(self.rt.profile.backups_dir / backup)
        try:
            db.execute("UPDATE memories SET name='changed',content='changed',content_hash='other'")
            db.execute("INSERT INTO memories(name,content,content_hash,created_at,updated_at) VALUES('old-name','x','x','a','a')")
            db.execute("INSERT INTO memories(name,content,content_hash,created_at,updated_at) VALUES('renamed','Body gone','y','a','a')")
            db.execute("INSERT INTO memory_snapshots(memory_id,memory_name,field,original_value,created_at) VALUES (999,'orphan','content','Body gone','t')")
            db.commit()
        finally:
            db.close()
        self.restore(backup)
        with self.s.bridge._open_read_store() as store:
            for table in ("memories", "memory_snapshots", "memory_review_meta", "memory_fts"):
                self.assertEqual(store.conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
            self.assertFalse(store.conn.execute("SELECT 1 FROM memory_audit_log WHERE memory_name='gone'").fetchone())

    def test_corrupt_log_and_restore_failure_cleanup(self):
        mid = self.create()
        name = self.s.maintain(action="backup_create")["filename"]
        self.purge(mid)
        log = self.rt.tombstone_log_path.read_bytes()
        self.rt.tombstone_log_path.write_text('{"version":1,"max_seq":1,"entries":[]}')
        with self.assertRaises(PolicyError):
            self.restore(name)
        self.rt.tombstone_log_path.write_bytes(log)
        with patch.object(self.s.bridge, "restore_db", side_effect=OSError("simulated")):
            with self.assertRaises(OSError):
                self.restore(name)
        self.assertFalse(list(self.rt.profile.backups_dir.glob("hajimi-restore-stage-*")))
        self.assertTrue(self.s.maintain(action="status")["ok"])
        self.restore(name)
        self.assertEqual(self.s.maintain(action="list")["items"], [])

    def test_confirmation_binds_backup_bytes_revision_and_ttl(self):
        mid = self.create()
        token = self.s.memory_purge(id_or_name=str(mid))["confirm_token"]
        self.s.memory_revise("test", id_or_name=str(mid), append="new revision")
        with self.assertRaises(PolicyError):
            self.s.memory_purge(id_or_name=str(mid), confirm_token=token)
        name = self.s.maintain(action="backup_create")["filename"]
        target = self.rt.profile.backups_dir / name
        spec = dict(action="backup_restore", backup_filename=name)
        issued = self.s.maintain(**spec)
        data = bytearray(target.read_bytes())
        data[-1] ^= 1
        target.write_bytes(data)
        with self.assertRaises(PolicyError):
            self.s.maintain(**spec, confirm_token=issued["confirm_token"])
        store = ConfirmTokenStore(ttl_sec=.01, max_tokens=1)
        binding = dict(action="purge", target_key="1", expected_revision=1, db_instance_id="a")
        store.consume(store.issue(**binding)["confirm_token"], **binding)
        expired = store.issue(**binding)["confirm_token"]
        time.sleep(.02)
        with self.assertRaises(PolicyError):
            store.consume(expired, **binding)

    def test_late_hardlink_and_corrupt_manifest_denied(self):
        target = self.rt.profile.digest_config_path
        other = self.root / "decoy-config.json"
        other.write_text("{}", encoding="utf-8")
        os.link(other, target)
        bad, result = self.rpc("config_set_digest", mode="subagent")
        self.assertTrue(bad)
        self.assertEqual(result["error"]["code"], "UnsafeStorage")
        self.assertEqual(other.read_text(), "{}")
        target.unlink()
        if os.name == "nt":
            for value in (" ", True, {"bad": 1}):
                self.rt.auth_manifest_path.write_text(json.dumps({
                    "protected": "dpapi", "dpapi_blob": value, "authorized_origin": "https://example.invalid:443",
                    "authorized_base_url": "https://example.invalid"
                }))
                with self.assertRaises(PolicyError):
                    assert_model_may_use_external_endpoint(self.rt, "https://example.invalid")

    def test_config_mismatch_cannot_clear_bound_key(self):
        url = "http://127.0.0.1:12340/v1"
        self.s.config_set_digest({"api_base_url": url, "api_key": "fixture-original-key"}, from_ui=True)
        path = self.rt.profile.digest_config_path
        cfg = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps({**cfg, "api_base_url": url.replace("12340", "12341")}))
        before = Path(str(self.rt.profile.digest_secrets_path)).read_bytes()
        err, _ = _call_tool(self.app, "hajimi_memory_config", {"action": "set_digest", "digest_mode": "off"})
        self.assertTrue(err)
        self.assertEqual(Path(str(self.rt.profile.digest_secrets_path)).read_bytes(), before)

    def test_disabled_model_review_preserves_safe_ui_projection(self):
        self.s.config_set_digest({"persona_can_review_candidates": False}, from_ui=True)
        row = {"candidate_id": "stale1", "name": "hidden-fixture", "db_instance_id": "old", "op": "create"}
        self.rt.profile.digest_candidates_path.write_text(json.dumps({"items": [row]}))
        self.assertTrue(_call_tool(self.app, "hajimi_memory_candidates", {"action": "list"})[0])
        err, view = self.rpc("candidates_list")
        self.assertFalse(err, view)
        self.assertEqual(view["candidates"], [{"candidate_id": "stale1", "dismiss_only": True}])
        self.assertNotIn("hidden-fixture", str(self.s.config_get()))
        self.assertFalse(self.rpc("candidates_decide", candidate_id="stale1", decision="dismiss")[0])

    def test_eligible_simulator_matches_actual_peek(self):
        self.create("SQLite boot", boot=True)
        self.create("SQLite disabled", auto_recall_state="false")
        self.create("SQLite tentative", confidence="tentative")
        self.create("SQLite normal")
        live = self.s.bridge.peek_related(query="SQLite", allow_private=False)
        sim = self.s.simulate_recall(query="SQLite")
        self.assertEqual(sim["selected_cards"], live["cards"])
        reasons = {c["name"]: c["filtered_reason"] for c in sim["explained_candidates"]}
        self.assertEqual(reasons["SQLite boot"], "already_in_boot")
        self.assertEqual(reasons["SQLite disabled"], "auto_recall_disabled")
        self.assertEqual(reasons["SQLite tentative"], "not_confirmed")

    def test_forged_backup_trigger_and_tombstone_history_rejected(self):
        mid = self.create()
        self.purge(mid)
        for update in ("UPDATE memory_purge_tombstones SET name_hashes='[]'",
                       "CREATE TRIGGER unexpected AFTER INSERT ON memories BEGIN SELECT 1; END",
                       "DROP TABLE memory_purge_tombstones"):
            name = self.s.maintain(action="backup_create")["filename"]
            db = sqlite3.connect(self.rt.profile.backups_dir / name)
            try:
                db.execute(update)
                db.commit()
            finally:
                db.close()
            with self.assertRaises((PolicyError, ValueError)):
                self.restore(name)
            self.assertFalse(list(self.rt.profile.backups_dir.glob("hajimi-restore-stage-*")))
            self.assertEqual(self.s.bridge.get_purge_seq(), 1)
