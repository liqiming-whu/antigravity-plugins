"""Live local transports and ONNX. Only fixture profiles and loopback services are used."""

import concurrent.futures
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from test_hajimi_memory import PKG_ROOT, PLUGIN_DIR, _make_service
from server.app_server import serve_stdio_threaded
from server.jobs import BackgroundJobManager, HajimiReadOnlyIpcServer, MaintenanceBarrier, MaintenanceBusyError
from server.runtime_config import build_hajimi_runtime_config
from server.service import HajimiMemoryService


class LiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.svc, self.app = _make_service(self.root)
        self.rt = self.svc.runtime
        self.env = dict(os.environ, HOME=str(self.root), USERPROFILE=str(self.root),
                        TEMP=str(self.root), TMP=str(self.root),
                        HAJIMI_MEMORY_HOME=str(self.rt.memory_home),
                        HAJIMI_WORKSPACE_ROOTS=str(self.root / "ws"),
                        PERSONA_MEMORY_HOME=str(self.root / "decoy"),
                        PERSONA_MEMORY_PROFILES_FILE=str(self.root / "decoy" / "profiles.json"),
                        PERSONA_MEMORY_PKG_ROOT=str(PKG_ROOT), PERSONA_MEMORY_MODEL_DIR=str(PKG_ROOT / "models"),
                        PLUGIN_DATA=str(self.root / "wrong"), PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
        self.env.pop("HAJIMI_MEMORY_DISABLE_IPC", None)
        self.env.pop("HAJIMI_MODEL_DIR", None)

    def run_command(self, cmd, data="", **kw):
        return subprocess.run(cmd, cwd=self.root, input=data, env=self.env, capture_output=True,
                              encoding="utf-8", timeout=30, **kw)

    def ipc_client(self, op="ping"):
        js = """
          import {queryResidentIpc} from './hooks/memory-hook.mjs';
          const op = process.argv[2];
          const result = await queryResidentIpc(process.argv[1], op === 'ping' ? {op} : {op, query:'SQLite WAL'}, 2500);
          console.log(JSON.stringify(result));
        """
        p = subprocess.run(["node", "--input-type=module", "-e", js, str(self.rt.state_dir), op],
                           cwd=PLUGIN_DIR, env=self.env, capture_output=True, encoding="utf8", timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def test_real_ipc_both_transports_and_ownership(self):
        for transport in (["named_pipe", "loopback"] if os.name == "nt" else ["loopback"]):
            with self.subTest(transport=transport):
                def listener():
                    return HajimiReadOnlyIpcServer(self.svc.bridge, self.rt, preferred_transport=transport)
                a, b = listener(), listener()
                try:
                    self.assertEqual(a.start()["transport"], transport)
                    published = a.info_path.read_bytes()
                    b.start()
                    self.assertEqual(a.info_path.read_bytes(), published)
                    b.stop()
                    self.assertEqual(a.info_path.read_bytes(), published)
                    response = self.ipc_client()
                    self.assertTrue(response["ok"], response)
                    self.assertEqual(response["transport"], transport)
                    self.assertNotIn("invalid_request", str(self.ipc_client("peek_related")))
                    valid = dict(profile_id="hajimi", auth_token=a.auth_token, op="ping")
                    for params in ({"allow_private": True}, {"allow_private": "false"}, {"kind": "private"},
                                   {"auth_token": "wrong"}, {"profile_id": "other"}, {"db_path": "x"},
                                   {"op": "peek_related", "max_cards": True, "query": "x"}):
                        raw = json.dumps({**valid, **params}).encode()
                        self.assertFalse(json.loads(a.dispatch_request(raw))["ok"])
                    self.assertFalse(json.loads(a.dispatch_request(json.dumps(valid).encode() + b"\n{}"))["ok"])
                finally:
                    b.stop()
                    a.stop()
                self.assertFalse(a.info_path.exists())

    def test_stdio_real_process_and_competing_owner(self):
        cmd = [sys.executable, "-B", str(PLUGIN_DIR / "server/run_hajimi_mcp.py"), "--mode", "offline"]
        init = dict(jsonrpc="2.0", method="initialize", id=1, params={"clientInfo": {"name": "agy"}})
        reqs = [init, dict(jsonrpc="2.0", id=2, method="tools/list"),
                dict(jsonrpc="2.0", id=3, method="tools/call", params=dict(name="hajimi_memory_boot", arguments={}))]
        with subprocess.Popen(cmd, env=self.env, cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, encoding="utf8") as child:
            try:
                child.stdin.write(json.dumps(init) + "\n")
                child.stdin.flush()
                with concurrent.futures.ThreadPoolExecutor() as pool:
                    first = pool.submit(child.stdout.readline)
                    try:
                        hello = first.result(timeout=15)
                    except TimeoutError:
                        child.kill()
                        raise
                if not hello:
                    self.fail(child.stderr.read())
                self.assertEqual(json.loads(hello)["result"]["serverInfo"]["name"], "hajimi-memory")
                self.assertEqual(self.ipc_client()["pid"], child.pid if os.name != "nt" else
                                 json.loads(self.rt.profile.ipc_info_path.read_bytes())["pid"])
                before = self.rt.profile.ipc_info_path.read_bytes()
                second = self.run_command(cmd, "".join(json.dumps(q) + "\n" for q in reqs))
                self.assertEqual(second.returncode, 0, second.stderr)
                results = {r["id"]: r["result"] for r in map(json.loads, second.stdout.splitlines())}
                self.assertEqual(len(results[2]["tools"]), 10)
                self.assertTrue(json.loads(results[3]["content"][0]["text"])["ok"])
                self.assertIsNone(child.poll())
                self.assertEqual(self.rt.profile.ipc_info_path.read_bytes(), before)
                self.assertTrue(self.ipc_client()["ok"])
                child.communicate(timeout=10)
                self.assertEqual(child.returncode, 0)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=10)
        self.assertFalse(self.rt.profile.ipc_info_path.exists())
        self.assertFalse((self.root / "decoy").exists())
        self.assertFalse((self.root / "wrong").exists())

    def test_stdio_parallel_frames_and_parse_recovery(self):
        rows = [{"jsonrpc": "2.0", "id": 1, "method": "initialize"}] + [
            {"jsonrpc": "2.0", "method": "tools/call", "id": i,
             "params": {"name": "hajimi_memory_maintain", "arguments": {"action": "status"}}}
            for i in range(2, 14)]
        original = self.svc.maintain
        rendezvous = threading.Barrier(4, timeout=3)

        def concurrent_read(**kw):
            rendezvous.wait()
            return original(**kw)
        buf = io.BytesIO(b'{"id":1,"id":2}\n{"bad":NaN}\n' + b'[' * 2048 + b'\n' +
                         b''.join(json.dumps(r).encode() + b"\n" for r in rows))
        out = io.BytesIO()
        with patch.object(self.svc, "maintain", concurrent_read):
            serve_stdio_threaded(self.app, in_stream=buf, out_stream=out, max_workers=4)
        replies = list(map(json.loads, out.getvalue().splitlines()))
        self.assertEqual([r["error"]["code"] for r in replies[:3]], [-32700] * 3)
        self.assertEqual(sorted(r["id"] for r in replies[3:]), list(range(1, 14)))
        self.assertFalse(any(r["result"].get("isError") for r in replies[3:]))

    def test_hook_and_digest_subprocess_loopback(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append((self.path, self.headers.get("Authorization"), self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"choices": [{"message": {"content": '{"operations":[],"ops":[]}'}}]}).encode())

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"data":[{"id":"fixture"}]}')

            def log_message(self, *args):
                pass

        worker = [sys.executable, "-B", str(PLUGIN_DIR / "server/digest_worker.py"), "--conversation-id", "demo-id", "--force"]
        skipped = self.run_command(worker)
        self.assertEqual(skipped.returncode, 0, skipped.stderr)
        self.assertTrue(json.loads(skipped.stdout)["skipped"])
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        key = "fixture-auth-987123"
        url = "http://127.0.0.1:%d/v1" % srv.server_port
        self.svc.config_set_digest(dict(mode="external_api", api_key=key, api_model="fixture", api_base_url=url,
                                        trigger_turns=2, max_ops=3), from_ui=True)
        self.assertTrue(self.svc.config_test_digest_api({})["ok"])
        tp = self.root / "transcript.jsonl"
        tp.write_text(json.dumps(dict(type="USER_INPUT", step_index=1, content="SQLite fixture " + key)), encoding="utf8")
        event = dict(hook_event_name="SessionStart", conversationId="demo-id", transcriptPath=str(tp))
        hook = self.run_command(["node", str(PLUGIN_DIR / "hooks/memory-hook.mjs")], json.dumps(event))
        self.assertIn("injectSteps", json.loads(hook.stdout))
        p = self.run_command(worker)
        self.assertEqual(p.returncode, 0, (p.stderr, p.stdout))
        self.assertTrue(json.loads(p.stdout)["ok"])
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][:2], ("/v1/chat/completions", "Bearer " + key))
        self.assertIn(b"SQLite fixture", seen[0][2])
        self.assertNotIn(key.encode(), seen[0][2])
        self.assertNotIn(key, p.stderr + p.stdout)
        tp.write_text('{"customAgent":"other"}', encoding="utf8")
        denied = self.run_command(worker)
        self.assertNotEqual(denied.returncode, 0)
        self.assertEqual(len(seen), 1)
        self.assertNotIn(key, denied.stderr + denied.stdout)
        hook_state = next(self.rt.state_dir.glob("hook-*.json"))
        data = json.loads(hook_state.read_bytes())
        data["transcriptCursor"]["sha256"] = hashlib.sha256(tp.read_bytes()).hexdigest()
        hook_state.write_text(json.dumps(data), encoding="utf8")
        self.assertNotEqual(self.run_command(worker).returncode, 0)
        self.assertEqual(len(seen), 1)
        self.assertFalse(list(self.rt.state_dir.glob("digest-input-*")))
        # Real detached Stop, no spawn mock. Observe both the HTTP call and teardown.
        tp.write_text("\n".join(json.dumps(dict(type="USER_INPUT", step_index=i,
                            content="Incremental note for the SQLite project " * 4)) for i in (2, 3, 4)), encoding="utf8")
        self.env["HAJIMI_PYTHON_BIN"] = sys.executable
        stop = self.run_command(["node", str(PLUGIN_DIR / "hooks/memory-hook.mjs")],
                                json.dumps({**event, "hook_event_name": "Stop"}))
        self.assertEqual(stop.returncode, 0, stop.stderr)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if len(seen) == 2 and not list(self.rt.state_dir.glob("digest-input-*")):
                break
            time.sleep(.1)
        self.assertEqual(len(seen), 2)
        self.assertNotIn(key.encode(), seen[1][2])
        self.assertFalse(list(self.rt.state_dir.glob("digest-input-*")))

    def test_onnx_live_semantic_reindex_cancel_and_nonblocking(self):
        models_root = Path(os.environ.get("PERSONA_MEMORY_MODEL_DIR", "").strip() or (PKG_ROOT / "models"))
        if not (models_root / "qwen3-embedding-0.6b-onnx" / "model_int8.onnx").is_file():
            self.skipTest("Local Qwen3-Embedding-0.6B ONNX model not downloaded")
        rt = build_hajimi_runtime_config(explicit_home=self.root / "real-model", mode_override="local-onnx",
                                          explicit_models_root=models_root, explicit_workspace_roots=[])
        svc = HajimiMemoryService(rt)
        try:
            item = svc.memory_remember("test", name="WAL 事务", content="SQLite 写入事务以 WAL 协调。",
                                       when_to_read="处理数据库锁问题", world="work", force=True)
            hit = svc.memory_search("test", query="SQLite 数据库锁", mode="semantic")
            self.assertTrue(hit["used_semantic"])
            self.assertEqual(hit["results"][0]["id"], item["id"])
            explain = svc.simulate_recall(query="SQLite 数据库锁")
            self.assertGreater(explain["explained_candidates"][0]["semantic_score"], 0)
            self.assertGreater(explain["explained_candidates"][0]["keyword_score"], 0)

            def wait_job(job_id):
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    j = svc.maintain(action="job_status", job_id=job_id)["job"]
                    if j["status"] not in {"queued", "running"}:
                        return j
                    time.sleep(.02)
                self.fail("reindex timed out")

            def reindex(force=True):
                return svc.maintain(action="reindex", force=force)["job"]["job_id"]

            completed = wait_job(reindex())
            self.assertEqual(completed["status"], "succeeded", completed)
            self.assertEqual(completed["result"]["reindexed"], 1)
            self.assertEqual(wait_job(reindex(False))["result"]["total"], 0)
            with svc.bridge._open_store("test", touch_session=False) as store:
                store.conn.execute("UPDATE memory_embeddings SET embedding_doc_hash=''")
            self.assertEqual(wait_job(reindex(False))["result"]["reindexed"], 1)
            entered, resume = threading.Event(), threading.Event()
            actual_embed = svc.bridge.embedder.embed

            def slow(*args, **kwargs):
                entered.set()
                resume.wait(timeout=8)
                return actual_embed(*args, **kwargs)

            with patch.object(svc.bridge.embedder, "embed", slow):
                job_id = reindex()
                try:
                    self.assertTrue(entered.wait(timeout=4))
                    self.assertEqual(job_id, reindex())
                    self.assertEqual(svc.maintain(action="status")["status"]["active_memories"], 1)
                    self.assertFalse(resume.is_set())
                    self.assertTrue(svc.maintain(action="job_cancel", job_id=job_id)["cancel_requested"])
                finally:
                    resume.set()
                self.assertEqual(wait_job(job_id)["status"], "cancelled")
        finally:
            svc.bridge.embedder.unload()

    def test_nested_shared_and_writer_timeout(self):
        gate = MaintenanceBarrier()
        with gate.shared():
            with concurrent.futures.ThreadPoolExecutor() as pool:
                def writer():
                    with gate.exclusive(timeout_sec=.25):
                        pass
                fut = pool.submit(writer)
                time.sleep(.05)
                with gate.shared(timeout_sec=.1):
                    self.assertFalse(fut.done())
                with self.assertRaises(RuntimeError):
                    fut.result(timeout=2)
        with gate.exclusive():
            pass

    def test_standby_takes_ownership_after_exit(self):
        a, b = (HajimiReadOnlyIpcServer(self.svc.bridge, self.rt, preferred_transport="loopback") for _ in range(2))
        try:
            a.start()
            b.start()
            a.stop()
            deadline = time.monotonic() + 5
            while not b.info_path.is_file() and time.monotonic() < deadline:
                time.sleep(.1)
            self.assertEqual(json.loads(b.info_path.read_bytes())["auth_token"], b.auth_token)
            self.assertTrue(self.ipc_client()["ok"])
        finally:
            a.stop()
            b.stop()
        self.assertFalse(b.info_path.exists())

    def test_process_purge_races_restore(self):
        mid = self.svc.memory_remember("test", name="race", content="to purge", when_to_read="cue")["id"]
        name = self.svc.maintain(action="backup_create")["filename"]
        code = """
import sys, json
from server.runtime_config import build_hajimi_runtime_config
from server.service import HajimiMemoryService
svc=HajimiMemoryService(build_hajimi_runtime_config(mode_override='offline'))
args=dict(id_or_name=sys.argv[1])
first=svc.memory_purge(**args)
print('ready', flush=True)
input()
try:
    print(svc.memory_purge(**args,confirm_token=first['confirm_token'])['ok'])
except PermissionError:
    print('expired')
"""
        cmd = [sys.executable, "-B", "-c", code, str(mid)]
        env = {**self.env, "PYTHONPATH": os.pathsep.join([str(PLUGIN_DIR), str(PKG_ROOT)])}
        with subprocess.Popen(cmd, cwd=self.root, env=env, text=True, encoding="utf8", stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                self.assertEqual(proc.stdout.readline().strip(), "ready")
                spec = dict(action="backup_restore", backup_filename=name)
                token = self.svc.maintain(**spec)["confirm_token"]
                proc.stdin.write("go\n")
                proc.stdin.flush()
                self.svc.maintain(**spec, confirm_token=token)
                out, err = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 0, err)
                self.assertIn(out.strip(), ("expired", "True"))
                if out.strip() == "expired":
                    self.assertEqual(self.svc.bridge.get_purge_seq(), 0)
                    token = self.svc.memory_purge(id_or_name=str(mid))["confirm_token"]
                    self.svc.memory_purge(id_or_name=str(mid), confirm_token=token)
                self.assertEqual(self.svc.bridge.get_purge_seq(), 1)
                self.assertEqual(self.svc.maintain(action="list")["items"], [])
                self.assertEqual(json.loads(self.rt.tombstone_log_path.read_bytes())["max_seq"], 1)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=5)

    def test_history_keeps_running_job_and_reports_worker_failure(self):
        jobs = BackgroundJobManager(max_history=2)
        started, release = threading.Event(), threading.Event()

        def block(rec):
            started.set()
            release.wait(timeout=5)
            return {"ok": True}

        def wait_terminal(jid):
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                status = jobs.get_status(jid)["job"]
                if status["status"] not in ("running", "queued"):
                    return status
                time.sleep(.01)
            self.fail("job failed to terminate")

        owner = jobs.submit(kind="run_digest", worker=block)["job"]["job_id"]
        try:
            self.assertTrue(started.wait(2))
            with self.assertRaises(MaintenanceBusyError):
                jobs.cancel(owner)
            for _ in range(4):
                jid = jobs.submit(kind="fixture", worker=lambda rec: {"ok": False})["job"]["job_id"]
                self.assertEqual(wait_terminal(jid)["status"], "failed")
                self.assertEqual(len(jobs.get_status()["jobs"]), 2)
                self.assertEqual(jobs.active_job_ids(), [owner])
        finally:
            release.set()
        self.assertEqual(wait_terminal(owner)["status"], "succeeded")
