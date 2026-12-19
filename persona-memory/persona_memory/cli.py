"""Admin & maintenance CLI for Persona Memory Bridge."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .bridge import PersonaMemoryBridge
from .config import (
    ProfileConfig,
    default_memory_home,
    default_models_root,
    load_digest_config,
    load_proactive_config,
    load_profiles_registry,
    resolve_profile,
    save_digest_settings_atomic,
    save_proactive_config,
    save_profile_to_registry,
)
from .digest import (
    approve_digest_candidate,
    commit_subagent_digest_result,
    dismiss_digest_candidate,
    get_digest_status,
    normalize_custom_prompt,
    prepare_subagent_digest_job,
    redact_digest_payload_for_profile,
    redact_secrets,
    run_digest_external,
    test_external_llm_connection,
)


_ACTIVE_CLI_ARGV: list[str] = []


class _SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that redacts configured & transient secrets from argparse stderr errors (including subparsers)."""

    def error(self, message: str) -> None:
        raw_argv = list(_ACTIVE_CLI_ARGV)
        extra_keys: list[str] = []
        prof_id = ""
        for idx, tok in enumerate(raw_argv):
            if tok == "--profile" and idx + 1 < len(raw_argv):
                prof_id = str(raw_argv[idx + 1]).strip()
            elif tok.startswith("--profile="):
                prof_id = tok.split("=", 1)[1].strip()
            elif tok == "--api-key" and idx + 1 < len(raw_argv):
                val = str(raw_argv[idx + 1]).strip()
                if val:
                    extra_keys.append(val)
            elif tok.startswith("--api-key="):
                val = tok.split("=", 1)[1].strip()
                if val:
                    extra_keys.append(val)
        safe_msg = redact_secrets(str(message), max_chars=400, extra_secrets=extra_keys or None)
        if prof_id:
            try:
                prof = resolve_profile(prof_id)
                safe_msg = str(redact_digest_payload_for_profile(prof, safe_msg, extra_keys=extra_keys or None))
            except Exception:
                pass
        self.exit(2, f"{self.prog}: error: {safe_msg}\n")


def _emit(data: dict) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2), flush=True)


def main(argv: list[str] | None = None) -> None:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    _ACTIVE_CLI_ARGV[:] = effective_argv
    parser = _SafeArgumentParser(description="Persona Memory v2.2 Admin CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-profile", help="Register and initialize an isolated character profile DB")
    p_init.add_argument("--profile", required=True)
    p_init.add_argument("--display-name", default=None)
    p_init.add_argument("--host", default="antigravity")
    p_init.add_argument("--mode", choices=["offline", "local-onnx"], default="local-onnx")
    p_init.add_argument("--embedding-provider", choices=["none", "qwen3", "bge"], default="qwen3")
    p_init.add_argument("--embedding-model-id", default="local:qwen3-embedding-0.6b-int8")
    p_init.add_argument("--embedding-dimensions", type=int, default=1024)
    p_init.add_argument("--model-subdir", default="qwen3-embedding-0.6b-onnx")
    p_init.add_argument("--model-filename", default="model_int8.onnx")
    p_init.add_argument("--default-world", default="daily")

    sub.add_parser("list-profiles", help="List registered profiles")

    p_status = sub.add_parser("status", help="Inspect profile health and stats")
    p_status.add_argument("--profile", required=True)

    p_backup = sub.add_parser("backup", help="Create a WAL-safe online SQLite backup")
    p_backup.add_argument("--profile", required=True)
    p_backup.add_argument("--out", default=None)

    p_restore = sub.add_parser("restore", help="Verify and restore a SQLite backup")
    p_restore.add_argument("--profile", required=True)
    p_restore.add_argument("--from", dest="src", required=True)

    p_reindex = sub.add_parser("reindex-embeddings", help="Offline local ONNX re-embedding")
    p_reindex.add_argument("--profile", required=True)
    p_reindex.add_argument("--force", action="store_true", help="Re-embed all active memories even if model matches")

    p_fts = sub.add_parser("rebuild-fts", help="Rebuild the native SQLite FTS5 inverted index")
    p_fts.add_argument("--profile", required=True)

    p_mig = sub.add_parser("migrate-v1-to-v2", help="Losslessly migrate v1 Horon DB(s) to v2 Native SQLite schema")
    p_mig.add_argument("--profile", default=None, help="Single profile_id to migrate (omit with --all)")
    p_mig.add_argument("--all", action="store_true", help="Migrate all registered profiles")
    p_mig.add_argument("--dry-run", action="store_true", help="Verify lossless migration on staging copy without modifying live DB")

    p_conflicts = sub.add_parser("conflicts", help="Scan a profile for near-duplicates and potential contradictions")
    p_conflicts.add_argument("--profile", required=True)
    p_conflicts.add_argument("--sim-threshold", type=float, default=0.82)

    p_purge = sub.add_parser("purge", help="Permanently forget a memory across content, embeddings, snapshots, and audit logs")
    p_purge.add_argument("--profile", required=True)
    p_purge.add_argument("--id", type=int, required=True)
    p_purge.add_argument("--confirm-name", required=True)

    p_console = sub.add_parser("console", help="Launch the loopback-only multi-persona Web Console")
    p_console.add_argument("--host", default="127.0.0.1")
    p_console.add_argument("--port", type=int, default=8710)
    p_console.add_argument("--open", action="store_true", help="Open the console URL in your default browser")

    p_peek = sub.add_parser("peek", help="Run zero-write peek_related() cue-card retrieval for testing")
    p_peek.add_argument("--profile", required=True)
    p_peek.add_argument("--query", required=True)
    p_peek.add_argument("--world", default=None)
    p_peek.add_argument("--max-cards", type=int, default=2)
    p_peek.add_argument("--min-score", type=float, default=0.48)
    p_peek.add_argument("--min-semantic", type=float, default=0.43)
    p_peek.add_argument("--budget-ms", type=int, default=180)
    p_peek.add_argument("--cold-load", action="store_true", help="Allow cold-loading ONNX during CLI test")

    p_pro = sub.add_parser("proactive-config", help="View or update per-profile proactive cue-card settings (off/shadow/inject)")
    p_pro.add_argument("--profile", required=True)
    p_pro.add_argument("--mode", choices=["off", "shadow", "inject"], default=None)
    p_pro.add_argument("--min-score", type=float, default=None)
    p_pro.add_argument("--min-semantic", type=float, default=None)
    p_pro.add_argument("--max-cards", type=int, default=None)
    p_pro.add_argument("--budget-ms", type=int, default=None)
    p_pro.add_argument("--hard-timeout-ms", type=int, default=None)
    p_pro.add_argument("--default-world", default=None)

    p_shadow = sub.add_parser("shadow-report", help="Summarize privacy-safe shadow-mode cue-card telemetry")
    p_shadow.add_argument("--profile", required=True)
    p_shadow.add_argument("--reset", action="store_true", help="Reset accumulated shadow telemetry counters")

    p_ds = sub.add_parser("digest-status", help="Inspect v2.2 auto-digest settings, sessions, candidates, and logs")
    p_ds.add_argument("--profile", required=True)

    p_dc = sub.add_parser("digest-config", help="View or update v2.2 auto-digest & direct-write auto-approve settings")
    p_dc.add_argument("--profile", required=True)
    p_dc.add_argument("--mode", choices=["off", "external_api", "subagent"], default=None)
    p_dc.add_argument("--trigger-every-turns", type=int, default=None)
    p_dc.add_argument("--min-new-chars", type=int, default=None)
    p_dc.add_argument("--max-ops-per-run", type=int, default=None)
    p_dc.add_argument("--auto-apply", choices=["true", "false"], default=None)
    p_dc.add_argument("--direct-write-auto-approve", choices=["true", "false"], default=None)
    p_dc.add_argument("--persona-can-review-candidates", choices=["true", "false"], default=None)
    p_dc.add_argument("--api-base-url", default=None)
    p_dc.add_argument("--api-model", default=None)
    p_dc.add_argument("--api-timeout-sec", type=int, default=None)
    p_dc.add_argument("--api-key", default=None, help="External LLM API key (prefer --api-key-stdin to avoid shell history)")
    p_dc.add_argument("--api-key-stdin", action="store_true", help="Read external LLM API key securely from stdin")
    p_dc.add_argument("--clear-api-key", action="store_true", help="Delete saved external LLM API key for this profile")
    p_dc.add_argument("--subagent-model", choices=["flash", "flash_lite", "inherit"], default=None)
    p_dc.add_argument("--custom-prompt", default=None, help="Custom LLM digest guidance prompt (pass empty to reset)")
    p_dc.add_argument("--custom-prompt-file", default=None, help="Read custom digest prompt from a UTF-8 file")
    p_dc.add_argument("--reset-custom-prompt", action="store_true", help="Restore default digest prompt")

    p_dt = sub.add_parser("digest-test", help="Test external OpenAI-compatible / Ollama endpoint connectivity")
    p_dt.add_argument("--profile", required=True)
    p_dt.add_argument("--anonymous", action="store_true", help="Test without sending any saved API key")

    p_dr = sub.add_parser("digest-run", help="Run incremental session digest via external_api (or Ollama)")
    p_dr.add_argument("--profile", required=True)
    p_dr.add_argument("--conversation-id", default=None)
    p_dr.add_argument("--transcript", default=None)
    p_dr.add_argument("--force", action="store_true")
    p_dr.add_argument("--allow-when-off", action="store_true", help="Allow one-off external run even if digest mode is off")
    p_dr.add_argument("--allow-unregistered-path", action="store_true", help="Explicitly allow an unregistered local --transcript path")

    p_dp = sub.add_parser("digest-prepare", help="Prepare incremental digest job JSON for memory-archivist subagent")
    p_dp.add_argument("--profile", required=True)
    p_dp.add_argument("--conversation-id", default=None)
    p_dp.add_argument("--transcript", default=None)
    p_dp.add_argument("--force", action="store_true")
    p_dp.add_argument("--allow-unregistered-path", action="store_true", help="Explicitly allow an unregistered local --transcript path")

    p_dcm = sub.add_parser("digest-commit", help="Commit structured JSON output from memory-archivist subagent")
    p_dcm.add_argument("--profile", required=True)
    p_dcm.add_argument("--job-id", required=True)
    p_dcm.add_argument("--output-file", default=None, help="Path to JSON output file (omit to read stdin)")

    p_da = sub.add_parser("digest-approve", help="Approve a staged digest candidate (or __all__)")
    p_da.add_argument("--profile", required=True)
    p_da.add_argument("--candidate-id", required=True)

    p_dd = sub.add_parser("digest-dismiss", help="Dismiss a staged digest candidate (or __all__)")
    p_dd.add_argument("--profile", required=True)
    p_dd.add_argument("--candidate-id", required=True)

    args = parser.parse_args(effective_argv)

    try:
        if args.command == "console":
            from .web_console import run_console_server

            run_console_server(host=args.host, port=args.port, open_browser=args.open)
            return

        if args.command == "init-profile":
            profile = ProfileConfig(
                profile_id=args.profile,
                display_name=args.display_name or args.profile,
                host=args.host,
                mode=args.mode,
                embedding_provider="none" if args.mode == "offline" else args.embedding_provider,
                embedding_model_id="" if args.mode == "offline" else args.embedding_model_id,
                embedding_dimensions=None if args.mode == "offline" else args.embedding_dimensions,
                model_subdir=args.model_subdir,
                model_filename=args.model_filename,
                default_world=args.default_world,
                memory_home=default_memory_home(),
                models_root=default_models_root(),
            )
            reg_file = save_profile_to_registry(profile)
            bridge = PersonaMemoryBridge(profile)
            res = bridge.ensure_initialized()
            res["registry_path"] = str(reg_file)
            _emit(res)
            return

        if args.command == "list-profiles":
            _emit({"ok": True, "profiles": load_profiles_registry()})
            return

        if args.command == "migrate-v1-to-v2":
            if args.all:
                reg = load_profiles_registry()
                results = {}
                for pid in sorted(reg.keys()):
                    prof = resolve_profile(pid)
                    br = PersonaMemoryBridge(prof)
                    results[pid] = br.migrate_v1_to_v2(dry_run=bool(args.dry_run))
                _emit({"ok": True, "dry_run": bool(args.dry_run), "results": results})
                return
            if not args.profile:
                raise ValueError("Specify --profile <id> or --all.")
            prof = resolve_profile(args.profile)
            br = PersonaMemoryBridge(prof)
            _emit(br.migrate_v1_to_v2(dry_run=bool(args.dry_run)))
            return

        profile = resolve_profile(args.profile)
        bridge = PersonaMemoryBridge(profile)

        if args.command == "status":
            _emit(bridge.status())
        elif args.command == "backup":
            _emit(bridge.backup_db(Path(args.out) if args.out else None))
        elif args.command == "restore":
            _emit(bridge.restore_db(Path(args.src)))
        elif args.command == "reindex-embeddings":
            _emit(bridge.reindex_embeddings(force=bool(args.force)))
        elif args.command == "rebuild-fts":
            _emit(bridge.rebuild_fts())
        elif args.command == "conflicts":
            _emit(bridge.scan_conflicts(sim_threshold=args.sim_threshold))
        elif args.command == "purge":
            _emit(bridge.purge_memory(args.id, confirm_name=args.confirm_name))
        elif args.command == "peek":
            _emit(
                bridge.peek_related(
                    query=args.query,
                    world=args.world,
                    max_cards=args.max_cards,
                    min_score=args.min_score,
                    min_semantic=args.min_semantic,
                    budget_ms=args.budget_ms,
                    allow_cold_load=bool(args.cold_load),
                )
            )
        elif args.command == "proactive-config":
            updates = {
                k: v
                for k, v in {
                    "mode": args.mode,
                    "min_score": args.min_score,
                    "min_semantic": args.min_semantic,
                    "max_cards": args.max_cards,
                    "budget_ms": args.budget_ms,
                    "hard_timeout_ms": args.hard_timeout_ms,
                    "default_world": args.default_world,
                }.items()
                if v is not None
            }
            cfg = save_proactive_config(profile, updates) if updates else load_proactive_config(profile)
            _emit({"ok": True, "profile_id": profile.profile_id, "config": cfg, "path": str(profile.proactive_config_path)})
        elif args.command == "shadow-report":
            stats_path = profile.shadow_stats_path
            if args.reset:
                stats_path.unlink(missing_ok=True)
                _emit({"ok": True, "profile_id": profile.profile_id, "reset": True})
            elif not stats_path.is_file():
                _emit({"ok": True, "profile_id": profile.profile_id, "stats": None, "note": "No shadow telemetry recorded yet."})
            else:
                raw = json.loads(stats_path.read_text(encoding="utf-8-sig"))
                lat = sorted(float(x) for x in (raw.get("latencies_ms") or []) if isinstance(x, (int, float)))
                summary = {
                    "ok": True,
                    "profile_id": profile.profile_id,
                    "proactive_config": load_proactive_config(profile),
                    "total_turns": int(raw.get("total_turns", 0)),
                    "ipc_attempted": int(raw.get("ipc_attempted", 0)),
                    "would_inject_turns": int(raw.get("would_inject_turns", 0)),
                    "injected_turns": int(raw.get("injected_turns", 0)),
                    "total_cards": int(raw.get("total_cards", 0)),
                    "skip_reasons": raw.get("skip_reasons", {}),
                    "latency_p50_ms": round(lat[len(lat) // 2], 2) if lat else None,
                    "latency_p95_ms": round(lat[min(len(lat) - 1, int(len(lat) * 0.95))], 2) if lat else None,
                    "recent_events": (raw.get("recent_events") or [])[-10:],
                }
                _emit(summary)
        elif args.command == "digest-status":
            _emit(get_digest_status(profile))
        elif args.command == "digest-config":
            updates = {}
            if args.mode is not None:
                updates["mode"] = args.mode
            if args.trigger_every_turns is not None:
                updates["trigger_every_turns"] = args.trigger_every_turns
            if args.min_new_chars is not None:
                updates["min_new_chars"] = args.min_new_chars
            if args.max_ops_per_run is not None:
                updates["max_ops_per_run"] = args.max_ops_per_run
            if args.auto_apply is not None:
                updates["auto_apply"] = args.auto_apply == "true"
            if args.direct_write_auto_approve is not None:
                updates["direct_write_auto_approve"] = args.direct_write_auto_approve == "true"
            if args.persona_can_review_candidates is not None:
                updates["persona_can_review_candidates"] = args.persona_can_review_candidates == "true"
            if args.api_base_url is not None:
                updates["api_base_url"] = args.api_base_url
            if args.api_model is not None:
                updates["api_model"] = args.api_model
            if args.api_timeout_sec is not None:
                updates["api_timeout_sec"] = args.api_timeout_sec
            if args.subagent_model is not None:
                updates["subagent_model"] = args.subagent_model
            if args.reset_custom_prompt:
                updates["reset_custom_prompt"] = True
            elif args.custom_prompt_file is not None:
                raw_p = Path(args.custom_prompt_file).read_text(encoding="utf-8-sig")
                updates["custom_prompt"] = normalize_custom_prompt(raw_p)
            elif args.custom_prompt is not None:
                updates["custom_prompt"] = normalize_custom_prompt(args.custom_prompt)

            if args.api_key is not None and args.api_key_stdin:
                raise ValueError("Cannot specify both --api-key and --api-key-stdin.")
            key_val: str | None = None
            clear_key = bool(args.clear_api_key)
            if args.api_key_stdin:
                if hasattr(sys.stdin, "reconfigure"):
                    sys.stdin.reconfigure(encoding="utf-8")
                stdin_key = sys.stdin.read().strip()
                if stdin_key:
                    key_val = stdin_key
                else:
                    clear_key = True
            elif args.api_key is not None:
                if args.api_key.strip() == "":
                    clear_key = True
                else:
                    key_val = args.api_key.strip()
            if clear_key and key_val is not None:
                raise ValueError("Cannot specify --clear-api-key together with a non-empty API key.")

            if updates or key_val is not None or clear_key:
                save_digest_settings_atomic(
                    profile,
                    updates,
                    api_key=key_val,
                    clear_api_key=clear_key,
                )
            _emit(get_digest_status(profile))
        elif args.command == "digest-test":
            res = redact_digest_payload_for_profile(
                profile, test_external_llm_connection(profile, anonymous=bool(args.anonymous))
            )
            _emit(res)
            if not res.get("ok"):
                sys.exit(1)
        elif args.command == "digest-run":
            res = redact_digest_payload_for_profile(
                profile,
                run_digest_external(
                    bridge,
                    conversation_id=args.conversation_id,
                    transcript_path=args.transcript,
                    force=bool(args.force),
                    allow_when_off=bool(args.allow_when_off),
                    allow_unregistered_path=bool(args.allow_unregistered_path),
                ),
            )
            _emit(res)
            if not res.get("ok"):
                sys.exit(1)
        elif args.command == "digest-prepare":
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8")
            res = prepare_subagent_digest_job(
                bridge,
                conversation_id=args.conversation_id,
                transcript_path=args.transcript,
                force=bool(args.force),
                allow_unregistered_path=bool(args.allow_unregistered_path),
                deliver_stream=sys.stdout,
            )
            # Only emit here when prepare returned early (skipped/error) without entering jobs_lock stream delivery
            if res.get("skipped") or not res.get("ok"):
                _emit(redact_digest_payload_for_profile(profile, res))
            if not res.get("ok"):
                sys.exit(1)
        elif args.command == "digest-commit":
            if args.output_file:
                raw_out = Path(args.output_file).read_text(encoding="utf-8-sig")
            else:
                if hasattr(sys.stdin, "reconfigure"):
                    sys.stdin.reconfigure(encoding="utf-8")
                raw_out = sys.stdin.read()
            res = redact_digest_payload_for_profile(
                profile, commit_subagent_digest_result(bridge, job_id=args.job_id, raw_output=raw_out)
            )
            _emit(res)
            if not res.get("ok"):
                sys.exit(1)
        elif args.command == "digest-approve":
            res = redact_digest_payload_for_profile(profile, approve_digest_candidate(bridge, args.candidate_id))
            _emit(res)
            if not res.get("ok"):
                sys.exit(1)
        elif args.command == "digest-dismiss":
            _emit(redact_digest_payload_for_profile(profile, dismiss_digest_candidate(profile, args.candidate_id)))
    except Exception as exc:
        transient_ak = [str(getattr(args, "api_key", "")).strip()] if getattr(args, "api_key", None) else None
        safe_err = redact_secrets(str(exc), max_chars=400, extra_secrets=transient_ak)
        if "profile" in locals() and locals()["profile"] is not None:
            try:
                safe_err = str(
                    redact_digest_payload_for_profile(locals()["profile"], str(exc), extra_keys=transient_ak)
                )
            except Exception:
                pass
        _emit({"ok": False, "error": {"code": type(exc).__name__, "message": safe_err}})
        sys.exit(1)


if __name__ == "__main__":
    main()
