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
    load_profiles_registry,
    resolve_profile,
    save_profile_to_registry,
)


def _emit(data: dict) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Persona Memory v2.0 Admin CLI")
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

    args = parser.parse_args(argv)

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
    except Exception as exc:
        _emit({"ok": False, "error": {"code": type(exc).__name__, "message": str(exc)}})
        sys.exit(1)


if __name__ == "__main__":
    main()
