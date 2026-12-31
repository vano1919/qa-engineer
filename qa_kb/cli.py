"""qa-kb CLI for Vertical Slice 1: init, sync, query, fts-check, purge."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qa_kb.db import init_schema, open_db, purge_application, verify_fts5_parity
from qa_kb.graphify_runner import sync_repository_worktree
from qa_kb.paths import AppStoragePaths, resolve_plugin_data_root


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="qa-kb", description="Personal AI QA Engineer KB CLI")
    parser.add_argument("--data-root", default="", help="Override CLAUDE_PLUGIN_DATA root")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize an application SQLite SSOT DB")
    p_init.add_argument("--app", required=True)

    p_sync = sub.add_parser("sync", help="Sync a repository worktree via isolated Graphify 0.9.138")
    p_sync.add_argument("--app", required=True)
    p_sync.add_argument("--repo-id", required=True)
    p_sync.add_argument("--repo-path", required=True)
    p_sync.add_argument("--venv-root", required=True)
    p_sync.add_argument("--qa-kb-root", default=str(Path(__file__).resolve().parent.parent))

    p_query = sub.add_parser("query", help="Full-text search via kb_fts")
    p_query.add_argument("--app", required=True)
    p_query.add_argument("q")

    p_fts = sub.add_parser("fts-check", help="Verify FTS5 integrity-check and 6-column parity")
    p_fts.add_argument("--app", required=True)

    p_purge = sub.add_parser("purge", help="FK-safe purge of an application")
    p_purge.add_argument("--app", required=True)

    args = parser.parse_args(argv)
    data_root = Path(args.data_root).resolve() if args.data_root else resolve_plugin_data_root()
    storage = AppStoragePaths(data_root=data_root, app_id=args.app)

    if args.command == "init":
        conn = open_db(storage.db_path)
        try:
            init_schema(conn)
            with conn:
                conn.execute(
                    "INSERT OR IGNORE INTO applications(id, name) VALUES(?, ?)",
                    (args.app, args.app),
                )
        finally:
            conn.close()
        print(json.dumps({"status": "initialized", "db_path": str(storage.db_path)}))
        return 0

    if args.command == "sync":
        conn = open_db(storage.db_path)
        try:
            init_schema(conn)
            summary = sync_repository_worktree(
                conn,
                storage=storage,
                qa_kb_root=Path(args.qa_kb_root),
                venv_root=Path(args.venv_root),
                application_id=args.app,
                repo_id=args.repo_id,
                repo_root=Path(args.repo_path),
            )
        finally:
            conn.close()
        print(json.dumps(summary.__dict__, indent=2))
        return 0 if summary.status == "COMPLETED" else 1

    if args.command == "query":
        conn = open_db(storage.db_path)
        try:
            rows = conn.execute(
                """
                SELECT item_type, item_id, domain, title, body
                FROM kb_fts
                WHERE application_id = ? AND kb_fts MATCH ?
                LIMIT 25
                """,
                (args.app, args.q),
            ).fetchall()
        finally:
            conn.close()
        print(json.dumps([dict(r) for r in rows], indent=2))
        return 0

    if args.command == "fts-check":
        conn = open_db(storage.db_path)
        try:
            res = verify_fts5_parity(conn)
        finally:
            conn.close()
        print(json.dumps(res))
        return 0 if res["ok"] else 1

    if args.command == "purge":
        conn = open_db(storage.db_path)
        try:
            deleted = purge_application(conn, args.app)
        finally:
            conn.close()
        print(json.dumps({"status": "purged", "deleted": deleted}))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
