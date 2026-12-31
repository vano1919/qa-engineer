"""Claude Code hook runtime handlers (PreToolUse, PreSkillShellCommand, DirectoryAdded -> FileChanged watchPaths)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from qa_kb.db import init_schema, open_db
from qa_kb.paths import AppStoragePaths, resolve_plugin_data_root


def check_permission_fail_closed(
    db_path: Path, *, application_id: str, capability: str, scope: str
) -> dict[str, Any]:
    """Check SQLite permissions SSOT; fail closed (DENY) if DB missing or rule is DENY."""
    if not db_path.exists():
        return {"allow": False, "decision": "DENY", "reason": "knowledge.db not initialized"}
    conn = open_db(db_path)
    try:
        row = conn.execute(
            """
            SELECT decision FROM permissions
            WHERE application_id = ? AND capability = ? AND scope IN (?, '*')
            ORDER BY CASE WHEN scope = ? THEN 0 ELSE 1 END
            LIMIT 1
            """,
            (application_id, capability, scope, scope),
        ).fetchone()
    finally:
        conn.close()
    if row is None or row["decision"] != "ALLOW":
        dec = row["decision"] if row is not None else "DENY"
        return {"allow": False, "decision": dec, "reason": f"capability {capability} ({scope}) is {dec}"}
    return {"allow": True, "decision": "ALLOW", "reason": "explicitly allowed in SQLite SSOT"}


def handle_directory_added(storage: AppStoragePaths, added_dir: str) -> dict[str, Any]:
    """DirectoryAdded cannot emit watchPaths directly; write sentinel watch_targets.json."""
    storage.app_root.mkdir(parents=True, exist_ok=True)
    current: list[str] = []
    if storage.watch_targets_path.exists():
        data = json.loads(storage.watch_targets_path.read_text(encoding="utf-8"))
        current = list(data.get("watchPaths", []))
    if added_dir not in current:
        current.append(added_dir)
    payload = {"watchPaths": sorted(current)}
    storage.watch_targets_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {"sentinel_updated": str(storage.watch_targets_path), "watchPaths": payload["watchPaths"]}


def handle_file_changed(storage: AppStoragePaths) -> dict[str, Any]:
    """FileChanged reads sentinel watch_targets.json and returns watchPaths for Claude Code."""
    if not storage.watch_targets_path.exists():
        return {"watchPaths": []}
    data = json.loads(storage.watch_targets_path.read_text(encoding="utf-8"))
    return {"watchPaths": list(data.get("watchPaths", []))}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        return 2
    event = args[0]
    raw_stdin = sys.stdin.read().strip()
    payload = json.loads(raw_stdin) if raw_stdin else {}
    app_id = str(payload.get("application_id", "default"))
    storage = AppStoragePaths(data_root=resolve_plugin_data_root(), app_id=app_id)

    if event in ("pre-tool-use", "pre-skill-shell"):
        tool_name = str(payload.get("tool_name", "Bash"))
        scope = str(payload.get("cwd", "*"))
        res = check_permission_fail_closed(
            storage.db_path, application_id=app_id, capability=tool_name, scope=scope
        )
        print(json.dumps(res))
        return 0 if res["allow"] else 2

    if event == "directory-added":
        added = str(payload.get("directory") or payload.get("cwd") or "")
        print(json.dumps(handle_directory_added(storage, added)))
        return 0

    if event in ("session-start", "cwd-changed", "file-changed"):
        if storage.db_path.exists():
            conn = open_db(storage.db_path)
            try:
                init_schema(conn)
            finally:
                conn.close()
        print(json.dumps(handle_file_changed(storage)))
        return 0

    return 0
