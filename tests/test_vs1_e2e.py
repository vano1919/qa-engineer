"""Vertical Slice 1 full E2E test: plugin manifest/hooks check + CLI init -> sync -> query -> fts-check -> hooks -> purge."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from qa_kb.cli import main as cli_main
from qa_kb.db import open_db
from qa_kb.hooks_runtime import (
    check_permission_fail_closed,
    handle_directory_added,
    handle_file_changed,
)
from qa_kb.paths import AppStoragePaths

QA_KB_ROOT = Path(__file__).resolve().parent.parent
VENV_ROOT = Path(os.environ.get("QA_KB_VENV_ROOT", sys.prefix))


def test_vs1_plugin_manifest_references_valid_hooks_json() -> None:
    """Verify `.claude-plugin/plugin.json` points to an existing, valid `hooks/hooks.json`."""
    plugin_json = QA_KB_ROOT / ".claude-plugin" / "plugin.json"
    assert plugin_json.is_file()
    manifest = json.loads(plugin_json.read_text(encoding="utf-8"))
    hooks_rel = manifest["hooks"]
    hooks_path = (QA_KB_ROOT / hooks_rel).resolve()
    assert hooks_path.is_file(), f"Missing hooks config referenced by plugin.json: {hooks_path}"

    hooks_cfg = json.loads(hooks_path.read_text(encoding="utf-8"))
    hooks = hooks_cfg["hooks"]
    for required_event in ("PreToolUse", "SessionStart", "CwdChanged", "DirectoryAdded", "FileChanged"):
        assert required_event in hooks
        assert len(hooks[required_event]) >= 1


def test_vs1_full_e2e_cli_and_hooks(tmp_path: Path, capsys) -> None:
    data_root = tmp_path / "plugin_data"
    repo = tmp_path / "shop_repo"
    (repo / "checkout").mkdir(parents=True)
    (repo / "checkout" / "payment.py").write_text(
        "def process_refund(order_id):\n    return {'refunded': order_id}\n",
        encoding="utf-8",
    )

    # 1. qa-kb init
    rc = cli_main(["--data-root", str(data_root), "init", "--app", "shop"])
    assert rc == 0
    out_init = json.loads(capsys.readouterr().out)
    assert out_init["status"] == "initialized"

    # 2. qa-kb sync
    rc = cli_main(
        [
            "--data-root",
            str(data_root),
            "sync",
            "--app",
            "shop",
            "--repo-id",
            "shop_main",
            "--repo-path",
            str(repo),
            "--venv-root",
            str(VENV_ROOT),
            "--qa-kb-root",
            str(QA_KB_ROOT),
        ]
    )
    assert rc == 0
    out_sync = json.loads(capsys.readouterr().out)
    assert out_sync["status"] == "COMPLETED"
    assert out_sync["audit"]["popen_count"] == 0
    assert out_sync["nodes_projected"] >= 1

    # 3. qa-kb query (FTS5)
    rc = cli_main(["--data-root", str(data_root), "query", "--app", "shop", "process_refund"])
    assert rc == 0
    hits = json.loads(capsys.readouterr().out)
    assert any("process_refund" in h["title"] for h in hits)

    # 4. qa-kb fts-check
    rc = cli_main(["--data-root", str(data_root), "fts-check", "--app", "shop"])
    assert rc == 0
    fts_res = json.loads(capsys.readouterr().out)
    assert fts_res == {"ok": True, "missing_in_fts": 0, "extra_in_fts": 0}

    # 5. Hooks: fail-closed PreToolUse permission check + DirectoryAdded -> watch_targets.json -> FileChanged
    storage = AppStoragePaths(data_root=data_root, app_id="shop")
    denied = check_permission_fail_closed(
        storage.db_path, application_id="shop", capability="Bash", scope=str(repo)
    )
    assert denied["allow"] is False

    conn = open_db(storage.db_path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO permissions(id, application_id, capability, scope, decision) "
                "VALUES('perm1', 'shop', 'Bash', '*', 'ALLOW')"
            )
    finally:
        conn.close()

    allowed = check_permission_fail_closed(
        storage.db_path, application_id="shop", capability="Bash", scope=str(repo)
    )
    assert allowed["allow"] is True

    handle_directory_added(storage, str(repo))
    watch_res = handle_file_changed(storage)
    assert str(repo) in watch_res["watchPaths"]

    # 6. qa-kb purge
    rc = cli_main(["--data-root", str(data_root), "purge", "--app", "shop"])
    assert rc == 0
    purge_res = json.loads(capsys.readouterr().out)
    assert purge_res["deleted"]["applications"] == 1
