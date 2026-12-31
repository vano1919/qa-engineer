"""T-25d: Multi-worktree isolation, complete dirty-race guard, failed_sources both-endpoint protection, tombstone re-emergence, staleness."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from qa_kb.db import init_schema, open_db, verify_fts5_parity
from qa_kb.graphify_runner import sync_repository_worktree
from qa_kb.paths import AppStoragePaths, compute_worktree_hash

QA_KB_ROOT = Path(__file__).resolve().parent.parent
VENV_ROOT = Path(os.environ.get("QA_KB_VENV_ROOT", sys.prefix))


def test_t25d_dirty_race_aborts_on_edit_new_file_and_same_size_same_mtime(tmp_path: Path) -> None:
    """Dirty-race guard MUST catch: (a) standard edit, (b) newly added file mid-sync, (c) same-size + restored-mtime edit."""
    # Case A: standard edit
    storage_a = AppStoragePaths(data_root=tmp_path / "data_a", app_id="app_dirty_a")
    conn_a = open_db(storage_a.db_path)
    init_schema(conn_a)
    repo_a = tmp_path / "repo_a"
    repo_a.mkdir()
    (repo_a / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    try:
        s_a = sync_repository_worktree(
            conn_a,
            storage=storage_a,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_dirty_a",
            repo_id="repo1",
            repo_root=repo_a,
            simulate_dirty_after_staging=lambda r: (r / "calc.py").write_text(
                "def add(a, b):\n    return a + b + 999\n", encoding="utf-8"
            ),
        )
        assert s_a.status == "ABORTED_DIRTY"
        assert conn_a.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 0
        assert verify_fts5_parity(conn_a)["ok"] is True
    finally:
        conn_a.close()

    # Case B: newly added file mid-sync
    storage_b = AppStoragePaths(data_root=tmp_path / "data_b", app_id="app_dirty_b")
    conn_b = open_db(storage_b.db_path)
    init_schema(conn_b)
    repo_b = tmp_path / "repo_b"
    repo_b.mkdir()
    (repo_b / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    try:
        s_b = sync_repository_worktree(
            conn_b,
            storage=storage_b,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_dirty_b",
            repo_id="repo1",
            repo_root=repo_b,
            simulate_dirty_after_staging=lambda r: (r / "brand_new.py").write_text(
                "def surprise():\n    return 1\n", encoding="utf-8"
            ),
        )
        assert s_b.status == "ABORTED_DIRTY"
        assert conn_b.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 0
    finally:
        conn_b.close()

    # Case C: same-size + restored-mtime content mutation
    storage_c = AppStoragePaths(data_root=tmp_path / "data_c", app_id="app_dirty_c")
    conn_c = open_db(storage_c.db_path)
    init_schema(conn_c)
    repo_c = tmp_path / "repo_c"
    repo_c.mkdir()
    target_c = repo_c / "calc.py"
    target_c.write_text("def add(a, b):\n    return a + 1\n", encoding="utf-8")
    orig_st = os.stat(target_c)
    try:
        def mutate_same_size_same_mtime(r: Path) -> None:
            p = r / "calc.py"
            p.write_text("def add(a, b):\n    return a + 2\n", encoding="utf-8")
            os.utime(p, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
            new_st = os.stat(p)
            assert new_st.st_size == orig_st.st_size
            assert new_st.st_mtime_ns == orig_st.st_mtime_ns

        s_c = sync_repository_worktree(
            conn_c,
            storage=storage_c,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_dirty_c",
            repo_id="repo1",
            repo_root=repo_c,
            simulate_dirty_after_staging=mutate_same_size_same_mtime,
        )
        assert s_c.status == "ABORTED_DIRTY"
        assert conn_c.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 0
    finally:
        conn_c.close()


def test_t25d_failed_sources_protected_both_endpoints_and_tombstone_reemergence(tmp_path: Path) -> None:
    """When target b.py is in failed_sources, BOTH b.py entities AND a.py -> b.py relations MUST survive."""
    storage = AppStoragePaths(data_root=tmp_path / "data", app_id="app_inc")
    conn = open_db(storage.db_path)
    init_schema(conn)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "b.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
    (repo / "a.py").write_text("from b import helper\ndef run():\n    return helper()\n", encoding="utf-8")

    try:
        # Sync 1: baseline (a.py calls helper in b.py)
        s1 = sync_repository_worktree(
            conn,
            storage=storage,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_inc",
            repo_id="repo1",
            repo_root=repo,
        )
        assert s1.status == "COMPLETED"
        assert s1.nodes_projected >= 2
        baseline_b = conn.execute(
            "SELECT COUNT(*) FROM entities WHERE lifecycle_status = 'ACTIVE' AND summary = 'b.py'"
        ).fetchone()[0]
        assert baseline_b >= 1

        # Verify there is at least one cross-file relation a.py -> b.py
        baseline_a_to_b = conn.execute(
            """
            SELECT COUNT(*) FROM relations r
            JOIN entities es ON es.id = r.source_entity_id
            JOIN entities et ON et.id = r.target_entity_id
            WHERE r.lifecycle_status = 'ACTIVE' AND es.summary = 'a.py' AND et.summary = 'b.py'
            """
        ).fetchone()[0]
        assert baseline_a_to_b >= 1

        # Sync 2: simulate b.py (target!) in failed_sources -> b.py entities AND a.py -> b.py relation MUST survive
        s2 = sync_repository_worktree(
            conn,
            storage=storage,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_inc",
            repo_id="repo1",
            repo_root=repo,
            simulate_failed_sources=["b.py"],
        )
        assert s2.status == "COMPLETED"
        still_active_b = conn.execute(
            "SELECT COUNT(*) FROM entities WHERE lifecycle_status = 'ACTIVE' AND summary = 'b.py'"
        ).fetchone()[0]
        assert still_active_b == baseline_b

        still_active_a_to_b = conn.execute(
            """
            SELECT COUNT(*) FROM relations r
            JOIN entities es ON es.id = r.source_entity_id
            JOIN entities et ON et.id = r.target_entity_id
            WHERE r.lifecycle_status = 'ACTIVE' AND es.summary = 'a.py' AND et.summary = 'b.py'
            """
        ).fetchone()[0]
        assert still_active_a_to_b == baseline_a_to_b

        # Sync 3: remove b.py -> b.py entities soft-archived (not deleted)
        (repo / "b.py").unlink()
        s3 = sync_repository_worktree(
            conn,
            storage=storage,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_inc",
            repo_id="repo1",
            repo_root=repo,
        )
        assert s3.status == "COMPLETED"
        archived_b = conn.execute(
            "SELECT COUNT(*) FROM entities WHERE lifecycle_status = 'ARCHIVED' AND summary = 'b.py'"
        ).fetchone()[0]
        assert archived_b >= 1

        # Sync 4: restore b.py -> tombstone cleanly re-emerges to ACTIVE without UNIQUE collision
        (repo / "b.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
        s4 = sync_repository_worktree(
            conn,
            storage=storage,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_inc",
            repo_id="repo1",
            repo_root=repo,
        )
        assert s4.status == "COMPLETED"
        reemerged_b = conn.execute(
            "SELECT COUNT(*) FROM entities WHERE lifecycle_status = 'ACTIVE' AND summary = 'b.py'"
        ).fetchone()[0]
        assert reemerged_b >= 1
        assert verify_fts5_parity(conn)["ok"] is True
    finally:
        conn.close()


def test_t25d_two_worktrees_completely_isolated(tmp_path: Path) -> None:
    storage = AppStoragePaths(data_root=tmp_path / "data", app_id="app_wt")
    conn = open_db(storage.db_path)
    init_schema(conn)
    wt1 = tmp_path / "wt1"
    wt2 = tmp_path / "wt2"
    wt1.mkdir()
    wt2.mkdir()
    (wt1 / "alpha.py").write_text("def alpha_only():\n    return 1\n", encoding="utf-8")
    (wt2 / "beta.py").write_text("def beta_only():\n    return 2\n", encoding="utf-8")

    try:
        s1 = sync_repository_worktree(
            conn,
            storage=storage,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_wt",
            repo_id="repo_wt1",
            repo_root=wt1,
        )
        s2 = sync_repository_worktree(
            conn,
            storage=storage,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_wt",
            repo_id="repo_wt2",
            repo_root=wt2,
        )
        assert s1.status == "COMPLETED" and s2.status == "COMPLETED"
        assert s1.provenance["ast_cache_dir"] != s2.provenance["ast_cache_dir"]

        h1 = compute_worktree_hash(wt1)
        h2 = compute_worktree_hash(wt2)
        wt1_names = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM entities WHERE worktree_path_hash = ? AND lifecycle_status = 'ACTIVE'",
                (h1,),
            ).fetchall()
        }
        wt2_names = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM entities WHERE worktree_path_hash = ? AND lifecycle_status = 'ACTIVE'",
                (h2,),
            ).fetchall()
        }
        assert any("alpha_only" in n for n in wt1_names) and not any("beta_only" in n for n in wt1_names)
        assert any("beta_only" in n for n in wt2_names) and not any("alpha_only" in n for n in wt2_names)
        assert verify_fts5_parity(conn)["ok"] is True
    finally:
        conn.close()
