"""T-25d: Multi-worktree isolation, dirty-race guard, failed_sources protection, tombstone re-emergence, staleness."""

from __future__ import annotations

from pathlib import Path

from qa_kb.db import init_schema, open_db, verify_fts5_parity
from qa_kb.graphify_runner import sync_repository_worktree
from qa_kb.paths import AppStoragePaths, compute_worktree_hash

QA_KB_ROOT = Path("/tmp/qa-engineer")
VENV_ROOT = Path("/tmp/qa-engineer-venv")


def test_t25d_dirty_race_aborts_cleanly_without_corrupting_db(tmp_path: Path) -> None:
    storage = AppStoragePaths(data_root=tmp_path / "data", app_id="app_dirty")
    conn = open_db(storage.db_path)
    init_schema(conn)
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "calc.py"
    target.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    try:
        def mutate_mid_sync(r: Path) -> None:
            (r / "calc.py").write_text("def add(a, b):\n    return a + b + 999\n", encoding="utf-8")

        summary = sync_repository_worktree(
            conn,
            storage=storage,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_dirty",
            repo_id="repo1",
            repo_root=repo,
            simulate_dirty_after_staging=mutate_mid_sync,
        )
        assert summary.status == "ABORTED_DIRTY"
        assert summary.nodes_projected == 0
        ent_count = conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        assert ent_count == 0
        assert verify_fts5_parity(conn)["ok"] is True
    finally:
        conn.close()


def test_t25d_failed_sources_protected_and_tombstone_reemergence(tmp_path: Path) -> None:
    storage = AppStoragePaths(data_root=tmp_path / "data", app_id="app_inc")
    conn = open_db(storage.db_path)
    init_schema(conn)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
    (repo / "b.py").write_text("from a import helper\ndef run():\n    return helper()\n", encoding="utf-8")

    try:
        # Sync 1: baseline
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
        baseline_a = conn.execute(
            "SELECT COUNT(*) FROM entities WHERE lifecycle_status = 'ACTIVE' AND summary LIKE '%a.py%'"
        ).fetchone()[0]
        assert baseline_a >= 1

        # Sync 2: simulate a.py in failed_sources -> existing entities for a.py MUST NOT be archived
        s2 = sync_repository_worktree(
            conn,
            storage=storage,
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            application_id="app_inc",
            repo_id="repo1",
            repo_root=repo,
            simulate_failed_sources=["a.py"],
        )
        assert s2.status == "COMPLETED"
        still_active_a = conn.execute(
            "SELECT COUNT(*) FROM entities WHERE lifecycle_status = 'ACTIVE' AND summary LIKE '%a.py%'"
        ).fetchone()[0]
        assert still_active_a == baseline_a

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
            "SELECT COUNT(*) FROM entities WHERE lifecycle_status = 'ARCHIVED' AND summary LIKE '%b.py%'"
        ).fetchone()[0]
        assert archived_b >= 1

        # Sync 4: restore b.py -> tombstone cleanly re-emerges to ACTIVE without UNIQUE collision
        (repo / "b.py").write_text("from a import helper\ndef run():\n    return helper()\n", encoding="utf-8")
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
            "SELECT COUNT(*) FROM entities WHERE lifecycle_status = 'ACTIVE' AND summary LIKE '%b.py%'"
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
