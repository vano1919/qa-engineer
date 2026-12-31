"""SQLite SSOT contract tests: WAL/FULL/FK, scope immutability, INSERT & last_snapshot_id triggers, NULL-safe triggers, FTS5 parity, Staleness CTE, purge."""

from __future__ import annotations

import sqlite3
from pathlib import Path
import pytest

from qa_kb.db import (
    init_schema,
    open_db,
    propagate_staleness_pre_archival,
    purge_application,
    verify_fts5_parity,
)


def _setup_two_worktrees(db_path: Path) -> sqlite3.Connection:
    conn = open_db(db_path)
    init_schema(conn)
    with conn:
        conn.execute("INSERT INTO applications(id, name) VALUES('app1', 'App One')")
        conn.execute(
            "INSERT INTO repositories(id, application_id, name, root_path, worktree_path_hash) "
            "VALUES('repo_wtA', 'app1', 'repo', '/tmp/wtA', 'hashA')"
        )
        conn.execute(
            "INSERT INTO repositories(id, application_id, name, root_path, worktree_path_hash) "
            "VALUES('repo_wtB', 'app1', 'repo', '/tmp/wtB', 'hashB')"
        )
    return conn


def test_sqlite_pragmas_and_scope_immutability(tmp_path: Path) -> None:
    conn = _setup_two_worktrees(tmp_path / "knowledge.db")
    try:
        assert conn.execute("PRAGMA journal_mode;").fetchone()[0].lower() == "wal"
        assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert conn.execute("PRAGMA synchronous;").fetchone()[0] == 2  # FULL

        with conn:
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary) "
                "VALUES('eA', 'app1', 'repo_wtA', 'hashA', 'CodeSymbol', 'codebase', 'kA', 'SymA', 'a.py')"
            )

        # Updating entity worktree scope MUST be blocked by immutability trigger
        with pytest.raises(sqlite3.IntegrityError, match="entities scope columns are immutable"):
            with conn:
                conn.execute("UPDATE entities SET worktree_path_hash = 'hashB' WHERE id = 'eA'")
    finally:
        conn.close()


def test_sqlite_insert_scope_and_last_snapshot_id_triggers(tmp_path: Path) -> None:
    """Negative tests: cross-worktree INSERT into repo_snapshots, repo_files, and mismatched last_snapshot_id MUST fail."""
    conn = _setup_two_worktrees(tmp_path / "knowledge.db")
    try:
        # 1. Cross-worktree INSERT into repo_snapshots MUST fail (repo_wtA has hashA, not hashB)
        with pytest.raises(sqlite3.IntegrityError, match="repo_snapshots repo/worktree scope mismatch"):
            with conn:
                conn.execute(
                    "INSERT INTO repo_snapshots(id, application_id, repo_id, worktree_path_hash, manifest_sha256, status) "
                    "VALUES('snap_bad', 'app1', 'repo_wtA', 'hashB', 'abc', 'IN_PROGRESS')"
                )

        # Create valid snapshots for wtA and wtB
        with conn:
            conn.execute(
                "INSERT INTO repo_snapshots(id, application_id, repo_id, worktree_path_hash, manifest_sha256, status) "
                "VALUES('snapA', 'app1', 'repo_wtA', 'hashA', 'shaA', 'COMPLETED')"
            )
            conn.execute(
                "INSERT INTO repo_snapshots(id, application_id, repo_id, worktree_path_hash, manifest_sha256, status) "
                "VALUES('snapB', 'app1', 'repo_wtB', 'hashB', 'shaB', 'COMPLETED')"
            )

        # 2. Cross-worktree INSERT into repo_files MUST fail
        with pytest.raises(sqlite3.IntegrityError, match="repo_files repo/worktree scope mismatch"):
            with conn:
                conn.execute(
                    "INSERT INTO repo_files(id, application_id, repo_id, worktree_path_hash, rel_path, content_sha256) "
                    "VALUES('f_bad', 'app1', 'repo_wtA', 'hashB', 'a.py', 'sha1')"
                )

        # 3. repo_files with cross-worktree last_snapshot_id (snapB on wtA) MUST fail on INSERT and UPDATE
        with pytest.raises(sqlite3.IntegrityError, match="repo_files last_snapshot_id scope mismatch"):
            with conn:
                conn.execute(
                    "INSERT INTO repo_files(id, application_id, repo_id, worktree_path_hash, rel_path, content_sha256, last_snapshot_id) "
                    "VALUES('f_bad_snap', 'app1', 'repo_wtA', 'hashA', 'a.py', 'sha1', 'snapB')"
                )

        with conn:
            conn.execute(
                "INSERT INTO repo_files(id, application_id, repo_id, worktree_path_hash, rel_path, content_sha256, last_snapshot_id) "
                "VALUES('f_ok', 'app1', 'repo_wtA', 'hashA', 'a.py', 'sha1', 'snapA')"
            )
        with pytest.raises(sqlite3.IntegrityError, match="repo_files last_snapshot_id scope mismatch"):
            with conn:
                conn.execute("UPDATE repo_files SET last_snapshot_id = 'snapB' WHERE id = 'f_ok'")

        # 4. entities with cross-worktree last_snapshot_id MUST fail on INSERT and UPDATE
        with pytest.raises(sqlite3.IntegrityError, match="entity last_snapshot_id scope mismatch"):
            with conn:
                conn.execute(
                    "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary, last_snapshot_id) "
                    "VALUES('e_bad_snap', 'app1', 'repo_wtA', 'hashA', 'CodeSymbol', 'codebase', 'k1', 'fn', 'a.py', 'snapB')"
                )

        with conn:
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary, last_snapshot_id) "
                "VALUES('eA1', 'app1', 'repo_wtA', 'hashA', 'CodeSymbol', 'codebase', 'k1', 'fn1', 'a.py', 'snapA')"
            )
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary, last_snapshot_id) "
                "VALUES('eA2', 'app1', 'repo_wtA', 'hashA', 'CodeSymbol', 'codebase', 'k2', 'fn2', 'b.py', 'snapA')"
            )
        with pytest.raises(sqlite3.IntegrityError, match="entity last_snapshot_id scope mismatch"):
            with conn:
                conn.execute("UPDATE entities SET last_snapshot_id = 'snapB' WHERE id = 'eA1'")

        # 5. relations with cross-worktree last_snapshot_id MUST fail on INSERT and UPDATE
        with pytest.raises(sqlite3.IntegrityError, match="relation last_snapshot_id scope mismatch"):
            with conn:
                conn.execute(
                    "INSERT INTO relations(id, application_id, repo_id, worktree_path_hash, source_entity_id, target_entity_id, relation_type, last_snapshot_id) "
                    "VALUES('r_bad_snap', 'app1', 'repo_wtA', 'hashA', 'eA1', 'eA2', 'CALLS', 'snapB')"
                )

        with conn:
            conn.execute(
                "INSERT INTO relations(id, application_id, repo_id, worktree_path_hash, source_entity_id, target_entity_id, relation_type, last_snapshot_id) "
                "VALUES('r_ok', 'app1', 'repo_wtA', 'hashA', 'eA1', 'eA2', 'CALLS', 'snapA')"
            )
        with pytest.raises(sqlite3.IntegrityError, match="relation last_snapshot_id scope mismatch"):
            with conn:
                conn.execute("UPDATE relations SET last_snapshot_id = 'snapB' WHERE id = 'r_ok'")
    finally:
        conn.close()


def test_sqlite_null_safe_relations_and_sources_isolation(tmp_path: Path) -> None:
    conn = _setup_two_worktrees(tmp_path / "knowledge.db")
    try:
        with conn:
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary) "
                "VALUES('eA', 'app1', 'repo_wtA', 'hashA', 'CodeSymbol', 'codebase', 'kA', 'SymA', 'a.py')"
            )
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary) "
                "VALUES('eB', 'app1', 'repo_wtB', 'hashB', 'CodeSymbol', 'codebase', 'kB', 'SymB', 'b.py')"
            )

        # Cross-worktree relation MUST be rejected
        with pytest.raises(sqlite3.IntegrityError, match="cross-worktree relation forbidden"):
            with conn:
                conn.execute(
                    "INSERT INTO relations(id, application_id, repo_id, worktree_path_hash, source_entity_id, target_entity_id, relation_type) "
                    "VALUES('r_bad', 'app1', 'repo_wtA', 'hashA', 'eA', 'eB', 'CALLS')"
                )

        # Source with repo_id IS NULL and worktree_path_hash IS NOT NULL MUST be rejected
        with pytest.raises(sqlite3.IntegrityError):
            with conn:
                conn.execute(
                    "INSERT INTO sources(id, application_id, repo_id, worktree_path_hash, source_type, uri) "
                    "VALUES('s_bad', 'app1', NULL, 'hashA', 'file', 'file://a.py')"
                )
    finally:
        conn.close()


def test_sqlite_fts5_6col_parity_and_domain_propagation(tmp_path: Path) -> None:
    conn = _setup_two_worktrees(tmp_path / "knowledge.db")
    try:
        with conn:
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary) "
                "VALUES('e1', 'app1', NULL, NULL, 'Feature', 'checkout', 'feat::checkout', 'Checkout Flow', 'Handles card payment')"
            )
            conn.execute(
                "INSERT INTO claims(id, application_id, entity_id, claim_type, statement, epistemic_state) "
                "VALUES('c1', 'app1', 'e1', 'invariant', 'Total cannot be negative', 'VERIFIED_RUNTIME')"
            )

        parity = verify_fts5_parity(conn)
        assert parity == {"ok": True, "missing_in_fts": 0, "extra_in_fts": 0}

        # Update parent entity domain -> child claim row in kb_fts MUST update too
        with conn:
            conn.execute("UPDATE entities SET domain = 'payments' WHERE id = 'e1'")

        parity2 = verify_fts5_parity(conn)
        assert parity2 == {"ok": True, "missing_in_fts": 0, "extra_in_fts": 0}
        claim_fts_domain = conn.execute(
            "SELECT domain FROM kb_fts WHERE item_type = 'claim' AND item_id = 'c1'"
        ).fetchone()[0]
        assert claim_fts_domain == "payments"
    finally:
        conn.close()


def test_sqlite_pre_archival_staleness_cte_and_fk_safe_purge(tmp_path: Path) -> None:
    conn = _setup_two_worktrees(tmp_path / "knowledge.db")
    try:
        with conn:
            # Worktree A symbol + dependent QA test entity (app-wide) + worktree B isolated entity
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary) "
                "VALUES('symA', 'app1', 'repo_wtA', 'hashA', 'CodeSymbol', 'codebase', 'k1', 'login()', 'auth.py')"
            )
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary) "
                "VALUES('testA', 'app1', NULL, NULL, 'TestCase', 'qa', 'tc1', 'TC Login', 'Verifies login')"
            )
            conn.execute(
                "INSERT INTO entities(id, application_id, repo_id, worktree_path_hash, entity_type, domain, canonical_key, name, summary) "
                "VALUES('symB', 'app1', 'repo_wtB', 'hashB', 'CodeSymbol', 'codebase', 'k2', 'login()', 'auth.py')"
            )
            conn.execute(
                "INSERT INTO relations(id, application_id, repo_id, worktree_path_hash, source_entity_id, target_entity_id, relation_type) "
                "VALUES('rel_test_sym', 'app1', 'repo_wtA', 'hashA', 'testA', 'symA', 'TESTS')"
            )
            conn.execute(
                "INSERT INTO claims(id, application_id, entity_id, claim_type, statement, epistemic_state) "
                "VALUES('claim_tc', 'app1', 'testA', 'assertion', 'Login returns JWT', 'VERIFIED_RUNTIME')"
            )

        res = propagate_staleness_pre_archival(
            conn,
            application_id="app1",
            active_repo_id="repo_wtA",
            active_worktree_hash="hashA",
            changed_entity_ids=["symA"],
        )
        assert res["stale_entities"] == 2
        assert res["stale_claims"] == 1

        # Worktree B MUST remain FRESH
        assert conn.execute("SELECT freshness_state FROM entities WHERE id = 'symB'").fetchone()[0] == "FRESH"
        # App-wide testA & its claim MUST be STALE while epistemic_state remains VERIFIED_RUNTIME
        assert conn.execute("SELECT freshness_state FROM entities WHERE id = 'testA'").fetchone()[0] == "STALE"
        row_c = conn.execute("SELECT epistemic_state, freshness_state FROM claims WHERE id = 'claim_tc'").fetchone()
        assert row_c["epistemic_state"] == "VERIFIED_RUNTIME"
        assert row_c["freshness_state"] == "STALE"

        # FK-safe purge
        deleted = purge_application(conn, "app1")
        assert deleted["applications"] == 1
        assert verify_fts5_parity(conn)["ok"] is True
    finally:
        conn.close()
