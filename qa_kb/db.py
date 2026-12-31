"""SQLite SSOT connection manager, retry policy, FTS5 parity, Staleness CTE, and purge."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Callable, TypeVar

from qa_kb.schema import DDL_STATEMENTS, SCHEMA_VERSION

T = TypeVar("T")

MAX_BUSY_ATTEMPTS = 3
BUSY_TIMEOUT_MS = 2000


def open_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=BUSY_TIMEOUT_MS / 1000.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS};")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    with conn:
        for stmt in DDL_STATEMENTS:
            conn.execute(stmt)
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )


def run_with_retry(fn: Callable[[], T], max_attempts: int = MAX_BUSY_ATTEMPTS) -> T:
    last_exc: sqlite3.OperationalError | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            return fn()
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and attempt < max_attempts:
                last_exc = exc
                time.sleep(0.05 * attempt)
                continue
            raise
    assert last_exc is not None
    raise last_exc


def verify_fts5_parity(conn: sqlite3.Connection) -> dict[str, int | bool]:
    """Run SQLite FTS5 integrity-check and 6-column bidirectional EXCEPT parity."""
    conn.execute("INSERT INTO kb_fts(kb_fts) VALUES('integrity-check');")

    cte_prefix = """
        WITH expected AS (
            SELECT 'entity' AS item_type, e.id AS item_id, e.application_id, e.domain, e.name AS title, e.summary AS body
            FROM entities e
            WHERE e.lifecycle_status = 'ACTIVE'
            UNION ALL
            SELECT 'claim' AS item_type, c.id AS item_id, c.application_id, e.domain, c.claim_type AS title, c.statement AS body
            FROM claims c
            JOIN entities e ON e.id = c.entity_id
            WHERE c.lifecycle_status = 'ACTIVE'
        ),
        actual AS (
            SELECT item_type, item_id, application_id, domain, title, body
            FROM kb_fts
        )
    """

    missing_in_fts = conn.execute(
        f"{cte_prefix} SELECT COUNT(*) FROM (SELECT * FROM expected EXCEPT SELECT * FROM actual)"
    ).fetchone()[0]
    extra_in_fts = conn.execute(
        f"{cte_prefix} SELECT COUNT(*) FROM (SELECT * FROM actual EXCEPT SELECT * FROM expected)"
    ).fetchone()[0]

    return {
        "ok": (missing_in_fts == 0 and extra_in_fts == 0),
        "missing_in_fts": missing_in_fts,
        "extra_in_fts": extra_in_fts,
    }


def propagate_staleness_pre_archival(
    conn: sqlite3.Connection,
    *,
    application_id: str,
    active_repo_id: str,
    active_worktree_hash: str,
    changed_entity_ids: list[str],
    max_depth: int = 8,
) -> dict[str, int]:
    """Direction-aware recursive CTE marking downstream impacted entities & claims STALE.

    Must execute PRE-ARCHIVAL so outgoing/incoming edges of about-to-be-archived
    entities still propagate staleness to dependent QA artifacts in the active
    worktree and app-wide scope (NULL, NULL) without bleeding across worktrees.
    """
    if not changed_entity_ids:
        return {"stale_entities": 0, "stale_claims": 0}

    changed_json = json.dumps(changed_entity_ids)
    cte_sql = """
        WITH RECURSIVE impacted(entity_id, depth) AS (
            SELECT value, 0
            FROM json_each(:changed_ids_json)
            UNION
            SELECT r.source_entity_id, i.depth + 1
            FROM impacted i
            JOIN relations r ON r.target_entity_id = i.entity_id
            WHERE i.depth < :max_depth
              AND r.application_id = :app_id
              AND r.lifecycle_status = 'ACTIVE'
              AND (
                  (r.repo_id = :repo_id AND r.worktree_path_hash = :wt_hash)
                  OR (r.repo_id IS NULL AND r.worktree_path_hash IS NULL)
              )
        )
        SELECT DISTINCT e.id
        FROM impacted imp
        JOIN entities e ON e.id = imp.entity_id
        WHERE e.application_id = :app_id
          AND e.lifecycle_status = 'ACTIVE'
          AND (
              (e.repo_id = :repo_id AND e.worktree_path_hash = :wt_hash)
              OR (e.repo_id IS NULL AND e.worktree_path_hash IS NULL)
          )
    """
    params = {
        "changed_ids_json": changed_json,
        "max_depth": max_depth,
        "app_id": application_id,
        "repo_id": active_repo_id,
        "wt_hash": active_worktree_hash,
    }
    impacted_ids = [row[0] for row in conn.execute(cte_sql, params).fetchall()]
    if not impacted_ids:
        return {"stale_entities": 0, "stale_claims": 0}

    impacted_json = json.dumps(impacted_ids)
    cur_e = conn.execute(
        """
        UPDATE entities
        SET freshness_state = 'STALE',
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
        WHERE application_id = :app_id
          AND id IN (SELECT value FROM json_each(:ids_json))
        """,
        {"app_id": application_id, "ids_json": impacted_json},
    )
    cur_c = conn.execute(
        """
        UPDATE claims
        SET freshness_state = 'STALE',
            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
        WHERE application_id = :app_id
          AND lifecycle_status = 'ACTIVE'
          AND entity_id IN (SELECT value FROM json_each(:ids_json))
        """,
        {"app_id": application_id, "ids_json": impacted_json},
    )
    return {"stale_entities": cur_e.rowcount, "stale_claims": cur_c.rowcount}


def purge_application(conn: sqlite3.Connection, application_id: str) -> dict[str, int]:
    """FK-safe deterministic deletion of an application in strict child-before-parent order."""
    tables_in_order = [
        "evidence",
        "locator_details",
        "interview_questions",
        "interviews",
        "knowledge_gaps",
        "decisions",
        "permissions",
        "change_events",
        "claims",
        "relations",
        "sources",
        "entities",
        "repo_files",
        "repo_snapshots",
        "repositories",
    ]
    deleted: dict[str, int] = {}
    with conn:
        for table in tables_in_order:
            cur = conn.execute(
                f"DELETE FROM {table} WHERE application_id = ?", (application_id,)
            )
            deleted[table] = cur.rowcount
        cur_app = conn.execute(
            "DELETE FROM applications WHERE id = ?", (application_id,)
        )
        deleted["applications"] = cur_app.rowcount
    return deleted
