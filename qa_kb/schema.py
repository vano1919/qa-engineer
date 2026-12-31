"""Canonical SQLite SSOT schema, triggers, FTS5 sync, and read-only domain views."""

from __future__ import annotations

SCHEMA_VERSION = 1

DDL_STATEMENTS: list[str] = [
    """
    CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS applications (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repositories (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        name TEXT NOT NULL,
        root_path TEXT NOT NULL,
        worktree_path_hash TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        UNIQUE(application_id, id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_snapshots (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        repo_id TEXT NOT NULL REFERENCES repositories(id) ON DELETE RESTRICT,
        worktree_path_hash TEXT NOT NULL,
        commit_sha TEXT,
        manifest_sha256 TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('IN_PROGRESS', 'COMPLETED', 'FAILED', 'ABORTED_DIRTY')),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS repo_files (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        repo_id TEXT NOT NULL REFERENCES repositories(id) ON DELETE RESTRICT,
        worktree_path_hash TEXT NOT NULL,
        rel_path TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        last_snapshot_id TEXT REFERENCES repo_snapshots(id) ON DELETE RESTRICT,
        lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (lifecycle_status IN ('ACTIVE', 'ARCHIVED')),
        UNIQUE(application_id, repo_id, worktree_path_hash, rel_path)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS entities (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        repo_id TEXT REFERENCES repositories(id) ON DELETE RESTRICT,
        worktree_path_hash TEXT,
        entity_type TEXT NOT NULL,
        domain TEXT NOT NULL,
        canonical_key TEXT NOT NULL,
        name TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        epistemic_state TEXT NOT NULL DEFAULT 'STATIC_EXTRACTED'
            CHECK (epistemic_state IN ('VERIFIED_RUNTIME','STATIC_EXTRACTED','INFERRED','UNCONFIRMED','CONFLICTING')),
        freshness_state TEXT NOT NULL DEFAULT 'FRESH'
            CHECK (freshness_state IN ('FRESH','STALE')),
        lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE'
            CHECK (lifecycle_status IN ('ACTIVE','ARCHIVED')),
        last_snapshot_id TEXT REFERENCES repo_snapshots(id) ON DELETE RESTRICT,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        CHECK (NOT (repo_id IS NULL AND worktree_path_hash IS NOT NULL))
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uq_active_entity_key
    ON entities(application_id, COALESCE(repo_id, ''), COALESCE(worktree_path_hash, ''), entity_type, canonical_key)
    WHERE lifecycle_status = 'ACTIVE'
    """,
    """
    CREATE TABLE IF NOT EXISTS relations (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        repo_id TEXT REFERENCES repositories(id) ON DELETE RESTRICT,
        worktree_path_hash TEXT,
        source_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
        target_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
        relation_type TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        epistemic_state TEXT NOT NULL DEFAULT 'STATIC_EXTRACTED'
            CHECK (epistemic_state IN ('VERIFIED_RUNTIME','STATIC_EXTRACTED','INFERRED','UNCONFIRMED','CONFLICTING')),
        freshness_state TEXT NOT NULL DEFAULT 'FRESH'
            CHECK (freshness_state IN ('FRESH','STALE')),
        lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE'
            CHECK (lifecycle_status IN ('ACTIVE','ARCHIVED')),
        last_snapshot_id TEXT REFERENCES repo_snapshots(id) ON DELETE RESTRICT,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        CHECK (NOT (repo_id IS NULL AND worktree_path_hash IS NOT NULL))
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uq_active_relation
    ON relations(application_id, source_entity_id, target_entity_id, relation_type)
    WHERE lifecycle_status = 'ACTIVE'
    """,
    """
    CREATE TABLE IF NOT EXISTS sources (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        repo_id TEXT REFERENCES repositories(id) ON DELETE RESTRICT,
        worktree_path_hash TEXT,
        source_type TEXT NOT NULL,
        uri TEXT NOT NULL,
        locator TEXT NOT NULL DEFAULT '',
        content_hash TEXT,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        CHECK (NOT (repo_id IS NULL AND worktree_path_hash IS NOT NULL))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS claims (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
        claim_type TEXT NOT NULL,
        statement TEXT NOT NULL,
        epistemic_state TEXT NOT NULL DEFAULT 'UNCONFIRMED'
            CHECK (epistemic_state IN ('VERIFIED_RUNTIME','STATIC_EXTRACTED','INFERRED','UNCONFIRMED','CONFLICTING')),
        freshness_state TEXT NOT NULL DEFAULT 'FRESH'
            CHECK (freshness_state IN ('FRESH','STALE')),
        lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE'
            CHECK (lifecycle_status IN ('ACTIVE','ARCHIVED')),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        claim_id TEXT NOT NULL REFERENCES claims(id) ON DELETE RESTRICT,
        source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE RESTRICT,
        excerpt TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS decisions (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        title TEXT NOT NULL,
        rationale TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ACCEPTED',
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS knowledge_gaps (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        domain TEXT NOT NULL,
        question TEXT NOT NULL,
        priority TEXT NOT NULL DEFAULT 'MEDIUM',
        status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'RESOLVED', 'DEFERRED')),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS interviews (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'IN_PROGRESS',
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS interview_questions (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        interview_id TEXT NOT NULL REFERENCES interviews(id) ON DELETE RESTRICT,
        gap_id TEXT REFERENCES knowledge_gaps(id) ON DELETE RESTRICT,
        prompt TEXT NOT NULL,
        answer TEXT,
        status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ANSWERED', 'SKIPPED'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS permissions (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        capability TEXT NOT NULL,
        scope TEXT NOT NULL,
        decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'ASK')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        UNIQUE(application_id, capability, scope)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS locator_details (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE RESTRICT,
        platform TEXT NOT NULL,
        strategy TEXT NOT NULL,
        selector TEXT NOT NULL,
        stability_score REAL NOT NULL DEFAULT 0.5
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS change_events (
        id TEXT PRIMARY KEY,
        application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE RESTRICT,
        repo_id TEXT REFERENCES repositories(id) ON DELETE RESTRICT,
        worktree_path_hash TEXT,
        snapshot_id TEXT REFERENCES repo_snapshots(id) ON DELETE RESTRICT,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    )
    """,
    # --- Standalone FTS5 Index ---
    """
    CREATE VIRTUAL TABLE IF NOT EXISTS kb_fts USING fts5(
        item_type UNINDEXED,
        item_id UNINDEXED,
        application_id UNINDEXED,
        domain UNINDEXED,
        title,
        body
    )
    """,
    # --- Parent Scope Immutability Triggers ---
    """
    CREATE TRIGGER IF NOT EXISTS trg_repositories_scope_immutable
    BEFORE UPDATE ON repositories
    BEGIN
        SELECT CASE
            WHEN NEW.application_id IS NOT OLD.application_id
              OR NEW.worktree_path_hash IS NOT OLD.worktree_path_hash
            THEN RAISE(ABORT, 'repositories scope columns are immutable')
        END;
    END
    """,
    # --- repo_snapshots Scope Validation (INSERT) + Immutability (UPDATE) ---
    """
    CREATE TRIGGER IF NOT EXISTS trg_repo_snapshots_scope_check_ins
    BEFORE INSERT ON repo_snapshots
    BEGIN
        SELECT CASE
            WHEN NOT EXISTS (
                SELECT 1 FROM repositories r
                WHERE r.id = NEW.repo_id
                  AND r.application_id = NEW.application_id
                  AND r.worktree_path_hash IS NEW.worktree_path_hash
            )
            THEN RAISE(ABORT, 'repo_snapshots repo/worktree scope mismatch')
        END;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_repo_snapshots_scope_immutable
    BEFORE UPDATE ON repo_snapshots
    BEGIN
        SELECT CASE
            WHEN NEW.application_id IS NOT OLD.application_id
              OR NEW.repo_id IS NOT OLD.repo_id
              OR NEW.worktree_path_hash IS NOT OLD.worktree_path_hash
            THEN RAISE(ABORT, 'repo_snapshots scope columns are immutable')
        END;
    END
    """,
    # --- repo_files Scope & Snapshot Validation (INSERT & UPDATE) ---
    """
    CREATE TRIGGER IF NOT EXISTS trg_repo_files_scope_check_ins
    BEFORE INSERT ON repo_files
    BEGIN
        SELECT CASE
            WHEN NOT EXISTS (
                SELECT 1 FROM repositories r
                WHERE r.id = NEW.repo_id
                  AND r.application_id = NEW.application_id
                  AND r.worktree_path_hash IS NEW.worktree_path_hash
            )
            THEN RAISE(ABORT, 'repo_files repo/worktree scope mismatch')
            WHEN NEW.last_snapshot_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM repo_snapshots s
                WHERE s.id = NEW.last_snapshot_id
                  AND s.application_id = NEW.application_id
                  AND s.repo_id = NEW.repo_id
                  AND s.worktree_path_hash IS NEW.worktree_path_hash
            )
            THEN RAISE(ABORT, 'repo_files last_snapshot_id scope mismatch')
        END;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_repo_files_scope_immutable
    BEFORE UPDATE ON repo_files
    BEGIN
        SELECT CASE
            WHEN NEW.application_id IS NOT OLD.application_id
              OR NEW.repo_id IS NOT OLD.repo_id
              OR NEW.worktree_path_hash IS NOT OLD.worktree_path_hash
            THEN RAISE(ABORT, 'repo_files scope columns are immutable')
            WHEN NEW.last_snapshot_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM repo_snapshots s
                WHERE s.id = NEW.last_snapshot_id
                  AND s.application_id = NEW.application_id
                  AND s.repo_id = NEW.repo_id
                  AND s.worktree_path_hash IS NEW.worktree_path_hash
            )
            THEN RAISE(ABORT, 'repo_files last_snapshot_id scope mismatch')
        END;
    END
    """,
    # --- Entities Scope & Snapshot Validation (INSERT & UPDATE) ---
    """
    CREATE TRIGGER IF NOT EXISTS trg_entities_scope_check_ins
    BEFORE INSERT ON entities
    BEGIN
        SELECT CASE
            WHEN NEW.repo_id IS NULL AND NEW.worktree_path_hash IS NOT NULL
            THEN RAISE(ABORT, 'worktree_path_hash requires repo_id')
            WHEN NEW.repo_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM repositories r
                WHERE r.id = NEW.repo_id
                  AND r.application_id = NEW.application_id
                  AND r.worktree_path_hash IS NEW.worktree_path_hash
            )
            THEN RAISE(ABORT, 'entity repo/worktree scope mismatch')
            WHEN NEW.last_snapshot_id IS NOT NULL AND (
                NEW.repo_id IS NULL
                OR NEW.worktree_path_hash IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM repo_snapshots s
                    WHERE s.id = NEW.last_snapshot_id
                      AND s.application_id = NEW.application_id
                      AND s.repo_id IS NEW.repo_id
                      AND s.worktree_path_hash IS NEW.worktree_path_hash
                )
            )
            THEN RAISE(ABORT, 'entity last_snapshot_id scope mismatch')
        END;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_entities_scope_immutable
    BEFORE UPDATE ON entities
    BEGIN
        SELECT CASE
            WHEN NEW.application_id IS NOT OLD.application_id
              OR NEW.repo_id IS NOT OLD.repo_id
              OR NEW.worktree_path_hash IS NOT OLD.worktree_path_hash
            THEN RAISE(ABORT, 'entities scope columns are immutable')
            WHEN NEW.last_snapshot_id IS NOT NULL AND (
                NEW.repo_id IS NULL
                OR NEW.worktree_path_hash IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM repo_snapshots s
                    WHERE s.id = NEW.last_snapshot_id
                      AND s.application_id = NEW.application_id
                      AND s.repo_id IS NEW.repo_id
                      AND s.worktree_path_hash IS NEW.worktree_path_hash
                )
            )
            THEN RAISE(ABORT, 'entity last_snapshot_id scope mismatch')
        END;
    END
    """,
    # --- Sources Scope Validation (INSERT & UPDATE, NULL-safe IS/IS NOT) ---
    """
    CREATE TRIGGER IF NOT EXISTS trg_sources_scope_check_ins
    BEFORE INSERT ON sources
    BEGIN
        SELECT CASE
            WHEN NEW.repo_id IS NULL AND NEW.worktree_path_hash IS NOT NULL
            THEN RAISE(ABORT, 'source worktree_path_hash requires repo_id')
            WHEN NEW.repo_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM repositories r
                WHERE r.id = NEW.repo_id
                  AND r.application_id = NEW.application_id
                  AND r.worktree_path_hash IS NEW.worktree_path_hash
            )
            THEN RAISE(ABORT, 'source repo/worktree scope mismatch')
        END;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_sources_scope_check_upd
    BEFORE UPDATE ON sources
    BEGIN
        SELECT CASE
            WHEN NEW.application_id IS NOT OLD.application_id
              OR NEW.repo_id IS NOT OLD.repo_id
              OR NEW.worktree_path_hash IS NOT OLD.worktree_path_hash
            THEN RAISE(ABORT, 'sources scope columns are immutable')
        END;
    END
    """,
    # --- Relations Scope & Snapshot Isolation (INSERT & UPDATE, NULL-safe IS/IS NOT) ---
    """
    CREATE TRIGGER IF NOT EXISTS trg_relations_scope_check_ins
    BEFORE INSERT ON relations
    BEGIN
        SELECT CASE
            WHEN NEW.repo_id IS NULL AND NEW.worktree_path_hash IS NOT NULL
            THEN RAISE(ABORT, 'relation worktree_path_hash requires repo_id')
            WHEN NEW.repo_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM repositories r
                WHERE r.id = NEW.repo_id
                  AND r.application_id = NEW.application_id
                  AND r.worktree_path_hash IS NEW.worktree_path_hash
            )
            THEN RAISE(ABORT, 'relation repo/worktree scope mismatch')
            WHEN NEW.last_snapshot_id IS NOT NULL AND (
                NEW.repo_id IS NULL
                OR NEW.worktree_path_hash IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM repo_snapshots s
                    WHERE s.id = NEW.last_snapshot_id
                      AND s.application_id = NEW.application_id
                      AND s.repo_id IS NEW.repo_id
                      AND s.worktree_path_hash IS NEW.worktree_path_hash
                )
            )
            THEN RAISE(ABORT, 'relation last_snapshot_id scope mismatch')
            WHEN NOT EXISTS (
                SELECT 1 FROM entities s
                WHERE s.id = NEW.source_entity_id
                  AND s.application_id = NEW.application_id
            ) OR NOT EXISTS (
                SELECT 1 FROM entities t
                WHERE t.id = NEW.target_entity_id
                  AND t.application_id = NEW.application_id
            )
            THEN RAISE(ABORT, 'relation endpoint application mismatch')
            WHEN NEW.worktree_path_hash IS NOT NULL AND (
                NOT EXISTS (
                    SELECT 1 FROM entities s
                    WHERE s.id = NEW.source_entity_id
                      AND (
                          (s.repo_id IS NEW.repo_id AND s.worktree_path_hash IS NEW.worktree_path_hash)
                          OR (s.repo_id IS NULL AND s.worktree_path_hash IS NULL)
                      )
                )
                OR NOT EXISTS (
                    SELECT 1 FROM entities t
                    WHERE t.id = NEW.target_entity_id
                      AND (
                          (t.repo_id IS NEW.repo_id AND t.worktree_path_hash IS NEW.worktree_path_hash)
                          OR (t.repo_id IS NULL AND t.worktree_path_hash IS NULL)
                      )
                )
            )
            THEN RAISE(ABORT, 'cross-worktree relation forbidden')
            WHEN NEW.worktree_path_hash IS NULL AND (
                EXISTS (
                    SELECT 1 FROM entities s
                    WHERE s.id = NEW.source_entity_id AND s.worktree_path_hash IS NOT NULL
                )
                OR EXISTS (
                    SELECT 1 FROM entities t
                    WHERE t.id = NEW.target_entity_id AND t.worktree_path_hash IS NOT NULL
                )
            )
            THEN RAISE(ABORT, 'app-wide relation cannot bind worktree-scoped entity')
        END;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_relations_scope_check_upd
    BEFORE UPDATE ON relations
    BEGIN
        SELECT CASE
            WHEN NEW.application_id IS NOT OLD.application_id
              OR NEW.repo_id IS NOT OLD.repo_id
              OR NEW.worktree_path_hash IS NOT OLD.worktree_path_hash
              OR NEW.source_entity_id IS NOT OLD.source_entity_id
              OR NEW.target_entity_id IS NOT OLD.target_entity_id
            THEN RAISE(ABORT, 'relations scope and endpoint columns are immutable')
            WHEN NEW.last_snapshot_id IS NOT NULL AND (
                NEW.repo_id IS NULL
                OR NEW.worktree_path_hash IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM repo_snapshots s
                    WHERE s.id = NEW.last_snapshot_id
                      AND s.application_id = NEW.application_id
                      AND s.repo_id IS NEW.repo_id
                      AND s.worktree_path_hash IS NEW.worktree_path_hash
                )
            )
            THEN RAISE(ABORT, 'relation last_snapshot_id scope mismatch')
        END;
    END
    """,
    # --- Standalone FTS5 Sync Triggers (Entities + Claims + Parent Domain Update) ---
    """
    CREATE TRIGGER IF NOT EXISTS trg_entities_fts_ins
    AFTER INSERT ON entities
    WHEN NEW.lifecycle_status = 'ACTIVE'
    BEGIN
        INSERT INTO kb_fts(item_type, item_id, application_id, domain, title, body)
        VALUES ('entity', NEW.id, NEW.application_id, NEW.domain, NEW.name, NEW.summary);
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_entities_fts_upd
    AFTER UPDATE ON entities
    BEGIN
        DELETE FROM kb_fts WHERE item_type = 'entity' AND item_id = OLD.id;
        INSERT INTO kb_fts(item_type, item_id, application_id, domain, title, body)
        SELECT 'entity', NEW.id, NEW.application_id, NEW.domain, NEW.name, NEW.summary
        WHERE NEW.lifecycle_status = 'ACTIVE';

        -- Propagate parent domain change to active child claims in kb_fts
        DELETE FROM kb_fts
        WHERE item_type = 'claim'
          AND OLD.domain IS NOT NEW.domain
          AND item_id IN (SELECT id FROM claims WHERE entity_id = NEW.id);

        INSERT INTO kb_fts(item_type, item_id, application_id, domain, title, body)
        SELECT 'claim', c.id, c.application_id, NEW.domain, c.claim_type, c.statement
        FROM claims c
        WHERE c.entity_id = NEW.id
          AND c.lifecycle_status = 'ACTIVE'
          AND OLD.domain IS NOT NEW.domain;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_entities_fts_del
    AFTER DELETE ON entities
    BEGIN
        DELETE FROM kb_fts WHERE item_type = 'entity' AND item_id = OLD.id;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_claims_fts_ins
    AFTER INSERT ON claims
    WHEN NEW.lifecycle_status = 'ACTIVE'
    BEGIN
        INSERT INTO kb_fts(item_type, item_id, application_id, domain, title, body)
        SELECT 'claim', NEW.id, NEW.application_id, e.domain, NEW.claim_type, NEW.statement
        FROM entities e WHERE e.id = NEW.entity_id;
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_claims_fts_upd
    AFTER UPDATE ON claims
    BEGIN
        DELETE FROM kb_fts WHERE item_type = 'claim' AND item_id = OLD.id;
        INSERT INTO kb_fts(item_type, item_id, application_id, domain, title, body)
        SELECT 'claim', NEW.id, NEW.application_id, e.domain, NEW.claim_type, NEW.statement
        FROM entities e
        WHERE e.id = NEW.entity_id AND NEW.lifecycle_status = 'ACTIVE';
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_claims_fts_del
    AFTER DELETE ON claims
    BEGIN
        DELETE FROM kb_fts WHERE item_type = 'claim' AND item_id = OLD.id;
    END
    """,
]
