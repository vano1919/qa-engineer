"""Host orchestrator for isolated Graphify 0.9.138 worker and SQLite SSOT projection."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from qa_kb.db import propagate_staleness_pre_archival
from qa_kb.paths import AppStoragePaths, compute_worktree_hash
from qa_kb.staging import StagingResult, build_staging_snapshot, check_dirty_race


@dataclass(frozen=True)
class SyncSummary:
    snapshot_id: str
    status: str
    nodes_projected: int
    edges_projected: int
    stale_entities: int
    stale_claims: int
    failed_sources: list[str]
    skipped_unsupported: list[str]
    audit: dict[str, Any]
    provenance: dict[str, Any]


def _normalize_rel_path(raw: str, staging_dir: Path | None = None) -> str:
    """Normalize a source file path to canonical POSIX relative path for exact matching."""
    text = (raw or "").strip()
    if not text:
        return ""
    if staging_dir is not None:
        try:
            p = Path(text)
            if p.is_absolute():
                rel = p.resolve().relative_to(staging_dir.resolve())
                text = rel.as_posix()
        except (OSError, ValueError):
            pass
    norm = text.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.rstrip("/")


def build_worker_env(
    *,
    venv_root: Path,
    worktree_graph_root: Path,
    staging_dir: Path,
    platform_name: str | None = None,
) -> dict[str, str]:
    """Build strict worker env allowlist from scratch (NEVER os.environ.copy())."""
    plat = os.name if platform_name is None else platform_name
    worktree_graph_root = worktree_graph_root.resolve()
    staging_dir = staging_dir.resolve()

    isolated_home = worktree_graph_root / "isolated_home"
    isolated_xdg = isolated_home / ".config"
    isolated_tmp = worktree_graph_root / "tmp"
    isolated_cache = worktree_graph_root / "cache"

    for d in (isolated_home, isolated_xdg, isolated_tmp, isolated_cache):
        d.mkdir(parents=True, exist_ok=True)

    venv_bin = venv_root.resolve() / ("Scripts" if plat == "nt" else "bin")
    minimal_path = (
        f"{venv_bin};C:\\Windows\\System32;C:\\Windows"
        if plat == "nt"
        else f"{venv_bin}:/usr/bin:/bin"
    )

    env: dict[str, str] = {
        "PATH": minimal_path,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(isolated_home),
        "XDG_CONFIG_HOME": str(isolated_xdg),
        "TMPDIR": str(isolated_tmp),
        "TEMP": str(isolated_tmp),
        "TMP": str(isolated_tmp),
        "GRAPHIFY_OUT": str(worktree_graph_root),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CEILING_DIRECTORIES": str(staging_dir.parent),
    }
    if plat == "nt":
        env["USERPROFILE"] = str(isolated_home)
        for win_key in ("SYSTEMROOT", "COMSPEC", "WINDIR"):
            if win_key in os.environ:
                env[win_key] = os.environ[win_key]
    return env


def run_isolated_worker(
    *,
    qa_kb_root: Path,
    venv_root: Path,
    staging: StagingResult,
    worktree_graph_root: Path,
    extract_paths_rel: list[str] | None = None,
    refresh_paths_rel: list[str] | None = None,
    resolution_context: dict[str, Any] | None = None,
    timeout_s: int = 120,
) -> dict[str, Any]:
    """Launch graphify_worker.py under `python -I`, allowlist env, and `cwd=staging_dir`."""
    venv_root = venv_root.resolve()
    venv_python = (
        venv_root / "Scripts" / "python.exe"
        if os.name == "nt"
        else venv_root / "bin" / "python"
    )
    if not venv_python.exists():
        raise RuntimeError(f"Isolated venv python not found: {venv_python}")

    worker_script = (qa_kb_root.resolve() / "qa_kb" / "graphify_worker.py").resolve()
    isolated_tmp = worktree_graph_root.resolve() / "tmp"
    isolated_tmp.mkdir(parents=True, exist_ok=True)
    output_json = isolated_tmp / f"worker_out_{uuid.uuid4().hex[:12]}.json"

    cmd = [
        str(venv_python),
        "-I",
        str(worker_script),
        "--qa-kb-root",
        str(qa_kb_root.resolve()),
        "--venv-python",
        str(venv_python.resolve()),
        "--venv-root",
        str(venv_root),
        "--staging-dir",
        str(staging.staging_dir.resolve()),
        "--worktree-graph-root",
        str(worktree_graph_root.resolve()),
        "--manifest-path",
        str(staging.manifest_path.resolve()),
        "--output-json",
        str(output_json.resolve()),
    ]

    if extract_paths_rel is not None:
        ep_file = isolated_tmp / f"extract_paths_{uuid.uuid4().hex[:8]}.json"
        ep_file.write_text(json.dumps(extract_paths_rel), encoding="utf-8")
        cmd.extend(["--extract-paths-json", str(ep_file.resolve())])

    if refresh_paths_rel is not None:
        rp_file = isolated_tmp / f"refresh_paths_{uuid.uuid4().hex[:8]}.json"
        rp_file.write_text(json.dumps(refresh_paths_rel), encoding="utf-8")
        cmd.extend(["--refresh-paths-json", str(rp_file.resolve())])

    if resolution_context is not None:
        ctx_file = isolated_tmp / f"res_ctx_{uuid.uuid4().hex[:8]}.json"
        ctx_file.write_text(json.dumps(resolution_context), encoding="utf-8")
        cmd.extend(["--resolution-context-json", str(ctx_file.resolve())])

    worker_env = build_worker_env(
        venv_root=venv_root,
        worktree_graph_root=worktree_graph_root,
        staging_dir=staging.staging_dir,
    )

    proc = subprocess.run(
        cmd,
        env=worker_env,
        cwd=str(staging.staging_dir.resolve()),
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Isolated Graphify worker failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(output_json.read_text(encoding="utf-8"))


def _stable_id(prefix: str, *parts: str) -> str:
    h = hashlib.sha256("::".join(parts).encode("utf-8")).hexdigest()[:20]
    return f"{prefix}_{h}"


def sync_repository_worktree(
    conn: sqlite3.Connection,
    *,
    storage: AppStoragePaths,
    qa_kb_root: Path,
    venv_root: Path,
    application_id: str,
    repo_id: str,
    repo_root: Path,
    tracked_rel_paths_override: list[str] | None = None,
    simulate_dirty_after_staging: Any = None,
    simulate_failed_sources: list[str] | None = None,
) -> SyncSummary:
    """End-to-end worktree sync: staging -> isolated Graphify -> dirty-race check -> SQLite SSOT projection."""
    repo_root = repo_root.resolve()
    wt_hash = compute_worktree_hash(repo_root)
    snapshot_id = f"snap_{uuid.uuid4().hex[:12]}"
    wt_graph_root = storage.worktree_graph_root(repo_id, wt_hash)
    staging_dir = storage.staging_dir(repo_id, wt_hash, snapshot_id)

    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO applications(id, name) VALUES(?, ?)",
            (application_id, application_id),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO repositories(id, application_id, name, root_path, worktree_path_hash)
            VALUES(?, ?, ?, ?, ?)
            """,
            (repo_id, application_id, repo_root.name, str(repo_root), wt_hash),
        )

    staging = build_staging_snapshot(
        repo_root=repo_root,
        staging_dir=staging_dir,
        snapshot_id=snapshot_id,
        tracked_rel_paths_override=tracked_rel_paths_override,
    )

    with conn:
        conn.execute(
            """
            INSERT INTO repo_snapshots(id, application_id, repo_id, worktree_path_hash, manifest_sha256, status)
            VALUES(?, ?, ?, ?, ?, 'IN_PROGRESS')
            """,
            (snapshot_id, application_id, repo_id, wt_hash, staging.manifest_sha256),
        )

    if callable(simulate_dirty_after_staging):
        simulate_dirty_after_staging(repo_root)

    # Run isolated Graphify worker
    worker_out = run_isolated_worker(
        qa_kb_root=qa_kb_root,
        venv_root=venv_root,
        staging=staging,
        worktree_graph_root=wt_graph_root,
    )

    # Full-tree dirty-race guard BEFORE committing projection to SQLite SSOT
    dirty_files = check_dirty_race(repo_root, staging.fingerprints)
    if dirty_files:
        with conn:
            conn.execute(
                "UPDATE repo_snapshots SET status = 'ABORTED_DIRTY' WHERE id = ?",
                (snapshot_id,),
            )
            conn.execute(
                """
                INSERT INTO change_events(id, application_id, repo_id, worktree_path_hash, snapshot_id, event_type, payload_json)
                VALUES(?, ?, ?, ?, ?, 'DIRTY_RACE_ABORT', ?)
                """,
                (
                    f"evt_{uuid.uuid4().hex[:12]}",
                    application_id,
                    repo_id,
                    wt_hash,
                    snapshot_id,
                    json.dumps({"dirty_files": dirty_files}),
                ),
            )
        return SyncSummary(
            snapshot_id=snapshot_id,
            status="ABORTED_DIRTY",
            nodes_projected=0,
            edges_projected=0,
            stale_entities=0,
            stale_claims=0,
            failed_sources=list(worker_out.get("failed_sources", [])),
            skipped_unsupported=staging.skipped_unsupported,
            audit=worker_out["audit"],
            provenance=worker_out["provenance"],
        )

    # Normalize failed_sources to canonical relative POSIX paths for exact matching
    failed_sources_set = {
        _normalize_rel_path(str(fs), staging.staging_dir)
        for fs in worker_out.get("failed_sources", [])
        if str(fs).strip()
    }
    if simulate_failed_sources:
        failed_sources_set.update(
            _normalize_rel_path(str(fs), staging.staging_dir)
            for fs in simulate_failed_sources
            if str(fs).strip()
        )
    failed_sources_set.discard("")

    # Determine which existing repo_files changed or disappeared
    prev_files = {
        _normalize_rel_path(row["rel_path"]): row["content_sha256"]
        for row in conn.execute(
            """
            SELECT rel_path, content_sha256 FROM repo_files
            WHERE application_id = ? AND repo_id = ? AND worktree_path_hash = ? AND lifecycle_status = 'ACTIVE'
            """,
            (application_id, repo_id, wt_hash),
        ).fetchall()
    }
    curr_files = {_normalize_rel_path(k): v.sha256 for k, v in staging.fingerprints.items()}
    changed_or_deleted_rel = {
        rel
        for rel, sha in prev_files.items()
        if rel not in curr_files or curr_files[rel] != sha
    }

    # Project build() nodes and edges into SQLite SSOT
    node_id_map: dict[str, str] = {}
    new_active_entity_ids: set[str] = set()
    new_active_relation_keys: set[tuple[str, str, str]] = set()
    stale_counts = {"stale_entities": 0, "stale_claims": 0}

    with conn:
        # 1. Identify existing entities belonging to changed/deleted files (for pre-archival staleness)
        existing_entities = conn.execute(
            """
            SELECT id, canonical_key, summary, lifecycle_status FROM entities
            WHERE application_id = ? AND repo_id = ? AND worktree_path_hash = ?
              AND entity_type = 'CodeSymbol'
            """,
            (application_id, repo_id, wt_hash),
        ).fetchall()
        existing_by_key = {row["canonical_key"]: row for row in existing_entities}

        changed_entity_ids: list[str] = []
        for row in existing_entities:
            if row["lifecycle_status"] == "ACTIVE":
                ent_rel = _normalize_rel_path(row["summary"] or "", staging.staging_dir)
                if ent_rel in changed_or_deleted_rel and ent_rel not in failed_sources_set:
                    changed_entity_ids.append(row["id"])

        # 2. Execute PRE-ARCHIVAL Staleness CTE
        if changed_entity_ids:
            stale_counts = propagate_staleness_pre_archival(
                conn,
                application_id=application_id,
                active_repo_id=repo_id,
                active_worktree_hash=wt_hash,
                changed_entity_ids=changed_entity_ids,
            )

        # 3. Upsert / re-activate projected CodeSymbol entities from build() output
        for node in worker_out["nodes"]:
            raw_id = node["id"]
            src_file = _normalize_rel_path(str(node.get("source_file", "")), staging.staging_dir)
            # Never overwrite entities from failed_sources (exact normalized relative path match)
            if src_file in failed_sources_set:
                continue
            label = str(node.get("label") or raw_id)
            canonical_key = f"{src_file}::{raw_id}"
            ent_id = _stable_id("ent", application_id, repo_id, wt_hash, canonical_key)
            node_id_map[raw_id] = ent_id
            new_active_entity_ids.add(ent_id)

            prev = existing_by_key.get(canonical_key)
            if prev is None:
                conn.execute(
                    """
                    INSERT INTO entities(
                        id, application_id, repo_id, worktree_path_hash,
                        entity_type, domain, canonical_key, name, summary,
                        epistemic_state, freshness_state, lifecycle_status, last_snapshot_id
                    ) VALUES (?, ?, ?, ?, 'CodeSymbol', 'codebase', ?, ?, ?, 'STATIC_EXTRACTED', 'FRESH', 'ACTIVE', ?)
                    """,
                    (ent_id, application_id, repo_id, wt_hash, canonical_key, label, src_file, snapshot_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE entities
                    SET name = ?, summary = ?, lifecycle_status = 'ACTIVE',
                        freshness_state = 'FRESH', last_snapshot_id = ?,
                        updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                    WHERE id = ?
                    """,
                    (label, src_file, snapshot_id, prev["id"]),
                )
                node_id_map[raw_id] = prev["id"]
                new_active_entity_ids.add(prev["id"])

        # 4. Upsert / re-emerge relations (tombstone-safe under uq_active_relation)
        edges_projected = 0
        for edge in worker_out["edges"]:
            src_ent = node_id_map.get(edge["source"])
            dst_ent = node_id_map.get(edge["target"])
            if not src_ent or not dst_ent:
                continue
            rel_type = str(edge.get("relation") or "RELATED_TO")
            rel_key = (src_ent, dst_ent, rel_type)
            if rel_key in new_active_relation_keys:
                continue
            new_active_relation_keys.add(rel_key)
            edges_projected += 1

            existing_rel = conn.execute(
                """
                SELECT id, lifecycle_status FROM relations
                WHERE application_id = ? AND source_entity_id = ? AND target_entity_id = ? AND relation_type = ?
                ORDER BY CASE WHEN lifecycle_status = 'ACTIVE' THEN 0 ELSE 1 END, updated_at DESC
                LIMIT 1
                """,
                (application_id, src_ent, dst_ent, rel_type),
            ).fetchone()

            if existing_rel is None:
                rel_id = _stable_id("rel", application_id, repo_id, wt_hash, src_ent, dst_ent, rel_type)
                conn.execute(
                    """
                    INSERT INTO relations(
                        id, application_id, repo_id, worktree_path_hash,
                        source_entity_id, target_entity_id, relation_type,
                        epistemic_state, freshness_state, lifecycle_status, last_snapshot_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'STATIC_EXTRACTED', 'FRESH', 'ACTIVE', ?)
                    """,
                    (rel_id, application_id, repo_id, wt_hash, src_ent, dst_ent, rel_type, snapshot_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE relations
                    SET lifecycle_status = 'ACTIVE', freshness_state = 'FRESH',
                        last_snapshot_id = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                    WHERE id = ?
                    """,
                    (snapshot_id, existing_rel["id"]),
                )

        # 5. Soft-archive disappeared CodeSymbol entities & relations (protecting failed_sources on BOTH endpoints!)
        for row in existing_entities:
            if row["lifecycle_status"] != "ACTIVE":
                continue
            if row["id"] in new_active_entity_ids:
                continue
            ent_rel = _normalize_rel_path(row["summary"] or "", staging.staging_dir)
            if ent_rel in failed_sources_set:
                continue
            conn.execute(
                """
                UPDATE entities
                SET lifecycle_status = 'ARCHIVED', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                WHERE id = ?
                """,
                (row["id"],),
            )

        active_rels = conn.execute(
            """
            SELECT r.id, r.source_entity_id, r.target_entity_id, r.relation_type,
                   es.summary AS src_summary, et.summary AS dst_summary
            FROM relations r
            JOIN entities es ON es.id = r.source_entity_id
            JOIN entities et ON et.id = r.target_entity_id
            WHERE r.application_id = ? AND r.repo_id = ? AND r.worktree_path_hash = ?
              AND r.lifecycle_status = 'ACTIVE'
            """,
            (application_id, repo_id, wt_hash),
        ).fetchall()
        for rrow in active_rels:
            rkey = (rrow["source_entity_id"], rrow["target_entity_id"], rrow["relation_type"])
            if rkey in new_active_relation_keys:
                continue
            src_rel = _normalize_rel_path(rrow["src_summary"] or "", staging.staging_dir)
            dst_rel = _normalize_rel_path(rrow["dst_summary"] or "", staging.staging_dir)
            if src_rel in failed_sources_set or dst_rel in failed_sources_set:
                continue
            conn.execute(
                """
                UPDATE relations
                SET lifecycle_status = 'ARCHIVED', updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                WHERE id = ?
                """,
                (rrow["id"],),
            )

        # 6. Update repo_files table
        for rel_path, fp in staging.fingerprints.items():
            norm_rel = _normalize_rel_path(rel_path)
            if norm_rel in failed_sources_set:
                continue
            file_id = _stable_id("file", application_id, repo_id, wt_hash, norm_rel)
            conn.execute(
                """
                INSERT INTO repo_files(id, application_id, repo_id, worktree_path_hash, rel_path, content_sha256, last_snapshot_id, lifecycle_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE')
                ON CONFLICT(application_id, repo_id, worktree_path_hash, rel_path)
                DO UPDATE SET content_sha256 = excluded.content_sha256, last_snapshot_id = excluded.last_snapshot_id, lifecycle_status = 'ACTIVE'
                """,
                (file_id, application_id, repo_id, wt_hash, norm_rel, fp.sha256, snapshot_id),
            )
        for rel_path in prev_files:
            if rel_path not in curr_files and rel_path not in failed_sources_set:
                conn.execute(
                    """
                    UPDATE repo_files SET lifecycle_status = 'ARCHIVED'
                    WHERE application_id = ? AND repo_id = ? AND worktree_path_hash = ? AND rel_path = ?
                    """,
                    (application_id, repo_id, wt_hash, rel_path),
                )

        conn.execute(
            "UPDATE repo_snapshots SET status = 'COMPLETED' WHERE id = ?",
            (snapshot_id,),
        )

    return SyncSummary(
        snapshot_id=snapshot_id,
        status="COMPLETED",
        nodes_projected=len(new_active_entity_ids),
        edges_projected=edges_projected,
        stale_entities=stale_counts["stale_entities"],
        stale_claims=stale_counts["stale_claims"],
        failed_sources=sorted(failed_sources_set),
        skipped_unsupported=staging.skipped_unsupported,
        audit=worker_out["audit"],
        provenance=worker_out["provenance"],
    )
