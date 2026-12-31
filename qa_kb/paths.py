"""Data directory resolution with Windows MSIX fallback and per-worktree isolation."""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path

from qa_kb import PLUGIN_SLUG


def normalize_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw.strip())
    cleaned = cleaned.strip("._-")
    if not cleaned:
        raise ValueError(f"Invalid identifier: {raw!r}")
    return cleaned


def resolve_plugin_data_root(env: dict[str, str] | None = None) -> Path:
    """Resolve ${CLAUDE_PLUGIN_DATA} with Windows MSIX (#116605) fallback."""
    source = os.environ if env is None else env
    raw = source.get("CLAUDE_PLUGIN_DATA", "").strip()
    if raw:
        candidate = Path(raw).expanduser()
        # Guard against broken Windows MSIX virtualized/empty paths
        if "WindowsApps" not in candidate.parts:
            return candidate
    normalized_plugin = normalize_id(PLUGIN_SLUG)
    return Path.home() / ".claude" / "plugins" / "data" / normalized_plugin


def compute_worktree_hash(worktree_path: Path) -> str:
    resolved = str(worktree_path.resolve())
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class AppStoragePaths:
    data_root: Path
    app_id: str

    @property
    def app_root(self) -> Path:
        return self.data_root / "applications" / normalize_id(self.app_id)

    @property
    def db_path(self) -> Path:
        return self.app_root / "knowledge.db"

    @property
    def watch_targets_path(self) -> Path:
        return self.app_root / "watch_targets.json"

    def worktree_graph_root(self, repo_id: str, worktree_hash: str) -> Path:
        return (
            self.app_root
            / "graphify"
            / normalize_id(repo_id)
            / normalize_id(worktree_hash)
        )

    def staging_dir(self, repo_id: str, worktree_hash: str, snapshot_id: str) -> Path:
        return (
            self.worktree_graph_root(repo_id, worktree_hash)
            / "staging"
            / normalize_id(snapshot_id)
        )
