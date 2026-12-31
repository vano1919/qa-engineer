"""Staging snapshot builder with minimal valid .git marker, worktree support, read-only immutability, and full-tree dirty-race detection."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from qa_kb.validation import compute_manifest_sha256, validate_relative_tracked_path

# Vertical Slice 1 explicitly excludes preprocessed Fortran extensions (CVE-2026-158877 / Popen=0)
UNSUPPORTED_FORTRAN_CPP_EXTS = frozenset({".F", ".F90", ".F95", ".F03", ".F08"})

SKIP_DIR_NAMES = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache"})

READ_ONLY_FILE_MODE = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH  # 0o444


@dataclass(frozen=True)
class FileFingerprint:
    rel_path: str
    sha256: str
    size: int
    mtime_ns: int


@dataclass(frozen=True)
class StagingResult:
    staging_dir: Path
    manifest_path: Path
    manifest_sha256: str
    staged_files: list[str]
    skipped_unsupported: list[str]
    tracked_rel_paths: list[str]
    fingerprints: dict[str, FileFingerprint]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _rmtree_readonly(path: Path) -> None:
    """Remove a directory tree even when files inside are chmod 0o444 read-only."""
    def _handle_readonly(func, target_path, _exc):
        try:
            os.chmod(target_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        except OSError:
            pass
        func(target_path)

    shutil.rmtree(path, onexc=_handle_readonly)


def _capture_git_tracked_paths(repo_root: Path) -> list[str]:
    """Host-side (OUTSIDE worker) capture of git-tracked relative paths."""
    if not (repo_root / ".git").exists():
        return []
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z", "--cached"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    result: list[str] = []
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        rel = os.fsdecode(raw)
        validate_relative_tracked_path(rel)
        result.append(rel.replace("\\", "/"))
    return sorted(set(result))


def _resolve_git_info_exclude(repo_root: Path) -> Path | None:
    """Resolve info/exclude for both normal `.git/` directories and linked `git worktree` `.git` files."""
    dot_git = repo_root / ".git"
    try:
        st = os.lstat(dot_git)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return None

    git_dir: Path | None = None
    if stat.S_ISDIR(st.st_mode):
        git_dir = dot_git
    elif stat.S_ISREG(st.st_mode):
        # Linked git worktree: `.git` is a regular file containing `gitdir: <path>`
        try:
            raw_text = dot_git.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        for line in raw_text.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("gitdir:"):
                raw_gitdir = stripped.split(":", 1)[1].strip()
                if raw_gitdir:
                    cand = Path(raw_gitdir)
                    git_dir = cand if cand.is_absolute() else (repo_root / cand)
                    git_dir = git_dir.resolve()
                break

    if git_dir is None or not git_dir.is_dir():
        return None

    # Linked worktrees store shared info/exclude under commondir if present
    commondir_file = git_dir / "commondir"
    search_dirs: list[Path] = []
    if commondir_file.is_file() and not commondir_file.is_symlink():
        try:
            raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
            if raw_common:
                common_path = Path(raw_common)
                common_dir = common_path if common_path.is_absolute() else (git_dir / common_path)
                search_dirs.append(common_dir.resolve())
        except OSError:
            pass
    search_dirs.append(git_dir)

    for base in search_dirs:
        exclude = base / "info" / "exclude"
        try:
            est = os.lstat(exclude)
            if stat.S_ISREG(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                return exclude
        except FileNotFoundError:
            continue
    return None


def _create_minimal_git_marker(repo_root: Path, staging_dir: Path) -> None:
    """Create a valid minimal .git marker passing Graphify's _is_valid_git_marker().

    Contains HEAD, empty objects/, empty refs/, and ONLY info/exclude if present
    in the real repo (or linked worktree commondir). Never copies config, hooks,
    refs, objects, or index.
    """
    dot_git = staging_dir / ".git"
    (dot_git / "objects").mkdir(parents=True, exist_ok=True)
    (dot_git / "refs").mkdir(parents=True, exist_ok=True)
    head_file = dot_git / "HEAD"
    head_file.write_text("ref: refs/heads/staging-isolated\n", encoding="utf-8")
    os.chmod(head_file, READ_ONLY_FILE_MODE)

    real_exclude = _resolve_git_info_exclude(repo_root)
    if real_exclude is not None:
        info_dir = dot_git / "info"
        info_dir.mkdir(parents=True, exist_ok=True)
        dest_exclude = info_dir / "exclude"
        shutil.copy2(real_exclude, dest_exclude)
        os.chmod(dest_exclude, READ_ONLY_FILE_MODE)


def _iter_stageable_files(repo_root: Path) -> tuple[list[tuple[str, Path, os.stat_result]], list[str]]:
    """Walk repo_root with deterministic exclusions, skipping `.git` files (linked worktrees) and symlinks."""
    stageable: list[tuple[str, Path, os.stat_result]] = []
    skipped_unsupported: list[str] = []

    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(repo_root)

        for fname in sorted(filenames):
            # Linked git worktrees create a `.git` regular file containing `gitdir: ...`
            if fname == ".git":
                continue
            src_file = current_dir / fname
            st = os.lstat(src_file)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue

            rel_path = (rel_dir / fname).as_posix() if str(rel_dir) != "." else fname
            if src_file.suffix in UNSUPPORTED_FORTRAN_CPP_EXTS:
                skipped_unsupported.append(rel_path)
                continue
            stageable.append((rel_path, src_file, st))

    return stageable, sorted(skipped_unsupported)


def build_staging_snapshot(
    *,
    repo_root: Path,
    staging_dir: Path,
    snapshot_id: str,
    tracked_rel_paths_override: list[str] | None = None,
) -> StagingResult:
    """Materialize a clean, symlink-free, read-only staging copy of repo_root with SHA-256 manifest."""
    repo_root = repo_root.resolve()
    if staging_dir.exists():
        _rmtree_readonly(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)

    _create_minimal_git_marker(repo_root, staging_dir)

    staged_files: list[str] = []
    fingerprints: dict[str, FileFingerprint] = {}

    stageable, skipped_unsupported = _iter_stageable_files(repo_root)
    for rel_path, src_file, st in stageable:
        dest_file = staging_dir / rel_path
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dest_file)
        file_sha = _sha256_file(dest_file)
        os.chmod(dest_file, READ_ONLY_FILE_MODE)

        staged_files.append(rel_path)
        fingerprints[rel_path] = FileFingerprint(
            rel_path=rel_path,
            sha256=file_sha,
            size=st.st_size,
            mtime_ns=st.st_mtime_ns,
        )

    if tracked_rel_paths_override is not None:
        for rel in tracked_rel_paths_override:
            validate_relative_tracked_path(rel)
        tracked_rel_paths = sorted(set(tracked_rel_paths_override))
    else:
        tracked_rel_paths = _capture_git_tracked_paths(repo_root)

    manifest: dict[str, object] = {
        "snapshot_id": snapshot_id,
        "staged_files": sorted(staged_files),
        "skipped_unsupported": skipped_unsupported,
        "tracked_rel_paths": tracked_rel_paths,
        "file_hashes": {k: v.sha256 for k, v in sorted(fingerprints.items())},
    }
    manifest_sha = compute_manifest_sha256(manifest)
    manifest["manifest_sha256"] = manifest_sha

    # Store manifest OUTSIDE staging_dir so Graphify never indexes the manifest itself
    manifest_path = staging_dir.parent / f"{snapshot_id}.manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    return StagingResult(
        staging_dir=staging_dir,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        staged_files=sorted(staged_files),
        skipped_unsupported=skipped_unsupported,
        tracked_rel_paths=tracked_rel_paths,
        fingerprints=fingerprints,
    )


def check_dirty_race(repo_root: Path, fingerprints: dict[str, FileFingerprint]) -> list[str]:
    """Full source-tree dirty-race scan: detects deleted, newly added, and same-size/same-mtime edited files."""
    repo_root = repo_root.resolve()
    dirty: set[str] = set()

    current_stageable, _ = _iter_stageable_files(repo_root)
    current_map = {rel_path: src_file for rel_path, src_file, _ in current_stageable}

    # 1. Newly added files mid-sync
    for rel_path in current_map:
        if rel_path not in fingerprints:
            dirty.add(rel_path)

    # 2. Deleted or modified files (ALWAYS recompute SHA-256; no size/mtime_ns bypass)
    for rel_path, fp in fingerprints.items():
        src_file = current_map.get(rel_path)
        if src_file is None:
            dirty.add(rel_path)
            continue
        try:
            if _sha256_file(src_file) != fp.sha256:
                dirty.add(rel_path)
        except OSError:
            dirty.add(rel_path)

    return sorted(dirty)
