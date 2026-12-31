"""Staging snapshot builder with minimal valid .git marker, tracked_rel_paths, and dirty-race detection."""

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


def _create_minimal_git_marker(repo_root: Path, staging_dir: Path) -> None:
    """Create a valid minimal .git marker passing Graphify's _is_valid_git_marker().

    Contains HEAD, empty objects/, empty refs/, and ONLY info/exclude if present
    in the real repo. Never copies config, hooks, refs, objects, or index.
    """
    dot_git = staging_dir / ".git"
    (dot_git / "objects").mkdir(parents=True, exist_ok=True)
    (dot_git / "refs").mkdir(parents=True, exist_ok=True)
    (dot_git / "HEAD").write_text("ref: refs/heads/staging-isolated\n", encoding="utf-8")

    real_exclude = repo_root / ".git" / "info" / "exclude"
    if real_exclude.is_file() and not real_exclude.is_symlink():
        info_dir = dot_git / "info"
        info_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(real_exclude, info_dir / "exclude")


def build_staging_snapshot(
    *,
    repo_root: Path,
    staging_dir: Path,
    snapshot_id: str,
    tracked_rel_paths_override: list[str] | None = None,
) -> StagingResult:
    """Materialize a clean, symlink-free staging copy of repo_root with SHA-256 manifest."""
    repo_root = repo_root.resolve()
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)

    _create_minimal_git_marker(repo_root, staging_dir)

    staged_files: list[str] = []
    skipped_unsupported: list[str] = []
    fingerprints: dict[str, FileFingerprint] = {}

    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(repo_root)

        for fname in sorted(filenames):
            src_file = current_dir / fname
            st = os.lstat(src_file)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue

            rel_path = (rel_dir / fname).as_posix() if str(rel_dir) != "." else fname
            # Check exact case-sensitive Fortran preprocessed suffixes
            if src_file.suffix in UNSUPPORTED_FORTRAN_CPP_EXTS:
                skipped_unsupported.append(rel_path)
                continue

            dest_file = staging_dir / rel_path
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dest_file)

            file_sha = _sha256_file(dest_file)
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
        "skipped_unsupported": sorted(skipped_unsupported),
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
        skipped_unsupported=sorted(skipped_unsupported),
        tracked_rel_paths=tracked_rel_paths,
        fingerprints=fingerprints,
    )


def check_dirty_race(repo_root: Path, fingerprints: dict[str, FileFingerprint]) -> list[str]:
    """Return list of relative paths modified or deleted in repo_root since staging began."""
    dirty: list[str] = []
    for rel_path, fp in fingerprints.items():
        p = repo_root / rel_path
        if not p.exists():
            dirty.append(rel_path)
            continue
        st = os.lstat(p)
        if st.st_size != fp.size or st.st_mtime_ns != fp.mtime_ns:
            if _sha256_file(p) != fp.sha256:
                dirty.append(rel_path)
    return dirty
