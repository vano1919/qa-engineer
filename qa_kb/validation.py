"""Cross-platform path validation, per-component lstat() symlink protection, and manifest/staging hashing."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

PINNED_GRAPHIFYY_VERSION = "0.9.138"
PINNED_GRAPHIFYY_WHEEL_SHA256 = "33310a5bde55e0439ba207f879025b67c2c6353670a2e963d409441ba8d0423b"
PINNED_GRAPHIFYY_SDIST_SHA256 = "333264daaa726ad95a01fd806bf48b0ab29f255d4674e9b5f51f159e786b36f5"


def validate_relative_tracked_path(rel: str) -> tuple[str, ...]:
    """Validate a manifest relative path against BOTH POSIX and Windows rules on all OSes.

    Rejects:
    - Empty paths or NUL bytes
    - POSIX or Windows absolute paths (e.g. /etc/passwd, C:/folder/file.py, \\\\server\\share\\file.py)
    - Windows drive-relative paths (e.g. C:folder/file.py)
    - Parent traversal components (..) in either POSIX or Windows parsing
    """
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        raise RuntimeError(f"Invalid tracked path: {rel!r}")

    posix = PurePosixPath(rel)
    windows = PureWindowsPath(rel)

    if (
        posix.is_absolute()
        or windows.is_absolute()
        or bool(windows.drive)
        or bool(windows.root)
        or ".." in posix.parts
        or ".." in windows.parts
    ):
        raise RuntimeError(f"Invalid tracked path: {rel}")

    # Normalize separators to inspect individual path components cleanly
    normalized = rel.replace("\\", "/")
    parts = tuple(p for p in normalized.split("/") if p and p != ".")
    if not parts or any(p == ".." for p in parts):
        raise RuntimeError(f"Invalid tracked path: {rel}")
    return parts


def verify_no_symlink_components(
    staging_dir: Path,
    rel: str,
    *,
    require_regular_file: bool = True,
) -> Path | None:
    """Walk every component from staging_dir to target using lstat() (no-follow).

    Raises RuntimeError on ANY symlink component (intermediate dir or leaf)
    or any path escaping staging_dir. Returns None only if the path does not
    exist and require_regular_file is True (deleted/absent tracked entry).
    """
    parts = validate_relative_tracked_path(rel)
    staging_resolved = staging_dir.resolve()

    # Check staging_dir itself is a real directory
    st_root = os.lstat(staging_dir)
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        raise RuntimeError(f"Staging root is not a real directory: {staging_dir}")

    current = staging_dir
    for idx, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode):
            raise RuntimeError(
                f"Symlink component rejected in staging path: {current} (from {rel!r})"
            )
        is_last = idx == len(parts) - 1
        if not is_last:
            if not stat.S_ISDIR(st.st_mode):
                return None
        else:
            if require_regular_file and not stat.S_ISREG(st.st_mode):
                return None

    # Final containment check
    resolved = current.resolve()
    if not resolved.is_relative_to(staging_resolved):
        raise RuntimeError(
            f"Resolved staging path escapes staging_dir: {resolved} not in {staging_resolved}"
        )
    return current


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_wheel_sha256(artifact_path: Path) -> str:
    """Verify downloaded graphifyy==0.9.138 wheel or sdist matches pinned PyPI SHA-256."""
    actual = compute_file_sha256(artifact_path)
    allowed = {PINNED_GRAPHIFYY_WHEEL_SHA256, PINNED_GRAPHIFYY_SDIST_SHA256}
    if actual not in allowed:
        raise RuntimeError(
            f"Pinned graphifyy=={PINNED_GRAPHIFYY_VERSION} artifact SHA-256 mismatch: {actual}"
        )
    return actual


def compute_manifest_sha256(payload: dict[str, Any]) -> str:
    """Deterministic SHA-256 of staging manifest fields (excluding manifest_sha256 itself)."""
    filtered = {k: v for k, v in payload.items() if k != "manifest_sha256"}
    canonical = json.dumps(filtered, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_manifest_integrity(manifest: dict[str, Any]) -> None:
    expected = manifest.get("manifest_sha256")
    if not isinstance(expected, str) or len(expected) != 64:
        raise RuntimeError("Missing or malformed manifest_sha256")
    actual = compute_manifest_sha256(manifest)
    if actual != expected:
        raise RuntimeError(
            f"Staging manifest SHA-256 mismatch: expected {expected}, got {actual}"
        )


def verify_staging_content_hashes(staging_dir: Path, manifest: dict[str, Any]) -> int:
    """Verify every manifest file_hashes entry matches on-disk staged file SHA-256 (symlink-safe).

    Also rejects any unexpected regular files added inside staging_dir outside `.git/`.
    Returns the number of verified staged files.
    """
    file_hashes = manifest.get("file_hashes")
    if not isinstance(file_hashes, dict):
        raise RuntimeError("Missing or malformed file_hashes in staging manifest")

    staging_resolved = staging_dir.resolve()
    verified_rels: set[str] = set()

    for rel_path, expected_sha in file_hashes.items():
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise RuntimeError(f"Malformed SHA-256 for staged file {rel_path!r}")
        verified_path = verify_no_symlink_components(
            staging_resolved, rel_path, require_regular_file=True
        )
        if verified_path is None:
            raise RuntimeError(f"Staged file missing or not regular: {rel_path}")
        actual_sha = compute_file_sha256(verified_path)
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"Staging tamper detected for {rel_path}: expected {expected_sha}, got {actual_sha}"
            )
        verified_rels.add(rel_path)

    # Ensure no extra regular files or symlinks were injected outside .git/
    for dirpath, dirnames, filenames in os.walk(staging_resolved, followlinks=False):
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(staging_resolved)
        if str(rel_dir) == ".":
            dirnames[:] = [d for d in dirnames if d != ".git"]
        for dname in dirnames:
            dpath = current_dir / dname
            if stat.S_ISLNK(os.lstat(dpath).st_mode):
                raise RuntimeError(f"Symlink component rejected in staging path: {dpath}")
        for fname in filenames:
            fpath = current_dir / fname
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode):
                raise RuntimeError(f"Symlink component rejected in staging path: {fpath}")
            rel = (rel_dir / fname).as_posix() if str(rel_dir) != "." else fname
            if rel not in verified_rels:
                raise RuntimeError(f"Unexpected file in staging_dir not in manifest: {rel}")

    return len(verified_rels)
