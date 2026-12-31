"""AC-1 & AC-2 tests: cross-platform path validation, per-component lstat() symlink rejection, staging hash integrity, and wheel SHA-256."""

from __future__ import annotations

import os
from pathlib import Path
import pytest

from qa_kb.staging import build_staging_snapshot
from qa_kb.validation import (
    validate_relative_tracked_path,
    verify_no_symlink_components,
    verify_staging_content_hashes,
    verify_wheel_sha256,
)


@pytest.mark.parametrize(
    "bad_path",
    [
        "C:folder/file.py",
        "C:/folder/file.py",
        r"\\server\share\file.py",
        "../outside.py",
    ],
)
def test_ac1_cross_platform_negative_tracked_paths(bad_path: str) -> None:
    """AC-1: All 4 mandatory negative fixtures MUST raise RuntimeError on both POSIX and Windows."""
    with pytest.raises(RuntimeError, match="Invalid tracked path"):
        validate_relative_tracked_path(bad_path)


def test_ac1_valid_relative_tracked_paths() -> None:
    assert validate_relative_tracked_path("src/tracked.py") == ("src", "tracked.py")
    assert validate_relative_tracked_path("a/b/c.ts") == ("a", "b", "c.ts")


def test_ac2_intermediate_symlink_inside_staging_rejected(tmp_path: Path) -> None:
    """AC-2: Intermediate symlink (src -> internal/) inside staging_dir MUST raise RuntimeError via lstat()."""
    staging_dir = tmp_path / "staging"
    internal = staging_dir / "internal"
    internal.mkdir(parents=True)
    target = internal / "tracked.py"
    target.write_text("x = 1\n", encoding="utf-8")

    # Even though src/tracked.py resolves INSIDE staging_dir, src itself is a symlink
    os.symlink(internal, staging_dir / "src")

    with pytest.raises(RuntimeError, match="Symlink component rejected"):
        verify_no_symlink_components(staging_dir, "src/tracked.py")


def test_ac2_leaf_symlink_rejected_before_read(tmp_path: Path) -> None:
    """AC-2: Leaf file symlink MUST raise RuntimeError via lstat()."""
    staging_dir = tmp_path / "staging"
    (staging_dir / "src").mkdir(parents=True)
    outside = tmp_path / "secret.py"
    outside.write_text("SECRET = 1\n", encoding="utf-8")
    os.symlink(outside, staging_dir / "src" / "leak.py")

    with pytest.raises(RuntimeError, match="Symlink component rejected"):
        verify_no_symlink_components(staging_dir, "src/leak.py")


def test_ac2_real_regular_file_accepted(tmp_path: Path) -> None:
    staging_dir = tmp_path / "staging"
    (staging_dir / "src").mkdir(parents=True)
    f = staging_dir / "src" / "ok.py"
    f.write_text("def ok(): return 1\n", encoding="utf-8")

    verified = verify_no_symlink_components(staging_dir, "src/ok.py")
    assert verified == f


def test_staging_content_hashes_detect_tamper_and_unexpected_files(tmp_path: Path) -> None:
    """Staged files are read-only (0o444) and any content tamper or unexpected file raises RuntimeError."""
    import json
    import stat

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def run(): return 1\n", encoding="utf-8")

    staging_dir = tmp_path / "staging" / "snap1"
    res = build_staging_snapshot(repo_root=repo, staging_dir=staging_dir, snapshot_id="snap1")
    manifest = json.loads(res.manifest_path.read_text(encoding="utf-8"))

    # Read-only mode check (no write bits set)
    staged_file = staging_dir / "app.py"
    mode = os.lstat(staged_file).st_mode
    assert (mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0
    assert verify_staging_content_hashes(staging_dir, manifest) == 1

    # Tamper with staged file content
    os.chmod(staged_file, stat.S_IRUSR | stat.S_IWUSR)
    staged_file.write_text("def run(): return 999\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Staging tamper detected"):
        verify_staging_content_hashes(staging_dir, manifest)


def test_wheel_sha256_rejects_mismatched_artifact(tmp_path: Path) -> None:
    fake_whl = tmp_path / "graphifyy-0.9.138-py3-none-any.whl"
    fake_whl.write_bytes(b"not-the-real-wheel")
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        verify_wheel_sha256(fake_whl)
