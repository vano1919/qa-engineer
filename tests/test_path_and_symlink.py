"""AC-1 & AC-2 tests: cross-platform path validation and per-component lstat() symlink rejection."""

from __future__ import annotations

import os
from pathlib import Path
import pytest

from qa_kb.validation import validate_relative_tracked_path, verify_no_symlink_components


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
