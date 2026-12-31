"""AC-3 & T-25c: Real Graphify 0.9.138 worker isolation tests (Fixtures 5-11, 10b, Popen=0, USERPROFILE, Fortran)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import pytest

from qa_kb.graphify_runner import build_worker_env, run_isolated_worker
from qa_kb.staging import build_staging_snapshot

QA_KB_ROOT = Path("/tmp/qa-engineer")
VENV_ROOT = Path("/tmp/qa-engineer-venv")


def test_t25c_windows_userprofile_and_allowlist_env(tmp_path: Path) -> None:
    """Verify Windows worker allowlist sets USERPROFILE=isolated_home and strips hostile vars."""
    wt_root = tmp_path / "wt_graph"
    staging_dir = wt_root / "staging" / "snap1"
    staging_dir.mkdir(parents=True)

    win_env = build_worker_env(
        venv_root=VENV_ROOT,
        worktree_graph_root=wt_root,
        staging_dir=staging_dir,
        platform_name="nt",
    )
    expected_home = str((wt_root / "isolated_home").resolve())
    assert win_env["USERPROFILE"] == expected_home
    assert win_env["HOME"] == expected_home
    assert win_env["XDG_CONFIG_HOME"] == str((wt_root / "isolated_home" / ".config").resolve())
    assert win_env["GRAPHIFY_OUT"] == str(wt_root.resolve())
    assert win_env["TMPDIR"] == str((wt_root / "tmp").resolve())
    assert "PYTHONPATH" not in win_env
    assert "HOMEDRIVE" not in win_env
    assert "HOMEPATH" not in win_env


def test_t25c_fixtures_5_to_11_parent_decoys_and_hostile_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T-25c Fixtures 5-11: parent decoys (tsconfig/.csproj/package.json/pnpm/go.mod/.pas/.dpr/__init__.py/.git/.gitignore) + hostile host env."""
    # Hostile parent process env vars MUST NOT leak into isolated worker
    monkeypatch.setenv("GRAPHIFY_OUT", "/tmp/shared_hostile_out")
    monkeypatch.setenv("PYTHONPATH", "/tmp/poison_pythonpath")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/tmp/hostile_gitconfig")

    wt_graph_root = tmp_path / "wt_graph"
    staging_parent = wt_graph_root / "staging"
    staging_parent.mkdir(parents=True)

    # Plant ALL parent decoys directly in staging_dir.parent!
    (staging_parent / "tsconfig.json").write_text('{"compilerOptions":{"paths":{"@leak/*":["./leak/*"]}}}', encoding="utf-8")
    (staging_parent / "Decoy.csproj").write_text("<Project />", encoding="utf-8")
    (staging_parent / "package.json").write_text(
        json.dumps({"name": "parent-decoy", "workspaces": ["*"], "imports": {"#leak/*": "./leak/*.js"}}),
        encoding="utf-8",
    )
    (staging_parent / "pnpm-workspace.yaml").write_text("packages:\n  - '*'\n", encoding="utf-8")
    (staging_parent / "go.mod").write_text("module example.com/parent-leak\n", encoding="utf-8")
    (staging_parent / "ParentUnit1.pas").write_text("unit ParentUnit1; interface implementation end.\n", encoding="utf-8")
    (staging_parent / "ParentUnit2.pas").write_text("unit ParentUnit2; interface implementation end.\n", encoding="utf-8")
    (staging_parent / "ParentApp.dpr").write_text("program ParentApp; begin end.\n", encoding="utf-8")
    (staging_parent / "__init__.py").write_text("# Fixture 11 parent namespace decoy\n", encoding="utf-8")
    # Valid parent .git + hostile parent .gitignore & .graphifyignore denying *.py and *.ts
    (staging_parent / ".git" / "objects").mkdir(parents=True)
    (staging_parent / ".git" / "refs").mkdir(parents=True)
    (staging_parent / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (staging_parent / ".gitignore").write_text("*.py\n", encoding="utf-8")
    (staging_parent / ".graphifyignore").write_text("*.ts\n", encoding="utf-8")

    # Real target repo
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "service.py").write_text("def compute_total(x):\n    return x + 1\n", encoding="utf-8")
    (repo / "app" / "client.ts").write_text("export function callApi() { return 42; }\n", encoding="utf-8")
    (repo / "app" / "legacy.F90").write_text("program legacy\nend program legacy\n", encoding="utf-8")

    staging_dir = staging_parent / "snap_decoys"
    staging = build_staging_snapshot(
        repo_root=repo,
        staging_dir=staging_dir,
        snapshot_id="snap_decoys",
    )

    # Fortran .F90 MUST be skipped as unsupported_language
    assert "app/legacy.F90" in staging.skipped_unsupported
    assert not (staging_dir / "app" / "legacy.F90").exists()

    out = run_isolated_worker(
        qa_kb_root=QA_KB_ROOT,
        venv_root=VENV_ROOT,
        staging=staging,
        worktree_graph_root=wt_graph_root,
    )

    # Verify exact provenance, cache_dir (NO cache/cache/), Popen=0, and zero audit violations
    assert out["provenance"]["graphifyy_version"] == "0.9.138"
    assert out["provenance"]["cwd"] == str(staging_dir.resolve())
    assert out["provenance"]["home"] == str((wt_graph_root / "isolated_home").resolve())
    assert Path(out["provenance"]["ast_cache_dir"]).parent == (wt_graph_root / "cache" / "ast").resolve()
    assert out["audit"]["popen_count"] == 0
    assert out["audit"]["violations"] == []

    # Verify parent .gitignore (*.py) and .graphifyignore (*.ts) did NOT block staging files
    detected = set(out["detected_code_files"])
    assert "app/service.py" in detected
    assert "app/client.ts" in detected
    assert len(out["nodes"]) >= 2


def test_t25c_fixture_10b_staging_gitignore_and_tracked_dirs(tmp_path: Path) -> None:
    """T-25c Fixture 10b: staging .gitignore ignores `src/`; tracked src/tracked.py stays, untracked src/untracked.py excluded, Popen=0."""
    wt_graph_root = tmp_path / "wt_graph"
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / ".gitignore").write_text("src/\n", encoding="utf-8")
    (repo / "src" / "tracked.py").write_text("def tracked_fn():\n    return 'kept'\n", encoding="utf-8")
    (repo / "src" / "untracked.py").write_text("def untracked_fn():\n    return 'dropped'\n", encoding="utf-8")

    staging_dir = wt_graph_root / "staging" / "snap_10b"
    staging = build_staging_snapshot(
        repo_root=repo,
        staging_dir=staging_dir,
        snapshot_id="snap_10b",
        tracked_rel_paths_override=["src/tracked.py"],
    )

    out = run_isolated_worker(
        qa_kb_root=QA_KB_ROOT,
        venv_root=VENV_ROOT,
        staging=staging,
        worktree_graph_root=wt_graph_root,
    )

    assert out["audit"]["popen_count"] == 0
    assert out["audit"]["violations"] == []
    detected = set(out["detected_code_files"])
    assert "src/tracked.py" in detected
    assert "src/untracked.py" not in detected


def test_t25c_worker_rejects_intermediate_symlink_in_staging(tmp_path: Path) -> None:
    """AC-2 inside live worker: intermediate symlink in staging_dir MUST cause worker to fail closed."""
    wt_graph_root = tmp_path / "wt_graph"
    repo = tmp_path / "repo"
    (repo / "internal").mkdir(parents=True)
    (repo / "internal" / "tracked.py").write_text("def f(): return 1\n", encoding="utf-8")

    staging_dir = wt_graph_root / "staging" / "snap_sym"
    staging = build_staging_snapshot(
        repo_root=repo,
        staging_dir=staging_dir,
        snapshot_id="snap_sym",
        tracked_rel_paths_override=["src/tracked.py"],
    )
    # Inject intermediate symlink src -> internal/ into staging_dir
    os.symlink(staging_dir / "internal", staging_dir / "src")

    with pytest.raises(RuntimeError, match="Symlink component rejected"):
        run_isolated_worker(
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            staging=staging,
            worktree_graph_root=wt_graph_root,
        )
