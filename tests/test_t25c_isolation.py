"""AC-3 & T-25c: Real Graphify 0.9.138 worker isolation tests (Fixtures 5-11, 10b, linked git worktree, staging tamper, alias bindings, Popen=0, USERPROFILE, Fortran)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import types
from pathlib import Path
import pytest

from qa_kb.graphify_runner import build_worker_env, run_isolated_worker
from qa_kb.graphify_worker import _patch_all_graphify_bindings, _verify_all_bindings_patched
from qa_kb.staging import build_staging_snapshot

QA_KB_ROOT = Path(__file__).resolve().parent.parent
VENV_ROOT = Path(os.environ.get("QA_KB_VENV_ROOT", sys.prefix))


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
    """T-25c Fixtures 5-11: parent decoys + hostile host env + RECORD & pre/post staging hash verification."""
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

    assert "app/legacy.F90" in staging.skipped_unsupported
    assert not (staging_dir / "app" / "legacy.F90").exists()

    out = run_isolated_worker(
        qa_kb_root=QA_KB_ROOT,
        venv_root=VENV_ROOT,
        staging=staging,
        worktree_graph_root=wt_graph_root,
    )

    assert out["provenance"]["graphifyy_version"] == "0.9.138"
    assert out["provenance"]["record_files_verified"] >= 10
    assert out["provenance"]["staging_files_verified_pre"] == 2
    assert out["provenance"]["staging_files_verified_post"] == 2
    assert out["provenance"]["cwd"] == str(staging_dir.resolve())
    assert out["provenance"]["home"] == str((wt_graph_root / "isolated_home").resolve())
    assert Path(out["provenance"]["ast_cache_dir"]).parent == (wt_graph_root / "cache" / "ast").resolve()
    assert out["audit"]["popen_count"] == 0
    assert out["audit"]["violations"] == []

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


def test_t25c_real_linked_git_worktree_staging_and_exclude(tmp_path: Path) -> None:
    """Real `git worktree add` creates a `.git` regular file; staging MUST skip it and copy commondir info/exclude."""
    main_repo = tmp_path / "main_repo"
    main_repo.mkdir()

    def _git(cwd: Path, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(cwd), *args],
            check=True,
            capture_output=True,
            text=True,
        )

    _git(main_repo, "init")
    _git(main_repo, "config", "user.email", "qa@example.com")
    _git(main_repo, "config", "user.name", "QA Bot")
    (main_repo / "kept.py").write_text("def kept_fn():\n    return 1\n", encoding="utf-8")
    _git(main_repo, "add", "kept.py")
    _git(main_repo, "commit", "-m", "init")

    # Add an info/exclude rule in the common git dir
    exclude_path = main_repo / ".git" / "info" / "exclude"
    exclude_path.parent.mkdir(parents=True, exist_ok=True)
    exclude_path.write_text("ignored_local.py\n", encoding="utf-8")

    # Create a real linked worktree (`.git` inside linked_wt is a regular file containing `gitdir: ...`)
    linked_wt = tmp_path / "linked_wt"
    _git(main_repo, "worktree", "add", "-b", "wt-branch", str(linked_wt))
    assert (linked_wt / ".git").is_file()
    (linked_wt / "ignored_local.py").write_text("def ignored_fn():\n    return 2\n", encoding="utf-8")

    wt_graph_root = tmp_path / "wt_graph"
    staging_dir = wt_graph_root / "staging" / "snap_wt"
    staging = build_staging_snapshot(
        repo_root=linked_wt,
        staging_dir=staging_dir,
        snapshot_id="snap_wt",
    )

    assert ".git" not in staging.staged_files
    assert (staging_dir / ".git").is_dir()
    assert (staging_dir / ".git" / "info" / "exclude").is_file()

    out = run_isolated_worker(
        qa_kb_root=QA_KB_ROOT,
        venv_root=VENV_ROOT,
        staging=staging,
        worktree_graph_root=wt_graph_root,
    )
    assert out["audit"]["popen_count"] == 0
    assert out["audit"]["violations"] == []
    detected = set(out["detected_code_files"])
    assert "kept.py" in detected
    assert "ignored_local.py" not in detected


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
    os.symlink(staging_dir / "internal", staging_dir / "src")

    with pytest.raises(RuntimeError, match="Symlink component rejected"):
        run_isolated_worker(
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            staging=staging,
            worktree_graph_root=wt_graph_root,
        )


def test_t25c_worker_rejects_tampered_staged_file(tmp_path: Path) -> None:
    """Tampering with a staged file after manifest creation MUST fail closed inside the worker."""
    wt_graph_root = tmp_path / "wt_graph"
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text("def ok(): return 1\n", encoding="utf-8")

    staging_dir = wt_graph_root / "staging" / "snap_tamper"
    staging = build_staging_snapshot(
        repo_root=repo,
        staging_dir=staging_dir,
        snapshot_id="snap_tamper",
    )
    staged_mod = staging_dir / "mod.py"
    os.chmod(staged_mod, stat.S_IRUSR | stat.S_IWUSR)
    staged_mod.write_text("def ok(): return 999\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="Staging tamper detected"):
        run_isolated_worker(
            qa_kb_root=QA_KB_ROOT,
            venv_root=VENV_ROOT,
            staging=staging,
            worktree_graph_root=wt_graph_root,
        )


def test_t25c_patch_all_graphify_bindings_catches_aliases(monkeypatch: pytest.MonkeyPatch) -> None:
    """Live binding patcher MUST rebind aliases stored under different attribute names."""
    def orig_helper() -> str:
        return "orig"

    def wrapped_helper() -> str:
        return "wrapped"

    fake_mod = types.ModuleType("graphify._test_alias_mod")
    fake_mod._orig_name = orig_helper  # type: ignore[attr-defined]
    fake_mod.renamed_alias = orig_helper  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "graphify._test_alias_mod", fake_mod)

    count = _patch_all_graphify_bindings(orig_helper, wrapped_helper, "_orig_name")
    assert count == 2
    assert fake_mod._orig_name is wrapped_helper  # type: ignore[attr-defined]
    assert fake_mod.renamed_alias is wrapped_helper  # type: ignore[attr-defined]
    _verify_all_bindings_patched(orig_helper, wrapped_helper, "_orig_name")
