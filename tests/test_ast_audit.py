"""AC-4 tests: Static AST audit on real installed graphifyy==0.9.138 wheel + negative unguarded probe test."""

from __future__ import annotations

import ast
from pathlib import Path

from qa_kb.ast_audit import (
    WRAPPED_ANCESTOR_HELPERS,
    _is_fs_ancestor_loop,
    _loop_guards_probes,
    audit_graphify_package,
)


def test_ac4_real_graphify_09138_ast_audit() -> None:
    """Run real AST audit on installed graphifyy==0.9.138 wheel."""
    findings = audit_graphify_package()
    violations = [f for f in findings if f.category == "UNBOUNDED_VIOLATION"]
    wrapped_names = {f.function for f in findings if f.category == "WRAPPED"}
    bounded_names = {f.function for f in findings if f.category == "ROOT_BOUNDED"}

    assert violations == [], f"Found unbounded ancestor traversals: {violations}"
    # Verify key known ancestor helpers were detected & classified as WRAPPED
    assert "_infer_scan_root_namespace" in wrapped_names
    assert "_find_js_config" in wrapped_names
    assert "_find_workspace_root" in wrapped_names
    assert "_find_vcs_root" in wrapped_names
    assert "_pascal_project_root" in wrapped_names
    assert "_xaml_project_root" in wrapped_names
    # Verify already-bounded helpers are explicitly verified as ROOT_BOUNDED
    assert "_find_theme_root" in wrapped_names
    assert "_resolve_lua_import_target" in wrapped_names
    assert "_repoint_python_sys_path_imports" in bounded_names


def test_ac4_unguarded_probe_before_relative_to_is_rejected() -> None:
    """AC-4 negative check: relative_to(root) AFTER a filesystem probe MUST NOT pass."""
    bad_code = """
def bad_walker(start, root):
    for cand in [start, *start.parents]:
        if (cand / "secret.json").is_file():
            try:
                cand.relative_to(root)
            except ValueError:
                break
            return cand
"""
    tree = ast.parse(bad_code)
    loop = next(n for n in ast.walk(tree) if isinstance(n, ast.For))
    assert _is_fs_ancestor_loop(loop) is True
    assert _loop_guards_probes(loop) is False


def test_ac4_guarded_probe_after_relative_to_is_accepted() -> None:
    """AC-4 positive check: relative_to(root) BEFORE any filesystem probe passes."""
    good_code = """
def good_walker(start, root):
    for cand in [start, *start.parents]:
        try:
            cand.relative_to(root)
        except ValueError:
            break
        if (cand / "ok.json").is_file():
            return cand
"""
    tree = ast.parse(good_code)
    loop = next(n for n in ast.walk(tree) if isinstance(n, ast.For))
    assert _is_fs_ancestor_loop(loop) is True
    assert _loop_guards_probes(loop) is True
