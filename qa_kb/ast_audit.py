"""Static AST audit for pinned graphifyy==0.9.138 filesystem ancestor traversals (AC-4).

Classifies every function across graphify/{detect,extract,extractors/*}.py:
1. Non-filesystem `.parent` attributes (e.g. Tree-sitter AST `node.parent` / `scope.parent`) -> ignored.
2. Unbounded filesystem ancestor discovery -> MUST be in WRAPPED_ANCESTOR_HELPERS.
3. Root-bounded filesystem traversals -> ONLY allowed if AST verifies either:
   (a) a root-boundary guard (`relative_to` / `is_relative_to` / explicit comparison `!= root` / `== root`)
       controls the loop or precedes every filesystem probe in the traversal loop, OR
   (b) a `while` upward-step loop breaks on an explicit comparison `var == <root_var>` strictly BEFORE
       executing `var = var.parent` (inclusive root bound, never reaching root.parent).
"""

from __future__ import annotations

import ast
import importlib
from dataclasses import dataclass
from pathlib import Path

WRAPPED_ANCESTOR_HELPERS: frozenset[str] = frozenset(
    {
        "_find_js_config",
        "_find_workspace_root",
        "_find_js_project_anchor",
        "_load_package_imports",
        "_go_import_path_for_file",
        "_pascal_project_root",
        "_infer_scan_root_namespace",
        "_xaml_project_root",
        "_find_vcs_root",
        "_load_graphifyignore",
        "_git_tracked_path_keys",
        "_find_theme_root",
        "_resolve_lua_import_target",
    }
)

FS_PROBE_METHODS: frozenset[str] = frozenset(
    {"exists", "is_file", "is_dir", "iterdir", "glob", "rglob", "read_text", "read_bytes", "stat", "lstat", "open"}
)

BOUNDARY_GUARD_NAMES: frozenset[str] = frozenset({"relative_to", "is_relative_to"})
ROOT_VAR_HINTS: frozenset[str] = frozenset(
    {"root", "boundary", "base", "scan_root", "vcs_root", "repo_root", "root_path", "stop"}
)


@dataclass(frozen=True)
class AncestorFinding:
    module: str
    function: str
    category: str  # "WRAPPED" | "ROOT_BOUNDED" | "UNBOUNDED_VIOLATION"
    detail: str


def _is_root_hint_expr(expr: ast.AST) -> bool:
    return any(
        isinstance(n, ast.Name) and any(h == n.id.lower() or h in n.id.lower() for h in ROOT_VAR_HINTS)
        for n in ast.walk(expr)
    )


def _has_explicit_boundary_expr(expr: ast.AST) -> bool:
    """True only for an actual boundary check (is_relative_to/relative_to OR explicit comparison with a root var).

    Rejects bare truthiness checks like `while root:` or `if root:` that do NOT bound traversal.
    """
    for n in ast.walk(expr):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in BOUNDARY_GUARD_NAMES:
            return True
        if isinstance(n, ast.Compare):
            valid_ops = (ast.Eq, ast.NotEq, ast.Is, ast.IsNot, ast.In, ast.NotIn, ast.Lt, ast.LtE, ast.Gt, ast.GtE)
            if any(isinstance(op, valid_ops) for op in n.ops):
                sides = [n.left, *n.comparators]
                # Require at least one root-hint side AND at least one non-None comparator
                has_root = any(_is_root_hint_expr(side) for side in sides)
                has_non_none = sum(
                    1
                    for side in sides
                    if not (isinstance(side, ast.Constant) and side.value is None)
                ) >= 2
                if has_root and has_non_none:
                    return True
    return False


def _contains_fs_probe(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Attribute) and sub.func.attr in FS_PROBE_METHODS:
                return True
            if isinstance(sub.func, ast.Name) and sub.func.id in {"open", "_is_regular_file", "_has_vcs_marker"}:
                return True
    return False


def _direct_parent_step_stmt_index(body: list[ast.stmt]) -> int | None:
    """Return index of statement in `body` performing a true upward step (`x = x.parent` or `p = x.parent; ...; x = p`)."""
    temp_parent_vars: dict[str, tuple[str, int]] = {}
    for idx, stmt in enumerate(body):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            lhs = stmt.targets[0].id
            if isinstance(stmt.value, ast.Attribute) and stmt.value.attr == "parent" and isinstance(stmt.value.value, ast.Name):
                rhs = stmt.value.value.id
                if rhs in {"node", "scope", "cur_node"}:
                    continue
                if lhs == rhs:
                    return idx
                temp_parent_vars[lhs] = (rhs, idx)
            elif isinstance(stmt.value, ast.Name) and stmt.value.id in temp_parent_vars:
                orig_var, step_idx = temp_parent_vars[stmt.value.id]
                if lhs == orig_var:
                    return step_idx
    return None


def _is_boundary_guard_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Try):
        has_rel = any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in BOUNDARY_GUARD_NAMES
            for n in ast.walk(ast.Module(body=stmt.body, type_ignores=[]))
        )
        has_exit = any(
            isinstance(n, (ast.Break, ast.Return))
            for h in stmt.handlers
            for n in ast.walk(h)
        )
        if has_rel and has_exit:
            return True

    if isinstance(stmt, ast.If):
        has_exit = any(
            isinstance(n, (ast.Break, ast.Return))
            for n in ast.walk(ast.Module(body=stmt.body, type_ignores=[]))
        )
        if has_exit and _has_explicit_boundary_expr(stmt.test):
            return True
    return False


def _loop_guards_probes(loop: ast.For | ast.While) -> bool:
    """Verify root-boundary guard controls filesystem probes (pre-probe or pre-step inclusive)."""
    if isinstance(loop, ast.While):
        # Case 1: while-condition itself has an explicit boundary comparison or is_relative_to check
        if _has_explicit_boundary_expr(loop.test):
            return True

        # Case 2: inclusive `while True:` loop that breaks on `var == root_var` strictly BEFORE `var = var.parent`
        step_idx = _direct_parent_step_stmt_index(loop.body)
        if step_idx is not None:
            guard_before_step = any(
                _is_boundary_guard_stmt(stmt) for stmt in loop.body[:step_idx]
            )
            if guard_before_step:
                return True

    # Case 3: for-loop over `.parents` MUST guard BEFORE any filesystem probe
    saw_guard = False
    for stmt in loop.body:
        if _is_boundary_guard_stmt(stmt):
            saw_guard = True
            continue
        if _contains_fs_probe(stmt) and not saw_guard:
            return False
    return saw_guard


def _is_fs_ancestor_loop(loop: ast.For | ast.While) -> bool:
    """True only for genuine upward filesystem Path ancestor traversal loops."""
    if not _contains_fs_probe(loop):
        return False

    # Pattern 1: for-loop iterating over *.parents
    if isinstance(loop, ast.For):
        uses_parents = any(
            isinstance(n, ast.Attribute) and n.attr == "parents"
            for n in ast.walk(loop.iter)
        )
        if uses_parents:
            return True

    # Pattern 2: loop directly stepping `x = y.parent` in its own body
    if _direct_parent_step_stmt_index(loop.body) is not None:
        return True

    return False


def audit_graphify_package(graphify_pkg_dir: Path | None = None) -> list[AncestorFinding]:
    """Run static AST audit across pinned graphify detect, extract, and extractors modules."""
    if graphify_pkg_dir is None:
        graphify_mod = importlib.import_module("graphify")
        graphify_pkg_dir = Path(graphify_mod.__file__).resolve().parent

    target_files = [
        graphify_pkg_dir / "detect.py",
        graphify_pkg_dir / "extract.py",
    ]
    extractors_dir = graphify_pkg_dir / "extractors"
    if extractors_dir.is_dir():
        target_files.extend(sorted(extractors_dir.glob("*.py")))

    findings: list[AncestorFinding] = []
    for py_file in target_files:
        if not py_file.is_file():
            continue
        rel_mod = py_file.relative_to(graphify_pkg_dir.parent).with_suffix("").as_posix().replace("/", ".")
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            fs_loops = [
                sub
                for sub in ast.walk(node)
                if isinstance(sub, (ast.For, ast.While)) and _is_fs_ancestor_loop(sub)
            ]
            if not fs_loops:
                continue

            if node.name in WRAPPED_ANCESTOR_HELPERS:
                findings.append(
                    AncestorFinding(
                        module=rel_mod,
                        function=node.name,
                        category="WRAPPED",
                        detail=f"Wrapped fail-closed in worker ({len(fs_loops)} ancestor loop(s))",
                    )
                )
            elif all(_loop_guards_probes(lp) for lp in fs_loops):
                findings.append(
                    AncestorFinding(
                        module=rel_mod,
                        function=node.name,
                        category="ROOT_BOUNDED",
                        detail="AST verified: root-boundary guard controls ancestor filesystem probes",
                    )
                )
            else:
                findings.append(
                    AncestorFinding(
                        module=rel_mod,
                        function=node.name,
                        category="UNBOUNDED_VIOLATION",
                        detail="Unwrapped filesystem ancestor traversal without controlling root guard",
                    )
                )
    return findings
