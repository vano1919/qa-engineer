"""Isolated Graphify 0.9.138 worker executed under `python -I`, allowlist env, cwd=staging_dir, Popen=0.

Note: Under `python -I`, the script directory is NOT added to sys.path.
The worker therefore receives `--qa-kb-root` explicitly or imports validation
helpers by explicit file path only from the verified plugin root.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import importlib
import importlib.metadata
import importlib.util
import io
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

PINNED_VERSION = "0.9.138"


def _load_validation_module(qa_kb_root: Path):
    val_path = (qa_kb_root / "qa_kb" / "validation.py").resolve()
    spec = importlib.util.spec_from_file_location("qa_kb_validation_isolated", val_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load validation module from {val_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _verify_graphifyy_record_hashes() -> int:
    """Verify installed graphifyy==0.9.138 distribution files against RECORD SHA-256 hashes."""
    dist = importlib.metadata.distribution("graphifyy")
    record_text = dist.read_text("RECORD")
    if not record_text:
        raise RuntimeError("Missing RECORD metadata for graphifyy distribution")

    verified_count = 0
    verified_graphify_py = 0
    reader = csv.reader(io.StringIO(record_text))
    for row in reader:
        if not row or len(row) < 2:
            continue
        rel_path, hash_spec = row[0], row[1]
        if not hash_spec:
            continue
        if not hash_spec.startswith("sha256="):
            raise RuntimeError(f"Unsupported RECORD hash algorithm for {rel_path}: {hash_spec}")
        b64_digest = hash_spec[len("sha256="):]
        # Pad base64url digest to multiple of 4
        padded = b64_digest + "=" * (-len(b64_digest) % 4)
        expected_digest = base64.urlsafe_b64decode(padded)

        file_path = Path(dist.locate_file(rel_path))
        if not file_path.is_file():
            raise RuntimeError(f"Missing graphifyy RECORD file: {rel_path}")
        actual_digest = hashlib.sha256(file_path.read_bytes()).digest()
        if not hmac.compare_digest(actual_digest, expected_digest):
            raise RuntimeError(f"Tampered graphifyy distribution file detected via RECORD: {rel_path}")
        verified_count += 1
        if rel_path.startswith("graphify/") and rel_path.endswith(".py"):
            verified_graphify_py += 1

    if verified_graphify_py == 0:
        raise RuntimeError("No graphify/*.py files verified in RECORD metadata")
    return verified_count


def _bounded_ancestors(start: Path, boundary: Path) -> list[Path]:
    """Return [start, start.parent, ...] strictly clamped to boundary (inclusive) without resolving outside boundary."""
    abs_start = Path(os.path.abspath(start))
    if not abs_start.is_relative_to(boundary):
        return []
    try:
        cur = abs_start.resolve()
    except OSError:
        return []
    if not cur.is_relative_to(boundary):
        return []
    out: list[Path] = []
    while True:
        out.append(cur)
        if cur == boundary or cur.parent == cur:
            break
        cur = cur.parent
    return out


def _patch_all_graphify_bindings(orig_fn: Any, wrapped_fn: Any, fn_name: str) -> int:
    """Rebind EVERY live reference (including aliases under any attribute name) across all loaded graphify.* modules."""
    setattr(wrapped_fn, "__qa_kb_bounded__", True)
    count = 0
    for mod_name, mod in list(sys.modules.items()):
        if mod is None or not (mod_name == "graphify" or mod_name.startswith("graphify.")):
            continue
        try:
            mod_vars = list(vars(mod).items())
        except TypeError:
            continue
        for attr_name, val in mod_vars:
            if val is orig_fn:
                setattr(mod, attr_name, wrapped_fn)
                count += 1
    if count == 0:
        raise RuntimeError(f"Failed to bind wrapper for {fn_name}: zero live module references")
    return count


def _verify_all_bindings_patched(orig_fn: Any, wrapped_fn: Any, fn_name: str) -> None:
    """Fail-closed check: zero stale references (including aliases) to orig_fn remain in any graphify.* module."""
    found_wrapped = 0
    for mod_name, mod in list(sys.modules.items()):
        if mod is None or not (mod_name == "graphify" or mod_name.startswith("graphify.")):
            continue
        try:
            mod_vars = list(vars(mod).items())
        except TypeError:
            continue
        for attr_name, val in mod_vars:
            if val is orig_fn:
                raise RuntimeError(
                    f"Stale unbound reference to {fn_name} in {mod_name}.{attr_name}"
                )
            if val is wrapped_fn:
                found_wrapped += 1
    if found_wrapped == 0 or not getattr(wrapped_fn, "__qa_kb_bounded__", False):
        raise RuntimeError(f"Wrapper verification failed for {fn_name}")


def install_staging_boundaries(
    *,
    staging_dir: Path,
    tracked_rel_paths: list[str],
    validation_mod: Any,
) -> dict[str, int]:
    """Install and verify fail-closed staging boundaries on all Graphify 0.9.138 helpers."""
    import graphify.build  # noqa: F401
    import graphify.detect as detect_mod
    import graphify.extract as extract_mod
    import graphify.extractors.fortran as fortran_mod
    import graphify.extractors.go  # noqa: F401
    import graphify.extractors.liquid as liquid_mod
    import graphify.extractors.resolution as res_mod

    boundary = staging_dir.resolve()

    # Pre-validate tracked_rel_paths using per-component lstat() BEFORE _path_identity()
    def _build_tracked_keys(root: Path) -> tuple[set[str], set[str]]:
        abs_root = Path(os.path.abspath(root))
        if not abs_root.is_relative_to(boundary):
            return set(), set()
        root_resolved = abs_root.resolve()
        if not root_resolved.is_relative_to(boundary):
            return set(), set()
        tracked_files: set[str] = set()
        tracked_dirs: set[str] = set()
        for rel in tracked_rel_paths:
            # AC-1 + AC-2: PurePosixPath+PureWindowsPath + per-component lstat() BEFORE _path_identity()
            verified_path = validation_mod.verify_no_symlink_components(
                boundary, rel, require_regular_file=True
            )
            if verified_path is None:
                continue
            tracked_files.add(detect_mod._path_identity(verified_path))
            parent = verified_path.parent
            while parent != boundary and parent.is_relative_to(boundary):
                parent_key = detect_mod._path_identity(parent)
                if parent_key in tracked_dirs:
                    break
                tracked_dirs.add(parent_key)
                if parent.parent == parent:
                    break
                parent = parent.parent
        return tracked_files, tracked_dirs

    # Validate manifest tracked paths immediately at startup (fail-closed on invalid/symlink paths)
    precomputed_tracked = _build_tracked_keys(boundary)

    # 1. _find_js_config
    orig_find_js_config = res_mod._find_js_config

    def bounded_find_js_config(start_dir: Path) -> tuple[Path, Path] | None:
        for candidate in _bounded_ancestors(start_dir, boundary):
            for name in ("tsconfig.json", "jsconfig.json"):
                cfg = candidate / name
                if cfg.exists():
                    return (cfg, candidate)
        return None

    # 2. _find_workspace_root
    orig_find_workspace_root = res_mod._find_workspace_root

    def bounded_find_workspace_root(start_dir: Path) -> Path | None:
        for candidate in _bounded_ancestors(start_dir, boundary):
            if (candidate / "pnpm-workspace.yaml").exists():
                return candidate
            pkg = candidate / "package.json"
            if pkg.is_file():
                try:
                    data = json.loads(pkg.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if isinstance(data, dict) and "workspaces" in data:
                    return candidate
        return None

    # 3. _find_js_project_anchor
    orig_find_js_project_anchor = res_mod._find_js_project_anchor

    def bounded_find_js_project_anchor(start_dir: Path) -> Path:
        ancestors = _bounded_ancestors(start_dir, boundary)
        for candidate in ancestors:
            if (candidate / "package.json").is_file() or (candidate / "pnpm-workspace.yaml").is_file():
                return candidate
        vcs = detect_mod._find_vcs_root(start_dir)
        if vcs is not None and Path(os.path.abspath(vcs)).is_relative_to(boundary):
            return vcs
        return ancestors[0] if ancestors else boundary

    # 4. _load_package_imports
    orig_load_package_imports = res_mod._load_package_imports

    def bounded_load_package_imports(start_dir: Path) -> tuple[Path, dict] | None:
        for candidate in _bounded_ancestors(start_dir, boundary):
            manifest = candidate / "package.json"
            if manifest.is_file():
                try:
                    data = json.loads(manifest.read_text(encoding="utf-8"))
                except Exception:
                    return None
                imports = data.get("imports") if isinstance(data, dict) else None
                if isinstance(imports, dict) and imports:
                    return (candidate, imports)
                return None
        return None

    # 5. _go_import_path_for_file
    orig_go_import_path = res_mod._go_import_path_for_file

    def bounded_go_import_path(
        source_file: str | Path,
        root: Path,
        module_cache: dict[Path, str | None] | None = None,
    ) -> str | None:
        cache = module_cache if module_cache is not None else {}
        path = Path(source_file)
        if not path.is_absolute():
            path = root / path
        abs_dir = Path(os.path.abspath(path)).parent
        if not abs_dir.is_relative_to(boundary):
            return None
        try:
            directory = abs_dir.resolve()
        except OSError:
            return None
        if not directory.is_relative_to(boundary):
            return None

        module_dir: Path | None = None
        module_path: str | None = None
        for candidate in _bounded_ancestors(directory, boundary):
            if candidate in cache:
                cached = cache[candidate]
                if cached:
                    module_dir, module_path = candidate, cached
                break
            go_mod = candidate / "go.mod"
            if not go_mod.is_file():
                continue
            try:
                match = re.search(
                    r"(?m)^\s*module\s+([^\s]+)",
                    go_mod.read_text(encoding="utf-8"),
                )
            except (OSError, UnicodeError):
                match = None
            module_dir = candidate
            module_path = match.group(1) if match else None
            cache[candidate] = module_path
            break

        if not module_dir or not module_path:
            return None
        try:
            relative_dir = directory.relative_to(module_dir)
        except ValueError:
            return None
        if relative_dir.parts[:1] == ("vendor",) and len(relative_dir.parts) > 1:
            return "/".join(relative_dir.parts[1:])
        suffix = relative_dir.as_posix()
        return module_path if suffix == "." else f"{module_path}/{suffix}"

    # 6. _pascal_project_root
    orig_pascal_project_root = res_mod._pascal_project_root

    def bounded_pascal_project_root(from_path: Path) -> Path:
        ancestors = _bounded_ancestors(from_path.parent, boundary)
        best = ancestors[0] if ancestors else boundary
        for current in ancestors[:12]:
            if len(current.parts) <= 1:
                break
            pas_count = sum(1 for _ in current.glob("*.pas"))
            dpr_count = sum(1 for _ in current.glob("*.dpr"))
            if pas_count >= 2 or dpr_count >= 1:
                best = current
        return best

    # 7. _infer_scan_root_namespace
    orig_infer_scan_root_namespace = res_mod._infer_scan_root_namespace

    def bounded_infer_scan_root_namespace(root: Path) -> str:
        abs_root = Path(os.path.abspath(root))
        if not abs_root.is_relative_to(boundary):
            return ""
        cur = abs_root.resolve()
        if cur == boundary or not cur.is_relative_to(boundary):
            return ""
        parts = [cur.name]
        parent = cur.parent
        while parent != cur and parent.is_relative_to(boundary):
            if not (parent / "__init__.py").is_file():
                break
            parts.append(parent.name)
            if parent == boundary:
                break
            cur = parent
            parent = parent.parent
        if len(parts) <= 1:
            return ""
        parts.reverse()
        return ".".join(parts)

    # 8. _xaml_project_root
    orig_xaml_project_root = extract_mod._xaml_project_root

    def bounded_xaml_project_root(path: Path) -> Path:
        project_markers = (".csproj", ".fsproj", ".vbproj", ".sln", ".slnx")
        ancestors = _bounded_ancestors(path.parent, boundary)
        for directory in ancestors:
            try:
                if any(child.suffix in project_markers for child in directory.iterdir()):
                    return directory
            except OSError:
                continue
        return ancestors[0] if ancestors else boundary

    # 9. _find_vcs_root
    orig_find_vcs_root = detect_mod._find_vcs_root

    def bounded_find_vcs_root(start: Path) -> Path | None:
        for candidate in _bounded_ancestors(start, boundary):
            if detect_mod._has_vcs_marker(candidate):
                return candidate
        return None

    # 10. _git_global_excludes -> MUST return None (Path | None contract)
    orig_git_global_excludes = detect_mod._git_global_excludes

    def bounded_git_global_excludes(vcs_root: Path) -> Path | None:
        return None

    # 11. _git_tracked_path_keys -> Zero-subprocess manifest replacement
    orig_git_tracked_path_keys = detect_mod._git_tracked_path_keys

    def bounded_git_tracked_path_keys(root: Path) -> tuple[set[str], set[str]]:
        return (set(precomputed_tracked[0]), set(precomputed_tracked[1]))

    # 12. _cpp_preprocess -> Defense-in-depth Popen=0 block for Fortran
    orig_cpp_preprocess = fortran_mod._cpp_preprocess

    def blocked_cpp_preprocess(path: Path) -> bytes:
        raise RuntimeError(
            f"Fortran _cpp_preprocess blocked under subprocess.Popen=0 policy: {path}"
        )

    # 13. _find_theme_root (Liquid extractor discovered by real AST audit)
    orig_find_theme_root = liquid_mod._find_theme_root

    def bounded_find_theme_root(path: Path) -> Path | None:
        for candidate in _bounded_ancestors(path.parent, boundary)[:3]:
            if (candidate / "layout" / "theme.liquid").is_file():
                return candidate
        return None

    # 14. _resolve_lua_import_target (Lua resolver discovered by real AST audit)
    orig_resolve_lua = res_mod._resolve_lua_import_target

    def bounded_resolve_lua(raw_module: str, str_path: str) -> str:
        if not raw_module:
            return ""
        rel = raw_module.replace(".", "/")
        try:
            start_dir = Path(str_path).parent
        except Exception:
            start_dir = None
        if start_dir is not None:
            for probe in _bounded_ancestors(start_dir, boundary)[:6]:
                for suffix in (".lua", ".luau"):
                    cand = probe / f"{rel}{suffix}"
                    if cand.is_file():
                        return res_mod._make_id(str(cand))
                for suffix in (".lua", ".luau"):
                    cand = probe / rel / f"init{suffix}"
                    if cand.is_file():
                        return res_mod._make_id(str(cand))
        return res_mod._make_id(raw_module)

    patch_table = [
        (orig_find_js_config, bounded_find_js_config, "_find_js_config"),
        (orig_find_theme_root, bounded_find_theme_root, "_find_theme_root"),
        (orig_resolve_lua, bounded_resolve_lua, "_resolve_lua_import_target"),
        (orig_find_workspace_root, bounded_find_workspace_root, "_find_workspace_root"),
        (orig_find_js_project_anchor, bounded_find_js_project_anchor, "_find_js_project_anchor"),
        (orig_load_package_imports, bounded_load_package_imports, "_load_package_imports"),
        (orig_go_import_path, bounded_go_import_path, "_go_import_path_for_file"),
        (orig_pascal_project_root, bounded_pascal_project_root, "_pascal_project_root"),
        (orig_infer_scan_root_namespace, bounded_infer_scan_root_namespace, "_infer_scan_root_namespace"),
        (orig_xaml_project_root, bounded_xaml_project_root, "_xaml_project_root"),
        (orig_find_vcs_root, bounded_find_vcs_root, "_find_vcs_root"),
        (orig_git_global_excludes, bounded_git_global_excludes, "_git_global_excludes"),
        (orig_git_tracked_path_keys, bounded_git_tracked_path_keys, "_git_tracked_path_keys"),
        (orig_cpp_preprocess, blocked_cpp_preprocess, "_cpp_preprocess"),
    ]

    binding_counts: dict[str, int] = {}
    for orig_fn, wrapped_fn, fn_name in patch_table:
        binding_counts[fn_name] = _patch_all_graphify_bindings(orig_fn, wrapped_fn, fn_name)
    for orig_fn, wrapped_fn, fn_name in patch_table:
        _verify_all_bindings_patched(orig_fn, wrapped_fn, fn_name)

    return binding_counts


def install_audit_hook(
    *,
    rw_roots: list[Path],
    ro_roots: list[Path],
) -> dict[str, Any]:
    """Install fail-closed defense-in-depth sys.addaudithook (open, os.scandir, os.listdir, subprocess.Popen)."""
    resolved_rw = [p.resolve() for p in rw_roots]
    resolved_ro = [p.resolve() for p in ro_roots]
    state: dict[str, Any] = {
        "active": False,
        "popen_count": 0,
        "violations": [],
        "events_checked": 0,
    }

    def _is_under(target: Path, roots: list[Path]) -> bool:
        for r in roots:
            if target == r or target.is_relative_to(r):
                return True
        return False

    def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
        if not state["active"]:
            return
        if event == "subprocess.Popen":
            state["popen_count"] += 1
            msg = f"Forbidden subprocess.Popen during extract/build: {args!r}"
            state["violations"].append(msg)
            raise RuntimeError(msg)

        if event in ("open", "os.scandir", "os.listdir"):
            state["events_checked"] += 1
            raw_path = args[0] if args else None
            if raw_path is None or isinstance(raw_path, int):
                return
            try:
                p = Path(os.fsdecode(raw_path))
                target = p.resolve() if p.is_absolute() else (Path.cwd() / p).resolve()
            except Exception as exc:
                msg = f"Audit violation ({event} unresolvable path {raw_path!r}): {exc}"
                state["violations"].append(msg)
                raise RuntimeError(msg) from exc

            mode = str(args[1]) if (event == "open" and len(args) > 1 and args[1] is not None) else "r"
            is_write = any(ch in mode for ch in ("w", "a", "x", "+"))
            if is_write:
                if not _is_under(target, resolved_rw):
                    msg = f"Audit violation ({event} write): {target}"
                    state["violations"].append(msg)
                    raise RuntimeError(msg)
            else:
                if not (_is_under(target, resolved_rw) or _is_under(target, resolved_ro)):
                    msg = f"Audit violation ({event} read): {target}"
                    state["violations"].append(msg)
                    raise RuntimeError(msg)

    sys.addaudithook(_audit_hook)
    return state


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated Graphify 0.9.138 worker")
    parser.add_argument("--qa-kb-root", required=True)
    parser.add_argument("--venv-python", required=True)
    parser.add_argument("--venv-root", required=True)
    parser.add_argument("--staging-dir", required=True)
    parser.add_argument("--worktree-graph-root", required=True)
    parser.add_argument("--manifest-path", required=True)
    parser.add_argument("--output-json", required=True)
    parser.add_argument("--extract-paths-json", default="")
    parser.add_argument("--refresh-paths-json", default="")
    parser.add_argument("--resolution-context-json", default="")
    args = parser.parse_args(argv)

    qa_kb_root = Path(args.qa_kb_root).resolve()
    venv_python = Path(args.venv_python).resolve()
    venv_root = Path(args.venv_root).resolve()
    staging_dir = Path(args.staging_dir).resolve()
    worktree_graph_root = Path(args.worktree_graph_root).resolve()
    manifest_path = Path(args.manifest_path).resolve()
    output_json = Path(args.output_json).resolve()

    isolated_home = (worktree_graph_root / "isolated_home").resolve()
    isolated_xdg = (isolated_home / ".config").resolve()
    isolated_tmp = (worktree_graph_root / "tmp").resolve()
    isolated_cache = (worktree_graph_root / "cache").resolve()

    # --- Strict Runtime Provenance & Environment Self-Checks (NO assert) ---
    if Path(sys.executable).resolve() != venv_python:
        raise RuntimeError(
            f"Worker python mismatch: {Path(sys.executable).resolve()} != {venv_python}"
        )
    if Path.cwd().resolve() != staging_dir:
        raise RuntimeError(f"Worker cwd mismatch: {Path.cwd().resolve()} != {staging_dir}")
    if Path.home().resolve() != isolated_home:
        raise RuntimeError(
            f"Worker home directory is not isolated: {Path.home().resolve()} != {isolated_home}"
        )
    if Path(os.environ.get("HOME", "")).resolve() != isolated_home:
        raise RuntimeError("Worker HOME env mismatch")
    if Path(os.environ.get("XDG_CONFIG_HOME", "")).resolve() != isolated_xdg:
        raise RuntimeError("Worker XDG_CONFIG_HOME env mismatch")
    if Path(os.environ.get("TMPDIR", "")).resolve() != isolated_tmp:
        raise RuntimeError("Worker TMPDIR env mismatch")
    if os.name == "nt":
        if Path(os.environ.get("USERPROFILE", "")).resolve() != isolated_home:
            raise RuntimeError("Worker USERPROFILE env mismatch on Windows")

    actual_version = importlib.metadata.version("graphifyy")
    if actual_version != PINNED_VERSION:
        raise RuntimeError(
            f"graphifyy version mismatch: {actual_version} != {PINNED_VERSION}"
        )
    record_files_verified = _verify_graphifyy_record_hashes()

    import graphify
    from graphify.build import build
    from graphify.cache import cache_dir
    from graphify.detect import detect
    from graphify.extract import extract

    venv_site_packages = next(
        (p.resolve() for p in venv_root.rglob("site-packages") if p.is_dir()),
        None,
    )
    if venv_site_packages is None or not Path(graphify.__file__).resolve().is_relative_to(venv_site_packages):
        raise RuntimeError(
            f"graphify.__file__ outside venv site-packages: {graphify.__file__}"
        )

    expected_ast_cache_root = (worktree_graph_root / "cache" / "ast").resolve()
    actual_ast_cache = cache_dir(root=staging_dir, kind="ast").resolve()
    if actual_ast_cache != expected_ast_cache_root and actual_ast_cache.parent != expected_ast_cache_root:
        raise RuntimeError(
            f"Graphify cache_dir mismatch: {actual_ast_cache} not rooted at {expected_ast_cache_root}"
        )

    # --- Verify Staging Manifest & Pre-Extraction Content Hashes ---
    validation_mod = _load_validation_module(qa_kb_root)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    validation_mod.verify_manifest_integrity(manifest)

    tracked_rel_paths = list(manifest.get("tracked_rel_paths", []))
    binding_counts = install_staging_boundaries(
        staging_dir=staging_dir,
        tracked_rel_paths=tracked_rel_paths,
        validation_mod=validation_mod,
    )
    pre_verified_count = validation_mod.verify_staging_content_hashes(staging_dir, manifest)

    # --- Install Tightened Read-Only / Read-Write Audit Hook (staging_dir is RO!) ---
    ro_roots: list[Path] = [
        staging_dir,
        venv_root,
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sys.base_exec_prefix),
    ]
    if os.name != "nt":
        ro_roots.extend(
            [
                Path("/lib"),
                Path("/lib64"),
                Path("/usr/lib"),
                Path("/usr/lib64"),
                Path("/etc/ld.so.cache"),
                Path("/dev/null"),
            ]
        )
    rw_roots = [
        isolated_cache,
        isolated_tmp,
        isolated_home,
    ]
    audit_state = install_audit_hook(rw_roots=rw_roots, ro_roots=ro_roots)

    # Optional incremental inputs
    extract_paths_override: list[Path] | None = None
    if args.extract_paths_json:
        raw_eps = json.loads(Path(args.extract_paths_json).read_text(encoding="utf-8"))
        extract_paths_override = [staging_dir / rel for rel in raw_eps]

    refresh_paths: list[Path] | None = None
    if args.refresh_paths_json:
        raw_rps = json.loads(Path(args.refresh_paths_json).read_text(encoding="utf-8"))
        refresh_paths = [staging_dir / rel for rel in raw_rps]

    res_ctx_nodes = None
    res_ctx_edges = None
    if args.resolution_context_json:
        ctx = json.loads(Path(args.resolution_context_json).read_text(encoding="utf-8"))
        res_ctx_nodes = ctx.get("nodes")
        res_ctx_edges = ctx.get("edges")

    # --- Execute detect() + extract(parallel=False) + build() under active audit hook ---
    audit_state["active"] = True
    try:
        detection = detect(staging_dir)
        detected_code_files: list[Path] = []
        for raw_f in detection.get("files", {}).get("code", []):
            p = Path(raw_f)
            detected_code_files.append(p if p.is_absolute() else (staging_dir / p))

        target_paths = extract_paths_override if extract_paths_override is not None else detected_code_files

        extraction = extract(
            paths=target_paths,
            cache_root=worktree_graph_root,
            root=staging_dir,
            parallel=False,
            refresh_paths=refresh_paths,
            resolution_context_nodes=res_ctx_nodes,
            resolution_context_edges=res_ctx_edges,
        )
        graph = build([extraction], directed=True, dedup=False, root=staging_dir)
    finally:
        audit_state["active"] = False

    # --- Post-Extraction Staging Immutability Verification ---
    post_verified_count = validation_mod.verify_staging_content_hashes(staging_dir, manifest)

    # Project ONLY build() output (never raw extract() edges)
    projected_nodes = []
    for node_id, attrs in graph.nodes(data=True):
        projected_nodes.append({"id": str(node_id), **{k: v for k, v in attrs.items()}})

    projected_edges = []
    for src, dst, attrs in graph.edges(data=True):
        projected_edges.append(
            {"source": str(src), "target": str(dst), **{k: v for k, v in attrs.items()}}
        )

    result = {
        "provenance": {
            "python_executable": str(Path(sys.executable).resolve()),
            "graphifyy_version": actual_version,
            "record_files_verified": record_files_verified,
            "staging_files_verified_pre": pre_verified_count,
            "staging_files_verified_post": post_verified_count,
            "graphify_file": str(Path(graphify.__file__).resolve()),
            "cwd": str(Path.cwd().resolve()),
            "home": str(Path.home().resolve()),
            "ast_cache_dir": str(actual_ast_cache),
            "binding_counts": binding_counts,
        },
        "audit": {
            "popen_count": audit_state["popen_count"],
            "violations": audit_state["violations"],
            "events_checked": audit_state["events_checked"],
        },
        "detected_code_files": [
            str(p.resolve().relative_to(staging_dir))
            for p in detected_code_files
            if p.resolve().is_relative_to(staging_dir)
        ],
        "extracted_sources": extraction.get("extracted_sources", []),
        "failed_sources": extraction.get("failed_sources", []),
        "skipped_sources": extraction.get("skipped_sources", []),
        "nodes": projected_nodes,
        "edges": projected_edges,
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
