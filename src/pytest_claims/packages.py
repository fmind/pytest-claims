"""Stdlib-only Python package dependency DAG, layer, and import policy verification."""

from __future__ import annotations

import ast
import stat
import sys
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pytest_claims._model.diagram_models import (
    MAX_EXTERNAL_DEPS,
    MAX_LAYER_PACKAGES,
    MAX_PACKAGE_EDGES,
    MAX_PACKAGE_EXCEPTIONS,
    MAX_PACKAGE_POLICIES,
    PackageEdge,
    PackageInfo,
    PackagesFact,
    WirePackages,
    reduce_package_edges_acyclic,
    sanitize_diagram_group,
)
from pytest_claims._storage.fs import DirHandle, confine_subdir, open_confined_dir, open_pinned_dir
from pytest_claims._views.api import _get_active_collector, step

_MAX_PY_FILE_BYTES = 2 * 1024 * 1024

_STDLIB_ROOTS: frozenset[str] = (
    frozenset(sys.stdlib_module_names) | frozenset(sys.builtin_module_names) | {"__future__"}
)
_DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "build",
        "dist",
        "node_modules",
    }
)


@dataclass(frozen=True, slots=True)
class Layer:
    """One named architectural tier of Python modules/packages (higher levels may import lower levels)."""

    level: int
    packages: tuple[str, ...]
    name: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.packages, tuple):
            object.__setattr__(self, "packages", tuple(self.packages))


@dataclass(frozen=True, slots=True)
class EdgeRule:
    """Directed import or dependency rule matching `src -> dst` (supports `*` and `pkg.*` subtrees)."""

    src: str
    dst: str


@dataclass(frozen=True, slots=True)
class PackageResult:
    """Verified Python package dependency graph produced by `analyze_packages()` or `check_packages()`."""

    title: str
    packages: tuple[str, ...]
    direct_edges: tuple[EdgeRule, ...]
    reduced_edges: tuple[EdgeRule, ...]
    external_deps: tuple[EdgeRule, ...]
    policies: tuple[str, ...]
    ignored_packages: tuple[str, ...]
    skipped_dirs: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PackageSpec:
    """Configuration for `analyze_packages()` and `check_packages()`."""

    layers: tuple[Layer, ...] = ()
    group: str = ""
    title: str = "Package Architecture"
    root_dir: Path | str | None = None
    package_root: str = ""
    allow_peer_imports: bool = False
    layer_exceptions: tuple[EdgeRule, ...] = ()
    allow_only_edges: tuple[EdgeRule, ...] = ()
    forbid_imports: tuple[EdgeRule, ...] = ()
    forbid_deps: tuple[EdgeRule, ...] = ()
    forbid_external: tuple[str, ...] = ()
    allow_external: tuple[EdgeRule, ...] = ()
    skip_dirs: tuple[str, ...] = ()
    ignore_packages: tuple[str, ...] = ()
    include_type_checking: bool = False
    collapse_subtrees: bool = False

    def __post_init__(self) -> None:
        for attr in (
            "layers",
            "layer_exceptions",
            "allow_only_edges",
            "forbid_imports",
            "forbid_deps",
            "forbid_external",
            "allow_external",
            "skip_dirs",
            "ignore_packages",
        ):
            val = getattr(self, attr)
            if not isinstance(val, tuple):
                object.__setattr__(self, attr, tuple(val))


def _norm_pattern(raw: str) -> str:
    return raw.strip()


def _matches_pattern(pattern: str, target: str) -> bool:
    pat = _norm_pattern(pattern)
    if pat in ("*", ".*"):
        return True
    if pat.endswith(".*"):
        prefix = pat[:-2]
        return target == prefix or target.startswith(f"{prefix}.")
    return pat == target


def _matches_any(patterns: Sequence[str], target: str) -> bool:
    return any(_matches_pattern(p, target) for p in patterns)


def _matches_edge(rules: Sequence[EdgeRule], src: str, dst: str) -> bool:
    return any(_matches_pattern(r.src, src) and _matches_pattern(r.dst, dst) for r in rules)


def _is_type_checking_test(node: ast.expr) -> bool:
    if isinstance(node, ast.Name):
        return node.id == "TYPE_CHECKING"
    if isinstance(node, ast.Attribute):
        return node.attr == "TYPE_CHECKING"
    return False


def _resolve_relative_import(module_name: str, *, is_pkg: bool, level: int, target_mod: str | None) -> str:
    parts = module_name.split(".")
    base = parts if is_pkg else parts[:-1]
    up = level - 1
    if up > len(base):
        return target_mod or ""
    anchor = base[: len(base) - up] if up > 0 else base
    if target_mod:
        return ".".join([*anchor, target_mod]) if anchor else target_mod
    return ".".join(anchor)


def _record_import_from(node: ast.ImportFrom, module_name: str, *, is_pkg: bool, imports: set[str]) -> None:
    if node.level > 0:
        base = _resolve_relative_import(module_name, is_pkg=is_pkg, level=node.level, target_mod=node.module)
    else:
        base = node.module or ""
    if not base:
        return
    for alias in node.names:
        if alias.name == "*":
            imports.add(base)
        else:
            imports.add(f"{base}.{alias.name}")


def _extract_imports_and_doc(
    source: str,
    py_file: Path,
    module_name: str,
    *,
    is_pkg: bool,
    include_type_checking: bool,
) -> tuple[str, set[str]]:
    tree = ast.parse(source, filename=str(py_file))
    raw_doc = ast.get_docstring(tree) or ""
    synopsis = ""
    if raw_doc:
        first_para = raw_doc.strip().split("\n\n", 1)[0]
        synopsis = " ".join(line.strip() for line in first_para.splitlines() if line.strip())

    imports: set[str] = set()

    def _visit(node: ast.AST) -> None:
        if isinstance(node, ast.If) and not include_type_checking and _is_type_checking_test(node.test):
            for orelse_stmt in node.orelse:
                _visit(orelse_stmt)
            return
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names if alias.name)
            return
        if isinstance(node, ast.ImportFrom):
            _record_import_from(node, module_name, is_pkg=is_pkg, imports=imports)
            return
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)
    return synopsis, imports


def _is_ignored_module(target: str, ignore_packages: set[str]) -> bool:
    return any(_matches_pattern(ig, target) or target == ig or target.startswith(f"{ig}.") for ig in ignore_packages)


def _is_skipped_rel(rel_posix: str, skip_dirs: set[str]) -> bool:
    return any(rel_posix == sd or rel_posix.startswith(f"{sd}/") for sd in skip_dirs)


def _read_py_source(dir_handle: DirHandle, name: str) -> str:
    exists, raw_bytes = dir_handle.read_regular_bytes(name, max_bytes=_MAX_PY_FILE_BYTES)
    if not exists:
        raise FileNotFoundError(dir_handle.path / name)
    if raw_bytes is None:
        raise RuntimeError(
            f"Refusing to parse oversized Python file (> {_MAX_PY_FILE_BYTES} bytes): {dir_handle.path / name}"
        )
    return raw_bytes.decode("utf-8")


def _record_py_entry(
    dir_handle: DirHandle,
    entry: str,
    rel_parts: tuple[str, ...],
    ignore_packages: set[str],
    found: dict[str, tuple[Path, bool, str]],
) -> None:
    if entry == "__init__.py":
        if not rel_parts:
            return
        mod_name, is_pkg = ".".join(rel_parts), True
    else:
        mod_name, is_pkg = ".".join((*rel_parts, Path(entry).stem)), False
    if _is_ignored_module(mod_name, ignore_packages):
        return
    found[mod_name] = (dir_handle.path / entry, is_pkg, _read_py_source(dir_handle, entry))


def _walk_modules_dir(
    dir_handle: DirHandle,
    rel_parts: tuple[str, ...],
    skip_dirs: set[str],
    ignore_packages: set[str],
    found: dict[str, tuple[Path, bool, str]],
) -> None:
    for child_path in sorted(dir_handle.path.iterdir(), key=lambda p: p.name):
        entry = child_path.name
        child_parts = (*rel_parts, entry)
        if _is_skipped_rel("/".join(child_parts), skip_dirs):
            continue
        st = dir_handle.lstat(entry)
        is_link = stat.S_ISLNK(st.st_mode) or child_path.is_junction()
        if stat.S_ISDIR(st.st_mode) and not is_link:
            if entry in _DEFAULT_SKIP_DIRS or entry.startswith("."):
                continue
            if (sub_h := dir_handle.open_subdir(entry, create=False)) is not None:
                with sub_h:
                    _walk_modules_dir(sub_h, child_parts, skip_dirs, ignore_packages, found)
            continue
        if entry.endswith(".py"):
            if is_link or not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f"Refusing to read symlinked or non-regular Python file: {child_path}")
            _record_py_entry(dir_handle, entry, rel_parts, ignore_packages, found)
        elif is_link and entry not in _DEFAULT_SKIP_DIRS and not entry.startswith(".") and child_path.is_dir():
            raise RuntimeError(f"Refusing to traverse symlinked package directory: {child_path}")


def _open_package_base_dir(root: Path, package_root: str) -> tuple[Path, DirHandle]:
    raw_sub = package_root.strip()
    if raw_sub:
        base_dir = confine_subdir(root, raw_sub, option_name="package_root")
        handle = open_confined_dir(root, base_dir, create=False)
        if handle is None:
            raise ValueError(f"package_root directory does not exist: {base_dir}")
        return base_dir, handle
    src_cand = root / "src"
    if src_cand.exists() or src_cand.is_symlink():
        base_dir = confine_subdir(root, "src", option_name="package_root")
        handle = open_confined_dir(root, base_dir, create=False)
        if handle is not None:
            return base_dir, handle
    handle = open_pinned_dir(root)
    if handle is None:
        raise ValueError(f"package_root directory does not exist: {root}")
    return root, handle


def _discover_modules(
    base_handle: DirHandle,
    skip_dirs: set[str],
    ignore_packages: set[str],
) -> dict[str, tuple[Path, bool, str]]:
    """Walk `base_handle` without following symlinks and map dotted module name -> `(file_path, is_package, source)`."""
    found: dict[str, tuple[Path, bool, str]] = {}
    _walk_modules_dir(base_handle, (), skip_dirs, ignore_packages, found)
    return found


def _validate_spec(caller: str, spec: PackageSpec) -> None:
    has_any = bool(
        spec.layers
        or spec.layer_exceptions
        or spec.allow_only_edges
        or spec.forbid_imports
        or spec.forbid_deps
        or spec.forbid_external
        or spec.allow_external
    )
    if not has_any:
        raise ValueError(f"{caller}: declare at least one layer or policy rule")
    if spec.layer_exceptions and not spec.layers:
        raise ValueError(f"{caller}: layer_exceptions requires layers; use allow_only_edges when layers is empty")
    if spec.allow_only_edges and spec.layers:
        raise ValueError(f"{caller}: cannot combine allow_only_edges with layers; use layer_exceptions instead")
    if spec.collapse_subtrees and not spec.layers:
        raise ValueError(f"{caller}: collapse_subtrees requires layers")
    forbid_all = any(_norm_pattern(p) in ("*", ".*") for p in spec.forbid_external)
    if forbid_all and spec.allow_external:
        raise ValueError(f"{caller}: cannot combine whole-package forbid_external with allow_external")
    for layer in spec.layers:
        if not layer.packages:
            raise ValueError(f"{caller}: layer {layer.level} ({layer.name!r}) must declare at least one package")


def _classify_layer(
    mod_name: str,
    exact_layers: Mapping[str, tuple[int, str, str]],
    subtree_layers: Sequence[tuple[str, str, int, str]],
) -> tuple[int, str, str] | None:
    if mod_name in exact_layers:
        return exact_layers[mod_name]
    best: tuple[int, str, str] | None = None
    best_len = -1
    for pat, prefix, level, name in subtree_layers:
        if (mod_name == prefix or mod_name.startswith(f"{prefix}.")) and len(prefix) > best_len:
            best_len = len(prefix)
            best = (level, name, pat)
    return best


def _resolve_internal_target(imp: str, known_modules: set[str]) -> str | None:
    if imp in known_modules:
        return imp
    # Walk up dotted prefixes (e.g. `from pkg.mod import Class` -> `pkg.mod.Class` resolves to `pkg.mod`).
    parts = imp.split(".")
    for idx in range(len(parts) - 1, 0, -1):
        cand = ".".join(parts[:idx])
        if cand in known_modules:
            return cand
    return None


def _compute_transitive_deps(
    known_modules: set[str],
    direct_all: Mapping[str, set[str]],
    internal_adj: Mapping[str, set[str]],
) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for mod in known_modules:
        visited: set[str] = {mod}
        deps: set[str] = set()
        queue: deque[str] = deque([mod])
        while queue:
            cur = queue.popleft()
            deps.update(direct_all.get(cur, ()))
            for nxt in internal_adj.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        out[mod] = deps
    return out


def _build_policies(spec: PackageSpec, *, forbid_all_ext: bool, scoped_forbid_ext: Sequence[str]) -> tuple[str, ...]:
    policies: list[str] = []
    if spec.layers:
        if spec.allow_peer_imports:
            policies.append("layered tiers (peer imports allowed)")
        elif spec.layer_exceptions:
            policies.append(f"layered tiers with {len(spec.layer_exceptions)} edge exception(s)")
        else:
            policies.append("strict acyclic layers")
    if spec.allow_only_edges:
        policies.append("explicit package import allowlist")
    if forbid_all_ext:
        policies.append("zero external dependencies")
    else:
        if spec.allow_external:
            policies.append("scoped external dependencies")
        policies.extend(f"forbid external in {pat}" for pat in scoped_forbid_ext)
    policies.extend(f"forbid {r.src.strip()} -> {r.dst.strip()}" for r in spec.forbid_imports)
    policies.extend(f"forbid deps {r.src.strip()} -> {r.dst.strip()}" for r in spec.forbid_deps)
    unique = tuple(sorted(set(policies)))
    if len(unique) > MAX_PACKAGE_POLICIES:
        raise ValueError(f"policies count {len(unique)} exceeds limit {MAX_PACKAGE_POLICIES}")
    return unique


def _build_layer_tables(
    caller: str,
    layers: Sequence[Layer],
    *,
    collapse_subtrees: bool = False,
) -> tuple[dict[str, tuple[int, str, str]], list[tuple[str, str, int, str]]]:
    exact_layers: dict[str, tuple[int, str, str]] = {}
    subtree_layers: list[tuple[str, str, int, str]] = []
    seen_subtrees: dict[str, int] = {}
    for layer in layers:
        for raw_pat in layer.packages:
            pat = _norm_pattern(raw_pat)
            if pat.endswith(".*"):
                if pat in seen_subtrees:
                    if seen_subtrees[pat] != layer.level:
                        raise ValueError(f"{caller}: subtree {pat!r} assigned to multiple layers")
                    continue
                seen_subtrees[pat] = layer.level
                subtree_layers.append((pat, pat[:-2], layer.level, layer.name))
            else:
                if pat in exact_layers and exact_layers[pat][0] != layer.level:
                    raise ValueError(f"{caller}: package {pat!r} assigned to multiple layers")
                exact_layers[pat] = (layer.level, layer.name, pat)
    if collapse_subtrees:
        for _, prefix, level, _ in subtree_layers:
            if prefix in exact_layers and exact_layers[prefix][0] != level:
                raise ValueError(
                    f"{caller}: collapsed subtree {prefix + '.*'!r} conflicts with exact package {prefix!r} "
                    f"in another layer"
                )
    return exact_layers, subtree_layers


def _classify_modules(
    discovered: Mapping[str, tuple[Path, bool, str]],
    spec: PackageSpec,
    exact_layers: Mapping[str, tuple[int, str, str]],
    subtree_layers: Sequence[tuple[str, str, int, str]],
) -> tuple[dict[str, PackageInfo], dict[str, int], dict[str, str], dict[str, set[str]], set[str], list[str]]:
    pkg_info_map: dict[str, PackageInfo] = {}
    pkg_layers: dict[str, int] = {}
    node_of: dict[str, str] = {}
    raw_imports: dict[str, set[str]] = {}
    matched_patterns: set[str] = set()
    violations: list[str] = []
    for mod_name, (py_file, is_pkg, source) in sorted(discovered.items()):
        synopsis, imps = _extract_imports_and_doc(
            source, py_file, mod_name, is_pkg=is_pkg, include_type_checking=spec.include_type_checking
        )
        raw_imports[mod_name] = imps
        level, layer_name, node_name = 0, "", mod_name
        if spec.layers:
            classified = _classify_layer(mod_name, exact_layers, subtree_layers)
            if classified is None:
                violations.append(f"{mod_name}: unclassified package {mod_name}")
                continue
            level, layer_name, pat = classified
            matched_patterns.add(pat)
            pkg_layers[mod_name] = level
            if spec.collapse_subtrees and pat.endswith(".*"):
                node_name = pat[:-2]
        node_of[mod_name] = node_name
        pkg_info_map[mod_name] = PackageInfo(path=mod_name, layer=level, layer_name=layer_name, description=synopsis)
    return pkg_info_map, pkg_layers, node_of, raw_imports, matched_patterns, violations


@dataclass(slots=True)
class _EdgeEvalState:
    known: set[str]
    pkg_layers: Mapping[str, int]
    node_of: Mapping[str, str]
    ignore_set: set[str]
    forbid_all_ext: bool
    scoped_forbid_ext: list[str]
    has_ext_policy: bool
    internal_adj: dict[str, set[str]]
    direct_all: dict[str, set[str]]
    direct_ext_roots: dict[str, set[str]]
    ext_adj: dict[str, set[str]]
    violations: list[str]


def _eval_internal_import(src: str, internal_dst: str, spec: PackageSpec, st: _EdgeEvalState) -> None:
    if internal_dst == src:
        return
    st.direct_all[src].add(internal_dst)
    if _matches_edge(spec.forbid_imports, src, internal_dst):
        st.violations.append(f"{src}: forbidden import {src} -> {internal_dst}")
        return
    same_collapsed = spec.collapse_subtrees and st.node_of.get(src) == st.node_of.get(internal_dst)
    if spec.layers and not same_collapsed:
        src_layer, dst_layer = st.pkg_layers.get(src, 0), st.pkg_layers[internal_dst]
        if not _matches_edge(spec.layer_exceptions, src, internal_dst) and (
            dst_layer > src_layer or (not spec.allow_peer_imports and dst_layer == src_layer)
        ):
            st.violations.append(f"{src}: forbidden layer edge {src} -> {internal_dst}")
    elif spec.allow_only_edges and not _matches_edge(spec.allow_only_edges, src, internal_dst):
        st.violations.append(f"{src}: disallowed package edge {src} -> {internal_dst}")
    st.internal_adj[src].add(internal_dst)


def _eval_external_import(src: str, imp: str, top_pkg: str, spec: PackageSpec, st: _EdgeEvalState) -> None:
    if _is_ignored_module(imp, st.ignore_set) or _is_ignored_module(top_pkg, st.ignore_set):
        return
    st.direct_all[src].update((imp, top_pkg))
    if _matches_edge(spec.forbid_imports, src, imp) or _matches_edge(spec.forbid_imports, src, top_pkg):
        st.violations.append(f"{src}: forbidden import {src} -> {imp}")
        return
    if top_pkg in _STDLIB_ROOTS:
        return
    st.direct_ext_roots[src].add(top_pkg)
    if st.forbid_all_ext or _matches_any(st.scoped_forbid_ext, src):
        st.violations.append(f"{src}: forbidden external import {top_pkg}")
    elif spec.allow_external and not (
        _matches_edge(spec.allow_external, src, imp) or _matches_edge(spec.allow_external, src, top_pkg)
    ):
        st.violations.append(f"{src}: disallowed external import {src} -> {top_pkg}")
    if st.has_ext_policy:
        st.ext_adj.setdefault(src, set()).add(top_pkg)


def _eval_single_import(src: str, imp: str, spec: PackageSpec, st: _EdgeEvalState) -> None:
    if _is_ignored_module(imp, st.ignore_set):
        return
    internal_dst = _resolve_internal_target(imp, st.known)
    if internal_dst is not None:
        _eval_internal_import(src, internal_dst, spec, st)
        return
    _eval_external_import(src, imp, imp.split(".", 1)[0], spec, st)


def _reachable_internal(known: set[str], internal_adj: Mapping[str, set[str]]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for mod in known:
        visited: set[str] = set()
        queue: deque[str] = deque(internal_adj.get(mod, ()))
        while queue:
            cur = queue.popleft()
            if cur == mod or cur in visited:
                continue
            visited.add(cur)
            queue.extend(internal_adj.get(cur, ()))
        out[mod] = visited
    return out


def _check_transitive_policies(spec: PackageSpec, st: _EdgeEvalState) -> None:
    if not (spec.forbid_deps or st.forbid_all_ext or st.scoped_forbid_ext):
        return
    if spec.forbid_deps:
        trans = _compute_transitive_deps(st.known, st.direct_all, st.internal_adj)
        for src in sorted(trans):
            for dep in sorted(trans[src]):
                if dep != src and _matches_edge(spec.forbid_deps, src, dep):
                    st.violations.append(f"{src}: forbidden transitive dependency {src} -> {dep}")
    if st.forbid_all_ext or st.scoped_forbid_ext:
        reachable = _reachable_internal(st.known, st.internal_adj)
        for src in sorted(st.known):
            if not (st.forbid_all_ext or _matches_any(st.scoped_forbid_ext, src)):
                continue
            trans_ext = {ext for other in reachable[src] for ext in st.direct_ext_roots.get(other, ())}
            for ext in sorted(trans_ext - st.direct_ext_roots[src]):
                st.violations.append(f"{src}: forbidden transitive external dependency {src} -> {ext}")


def _collapse_graph(
    pkg_info_map: Mapping[str, PackageInfo],
    node_of: Mapping[str, str],
    internal_adj: Mapping[str, set[str]],
    ext_adj: Mapping[str, set[str]],
) -> tuple[tuple[PackageInfo, ...], tuple[PackageEdge, ...], tuple[PackageEdge, ...]]:
    nodes: dict[str, PackageInfo] = {}
    for mod_name in sorted(pkg_info_map):
        info = pkg_info_map[mod_name]
        node_name = node_of[mod_name]
        prev = nodes.get(node_name)
        if prev is None or (mod_name == node_name and info.description) or (not prev.description and info.description):
            layer = info.layer if prev is None else prev.layer
            layer_name = info.layer_name if prev is None else prev.layer_name
            nodes[node_name] = PackageInfo(
                path=node_name, layer=layer, layer_name=layer_name, description=info.description
            )
    pkg_records = tuple(sorted(nodes.values(), key=lambda p: (-p.layer, p.path)))
    edge_pairs = {
        (node_of[src], node_of[dst])
        for src, dsts in internal_adj.items()
        for dst in dsts
        if node_of[src] != node_of[dst]
    }
    direct_edges = tuple(PackageEdge(src, dst) for src, dst in sorted(edge_pairs))
    ext_pairs = {(node_of[src], ext) for src, exts in ext_adj.items() for ext in exts}
    ext_edges = tuple(PackageEdge(src, ext) for src, ext in sorted(ext_pairs))
    return pkg_records, direct_edges, ext_edges


def _build_graph_records(
    spec: PackageSpec,
    pkg_info_map: Mapping[str, PackageInfo],
    node_of: Mapping[str, str],
    st: _EdgeEvalState,
) -> tuple[tuple[PackageInfo, ...], tuple[PackageEdge, ...], tuple[PackageEdge, ...]]:
    if spec.collapse_subtrees:
        return _collapse_graph(pkg_info_map, node_of, st.internal_adj, st.ext_adj)
    pkg_records = tuple(sorted(pkg_info_map.values(), key=lambda p: (-p.layer, p.path)))
    direct_edges = tuple(
        PackageEdge(src, dst) for src in sorted(st.internal_adj) for dst in sorted(st.internal_adj[src])
    )
    ext_edges = tuple(PackageEdge(src, ext) for src in sorted(st.ext_adj) for ext in sorted(st.ext_adj[src]))
    return pkg_records, direct_edges, ext_edges


def _analyze_to_fact(caller: str, spec: PackageSpec, *, default_root: Path) -> PackagesFact:
    _validate_spec(caller, spec)
    root = Path(spec.root_dir).resolve() if spec.root_dir is not None else default_root.resolve()
    base_dir, base_handle = _open_package_base_dir(root, spec.package_root)
    skip_set = {s.strip().strip("/") for s in spec.skip_dirs if s.strip()}
    ignore_set = {p.strip() for p in spec.ignore_packages if p.strip()}
    with base_handle:
        discovered = _discover_modules(base_handle, skip_set, ignore_set)
    if not discovered:
        raise ValueError(f"{caller}: discovered zero Python modules under {base_dir}")
    if len(discovered) > MAX_LAYER_PACKAGES:
        raise ValueError(f"{caller}: discovered {len(discovered)} modules, exceeding limit {MAX_LAYER_PACKAGES}")

    exact_layers, subtree_layers = _build_layer_tables(caller, spec.layers, collapse_subtrees=spec.collapse_subtrees)
    pkg_info_map, pkg_layers, node_of, raw_imports, matched_patterns, violations = _classify_modules(
        discovered, spec, exact_layers, subtree_layers
    )
    known = set(pkg_info_map)
    forbid_all_ext = any(_norm_pattern(p) in ("*", ".*") for p in spec.forbid_external)
    scoped_forbid_ext = [p for p in (_norm_pattern(x) for x in spec.forbid_external) if p not in ("*", ".*")]
    st = _EdgeEvalState(
        known=known,
        pkg_layers=pkg_layers,
        node_of=node_of,
        ignore_set=ignore_set,
        forbid_all_ext=forbid_all_ext,
        scoped_forbid_ext=scoped_forbid_ext,
        has_ext_policy=bool(spec.forbid_external or spec.allow_external),
        internal_adj={m: set() for m in known},
        direct_all={m: set() for m in known},
        direct_ext_roots={m: set() for m in known},
        ext_adj={},
        violations=violations,
    )
    for src in sorted(known):
        for imp in sorted(raw_imports[src]):
            _eval_single_import(src, imp, spec, st)
    if spec.layers:
        st.violations.extend(
            f"{pat}: declared layer package not found"
            for pat in sorted(exact_layers)
            if pat not in matched_patterns and pat not in ignore_set
        )
        st.violations.extend(
            f"{pat}: declared layer subtree matched zero packages"
            for pat, _, _, _ in subtree_layers
            if pat not in matched_patterns
        )
    _check_transitive_policies(spec, st)
    if st.violations:
        raise AssertionError("policy violations:\n" + "\n".join(sorted(set(st.violations))))

    pkg_records, direct_edges, ext_edges = _build_graph_records(spec, pkg_info_map, node_of, st)
    if len(direct_edges) > MAX_PACKAGE_EDGES:
        raise ValueError(
            f"{caller}: discovered {len(direct_edges)} internal edges, exceeding limit {MAX_PACKAGE_EDGES}"
        )
    reduced_edges = reduce_package_edges_acyclic(pkg_records, direct_edges)
    if len(ext_edges) > MAX_EXTERNAL_DEPS:
        raise ValueError(f"{caller}: discovered {len(ext_edges)} external deps, exceeding limit {MAX_EXTERNAL_DEPS}")

    layer_exc = tuple(
        sorted(
            {PackageEdge(r.src.strip(), r.dst.strip()) for r in spec.layer_exceptions},
            key=lambda e: (e.from_pkg, e.to_pkg),
        )
    )
    allowed = tuple(
        sorted(
            {PackageEdge(r.src.strip(), r.dst.strip()) for r in spec.allow_only_edges},
            key=lambda e: (e.from_pkg, e.to_pkg),
        )
    )
    if len(layer_exc) > MAX_PACKAGE_EXCEPTIONS or len(allowed) > MAX_PACKAGE_EXCEPTIONS:
        raise ValueError(f"{caller}: edge exception/allowlist count exceeds limit {MAX_PACKAGE_EXCEPTIONS}")

    return PackagesFact(
        title=spec.title.strip() or "Package Architecture",
        packages=pkg_records,
        direct_edges=direct_edges,
        reduced_edges=reduced_edges,
        policies=_build_policies(spec, forbid_all_ext=forbid_all_ext, scoped_forbid_ext=scoped_forbid_ext),
        allowed_edges=allowed,
        external_deps=ext_edges,
        layer_exceptions=layer_exc,
        ignored_packages=tuple(sorted(ignore_set)),
        skipped_dirs=tuple(sorted(skip_set)),
    )


def _fact_to_result(fact: PackagesFact) -> PackageResult:
    return PackageResult(
        title=fact.title,
        packages=tuple(p.path for p in fact.packages),
        direct_edges=tuple(EdgeRule(e.from_pkg, e.to_pkg) for e in fact.direct_edges),
        reduced_edges=tuple(EdgeRule(e.from_pkg, e.to_pkg) for e in fact.reduced_edges),
        external_deps=tuple(EdgeRule(e.from_pkg, e.to_pkg) for e in fact.external_deps),
        policies=fact.policies,
        ignored_packages=fact.ignored_packages,
        skipped_dirs=fact.skipped_dirs,
    )


def analyze_packages(spec: PackageSpec) -> PackageResult:
    """Verify Python package imports standalone (without an active claim collector)."""
    fact = _analyze_to_fact("analyze_packages", spec, default_root=Path.cwd())
    return _fact_to_result(fact)


def check_packages(spec: PackageSpec) -> PackageResult:
    """Verify Python package imports inside a claim test and emit a grounded Mermaid package diagram."""
    collector = _get_active_collector()
    default_slug = collector.module_slug if collector is not None else "default"
    clean_group = sanitize_diagram_group(spec.group, default_slug)
    default_root = collector.rootpath if collector is not None else Path.cwd()
    title = spec.title.strip() or "Package Architecture"
    with step(f"packages: {title}"):
        fact = _analyze_to_fact("check_packages", spec, default_root=default_root)
    if collector is not None:
        collector.add_packages(WirePackages(group=clean_group, packages=fact))
    return _fact_to_result(fact)


__all__ = [
    "EdgeRule",
    "Layer",
    "PackageResult",
    "PackageSpec",
    "analyze_packages",
    "check_packages",
]
