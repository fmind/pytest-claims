"""Requirements traceability DAG validation and compact Mermaid diagram rendering."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from pytest_claims._model.models import ClaimRecord, ModuleReport
from pytest_claims._render.markdown import encode_md_link_path, escape_md_heading, sanitize_mermaid_label

MAX_OVERVIEW_MODULES = 20
MAX_MODULE_ZOOM_NODES = 32
_MERMAID_ID_RE = re.compile(r"[^A-Za-z0-9_]")
_MERMAID_RESERVED = frozenset({"class", "click", "end", "graph", "style", "subgraph"})


@dataclass(frozen=True, slots=True)
class ClaimRef:
    """Index entry locating one claim across modules."""

    module_slug: str
    module_title: str
    claim: ClaimRecord


@dataclass(frozen=True, slots=True)
class RequirementGraph:
    """Validated requirement dependency graph across modules."""

    claims_by_id: Mapping[str, ClaimRef]
    requires: Mapping[str, tuple[str, ...]]
    required_by: Mapping[str, tuple[str, ...]]
    module_edges: Mapping[tuple[str, str], int]
    edge_count: int

    @property
    def has_resolved_edges(self) -> bool:
        """Return True when at least one resolved prerequisite edge exists."""
        return self.edge_count > 0


def _index_claims(modules: Sequence[ModuleReport]) -> dict[str, ClaimRef]:
    claims_by_id: dict[str, ClaimRef] = {}
    for mod in modules:
        for claim in mod.claims:
            claims_by_id[claim.id] = ClaimRef(module_slug=mod.slug, module_title=mod.title, claim=claim)
    return claims_by_id


def _detect_cycle(requires: Mapping[str, tuple[str, ...]]) -> list[str] | None:
    # 0 = unvisited, 1 = visiting, 2 = visited
    state: dict[str, int] = {}
    stack: list[str] = []

    def dfs(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for nxt in requires.get(node, ()):
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                idx = stack.index(nxt)
                return [*stack[idx:], nxt]
            if nxt_state == 0 and (cycle := dfs(nxt)) is not None:
                return cycle
        stack.pop()
        state[node] = 2
        return None

    for claim_id in sorted(requires):
        if state.get(claim_id, 0) == 0 and (cycle := dfs(claim_id)) is not None:
            return cycle
    return None


def validate_requirements(modules: Sequence[ModuleReport], *, strict: bool = True) -> RequirementGraph:
    """Validate `@claim(requires=...)` links and build the resolved requirement graph."""
    claims_by_id = _index_claims(modules)
    resolved_req: dict[str, tuple[str, ...]] = {}
    rev: dict[str, list[str]] = {}
    module_edges: dict[tuple[str, str], int] = {}
    edge_count = 0

    for claim_id in sorted(claims_by_id):
        ref = claims_by_id[claim_id]
        deps: list[str] = []
        for req_id in ref.claim.requires:
            if req_id == claim_id:
                raise ValueError(f"Claim {claim_id!r} cannot require itself")
            target = claims_by_id.get(req_id)
            if target is None:
                if strict:
                    raise ValueError(f"Claim {claim_id!r} requires unknown claim ID {req_id!r}")
                continue
            if strict and ref.claim.status == "implemented" and target.claim.status != "implemented":
                raise ValueError(
                    f"Implemented claim {claim_id!r} cannot require {target.claim.status} claim {req_id!r}"
                )
            deps.append(req_id)
            rev.setdefault(req_id, []).append(claim_id)
            edge_count += 1
            if ref.module_slug != target.module_slug:
                pair = (ref.module_slug, target.module_slug)
                module_edges[pair] = module_edges.get(pair, 0) + 1
        resolved_req[claim_id] = tuple(deps)

    if (cycle := _detect_cycle(resolved_req)) is not None:
        raise ValueError(f"Requirement cycle detected: {' -> '.join(cycle)}")

    required_by = {cid: tuple(sorted(dependents)) for cid, dependents in rev.items()}
    return RequirementGraph(
        claims_by_id=claims_by_id,
        requires=resolved_req,
        required_by=required_by,
        module_edges=module_edges,
        edge_count=edge_count,
    )


def _mermaid_node_id(raw: str, used: dict[str, str]) -> str:
    if raw in used:
        return used[raw]
    base = _MERMAID_ID_RE.sub("_", raw).strip("_") or "node"
    if base[0].isdigit() or base.lower() in _MERMAID_RESERVED:
        base = f"n_{base}"
    candidate = base
    suffix = 2
    existing = set(used.values())
    while candidate in existing:
        candidate = f"{base}_{suffix}"
        suffix += 1
    used[raw] = candidate
    return candidate


def _mermaid_label(text: str) -> str:
    return sanitize_mermaid_label(text, max_len=120, fallback="node")


def render_module_dependencies_mermaid(module: ModuleReport, graph: RequirementGraph) -> list[str]:
    """Render per-module `## Dependencies` Mermaid `flowchart LR` zoom block when edges exist."""
    local_ids = {claim.id for claim in module.claims}
    edges: list[tuple[str, str]] = []
    nodes: set[str] = set()
    for claim in module.claims:
        for req_id in graph.requires.get(claim.id, ()):
            edges.append((claim.id, req_id))
            nodes.add(claim.id)
            nodes.add(req_id)
    if not edges:
        return []
    if len(nodes) > MAX_MODULE_ZOOM_NODES:
        return [
            "## Dependencies",
            "",
            (
                f"Dependency diagram omitted ({len(nodes)} nodes exceeds the {MAX_MODULE_ZOOM_NODES}-node limit; "
                "see [Requirements](diagrams/requirements.md))."
            ),
        ]

    used_ids: dict[str, str] = {}
    node_lines: list[str] = []
    for cid in sorted(nodes):
        nid = _mermaid_node_id(cid, used_ids)
        label = _mermaid_label(cid)
        if cid not in local_ids and (ref := graph.claims_by_id.get(cid)) is not None:
            label = _mermaid_label(f"{cid} ({ref.module_title})")
        node_lines.append(f'  {nid}["{label}"]')
    edge_lines = [f"  {used_ids[src]} --> {used_ids[dst]}" for src, dst in sorted(edges)]
    return [
        "## Dependencies",
        "",
        "```mermaid",
        "flowchart LR",
        f"  accTitle: {_mermaid_label(module.title)} Dependencies",
        "  accDescr: Local claim dependencies and direct external prerequisites.",
        *node_lines,
        *edge_lines,
        "```",
    ]


def _render_overview_mermaid(modules: Sequence[ModuleReport], graph: RequirementGraph) -> list[str]:
    if not graph.module_edges:
        return []
    mod_titles = {mod.slug: mod.title for mod in modules}
    connected = sorted({slug for pair in graph.module_edges for slug in pair})
    if len(connected) > MAX_OVERVIEW_MODULES:
        return [
            f"Cross-module diagram omitted ({len(connected)} modules exceeds the {MAX_OVERVIEW_MODULES}-module limit)."
        ]
    used_ids: dict[str, str] = {}
    node_lines = [f'  {_mermaid_node_id(slug, used_ids)}["{_mermaid_label(mod_titles[slug])}"]' for slug in connected]
    edge_lines = [
        f'  {used_ids[src]} -->|"{count}"| {used_ids[dst]}' for (src, dst), count in sorted(graph.module_edges.items())
    ]
    return [
        "```mermaid",
        "flowchart LR",
        "  accTitle: Claim Requirements",
        "  accDescr: Cross-module requirement dependencies aggregated by module.",
        *node_lines,
        *edge_lines,
        "```",
    ]


def _format_claim_link(
    claim_id: str,
    graph: RequirementGraph,
    anchors_by_module: Mapping[str, Mapping[str, str]],
    *,
    prefix: str,
) -> str:
    label = escape_md_heading(claim_id, escape_pipes=True)
    ref = graph.claims_by_id.get(claim_id)
    if ref is None:
        return label
    anchor = anchors_by_module.get(ref.module_slug, {}).get(claim_id, "")
    target = encode_md_link_path(f"{prefix}{ref.module_slug}.md")
    return f"[{label}]({target}#{anchor})" if anchor else f"[{label}]({target})"


def _render_requirements_table(
    graph: RequirementGraph,
    anchors_by_module: Mapping[str, Mapping[str, str]],
) -> list[str]:
    headers = ["Status", "Claim", "Module", "Title", "Requires", "Required by"]
    rows: list[list[str]] = []
    for claim_id in sorted(graph.claims_by_id):
        ref = graph.claims_by_id[claim_id]
        claim_link = _format_claim_link(claim_id, graph, anchors_by_module, prefix="../")
        mod_target = encode_md_link_path(f"../{ref.module_slug}.md")
        mod_link = f"[{escape_md_heading(ref.module_title, escape_pipes=True)}]({mod_target})"
        title_cell = escape_md_heading(ref.claim.title, escape_pipes=True)
        reqs = ", ".join(
            _format_claim_link(rid, graph, anchors_by_module, prefix="../") for rid in graph.requires.get(claim_id, ())
        )
        rev = ", ".join(
            _format_claim_link(did, graph, anchors_by_module, prefix="../")
            for did in graph.required_by.get(claim_id, ())
        )
        rows.append([f"[{ref.claim.status}]", claim_link, mod_link, title_cell, reqs, rev])

    widths = [max(3, len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))]
    row_width = len(headers) * 3 + 1 + sum(widths)
    if (len(rows) + 2) * row_width > 256 * 1024:
        lines = [
            "| " + " | ".join(headers) + " |",
            "| " + " | ".join("---" for _ in headers) + " |",
        ]
        lines.extend("| " + " | ".join(row) + " |" for row in rows)
        return lines
    lines = [
        "| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |",
        "| " + " | ".join("-" * widths[i] for i in range(len(headers))) + " |",
    ]
    lines.extend("| " + " | ".join(row[i].ljust(widths[i]) for i in range(len(headers))) + " |" for row in rows)
    return lines


def render_requirements_markdown(
    modules: Sequence[ModuleReport],
    graph: RequirementGraph,
    anchors_by_module: Mapping[str, Mapping[str, str]],
    *,
    has_context: bool = False,
) -> str:
    """Render deterministic `claims/diagrams/requirements.md` traceability page."""
    nav = (
        "See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md)." if has_context else "See [Claims](../README.md)."
    )
    lines = [
        "# Requirements",
        "",
        nav,
        "",
        "## Claim Requirements",
        "",
        "Metadata:",
        "",
        f"- Modules: {len(modules)}",
        f"- Claims: {len(graph.claims_by_id)}",
        f"- Dependencies: {graph.edge_count}",
    ]
    if overview := _render_overview_mermaid(modules, graph):
        lines.extend(["", *overview])
    if graph.claims_by_id:
        lines.extend(["", *_render_requirements_table(graph, anchors_by_module)])
    return "\n".join(lines) + "\n"


__all__ = [
    "MAX_MODULE_ZOOM_NODES",
    "MAX_OVERVIEW_MODULES",
    "ClaimRef",
    "RequirementGraph",
    "render_module_dependencies_mermaid",
    "render_requirements_markdown",
    "validate_requirements",
]
