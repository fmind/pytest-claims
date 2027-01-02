"""Deterministic Mermaid, Markdown, and JSON renderers for grounded diagram views."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pytest_claims._model.diagram_models import (
    BoundaryFact,
    DiagramGroup,
    DiagramsReport,
    EntityFact,
    EntityRelationship,
    PackageInfo,
    PackagesFact,
    Provenance,
    SequenceFact,
    StateFact,
    mermaid_id,
)
from pytest_claims._model.models import SourceLocation
from pytest_claims._render.markdown import (
    encode_md_link_path,
    escape_md_heading,
    format_code_span,
    sanitize_mermaid_label,
)

_MAX_PADDED_TABLE_BYTES = 256 * 1024
_ER_CLEAN_RE = re.compile(r"[^A-Za-z0-9]+")


@dataclass(frozen=True, slots=True)
class DiagramRef:
    """Identifies one generated diagram group page linked from proving claims."""

    slug: str
    title: str


class _MermaidIDAllocator:
    def __init__(self) -> None:
        self._assigned: dict[str, str] = {}
        self._used: set[str] = set()

    def alloc(self, key: str, preferred: str = "") -> str:
        if key in self._assigned:
            return self._assigned[key]
        base = preferred or mermaid_id(key)
        candidate = base
        n = 2
        while candidate in self._used:
            candidate = f"{base}_{n}"
            n += 1
        self._assigned[key] = candidate
        self._used.add(candidate)
        return candidate


def _safe_mermaid_label(raw: str, max_len: int, fallback: str) -> str:
    return sanitize_mermaid_label(raw, max_len=max_len, fallback=fallback)


def _safe_mermaid_edge_label(raw: str, max_len: int, fallback: str) -> str:
    return sanitize_mermaid_label(raw, max_len=max_len, fallback=fallback, escape_pipes=True)


def _wrap_mermaid_fence(src: str) -> list[str]:
    body = src.rstrip("\n")
    if not body:
        return []
    return ["", "```mermaid", *body.splitlines(), "```"]


def _render_table(headers: list[str], rows: list[list[str]], *, right_align: set[int] | None = None) -> list[str]:
    aligned_right = right_align or set()
    widths = [max(3, len(header), *(len(row[idx]) for row in rows)) for idx, header in enumerate(headers)]
    row_width = len(headers) * 3 + 1 + sum(widths)
    if (len(rows) + 2) * row_width > _MAX_PADDED_TABLE_BYTES:
        sep_cells = ["--:" if idx in aligned_right else "---" for idx in range(len(headers))]
        lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(sep_cells) + " |"]
        lines.extend("| " + " | ".join(row) + " |" for row in rows)
        return lines
    header_line = "| " + " | ".join(headers[idx].ljust(widths[idx]) for idx in range(len(headers))) + " |"
    sep_cells = [
        ("-" * (widths[idx] - 1) + ":") if idx in aligned_right else ("-" * widths[idx]) for idx in range(len(headers))
    ]
    sep_line = "| " + " | ".join(sep_cells) + " |"
    lines = [header_line, sep_line]
    for row in rows:
        cells = [
            row[idx].rjust(widths[idx]) if idx in aligned_right else row[idx].ljust(widths[idx])
            for idx in range(len(headers))
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def _pluralize(n: int, singular: str, plural: str) -> str:
    return f"1 {singular}" if n == 1 else f"{n} {plural}"


def _short_namespace(ns: str) -> str:
    if not ns:
        return ""
    if "." in ns:
        return ns.rsplit(".", 1)[1]
    if "/" in ns:
        return ns.rsplit("/", 1)[1]
    return ns


def _format_source_link(source: SourceLocation, rootpath: Path, base_dir: Path, *, in_table: bool) -> str:
    target = (rootpath / source.path).resolve()
    rel = Path(os.path.relpath(target, base_dir.resolve())).as_posix()
    encoded = encode_md_link_path(rel)
    if source.line is not None:
        encoded = f"{encoded}#L{source.line}"
    label = f"{source.path}:{source.line}" if source.line is not None else source.path
    return f"[{format_code_span(label, in_table=in_table)}]({encoded})"


def _format_provenance_links(
    provs: Sequence[Provenance],
    anchors_by_module: Mapping[str, Mapping[str, str]],
    rootpath: Path,
    diagrams_dir: Path,
    *,
    in_table: bool,
) -> str:
    parts: list[str] = []
    for p in provs:
        mod_file = encode_md_link_path(f"../{p.module_slug}.md")
        anchor = anchors_by_module.get(p.module_slug, {}).get(p.claim_id, "")
        target = f"{mod_file}#{anchor}" if anchor else mod_file
        entry = f"[{escape_md_heading(p.claim_id, escape_pipes=in_table)}]({target})"
        if not in_table and p.source is not None:
            entry += f" ({_format_source_link(p.source, rootpath, diagrams_dir, in_table=in_table)})"
        parts.append(entry)
    return ", ".join(parts)


def _merge_group_provenance(*lists: Sequence[Provenance]) -> list[Provenance]:
    seen: set[tuple[str, str]] = set()
    out: list[Provenance] = []
    for lst in lists:
        for p in lst:
            key = (p.module_slug, p.claim_id)
            if key not in seen:
                seen.add(key)
                out.append(p)
    return out


def _summarize_states(states: Sequence[StateFact]) -> tuple[str, list[Provenance]]:
    valid_count = 0
    rej_count = 0
    unreached_count = 0
    prov: list[Provenance] = []
    for sm in states:
        prov = _merge_group_provenance(prov, sm.provenance)
        unreached_count += len(sm.unreached_states)
        for tr in sm.transitions:
            if tr.rejected:
                rej_count += 1
            else:
                valid_count += 1
            prov = _merge_group_provenance(prov, tr.provenance)
    s = f"{_pluralize(len(states), 'state diagram', 'state diagrams')} ({_pluralize(valid_count, 'transition', 'transitions')}"
    if rej_count > 0:
        s += f", {_pluralize(rej_count, 'rejected guard', 'rejected guards')}"
    if unreached_count > 0:
        s += f", {_pluralize(unreached_count, 'unreached state', 'unreached states')}"
    return s + ")", prov


def summarize_diagram_group(group: DiagramGroup) -> tuple[str, list[Provenance]]:
    """Return `(summary_text, unique_provenance)` for one `DiagramGroup`."""
    parts: list[str] = []
    prov: list[Provenance] = []
    for pf in group.packages:
        s = f"{_pluralize(len(pf.packages), 'package', 'packages')}, {_pluralize(len(pf.direct_edges), 'import', 'imports')}"
        if pf.external_deps:
            s += f", {_pluralize(len(pf.external_deps), 'external dep', 'external deps')}"
        if pf.policies:
            s += f", {_pluralize(len(pf.policies), 'policy', 'policies')}"
        parts.append(s)
        prov = _merge_group_provenance(prov, pf.provenance)
    if group.boundaries:
        parts.append(_pluralize(len(group.boundaries), "boundary", "boundaries"))
        prov = _merge_group_provenance(prov, *(bf.provenance for bf in group.boundaries))
    if group.entities:
        con_count = sum(len(e.constraints) for e in group.entities)
        prov = _merge_group_provenance(prov, *(e.provenance for e in group.entities))
        s = _pluralize(len(group.entities), "entity", "entities")
        if con_count > 0:
            s += f", {_pluralize(con_count, 'constraint', 'constraints')}"
        parts.append(s)
    if group.states:
        state_summary, state_prov = _summarize_states(group.states)
        parts.append(state_summary)
        prov = _merge_group_provenance(prov, state_prov)
    if group.sequences:
        msg_count = sum(len(seq.messages) for seq in group.sequences)
        prov = _merge_group_provenance(prov, *(seq.provenance for seq in group.sequences))
        parts.append(
            f"{_pluralize(len(group.sequences), 'sequence', 'sequences')} ({_pluralize(msg_count, 'message', 'messages')})"
        )
    return ", ".join(parts), prov


def compute_claim_diagrams(diagrams: DiagramsReport | None) -> dict[str, dict[str, tuple[DiagramRef, ...]]]:
    """Map `module_slug -> claim_id -> sorted tuple[DiagramRef, ...]` proven by each claim."""
    if diagrams is None or not diagrams.groups:
        return {}
    temp: dict[str, dict[str, dict[str, DiagramRef]]] = {}
    for g in diagrams.groups:
        if not (g.boundaries or g.packages or g.entities or g.states or g.sequences):
            continue
        _, prov = summarize_diagram_group(g)
        ref = DiagramRef(slug=g.slug, title=g.title)
        for p in prov:
            temp.setdefault(p.module_slug, {}).setdefault(p.claim_id, {})[g.slug] = ref
    return {
        mod_slug: {cid: tuple(refs[k] for k in sorted(refs)) for cid, refs in by_claim.items()}
        for mod_slug, by_claim in temp.items()
    }


def _boundary_peer_node(peer: str, peer_roles: set[str], ids: _MermaidIDAllocator) -> tuple[str, str, bool]:
    pkey = f"peer:{peer}"
    if peer_roles == {"store"}:
        pid = ids.alloc(pkey, mermaid_id(f"store_{peer}"))
        return pid, f'  {pid}[("{_safe_mermaid_label(peer, 48, pid)}")]', False
    if peer_roles == {"inbound"}:
        pid = ids.alloc(pkey, mermaid_id(f"in_{peer}"))
        return pid, f'  {pid}(["{_safe_mermaid_label(peer, 48, pid)}"])', False
    prefix = "peer_" if "inbound" in peer_roles else "ext_"
    pid = ids.alloc(pkey, mermaid_id(f"{prefix}{peer}"))
    return pid, f'  {pid}["{_safe_mermaid_label(peer, 48, pid)}"]', "inbound" not in peer_roles


def _render_system_context_mermaid(title: str, system_name: str, boundaries: Sequence[BoundaryFact]) -> str:
    if not boundaries:
        return ""
    lines = [
        "flowchart LR",
        f"  accTitle: {_safe_mermaid_label(title, 100, 'System Context')}",
        "  accDescr: Runtime-verified inbound actors, external services, and data stores grounded in passing claims.",
    ]
    ids = _MermaidIDAllocator()
    sys_id = ids.alloc("system", "system")
    lines.append(f'  {sys_id}["{_safe_mermaid_label(system_name, 48, "System")}"]')

    roles: dict[str, set[str]] = {}
    for bf in boundaries:
        roles.setdefault(bf.peer, set()).add(bf.kind)

    declared: set[str] = set()
    external_only: list[str] = []
    for bf in boundaries:
        edge_text = (
            f"{bf.name} ({bf.transport})" if (bf.transport and bf.name.lower() != bf.transport.lower()) else bf.name
        )
        edge_label = _safe_mermaid_edge_label(edge_text, 48, "boundary")
        pid, shape, is_ext = _boundary_peer_node(bf.peer, roles[bf.peer], ids)
        if pid not in declared:
            declared.add(pid)
            lines.append(shape)
            if is_ext:
                external_only.append(pid)
        if bf.kind == "inbound":
            lines.append(f'  {pid} -->|"{edge_label}"| {sys_id}')
        elif bf.kind == "store":
            lines.append(f'  {sys_id} -->|"{edge_label}"| {pid}')
        else:
            lines.append(f'  {sys_id} -.->|"{edge_label}"| {pid}')
    lines.extend(f"  style {ext_id} fill:none,stroke-dasharray:5 3" for ext_id in external_only)
    return "\n".join(lines) + "\n"


def _has_package_layers(pkgs: Sequence[PackageInfo]) -> bool:
    levels = {p.layer for p in pkgs}
    return any(p.layer_name for p in pkgs) or len(levels) >= 2


def _render_packages_mermaid(pf: PackagesFact) -> str:
    lines = [
        "flowchart TB",
        f"  accTitle: {_safe_mermaid_label(pf.title, 120, 'Package Architecture')}",
        "  accDescr: Transitive reduction of the verified acyclic Python package dependency graph.",
    ]
    sorted_pkgs = sorted(pf.packages, key=lambda p: (-p.layer, p.path))
    show_layer = _has_package_layers(sorted_pkgs)
    ids = _MermaidIDAllocator()
    for pkg in sorted_pkgs:
        nid = ids.alloc(pkg.path, "root_pkg" if pkg.path == "." else mermaid_id(pkg.path))
        name = "root (.)" if pkg.path == "." else pkg.path
        label = f"L{pkg.layer}: {name}" if show_layer else name
        lines.append(f'  {nid}["{_safe_mermaid_label(label, 120, nid)}"]')
    for edge in pf.reduced_edges:
        fid = ids.alloc(edge.from_pkg, "root_pkg" if edge.from_pkg == "." else mermaid_id(edge.from_pkg))
        tid = ids.alloc(edge.to_pkg, "root_pkg" if edge.to_pkg == "." else mermaid_id(edge.to_pkg))
        lines.append(f"  {fid} --> {tid}")
    return "\n".join(lines) + "\n"


def _is_unique_entity_field(ent: EntityFact, field_name: str) -> bool:
    if not field_name:
        return False
    seen_key_con = False
    for c in ent.constraints:
        if c.key not in ("PK", "UK") or field_name not in c.fields:
            continue
        seen_key_con = True
        if len(c.fields) == 1:
            return True
    if seen_key_con:
        return False
    pk_count = sum(1 for a in ent.attributes if "PK" in a.keys)
    uk_count = sum(1 for a in ent.attributes if "UK" in a.keys)
    for a in ent.attributes:
        if a.name == field_name:
            return ("PK" in a.keys and pk_count == 1) or ("UK" in a.keys and uk_count == 1)
    return False


def _er_connector(ent: EntityFact, rel: EntityRelationship) -> str:
    is_scalar_ref = rel.foreign_key or bool(rel.target_field)
    line = ".." if (rel.optional or is_scalar_ref) else "--"
    left = "||"
    if is_scalar_ref:
        left = "|o" if (not rel.many and _is_unique_entity_field(ent, rel.from_field)) else "}o"
    if rel.many:
        return f"{left}{line}o{{"
    if rel.optional:
        return f"{left}{line}o|"
    return f"{left}{line}||"


def _sanitize_er_ident(raw: str) -> str:
    cleaned = _ER_CLEAN_RE.sub("_", raw).strip("_")
    if not cleaned:
        return "field"
    return f"f_{cleaned}" if cleaned[0].isdigit() else cleaned


def _sanitize_er_type(raw: str) -> str:
    if raw.endswith("[]"):
        return f"{_sanitize_er_ident(raw[:-2])}[]"
    return _sanitize_er_ident(raw)


def _render_entity_block(ent_id: str, ent: EntityFact) -> list[str]:
    lines = [f"  {ent_id} {{"]
    for attr in ent.attributes:
        parts = [f"    {_sanitize_er_type(attr.type)} {_sanitize_er_ident(attr.name)}"]
        valid_keys = [k for k in attr.keys if k in ("PK", "FK", "UK")]
        if valid_keys:
            parts.append(" " + ", ".join(valid_keys))
        if attr.nullable:
            parts.append(' "nullable"')
        lines.append("".join(parts))
    lines.append("  }")
    return lines


def _render_entities_mermaid(group_title: str, entities: Sequence[EntityFact]) -> str:
    ids = _MermaidIDAllocator()
    ns_by_name: dict[str, set[str]] = {}
    promoted_exact: set[tuple[str, str]] = set()
    promoted_by_name: dict[str, tuple[str, str]] = {}
    for ent in entities:
        k = (ent.namespace, ent.name)
        promoted_exact.add(k)
        ns_by_name.setdefault(ent.name, set()).add(ent.namespace)
        promoted_by_name[ent.name] = k

    def _eid(ns: str, name: str) -> str:
        pref = (
            mermaid_id(f"{_short_namespace(ns)}_{name}")
            if (len(ns_by_name.get(name, ())) > 1 and ns)
            else mermaid_id(name)
        )
        return ids.alloc(f"{ns}\x00{name}", pref)

    for ent in entities:
        _eid(ent.namespace, ent.name)

    lines = [
        "erDiagram",
        f"  accTitle: {_safe_mermaid_label(group_title, 100, 'Data')} entities",
        "  accDescr: Verified domain entities, proven keys, and relationships grounded in passing claims.",
    ]
    seen_rel: set[str] = set()
    for ent in entities:
        from_id = _eid(ent.namespace, ent.name)
        for rel in ent.relationships:
            exact = (rel.to_namespace, rel.to)
            tns, tname = (
                exact
                if (exact in promoted_exact or rel.to_namespace or len(ns_by_name.get(rel.to, ())) != 1)
                else promoted_by_name[rel.to]
            )
            to_id = _eid(tns, tname)
            label_raw = f"{rel.label} ({rel.target_field})" if rel.target_field else rel.label
            edge_line = (
                f'  {from_id} {_er_connector(ent, rel)} {to_id} : "{_safe_mermaid_label(label_raw, 48, "references")}"'
            )
            if edge_line not in seen_rel:
                seen_rel.add(edge_line)
                lines.append(edge_line)

    for ent in entities:
        lines.extend(_render_entity_block(_eid(ent.namespace, ent.name), ent))
    return "\n".join(lines) + "\n"


def _render_state_mermaid(sm: StateFact) -> str:
    valid = [tr for tr in sm.transitions if not tr.rejected]
    if not valid:
        return ""
    lines = [
        "stateDiagram-v2",
        f"  accTitle: {_safe_mermaid_label(sm.name, 100, 'State')} states",
        "  accDescr: State transitions verified by observing real states before and after execution.",
    ]
    ids = _MermaidIDAllocator()
    declared: set[str] = set()

    def _resolve(raw: str) -> str:
        if raw == "[*]":
            return "[*]"
        sid = ids.alloc(raw, mermaid_id(raw))
        if sid not in declared:
            declared.add(sid)
            label = _safe_mermaid_label(raw, 80, sid)
            if label != sid:
                lines.append(f'  state "{label}" as {sid}')
        return sid

    for tr in valid:
        _resolve(tr.from_state)
        _resolve(tr.to_state)
    for tr in valid:
        fid = _resolve(tr.from_state)
        tid = _resolve(tr.to_state)
        trigger = _safe_mermaid_edge_label(tr.trigger, 60, "transition")
        lines.append(f"  {fid} --> {tid} : {trigger}")
    return "\n".join(lines) + "\n"


def _render_sequence_mermaid(seq: SequenceFact) -> str:
    lines = [
        "sequenceDiagram",
        f"  accTitle: {_safe_mermaid_label(seq.title, 100, 'Sequence')}",
        "  accDescr: Single-branch runtime messages captured from real execution in passing claims.",
    ]
    ids = _MermaidIDAllocator()
    order: list[str] = []
    labels: dict[str, str] = {}

    def _add(raw: str) -> str:
        pid = ids.alloc(raw, mermaid_id(raw))
        if pid not in labels:
            order.append(pid)
            labels[pid] = _safe_mermaid_label(raw, 48, pid)
        return pid

    for m in seq.messages:
        _add(m.from_actor)
        _add(m.to_actor)
    lines.extend(
        f"  participant {pid}" if labels[pid] == pid else f"  participant {pid} as {labels[pid]}" for pid in order
    )

    active_depth: dict[str, int] = dict.fromkeys(order, 0)
    for m in seq.messages:
        fid = _add(m.from_actor)
        tid = _add(m.to_actor)
        msg = _safe_mermaid_edge_label(m.label, 64, "message")
        if m.kind == "call":
            lines.append(f"  {fid}->>+{tid}: {msg}")
            active_depth[tid] += 1
            continue
        arrow = "--x" if m.status == "failed" else "-->>"
        lines.append(f"  {fid}{arrow}{tid}: {msg}")
        if active_depth[fid] > 0:
            lines.append(f"  deactivate {fid}")
            active_depth[fid] -= 1
    lines.extend(f"  deactivate {pid}" for pid in order for _ in range(active_depth[pid]))
    return "\n".join(lines) + "\n"


def _render_metadata_block(items: Sequence[str]) -> list[str]:
    if not items:
        return []
    return ["Metadata:", "", *(f"- {item}" for item in items)]


def _render_boundaries_section(
    group: DiagramGroup,
    rootpath: Path,
    diagrams_dir: Path,
    anchors_by_module: Mapping[str, Mapping[str, str]],
) -> list[str]:
    if not group.boundaries:
        return []
    lines = ["", "## Boundaries"]
    lines.extend(
        _wrap_mermaid_fence(_render_system_context_mermaid(f"{group.title} boundaries", group.system, group.boundaries))
    )
    has_transport = any(bf.transport for bf in group.boundaries)
    has_caps = any(bf.capabilities for bf in group.boundaries)
    headers = ["Kind", "Name", "Peer"]
    if has_transport:
        headers.append("Transport")
    if has_caps:
        headers.append("Capabilities")
    headers.append("Proven by")
    rows: list[list[str]] = []
    rule_rows: list[list[str]] = []
    for bf in group.boundaries:
        row = [
            format_code_span(bf.kind, in_table=True),
            escape_md_heading(bf.name, escape_pipes=True),
            escape_md_heading(bf.peer, escape_pipes=True),
        ]
        if has_transport:
            row.append(format_code_span(bf.transport, in_table=True) if bf.transport else "")
        if has_caps:
            row.append(", ".join(format_code_span(c, in_table=True) for c in bf.capabilities))
        row.append(_format_provenance_links(bf.provenance, anchors_by_module, rootpath, diagrams_dir, in_table=True))
        rows.append(row)
        rule_rows.extend(
            [
                escape_md_heading(bf.name, escape_pipes=True),
                format_code_span(r.kind, in_table=True),
                escape_md_heading(r.label, escape_pipes=True),
            ]
            for r in bf.rules
        )
    lines.append("")
    lines.extend(_render_table(headers, rows))
    if rule_rows:
        lines.extend(["", "### Verified Rules", ""])
        lines.extend(_render_table(["Boundary", "Kind", "Rule"], rule_rows))
    return lines


def _packages_metadata(
    pf: PackagesFact,
    rootpath: Path,
    diagrams_dir: Path,
    anchors_by_module: Mapping[str, Mapping[str, str]],
) -> list[str]:
    direct_line = (
        f"Direct imports: {len(pf.direct_edges)} ({len(pf.reduced_edges)} shown after transitive reduction)"
        if len(pf.direct_edges) > len(pf.reduced_edges)
        else f"Direct imports: {len(pf.direct_edges)}"
    )
    meta = [f"Packages: {len(pf.packages)}", direct_line]
    if pf.external_deps:
        meta.append(f"External deps: {len(pf.external_deps)}")
    if prov := _format_provenance_links(pf.provenance, anchors_by_module, rootpath, diagrams_dir, in_table=False):
        meta.append(f"Proven by: {prov}")
    optional_lists = [
        ("Verified policies", tuple(format_code_span(p) for p in pf.policies)),
        (
            "Allowed edge exceptions",
            tuple(format_code_span(f"{e.from_pkg} -> {e.to_pkg}") for e in pf.layer_exceptions),
        ),
        ("Allowed edges", tuple(format_code_span(f"{e.from_pkg} -> {e.to_pkg}") for e in pf.allowed_edges)),
        ("Ignored packages", tuple(format_code_span(p) for p in pf.ignored_packages)),
        ("Skipped directories", tuple(format_code_span(p) for p in pf.skipped_dirs)),
    ]
    meta.extend(f"{label}: {', '.join(spans)}" for label, spans in optional_lists if spans)
    return meta


def _render_packages_section(
    group: DiagramGroup,
    rootpath: Path,
    diagrams_dir: Path,
    anchors_by_module: Mapping[str, Mapping[str, str]],
) -> list[str]:
    lines: list[str] = []
    for pf in group.packages:
        lines.extend(["", f"## {escape_md_heading(pf.title)}", ""])
        lines.extend(_render_metadata_block(_packages_metadata(pf, rootpath, diagrams_dir, anchors_by_module)))
        lines.extend(_wrap_mermaid_fence(_render_packages_mermaid(pf)))
        show_layer = _has_package_layers(pf.packages)
        rows: list[list[str]] = []
        for pkg in pf.packages:
            if show_layer:
                layer_label = f"L{pkg.layer}" + (
                    f" ({escape_md_heading(pkg.layer_name, escape_pipes=True)})" if pkg.layer_name else ""
                )
                rows.append(
                    [
                        layer_label,
                        format_code_span(pkg.path, in_table=True),
                        escape_md_heading(pkg.description, escape_pipes=True),
                    ]
                )
            else:
                rows.append(
                    [format_code_span(pkg.path, in_table=True), escape_md_heading(pkg.description, escape_pipes=True)]
                )
        headers = ["Layer", "Package", "Description"] if show_layer else ["Package", "Description"]
        lines.append("")
        lines.extend(_render_table(headers, rows))
        if pf.external_deps:
            ext_rows = [
                [format_code_span(e.from_pkg, in_table=True), format_code_span(e.to_pkg, in_table=True)]
                for e in pf.external_deps
            ]
            lines.extend(["", "### External Dependencies", ""])
            lines.extend(_render_table(["Package", "External Import"], ext_rows))
    return lines


def _render_entities_section(
    group: DiagramGroup,
    rootpath: Path,
    diagrams_dir: Path,
    anchors_by_module: Mapping[str, Mapping[str, str]],
) -> list[str]:
    if not group.entities:
        return []
    lines = ["", "## Entities"]
    lines.extend(_wrap_mermaid_fence(_render_entities_mermaid(group.title, group.entities)))
    has_desc = any(e.description for e in group.entities)
    headers = ["Entity", *(["Description"] if has_desc else []), "Proven by"]
    name_counts: dict[str, int] = {}
    for e in group.entities:
        name_counts[e.name] = name_counts.get(e.name, 0) + 1
    has_fields = any(c.fields for e in group.entities for c in e.constraints)
    has_key = any(c.key for e in group.entities for c in e.constraints)
    rows: list[list[str]] = []
    con_rows: list[list[str]] = []
    for e in group.entities:
        display = f"{_short_namespace(e.namespace)}.{e.name}" if (name_counts[e.name] > 1 and e.namespace) else e.name
        row = [format_code_span(display, in_table=True)]
        if has_desc:
            row.append(escape_md_heading(e.description, escape_pipes=True))
        row.append(_format_provenance_links(e.provenance, anchors_by_module, rootpath, diagrams_dir, in_table=True))
        rows.append(row)
        for c in e.constraints:
            crow = [format_code_span(display, in_table=True)]
            if has_fields:
                crow.append(", ".join(format_code_span(f, in_table=True) for f in c.fields))
            if has_key:
                crow.append(format_code_span(c.key, in_table=True) if c.key else "")
            crow.extend([format_code_span(c.kind, in_table=True), escape_md_heading(c.label, escape_pipes=True)])
            con_rows.append(crow)
    lines.append("")
    lines.extend(_render_table(headers, rows))
    if con_rows:
        con_headers = ["Entity", *(["Fields"] if has_fields else []), *(["Key"] if has_key else []), "Kind", "Rule"]
        lines.extend(["", "### Verified Constraints", ""])
        lines.extend(_render_table(con_headers, con_rows))
    return lines


def _render_states_section(
    group: DiagramGroup,
    rootpath: Path,
    diagrams_dir: Path,
    anchors_by_module: Mapping[str, Mapping[str, str]],
) -> list[str]:
    if not group.states:
        return []
    lines = ["", "## States"]
    for sm in group.states:
        lines.extend(["", f"### {escape_md_heading(sm.name)}"])
        mmd = _render_state_mermaid(sm)
        if mmd:
            lines.extend(_wrap_mermaid_fence(mmd))
        if sm.unreached_states:
            spans = ", ".join(format_code_span(s) for s in sm.unreached_states)
            lines.extend(["", f"Unreached declared states: {spans}"])
        rows: list[list[str]] = []
        for tr in sm.transitions:
            outcome = "rejected (unchanged)" if tr.rejected else ("terminal" if tr.terminal else "transition")
            rows.append(
                [
                    format_code_span(tr.from_state, in_table=True),
                    escape_md_heading(tr.trigger, escape_pipes=True),
                    format_code_span(tr.to_state, in_table=True),
                    outcome,
                    _format_provenance_links(tr.provenance, anchors_by_module, rootpath, diagrams_dir, in_table=True),
                ]
            )
        lines.append("")
        lines.extend(_render_table(["From", "Trigger", "To", "Outcome", "Proven by"], rows))
    return lines


def _render_sequences_section(
    group: DiagramGroup,
    rootpath: Path,
    diagrams_dir: Path,
    anchors_by_module: Mapping[str, Mapping[str, str]],
) -> list[str]:
    if not group.sequences:
        return []
    lines = ["", "## Sequences"]
    for seq in group.sequences:
        lines.extend(["", f"### {escape_md_heading(seq.title)}"])
        lines.extend(_wrap_mermaid_fence(_render_sequence_mermaid(seq)))
        seen: set[str] = set()
        parts: list[str] = []
        failed_count = 0
        for m in seq.messages:
            for actor in (m.from_actor, m.to_actor):
                if actor not in seen:
                    seen.add(actor)
                    parts.append(format_code_span(actor))
            if m.kind == "return" and m.status == "failed":
                failed_count += 1
        meta = [f"Participants: {', '.join(parts)}", f"Messages: {len(seq.messages)}"]
        if seq.omitted_messages > 0:
            meta.append(f"Omitted: {seq.omitted_messages}")
        if failed_count > 0:
            meta.append(f"Errors observed: {failed_count}")
        prov = _format_provenance_links(seq.provenance, anchors_by_module, rootpath, diagrams_dir, in_table=False)
        if prov:
            meta.append(f"Proven by: {prov}")
        lines.append("")
        lines.extend(_render_metadata_block(meta))
    return lines


def render_diagram_group_markdown(
    group: DiagramGroup,
    *,
    rootpath: Path,
    claims_dir: Path,
    anchors_by_module: Mapping[str, Mapping[str, str]],
    has_context: bool = False,
) -> str:
    """Render one focused `claims/diagrams/<slug>.md` page."""
    diagrams_dir = claims_dir / "diagrams"
    lines = [f"# {escape_md_heading(group.title)}"]
    nav = (
        "See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md)." if has_context else "See [Claims](../README.md)."
    )
    lines.extend(["", nav])
    lines.extend(_render_boundaries_section(group, rootpath, diagrams_dir, anchors_by_module))
    lines.extend(_render_packages_section(group, rootpath, diagrams_dir, anchors_by_module))
    lines.extend(_render_entities_section(group, rootpath, diagrams_dir, anchors_by_module))
    lines.extend(_render_states_section(group, rootpath, diagrams_dir, anchors_by_module))
    lines.extend(_render_sequences_section(group, rootpath, diagrams_dir, anchors_by_module))
    return "\n".join(lines) + "\n"


def render_diagrams_json(diagrams: DiagramsReport) -> str:
    """Render deterministic `claims/json/diagrams.json`."""
    return json.dumps(diagrams.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


__all__ = [
    "DiagramRef",
    "compute_claim_diagrams",
    "render_diagram_group_markdown",
    "render_diagrams_json",
    "summarize_diagram_group",
]
