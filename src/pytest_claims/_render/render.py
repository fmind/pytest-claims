"""Deterministic Markdown and JSON report document renderers for `pytest-claims`."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pytest_claims._model.diagram_models import DiagramsReport
from pytest_claims._model.models import (
    CaseRecord,
    ClaimRecord,
    IndexReport,
    JsonValue,
    ModuleReport,
    ModuleSummary,
    OpenItem,
    RecordEntry,
    SourceLocation,
    StatusCounts,
    StepRecord,
    TagSummary,
)
from pytest_claims._render.diagrams_render import DiagramRef, summarize_diagram_group
from pytest_claims._render.markdown import (
    compute_module_claim_anchors,
    encode_md_link_path,
    escape_md_heading,
    escape_md_inline,
    escape_md_item_text,
    format_code_span,
    group_module_sections,
    sanitize_markdown_body,
)
from pytest_claims._render.requirements import (
    RequirementGraph,
    render_module_dependencies_mermaid,
    render_requirements_markdown,
)
from pytest_claims._sanitize.text import strip_unsafe_unicode

_MAX_PADDED_TABLE_BYTES = 256 * 1024


def _format_status(status: str) -> str:
    return f"[{status}]"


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


def _render_counts_table(counts: StatusCounts) -> list[str]:
    return _render_table(
        ["Total", "Implemented", "Todo", "Skipped", "Broken"],
        [[str(counts.total), str(counts.implemented), str(counts.todo), str(counts.skipped), str(counts.broken)]],
        right_align={0, 1, 2, 3, 4},
    )


def _format_value_display(value: JsonValue) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(value, sort_keys=True, separators=(", ", ": "), allow_nan=False, ensure_ascii=False)


def _render_steps(steps: tuple[StepRecord, ...], indent: int = 0) -> list[str]:
    lines: list[str] = []
    prefix = "  " * indent
    for item in steps:
        mark = "x" if item.status == "passed" else " "
        suffix = f" {_format_status(item.status)}" if item.status != "passed" else ""
        title_text = escape_md_item_text(item.title)
        line = f"{prefix}- [{mark}] {title_text}{suffix}".rstrip()
        lines.append(line)
        if item.children:
            lines.extend(_render_steps(item.children, indent=indent + 1))
    return lines


def _render_steps_block(steps: tuple[StepRecord, ...]) -> list[str]:
    if not steps:
        return []
    return ["Steps:", "", *_render_steps(steps)]


def _render_records(records: tuple[RecordEntry, ...]) -> list[str]:
    item_lines: list[str] = []
    for entry in records:
        if entry.key is not None:
            key_span = format_code_span(entry.key)
            val_span = format_code_span(_format_value_display(entry.value))
            item_lines.append(f"- {key_span}: {val_span}")
        elif entry.text:
            item_lines.append(f"- {escape_md_item_text(entry.text)}")
    if not item_lines:
        return []
    return ["Records:", "", *item_lines]


def _format_source_link(source: SourceLocation | None, *, rootpath: Path, claims_dir: Path) -> str | None:
    if source is None:
        return None
    rel = Path(os.path.relpath(rootpath / source.path, claims_dir)).as_posix()
    encoded = encode_md_link_path(rel)
    if source.line is not None:
        return f"{encoded}#L{source.line}"
    return encoded


def _format_source_label(source: SourceLocation) -> str:
    clean_path = strip_unsafe_unicode(source.path, multiline=False)
    if source.line is not None:
        return f"{clean_path}#L{source.line}"
    return clean_path


def _format_source_markdown_link(
    source: SourceLocation | None,
    *,
    rootpath: Path,
    claims_dir: Path,
    in_table: bool = False,
) -> str:
    if source is None:
        return ""
    link_target = _format_source_link(source, rootpath=rootpath, claims_dir=claims_dir)
    if not link_target:
        return ""
    label = format_code_span(_format_source_label(source), in_table=in_table)
    return f"[{label}]({link_target})"


def _format_reason_line(status: str, reason: str) -> str:
    label = "Error" if status == "broken" else "Reason"
    return f"{label}: {escape_md_inline(reason)}"


@dataclass(frozen=True, slots=True)
class _ModuleRenderCtx:
    rootpath: Path
    claims_dir: Path
    current_slug: str
    requirements_graph: RequirementGraph | None
    anchors_by_module: Mapping[str, Mapping[str, str]] | None
    claim_diagrams: Mapping[str, tuple[DiagramRef, ...]] | None = None


def _format_requires_links(requires: tuple[str, ...], ctx: _ModuleRenderCtx) -> str:
    links: list[str] = []
    for req_id in requires:
        label = escape_md_heading(req_id)
        ref = ctx.requirements_graph.claims_by_id.get(req_id) if ctx.requirements_graph is not None else None
        if ref is None:
            links.append(format_code_span(req_id))
            continue
        anchor = ctx.anchors_by_module.get(ref.module_slug, {}).get(req_id, "") if ctx.anchors_by_module else ""
        if ref.module_slug == ctx.current_slug:
            links.append(f"[{label}](#{anchor})" if anchor else label)
        else:
            target = encode_md_link_path(f"{ref.module_slug}.md")
            links.append(f"[{label}]({target}#{anchor})" if anchor else f"[{label}]({target})")
    return ", ".join(links)


def _render_claim_footer(claim: ClaimRecord, ctx: _ModuleRenderCtx) -> str:
    parts = [f"Status: {_format_status(claim.status)}"]
    if source_link := _format_source_markdown_link(claim.source, rootpath=ctx.rootpath, claims_dir=ctx.claims_dir):
        parts.append(f"Source: {source_link}")
    if claim.requires:
        parts.append(f"Requires: {_format_requires_links(claim.requires, ctx)}")
    if ctx.claim_diagrams and (diag_refs := ctx.claim_diagrams.get(claim.id)):
        diag_links = ", ".join(
            f"[{escape_md_heading(ref.title)}]({encode_md_link_path(f'diagrams/{ref.slug}.md')})" for ref in diag_refs
        )
        parts.append(f"Diagrams: {diag_links}")
    if claim.tags:
        tag_str = " ".join(format_code_span(tag) for tag in claim.tags)
        parts.append(f"Tags: {tag_str}")
    return " | ".join(parts)


def _render_single_case(case: CaseRecord) -> list[str]:
    lines: list[str] = []
    if step_lines := _render_steps_block(case.steps):
        lines.extend(["", *step_lines])
    if case.reason and case.status in ("todo", "skipped", "broken"):
        lines.extend(["", _format_reason_line(case.status, case.reason)])
    if case.records and (rec_lines := _render_records(case.records)):
        lines.extend(["", *rec_lines])
    return lines


def _format_param_label(case: CaseRecord) -> str:
    return ", ".join(f"{key}={_format_value_display(val)}" for key, val in case.params)


def _choose_case_detail_label(case: CaseRecord, label_counts: Mapping[str, int]) -> str:
    param_label = _format_param_label(case)
    if not param_label:
        return case.case_id or case.status
    if case.case_id and label_counts.get(param_label, 0) > 1:
        return f"{case.case_id}: {param_label}"
    return param_label


def _render_parametrized_case_details(cases: tuple[CaseRecord, ...], *, omitted_cases: int) -> list[str]:
    rendered = [
        (case, _render_steps_block(case.steps), _render_records(case.records) if case.records else []) for case in cases
    ]
    non_empty = [(case, steps, recs) for case, steps, recs in rendered if steps or recs]
    if not non_empty:
        return []
    first_steps, first_recs = non_empty[0][1], non_empty[0][2]
    if (
        omitted_cases == 0
        and len(cases) > 1
        and len(non_empty) == len(cases)
        and all(steps == first_steps and recs == first_recs for _, steps, recs in non_empty[1:])
    ):
        shared: list[str] = []
        if first_steps:
            shared.extend(["", *first_steps])
        if first_recs:
            shared.extend(["", *first_recs])
        return shared
    label_counts: dict[str, int] = {}
    for case in cases:
        lbl = _format_param_label(case)
        label_counts[lbl] = label_counts.get(lbl, 0) + 1
    lines: list[str] = []
    for case, step_lines, rec_lines in non_empty:
        case_label = _choose_case_detail_label(case, label_counts)
        lines.extend(["", f"Case {format_code_span(case_label)}:"])
        if step_lines:
            lines.extend(["", *step_lines])
        if rec_lines:
            lines.extend(["", *rec_lines])
    return lines


def _render_parametrized_cases(cases: tuple[CaseRecord, ...], *, omitted_cases: int = 0) -> list[str]:
    param_keys = sorted({key for case in cases for key, _ in case.params})
    show_case_col = any(case.case_id for case in cases) and (
        not param_keys or len({_format_param_label(case) for case in cases}) < len(cases)
    )
    has_reasons = any(case.reason and case.status in ("todo", "skipped", "broken") for case in cases)
    headers = (["Case"] if show_case_col else []) + [escape_md_inline(key) for key in param_keys] + ["Status"]
    if has_reasons:
        headers.append("Details")

    rows: list[list[str]] = []
    for case in cases:
        param_map = dict(case.params)
        row: list[str] = [format_code_span(case.case_id or "", in_table=True)] if show_case_col else []
        row.extend(
            format_code_span(_format_value_display(param_map[key]), in_table=True) if key in param_map else ""
            for key in param_keys
        )
        row.append(_format_status(case.status))
        if has_reasons:
            reason_text = escape_md_inline(case.reason) if case.reason and case.status != "implemented" else ""
            row.append(reason_text)
        rows.append(row)

    lines = ["", *_render_table(headers, rows)]
    if omitted_cases > 0:
        lines.extend(["", f"... and {omitted_cases} more case(s) omitted."])
    lines.extend(_render_parametrized_case_details(cases, omitted_cases=omitted_cases))
    return lines


def _link_if_anchor(label: str, anchor: str) -> str:
    return f"[{label}](#{anchor})" if anchor else label


def _build_overview_row(
    claim: ClaimRecord,
    *,
    anchor: str,
    source_cell: str,
    has_sections: bool,
    has_explicit_id: bool,
) -> list[str]:
    row = [_format_status(claim.status)]
    if has_sections:
        row.append(escape_md_heading(claim.section, escape_pipes=True) if claim.section is not None else "")
    title_cell = escape_md_heading(claim.title, escape_pipes=True)
    if not has_explicit_id:
        row.extend([_link_if_anchor(title_cell, anchor), source_cell])
        return row
    if claim.id_explicit:
        id_cell = _link_if_anchor(escape_md_heading(claim.id, escape_pipes=True), anchor)
        row.extend([id_cell, title_cell, source_cell])
        return row
    row.extend(["", _link_if_anchor(title_cell, anchor), source_cell])
    return row


def _render_overview_table(
    claims: tuple[ClaimRecord, ...],
    anchors: Mapping[str, str],
    *,
    rootpath: Path,
    claims_dir: Path,
) -> list[str]:
    has_sections = any(claim.section is not None for claim in claims)
    has_explicit_id = any(claim.id_explicit for claim in claims)
    headers = ["Status"]
    if has_sections:
        headers.append("Section")
    if has_explicit_id:
        headers.append("ID")
    headers.extend(["Title", "Source"])

    rows = [
        _build_overview_row(
            claim,
            anchor=anchors.get(claim.id, ""),
            source_cell=_format_source_markdown_link(
                claim.source, rootpath=rootpath, claims_dir=claims_dir, in_table=True
            ),
            has_sections=has_sections,
            has_explicit_id=has_explicit_id,
        )
        for claim in claims
    ]
    return ["## Overview", "", *_render_table(headers, rows)]


def _render_claim(claim: ClaimRecord, *, heading_level: str, ctx: _ModuleRenderCtx) -> list[str]:
    title_text = escape_md_heading(claim.title)
    if claim.id_explicit:
        heading = f"{heading_level} {escape_md_heading(claim.id)}: {title_text}"
    else:
        heading = f"{heading_level} {title_text}"
    lines = ["", heading]

    if claim.summary and (md_summary := sanitize_markdown_body(claim.summary)):
        lines.extend(["", md_summary])
    if claim.is_parametrized or len(claim.cases) > 1 or (claim.cases and claim.cases[0].params):
        lines.extend(_render_parametrized_cases(claim.cases, omitted_cases=claim.omitted_cases))
    elif claim.cases:
        lines.extend(_render_single_case(claim.cases[0]))
    lines.extend(["", _render_claim_footer(claim, ctx)])
    return lines


def _render_modules_section(modules: tuple[ModuleSummary, ...]) -> list[str]:
    has_summary = any(mod.summary for mod in modules)
    if has_summary:
        headers = ["Module", "Summary", "Total", "Implemented", "Todo", "Skipped", "Broken"]
        right_align = {2, 3, 4, 5, 6}
    else:
        headers = ["Module", "Total", "Implemented", "Todo", "Skipped", "Broken"]
        right_align = {1, 2, 3, 4, 5}
    rows: list[list[str]] = []
    for mod in modules:
        link = f"[{escape_md_heading(mod.title, escape_pipes=True)}]({encode_md_link_path(f'{mod.slug}.md')})"
        counts_cells = [
            str(mod.counts.total),
            str(mod.counts.implemented),
            str(mod.counts.todo),
            str(mod.counts.skipped),
            str(mod.counts.broken),
        ]
        if has_summary:
            rows.append([link, escape_md_heading(mod.summary, escape_pipes=True), *counts_cells])
        else:
            rows.append([link, *counts_cells])
    return ["", "## Modules", "", *_render_table(headers, rows, right_align=right_align)]


def _render_open_items_section(
    open_items: tuple[OpenItem, ...],
    anchors_by_module: Mapping[str, Mapping[str, str]] | None = None,
) -> list[str]:
    has_details = any(item.reason for item in open_items)
    open_headers = ["Status", "Module", "Claim"] + (["Details"] if has_details else [])
    open_rows: list[list[str]] = []
    for item in open_items:
        mod_file = encode_md_link_path(f"{item.module_slug}.md")
        mod_link = f"[{escape_md_heading(item.module_title, escape_pipes=True)}]({mod_file})"
        title_cell = escape_md_heading(item.title, escape_pipes=True)
        label = (
            f"{escape_md_heading(item.claim_id, escape_pipes=True)}: {title_cell}" if item.id_explicit else title_cell
        )
        anchor = anchors_by_module.get(item.module_slug, {}).get(item.claim_id, "") if anchors_by_module else ""
        claim_target = f"{mod_file}#{anchor}" if anchor else mod_file
        claim_link = f"[{label}]({claim_target})"
        row = [_format_status(item.status), mod_link, claim_link]
        if has_details:
            row.append(escape_md_inline(item.reason) if item.reason else "")
        open_rows.append(row)
    return ["", "## Open Items", "", *_render_table(open_headers, open_rows)]


def _render_tags_section(tags: tuple[TagSummary, ...]) -> list[str]:
    tag_rows = [
        [
            format_code_span(tag.tag, in_table=True),
            str(tag.counts.total),
            str(tag.counts.implemented),
            str(tag.counts.todo),
            str(tag.counts.skipped),
            str(tag.counts.broken),
        ]
        for tag in tags
    ]
    return [
        "",
        "## Tags",
        "",
        *_render_table(
            ["Tag", "Total", "Implemented", "Todo", "Skipped", "Broken"],
            tag_rows,
            right_align={1, 2, 3, 4, 5},
        ),
    ]


def _render_diagrams_section(
    report: IndexReport,
    requirements_graph: RequirementGraph | None,
    diagrams_report: DiagramsReport | None = None,
) -> list[str]:
    entries: list[tuple[str, list[str]]] = []
    if diagrams_report is not None:
        for group in diagrams_report.groups:
            summary, prov = summarize_diagram_group(group)
            kinds_str = ", ".join(format_code_span(k, in_table=True) for k in group.kinds)
            entries.append(
                (
                    group.slug,
                    [
                        f"[{escape_md_heading(group.title, escape_pipes=True)}]({encode_md_link_path(f'diagrams/{group.slug}.md')})",
                        kinds_str,
                        summary,
                        str(len(prov)),
                    ],
                )
            )
    if report.requirements_markdown is not None:
        dep_count = requirements_graph.edge_count if requirements_graph is not None else 0
        summary = f"{report.counts.total} claims, {len(report.modules)} modules, {dep_count} dependencies"
        entries.append(
            (
                "requirements",
                [
                    f"[Requirements]({encode_md_link_path(report.requirements_markdown)})",
                    "`requirements`",
                    summary,
                    str(report.counts.total),
                ],
            )
        )
    if not entries:
        return []
    entries.sort(key=lambda item: item[0])
    rows = [row for _, row in entries]
    return [
        "",
        "## Diagrams",
        "",
        "Visual diagrams compiled from verified claims and requirement links.",
        "",
        *_render_table(["Group", "Kinds", "Summary", "Claims"], rows, right_align={3}),
    ]


def render_module_markdown(  # noqa: PLR0913 # public renderer keyword options
    report: ModuleReport,
    *,
    rootpath: Path,
    claims_dir: Path,
    requirements_graph: RequirementGraph | None = None,
    anchors_by_module: Mapping[str, Mapping[str, str]] | None = None,
    claim_diagrams: Mapping[str, tuple[DiagramRef, ...]] | None = None,
) -> str:
    """Render deterministic, `dprint`-clean GFM for one module report."""
    lines = [f"# {escape_md_heading(report.title)}"]
    if report.description and (md_desc := sanitize_markdown_body(report.description)):
        lines.extend(["", md_desc])
    lines.extend(["", *_render_counts_table(report.counts)])

    resolved_anchors = (
        anchors_by_module[report.slug]
        if anchors_by_module is not None and report.slug in anchors_by_module
        else compute_module_claim_anchors(report)
    )
    ctx = _ModuleRenderCtx(
        rootpath=rootpath,
        claims_dir=claims_dir,
        current_slug=report.slug,
        requirements_graph=requirements_graph,
        anchors_by_module=anchors_by_module or {report.slug: resolved_anchors},
        claim_diagrams=claim_diagrams,
    )
    if report.claims:
        lines.extend(
            ["", *_render_overview_table(report.claims, resolved_anchors, rootpath=rootpath, claims_dir=claims_dir)]
        )
    if requirements_graph is not None and (dep_lines := render_module_dependencies_mermaid(report, requirements_graph)):
        lines.extend(["", *dep_lines])

    unsectioned, section_order, section_claims, section_descs = group_module_sections(report.claims)
    for claim in unsectioned:
        lines.extend(_render_claim(claim, heading_level="##", ctx=ctx))

    for section in section_order:
        lines.extend(["", f"## {escape_md_heading(section)}"])
        if (desc := section_descs.get(section)) and (md_sec_desc := sanitize_markdown_body(desc)):
            lines.extend(["", md_sec_desc])
        for claim in section_claims[section]:
            lines.extend(_render_claim(claim, heading_level="###", ctx=ctx))

    return "\n".join(lines) + "\n"


def render_index_markdown(  # noqa: PLR0913 # public renderer keyword options
    report: IndexReport,
    *,
    modules: Sequence[ModuleReport] | None = None,
    anchors_by_module: Mapping[str, Mapping[str, str]] | None = None,
    context_lead: str | None = None,
    requirements_graph: RequirementGraph | None = None,
    diagrams_report: DiagramsReport | None = None,
) -> str:
    """Render deterministic, `dprint`-clean GFM for `claims/README.md`."""
    resolved_anchors: Mapping[str, Mapping[str, str]] | None = anchors_by_module
    if resolved_anchors is None and modules is not None:
        resolved_anchors = {mod.slug: compute_module_claim_anchors(mod) for mod in modules}
    lines = ["# Claims"]
    if context_lead and (md_lead := sanitize_markdown_body(context_lead)):
        lines.extend(["", md_lead])
    if context_lead is not None:
        lines.extend(["", "See [CONTEXT.md](CONTEXT.md) for background context and agreed assumptions."])
    lines.extend(["", *_render_counts_table(report.counts)])
    if report.modules:
        lines.extend(_render_modules_section(report.modules))
    if report.open_items:
        lines.extend(_render_open_items_section(report.open_items, resolved_anchors))
    if diag_lines := _render_diagrams_section(report, requirements_graph, diagrams_report):
        lines.extend(diag_lines)
    if report.tags:
        lines.extend(_render_tags_section(report.tags))
    return "\n".join(lines) + "\n"


__all__ = [
    "render_index_json",
    "render_index_markdown",
    "render_json",
    "render_module_json",
    "render_module_markdown",
    "render_requirements_markdown",
]


def render_json(payload: dict[str, object]) -> str:
    """Render strict RFC 8259 deterministic JSON matching `@dprint/json`."""
    return json.dumps(payload, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=False) + "\n"


def render_module_json(report: ModuleReport) -> str:
    """Render `json/<slug>.json` payload."""
    return render_json(report.to_dict())


def render_index_json(report: IndexReport) -> str:
    """Render `json/index.json` payload."""
    return render_json(report.to_dict())
