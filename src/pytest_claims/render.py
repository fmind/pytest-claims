"""Pure deterministic Markdown escaping and Markdown/JSON report renderers for `pytest-claims`."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import quote

from pytest_claims.models import (
    CaseRecord,
    ClaimRecord,
    IndexReport,
    JsonValue,
    ModuleReport,
    RecordEntry,
    SourceLocation,
    StatusCounts,
    StepRecord,
)
from pytest_claims.sanitize import strip_html_comments, strip_unsafe_unicode

_HTML_OPEN_RE = re.compile(r"<(?=[A-Za-z/?!])")
_SAFE_HTTPS_LINK_RE = re.compile(r"(?<![\\!])\[([^\]\[!\\<`]+)\]\((https://[^\s()<>\"'\\`]+)\)")
_ATX_HEADING_RE = re.compile(r"^( {0,3})(#{1,6})(\s+)")
_SETEXT_UNDERLINE_RE = re.compile(r"^( {0,3})(=+|-+)[ \t]*$")
_COL0_FENCE_RE = re.compile(r"^(`{3,}|~{3,})")
_CLOSING_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_INDENTED_FENCE_RE = re.compile(r"^( {1,3})(`{3,}|~{3,})")
_BLOCK_START_RE = re.compile(r"^(?:\s{0,3}(?:[-*+]\s|\d+[.)]\s|>\s?|#{1,6}\s|\[[^\]]+\]:|\||`{3,}|~{3,})|\s{4,})")
_MD_CONTAINER_PREFIX_RE = re.compile(r"^[ \t]*(?:>[ \t]*|(?:[-*+]|\d{1,9}[.)])[ \t]+)")
_GFM_TABLE_DELIMITER_RE = re.compile(r"^[ \t]*(?=.*\|)(?=.*-)[\s|:-]+$")
_PIPE_BS_RE = re.compile(r"(\\*)\|")


def _count_preceding_backslashes(text: str, idx: int) -> int:
    count = 0
    pos = idx - 1
    while pos >= 0 and text[pos] == "\\":
        count += 1
        pos -= 1
    return count


def _find_closing_backticks(line: str, start: int, tick_len: int) -> int:
    n = len(line)
    search = start
    while search < n:
        if line[search] != "`":
            search += 1
            continue
        cand_end = search
        while cand_end < n and line[cand_end] == "`":
            cand_end += 1
        if cand_end - search == tick_len:
            return search
        search = cand_end
    return -1


def split_inline_code_spans(line: str) -> list[tuple[bool, str]]:
    """Linear CommonMark §6.1 scanner returning `(is_code_span, segment)` pairs."""
    segments: list[tuple[bool, str]] = []
    n = len(line)
    prose_start = 0
    idx = 0
    while idx < n:
        if line[idx] != "`" or _count_preceding_backslashes(line, idx) % 2 == 1:
            idx += 1
            continue
        run_end = idx
        while run_end < n and line[run_end] == "`":
            run_end += 1
        tick_len = run_end - idx
        close_start = _find_closing_backticks(line, run_end, tick_len)
        if close_start == -1:
            idx = run_end
            continue
        if idx > prose_start:
            segments.append((False, line[prose_start:idx]))
        close_end = close_start + tick_len
        segments.append((True, line[idx:close_end]))
        prose_start = close_end
        idx = close_end

    if prose_start < n:
        segments.append((False, line[prose_start:]))
    return segments


def _escape_untrusted_prose_chunk(chunk: str) -> str:
    """Escape HTML openers, unmatched backticks, images, and link/ref triggers while keeping plain `[...]` readable."""
    escaped = chunk.replace("\\", "\\\\").replace("`", "\\`")
    escaped = _HTML_OPEN_RE.sub("&lt;", escaped)
    return escaped.replace("![", "\\![").replace("](", "]\\(").replace("][", "]\\[").replace("]:", "]\\:")


def _sanitize_prose_segment(segment: str) -> str:
    """Allowlist strictly validated inline `https://` links and escape all other active syntax."""
    parts: list[str] = []
    pos = 0
    for match in _SAFE_HTTPS_LINK_RE.finditer(segment):
        if match.start() > pos:
            parts.append(_escape_untrusted_prose_chunk(segment[pos : match.start()]))
        parts.append(match.group(0))
        pos = match.end()
    if pos < len(segment):
        parts.append(_escape_untrusted_prose_chunk(segment[pos:]))
    return "".join(parts)


def _is_gfm_table_delimiter_row(line: str) -> bool:
    """Detect GFM table delimiter rows at top level or inside blockquote/list containers."""
    remaining = line
    while True:
        if _GFM_TABLE_DELIMITER_RE.match(remaining):
            return True
        match = _MD_CONTAINER_PREFIX_RE.match(remaining)
        if not match:
            return False
        remaining = remaining[match.end() :]


def _sanitize_markdown_line(line: str) -> str:
    if ind_match := _INDENTED_FENCE_RE.match(line):
        prefix, fence = ind_match.group(1), ind_match.group(2)
        esc_fence = "".join(f"\\{ch}" for ch in fence)
        rest = _sanitize_prose_segment(line[ind_match.end() :])
        return f"{prefix}{esc_fence}{rest}"
    rebuilt = "".join(
        seg if is_code else _sanitize_prose_segment(seg) for is_code, seg in split_inline_code_spans(line)
    )
    rebuilt = _ATX_HEADING_RE.sub(lambda m: f"{m.group(1)}\\{m.group(2)}{m.group(3)}", rebuilt)
    rebuilt = _SETEXT_UNDERLINE_RE.sub(lambda m: f"{m.group(1)}\\{m.group(2)}", rebuilt)
    if _is_gfm_table_delimiter_row(rebuilt):
        return rebuilt.replace("|", "\\|")
    return rebuilt


def _is_fence_opener(line: str) -> str | None:
    match = _COL0_FENCE_RE.match(line)
    if not match:
        return None
    marker = match.group(1)
    if marker[0] == "`" and "`" in line[match.end() :]:
        return None
    return marker


def _is_fence_closer(line: str, open_fence: str) -> bool:
    match = _CLOSING_FENCE_RE.match(line)
    if not match:
        return False
    marker = match.group(1)
    return marker[0] == open_fence[0] and len(marker) >= len(open_fence) and line[match.end() :].strip(" \t") == ""


def _unwrap_soft_paragraphs(lines: list[str]) -> list[str]:
    """Join soft-wrapped prose lines inside paragraphs before sanitization to match `dprint`."""
    merged: list[str] = []
    open_fence: str | None = None
    in_paragraph = False
    for line in lines:
        if open_fence is None:
            if opener := _is_fence_opener(line):
                open_fence = opener
                in_paragraph = False
                merged.append(line.rstrip())
                continue
        else:
            if _is_fence_closer(line, open_fence):
                open_fence = None
            merged.append(line.rstrip())
            continue

        stripped = line.strip()
        if not stripped:
            in_paragraph = False
            merged.append("")
            continue
        if _BLOCK_START_RE.match(line) or _SETEXT_UNDERLINE_RE.match(line):
            in_paragraph = False
            merged.append(line.rstrip())
            continue
        if in_paragraph and merged and not merged[-1].endswith("\\"):
            merged[-1] = f"{merged[-1]} {stripped}"
        else:
            merged.append(line.rstrip())
            in_paragraph = True
    return merged


def sanitize_markdown_body(text: str) -> str:
    """Escape untrusted Markdown/HTML in scrubbed docstring bodies strictly for `.md` emission."""
    if not text:
        return ""
    unwrapped = _unwrap_soft_paragraphs(text.split("\n"))
    out_lines: list[str] = []
    open_fence: str | None = None
    for line in unwrapped:
        if open_fence is None:
            if opener := _is_fence_opener(line):
                open_fence = opener
                out_lines.append(line.rstrip())
                continue
            out_lines.append(_sanitize_markdown_line(line).rstrip())
        else:
            if _is_fence_closer(line, open_fence):
                open_fence = None
            out_lines.append(line.rstrip())
    if open_fence is not None:
        out_lines.append(open_fence)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out_lines)).strip()


def _escape_inline_chars(text: str, *, escape_chars: str, escape_leading_hash: bool = False) -> str:
    out: list[str] = []
    n = len(text)
    for idx, ch in enumerate(text):
        if ch == "_":
            intraword = idx > 0 and idx + 1 < n and text[idx - 1].isalnum() and text[idx + 1].isalnum()
            out.append(ch if intraword else "\\_")
        elif escape_leading_hash and ch == "#":
            out.append("\\#" if not text[:idx].strip() else ch)
        elif ch in escape_chars:
            out.append(f"\\{ch}")
        else:
            out.append(ch)
    return "".join(out)


def escape_md_item_text(text: str) -> str:
    """Escape Markdown/HTML in bullet item text while preserving balanced inline code spans and mid-line `#`."""
    cleaned = strip_html_comments(text)
    return "".join(
        seg if is_code else _escape_inline_chars(seg, escape_chars="\\`[]<>!*~", escape_leading_hash=(idx == 0))
        for idx, (is_code, seg) in enumerate(split_inline_code_spans(cleaned))
    )


def escape_md_inline(text: str) -> str:
    """Escape Markdown structural, HTML, link, image, and table-pipe chars while preserving intraword underscores."""
    return _escape_inline_chars(text, escape_chars="\\`[]<>!#*~|")


def escape_md_heading(text: str, *, escape_pipes: bool = False) -> str:
    """Escape characters that could break headings, HTML, links, or table cells while preserving inline code."""
    text = strip_html_comments(text)
    parts: list[str] = []
    for is_code, seg in split_inline_code_spans(text):
        if is_code:
            parts.append(_PIPE_BS_RE.sub(lambda m: m.group(1) * 2 + r"\|", seg) if escape_pipes else seg)
        else:
            escaped = seg.replace("\\", "\\\\").replace("`", "\\`")
            escaped = _HTML_OPEN_RE.sub("&lt;", escaped)
            escaped = escaped.replace("!", "\\!").replace("[", "\\[").replace("]", "\\]")
            if escape_pipes:
                escaped = escaped.replace("|", "\\|")
            parts.append(escaped)
    return "".join(parts)


def format_code_span(text: str, *, in_table: bool = False) -> str:
    """Wrap text in a CommonMark-safe variable-length backtick span."""
    if not text:
        return "" if in_table else '`""`'
    content = _PIPE_BS_RE.sub(lambda m: m.group(1) * 2 + r"\|", text) if in_table else text
    max_run = 0
    current = 0
    for ch in content:
        if ch == "`":
            current += 1
            max_run = max(max_run, current)
        else:
            current = 0
    fence = "`" * (max_run + 1)
    if content[0] in ("`", " ") or content[-1] in ("`", " "):
        return f"{fence} {content} {fence}"
    return f"{fence}{content}{fence}"


def encode_md_link_path(posix_path: str) -> str:
    """Percent-encode POSIX path segments so links cannot break Markdown syntax."""
    return "/".join(quote(segment, safe="._-~") for segment in posix_path.split("/"))


def _strip_inline_code_ticks(text: str) -> str:
    parts: list[str] = []
    for is_code, seg in split_inline_code_spans(text):
        if is_code:
            tick_len = 0
            while tick_len < len(seg) and seg[tick_len] == "`":
                tick_len += 1
            inner = seg[tick_len:-tick_len]
            if len(inner) >= 2 and inner[0] == " " and inner[-1] == " " and inner.strip():
                inner = inner[1:-1]
            parts.append(inner)
        else:
            parts.append(seg)
    return "".join(parts)


class _HeadingSlugger:
    """GitHub-compatible per-document heading anchor generator."""

    def __init__(self) -> None:
        self._seen: dict[str, int] = {}

    def slug(self, heading_plain_text: str) -> str:
        plain = _strip_inline_code_ticks(heading_plain_text).lower()
        base = "".join(ch for ch in plain if ch.isalnum() or ch in (" ", "-", "_")).replace(" ", "-")
        count = self._seen.get(base, 0)
        self._seen[base] = count + 1
        return base if count == 0 else f"{base}-{count}"


def _format_status(status: str) -> str:
    return f"[{status}]"


def _claim_heading_plain(claim: ClaimRecord) -> str:
    """Return status-free heading text so anchors remain stable across lifecycle transitions."""
    if claim.id_explicit:
        return f"{claim.id}: {claim.title}"
    return claim.title


def _group_module_sections(
    claims: tuple[ClaimRecord, ...],
) -> tuple[list[ClaimRecord], list[str], dict[str, list[ClaimRecord]], dict[str, str]]:
    unsectioned = [c for c in claims if c.section is None]
    section_order: list[str] = []
    section_claims: dict[str, list[ClaimRecord]] = {}
    section_descs: dict[str, str] = {}
    for claim in claims:
        if claim.section is None:
            continue
        if claim.section not in section_claims:
            section_order.append(claim.section)
            section_claims[claim.section] = []
            section_descs[claim.section] = claim.section_description
        elif not section_descs[claim.section] and claim.section_description:
            section_descs[claim.section] = claim.section_description
        section_claims[claim.section].append(claim)
    return unsectioned, section_order, section_claims, section_descs


def compute_module_claim_anchors(report: ModuleReport) -> dict[str, str]:
    """Compute exact GitHub-compatible heading anchors for every claim in a module report."""
    slugger = _HeadingSlugger()
    slugger.slug(report.title)
    if report.claims:
        slugger.slug("Overview")
    unsectioned, section_order, section_claims, _ = _group_module_sections(report.claims)
    anchors: dict[str, str] = {}
    for claim in unsectioned:
        anchors[claim.id] = slugger.slug(_claim_heading_plain(claim))
    for section in section_order:
        slugger.slug(section)
        for claim in section_claims[section]:
            anchors[claim.id] = slugger.slug(_claim_heading_plain(claim))
    return anchors


def extract_module_summary(description: str, *, max_len: int = 140) -> str:
    """Return a clean single-line summary from the first non-empty paragraph of a module description."""
    if not description:
        return ""
    first_block = description.strip().split("\n\n", 1)[0]
    collapsed = " ".join(line.strip() for line in first_block.splitlines() if line.strip())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


def _render_table(headers: list[str], rows: list[list[str]], *, right_align: set[int] | None = None) -> list[str]:
    aligned_right = right_align or set()
    widths = [max(3, len(header), *(len(row[idx]) for row in rows)) for idx, header in enumerate(headers)]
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


def _render_metadata_block(claim: ClaimRecord, *, rootpath: Path, claims_dir: Path) -> list[str]:
    items: list[str] = []
    source_link = _format_source_markdown_link(claim.source, rootpath=rootpath, claims_dir=claims_dir)
    if source_link:
        items.append(f"- Source: {source_link}")
    if claim.tags:
        tag_str = " ".join(format_code_span(tag) for tag in claim.tags)
        items.append(f"- Tags: {tag_str}")
    if not items:
        return []
    return ["Metadata:", "", *items]


def _render_single_case(case: CaseRecord) -> list[str]:
    lines: list[str] = []
    if step_lines := _render_steps_block(case.steps):
        lines.extend(["", *step_lines])
    if case.reason and case.status in ("todo", "skipped", "broken"):
        lines.extend(["", _format_reason_line(case.status, case.reason)])
    if case.records and (rec_lines := _render_records(case.records)):
        lines.extend(["", *rec_lines])
    return lines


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
    lines: list[str] = []
    for case, step_lines, rec_lines in non_empty:
        label_parts = [f"{key}={_format_value_display(val)}" for key, val in case.params]
        case_label = ", ".join(label_parts) if label_parts else case.status
        lines.extend(["", f"Case {format_code_span(case_label)}:"])
        if step_lines:
            lines.extend(["", *step_lines])
        if rec_lines:
            lines.extend(["", *rec_lines])
    return lines


def _render_parametrized_cases(cases: tuple[CaseRecord, ...], *, omitted_cases: int = 0) -> list[str]:
    param_keys = sorted({key for case in cases for key, _ in case.params})
    has_reasons = any(case.reason and case.status in ("todo", "skipped", "broken") for case in cases)
    headers = [escape_md_inline(key) for key in param_keys] + ["Status"]
    if has_reasons:
        headers.append("Details")

    rows: list[list[str]] = []
    for case in cases:
        param_map = dict(case.params)
        row = [
            format_code_span(_format_value_display(param_map[key]), in_table=True) if key in param_map else ""
            for key in param_keys
        ]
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


def _render_overview_table(
    claims: tuple[ClaimRecord, ...],
    anchors: dict[str, str],
    *,
    rootpath: Path,
    claims_dir: Path,
) -> list[str]:
    has_sections = any(claim.section is not None for claim in claims)
    headers = ["Status", "Section", "Claim", "Source"] if has_sections else ["Status", "Claim", "Source"]
    rows: list[list[str]] = []
    for claim in claims:
        status_cell = _format_status(claim.status)
        title_cell = escape_md_heading(claim.title, escape_pipes=True)
        label = f"{escape_md_heading(claim.id, escape_pipes=True)}: {title_cell}" if claim.id_explicit else title_cell
        anchor = anchors.get(claim.id, "")
        claim_cell = f"[{label}](#{anchor})" if anchor else label
        source_cell = _format_source_markdown_link(
            claim.source, rootpath=rootpath, claims_dir=claims_dir, in_table=True
        )
        if has_sections:
            section_cell = escape_md_heading(claim.section, escape_pipes=True) if claim.section is not None else ""
            rows.append([status_cell, section_cell, claim_cell, source_cell])
        else:
            rows.append([status_cell, claim_cell, source_cell])
    return ["## Overview", "", *_render_table(headers, rows)]


def _render_claim(claim: ClaimRecord, *, heading_level: str, rootpath: Path, claims_dir: Path) -> list[str]:
    title_text = escape_md_heading(claim.title)
    if claim.id_explicit:
        heading = f"{heading_level} {escape_md_heading(claim.id)}: {title_text}"
    else:
        heading = f"{heading_level} {title_text}"
    lines = ["", heading, "", f"Status: {_format_status(claim.status)}"]

    if claim.summary and (md_summary := sanitize_markdown_body(claim.summary)):
        lines.extend(["", md_summary])
    if claim.is_parametrized or len(claim.cases) > 1 or (claim.cases and claim.cases[0].params):
        lines.extend(_render_parametrized_cases(claim.cases, omitted_cases=claim.omitted_cases))
    elif claim.cases:
        lines.extend(_render_single_case(claim.cases[0]))
    if meta_lines := _render_metadata_block(claim, rootpath=rootpath, claims_dir=claims_dir):
        lines.extend(["", *meta_lines])
    return lines


def render_module_markdown(report: ModuleReport, *, rootpath: Path, claims_dir: Path) -> str:
    """Render deterministic, `dprint`-clean GFM for one module report."""
    lines = [f"# {escape_md_heading(report.title)}"]
    if report.description and (md_desc := sanitize_markdown_body(report.description)):
        lines.extend(["", md_desc])
    lines.extend(["", *_render_counts_table(report.counts)])

    anchors = compute_module_claim_anchors(report)
    if report.claims:
        lines.extend(["", *_render_overview_table(report.claims, anchors, rootpath=rootpath, claims_dir=claims_dir)])

    unsectioned, section_order, section_claims, section_descs = _group_module_sections(report.claims)
    for claim in unsectioned:
        lines.extend(_render_claim(claim, heading_level="##", rootpath=rootpath, claims_dir=claims_dir))

    for section in section_order:
        lines.extend(["", f"## {escape_md_heading(section)}"])
        if (desc := section_descs.get(section)) and (md_sec_desc := sanitize_markdown_body(desc)):
            lines.extend(["", md_sec_desc])
        for claim in section_claims[section]:
            lines.extend(_render_claim(claim, heading_level="###", rootpath=rootpath, claims_dir=claims_dir))

    return "\n".join(lines) + "\n"


def render_index_markdown(report: IndexReport, *, has_context: bool = False) -> str:
    """Render deterministic, `dprint`-clean GFM for `claims/README.md`."""
    lines = ["# Claims"]
    if has_context:
        lines.extend(["", "See [CONTEXT.md](CONTEXT.md) for background context and agreed assumptions."])
    lines.extend(["", *_render_counts_table(report.counts)])
    if report.modules:
        has_summary = any(mod.summary for mod in report.modules)
        if has_summary:
            headers = ["Module", "Summary", "Total", "Implemented", "Todo", "Skipped", "Broken"]
            right_align = {2, 3, 4, 5, 6}
        else:
            headers = ["Module", "Total", "Implemented", "Todo", "Skipped", "Broken"]
            right_align = {1, 2, 3, 4, 5}
        rows: list[list[str]] = []
        for mod in report.modules:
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
        lines.extend(["", "## Modules", "", *_render_table(headers, rows, right_align=right_align)])

    if report.open_items:
        has_details = any(item.reason for item in report.open_items)
        open_headers = ["Status", "Module", "Claim"] + (["Details"] if has_details else [])
        open_rows: list[list[str]] = []
        for item in report.open_items:
            mod_file = encode_md_link_path(f"{item.module_slug}.md")
            mod_link = f"[{escape_md_heading(item.module_title, escape_pipes=True)}]({mod_file})"
            title_cell = escape_md_heading(item.title, escape_pipes=True)
            label = (
                f"{escape_md_heading(item.claim_id, escape_pipes=True)}: {title_cell}"
                if item.id_explicit
                else title_cell
            )
            claim_target = f"{mod_file}#{item.anchor}" if item.anchor else mod_file
            claim_link = f"[{label}]({claim_target})"
            row = [_format_status(item.status), mod_link, claim_link]
            if has_details:
                row.append(escape_md_inline(item.reason) if item.reason else "")
            open_rows.append(row)
        lines.extend(["", "## Open Items", "", *_render_table(open_headers, open_rows)])

    if report.tags:
        tag_rows = [
            [
                format_code_span(tag.tag, in_table=True),
                str(tag.counts.total),
                str(tag.counts.implemented),
                str(tag.counts.todo),
                str(tag.counts.skipped),
                str(tag.counts.broken),
            ]
            for tag in report.tags
        ]
        lines.extend(
            [
                "",
                "## Tags",
                "",
                *_render_table(
                    ["Tag", "Total", "Implemented", "Todo", "Skipped", "Broken"],
                    tag_rows,
                    right_align={1, 2, 3, 4, 5},
                ),
            ]
        )

    return "\n".join(lines) + "\n"


def render_json(payload: dict[str, object]) -> str:
    """Render strict RFC 8259 deterministic JSON matching `@dprint/json`."""
    return json.dumps(payload, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=False) + "\n"


def render_module_json(report: ModuleReport) -> str:
    """Render `json/<slug>.json` payload."""
    return render_json(report.to_dict())


def render_index_json(report: IndexReport) -> str:
    """Render `json/index.json` payload."""
    return render_json(report.to_dict())
