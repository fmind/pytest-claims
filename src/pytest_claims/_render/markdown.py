"""Pure CommonMark/GFM escaping and heading anchor helpers for `pytest-claims`."""

from __future__ import annotations

import re
from urllib.parse import quote

from pytest_claims._model.models import ClaimRecord, ModuleReport
from pytest_claims._sanitize.text import strip_html_comments, strip_unsafe_unicode

_ACTIVE_FENCE_LANGS: frozenset[str] = frozenset({"geojson", "math", "mermaid", "stl", "topojson"})
_MERMAID_TRANS = str.maketrans({'"': "'", "`": "'", "\\": "/", ";": ",", "<": "(", ">": ")", "#": " "})

_HTML_OPEN_RE = re.compile(r"<(?=[A-Za-z/?!])")
_SAFE_HTTPS_LINK_RE = re.compile(r"(?<![\\!])\[([^\]\[!\\<`]+)\]\((https://[^\s()<>\"'\\`]+)\)")
_ATX_HEADING_RE = re.compile(r"^( *)(#{1,6})(\s+|$)")
_SETEXT_UNDERLINE_RE = re.compile(r"^( *)(-+|=+)[ \t]*$")
_COL0_FENCE_RE = re.compile(r"^(`{3,}|~{3,})")
_CLOSING_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_INDENTED_FENCE_RE = re.compile(r"^( +)(`{3,}|~{3,})")
_LEADING_FENCE_RE = re.compile(r"^( *)(`{3,}|~{3,})")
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


def _escape_unmatched_open_brackets(text: str) -> str:
    """Escape `[` chars without a matching `]` in the same chunk to block CommonMark §4.7 ref-def smuggling."""
    open_stack: list[int] = []
    for idx, ch in enumerate(text):
        if ch == "[":
            open_stack.append(idx)
        elif ch == "]" and open_stack:
            open_stack.pop()
    if not open_stack:
        return text
    unmatched = set(open_stack)
    return "".join(r"\[" if idx in unmatched else ch for idx, ch in enumerate(text))


def _escape_untrusted_prose_chunk(chunk: str) -> str:
    """Escape HTML openers, unmatched backticks/brackets, images, and link/ref triggers while keeping `[...]` readable."""
    escaped = chunk.replace("\\", "\\\\").replace("`", "\\`")
    escaped = _HTML_OPEN_RE.sub("&lt;", escaped)
    escaped = _escape_unmatched_open_brackets(escaped)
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


def _split_container_prefix(line: str) -> tuple[str, str]:
    pos = 0
    while match := _MD_CONTAINER_PREFIX_RE.match(line, pos):
        pos = match.end()
    return line[:pos], line[pos:]


def _sanitize_markdown_line(line: str) -> str:
    if ind_match := _INDENTED_FENCE_RE.match(line):
        prefix, fence = ind_match.group(1), ind_match.group(2)
        esc_fence = "".join(f"\\{ch}" for ch in fence)
        rest = _sanitize_prose_segment(line[ind_match.end() :])
        return f"{prefix}{esc_fence}{rest}"
    container_prefix, content = _split_container_prefix(line)
    if container_prefix and (fence_match := _LEADING_FENCE_RE.match(content)):
        fence_indent, fence = fence_match.group(1), fence_match.group(2)
        esc_fence = "".join(f"\\{ch}" for ch in fence)
        rest = _sanitize_prose_segment(content[fence_match.end() :])
        rebuilt_content = f"{fence_indent}{esc_fence}{rest}"
    else:
        rebuilt_content = "".join(
            seg if is_code else _sanitize_prose_segment(seg) for is_code, seg in split_inline_code_spans(content)
        )
        rebuilt_content = _ATX_HEADING_RE.sub(lambda m: f"{m.group(1)}\\{m.group(2)}{m.group(3)}", rebuilt_content)
        rebuilt_content = _SETEXT_UNDERLINE_RE.sub(lambda m: f"{m.group(1)}\\{m.group(2)}", rebuilt_content)
    rebuilt = f"{container_prefix}{rebuilt_content}"
    if _is_gfm_table_delimiter_row(rebuilt):
        return rebuilt.replace("|", "\\|")
    return rebuilt


def _is_fence_opener(line: str) -> str | None:
    match = _COL0_FENCE_RE.match(line)
    if not match:
        return None
    marker = match.group(1)
    if not isinstance(marker, str):
        return None
    if marker[0] == "`" and "`" in line[match.end() :]:
        return None
    return marker


def _is_fence_closer(line: str, open_fence: str) -> bool:
    match = _CLOSING_FENCE_RE.match(line)
    if not match:
        return False
    marker = match.group(1)
    return (
        isinstance(marker, str)
        and marker[0] == open_fence[0]
        and len(marker) >= len(open_fence)
        and line[match.end() :].strip(" \t") == ""
    )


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


def _sanitize_fence_opener(line: str, opener: str) -> str:
    info = line[len(opener) :].strip()
    if info and info.split(None, 1)[0].lower() in _ACTIVE_FENCE_LANGS:
        return f"{opener}text"
    return line.rstrip()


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
                out_lines.append(_sanitize_fence_opener(line, opener))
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
    escape_chars = "\\`![]*~|" if escape_pipes else "\\`![]*~"
    parts: list[str] = []
    for is_code, seg in split_inline_code_spans(text):
        if is_code:
            parts.append(_PIPE_BS_RE.sub(lambda m: m.group(1) * 2 + r"\|", seg) if escape_pipes else seg)
        else:
            escaped = _escape_inline_chars(seg, escape_chars=escape_chars)
            escaped = _HTML_OPEN_RE.sub("&lt;", escaped)
            parts.append(escaped)
    return "".join(parts)


def sanitize_mermaid_label(raw: str, *, max_len: int = 120, fallback: str = "node", escape_pipes: bool = False) -> str:
    """Sanitize a Mermaid label against directives, HTML/Markdown injection, and control chars."""
    clean = strip_html_comments(strip_unsafe_unicode(raw, multiline=False))
    while "%%" in clean:
        clean = clean.replace("%%", "%")
    clean = clean.translate(_MERMAID_TRANS)
    if escape_pipes:
        clean = clean.replace("|", "/")
    clean = " ".join(clean.split())
    if not clean:
        return fallback
    if len(clean) > max_len:
        return clean[: max_len - 3].rstrip() + "..."
    return clean


def format_code_span(text: str, *, in_table: bool = False) -> str:
    """Wrap text in a CommonMark-safe variable-length backtick span."""
    normalized = strip_unsafe_unicode(text, multiline=False)
    if not normalized:
        return "" if in_table else '`""`'
    content = _PIPE_BS_RE.sub(lambda m: m.group(1) * 2 + r"\|", normalized) if in_table else normalized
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


def claim_heading_plain(claim: ClaimRecord) -> str:
    """Return status-free heading text so anchors remain stable across lifecycle transitions."""
    if claim.id_explicit:
        return f"{claim.id}: {claim.title}"
    return claim.title


def group_module_sections(
    claims: tuple[ClaimRecord, ...],
) -> tuple[list[ClaimRecord], list[str], dict[str, list[ClaimRecord]], dict[str, str]]:
    """Partition module claims into unsectioned items and ordered section buckets."""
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
    unsectioned, section_order, section_claims, _ = group_module_sections(report.claims)
    anchors: dict[str, str] = {}
    for claim in unsectioned:
        anchors[claim.id] = slugger.slug(claim_heading_plain(claim))
    for section in section_order:
        slugger.slug(section)
        for claim in section_claims[section]:
            anchors[claim.id] = slugger.slug(claim_heading_plain(claim))
    return anchors
