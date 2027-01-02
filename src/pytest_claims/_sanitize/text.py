"""Stdlib path scrubbing, Unicode stripping, docstring splitting, and slug/ID derivation helpers."""

from __future__ import annotations

import os
import re
import tempfile
import textwrap
import unicodedata
from pathlib import Path, PurePath

from pytest_claims._model.models import MAX_RAW_CAPTURE_LEN, RESERVED_SLUGS, VALID_ID_RE, VALID_SLUG_RE

TRUNCATION_MARKER = "... [truncated]"

MAX_STRING_LEN = 400
MAX_SUMMARY_LEN = 4000

_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->|<!--.*", re.DOTALL)
_PYTEST_TEMP_SUFFIX_RE = re.compile(
    r"<tmp>(?:/|\\|\\\\)pytest-of-[^/\\\s\"'<>]+(?:(?:/|\\|\\\\)pytest-(?:current|\d+))?(?:(?:/|\\|\\\\)popen-gw\d+)?"
)
_WINDOWS_ABS_RE = re.compile(r"\A(?:[A-Za-z]:[/\\]|\\\\)")

__all__ = [
    "CAMEL_BOUNDARY_RE",
    "MAX_RAW_CAPTURE_LEN",
    "MAX_STRING_LEN",
    "MAX_SUMMARY_LEN",
    "TRUNCATION_MARKER",
    "PathScrubber",
    "derive_claim_id",
    "derive_module_slug",
    "has_unsafe_unicode",
    "safe_home",
    "sanitize_docstring",
    "sanitize_heading_text",
    "split_pep257_docstring",
    "strip_html_comments",
    "strip_unsafe_unicode",
    "truncate_text",
]


def safe_home() -> Path | None:
    """Return the current user's home directory, or `None` when unavailable."""
    try:
        return Path.home()
    except RuntimeError:
        return None


def _is_absolute_any_os(path: PurePath) -> bool:
    return path.is_absolute() or path.as_posix().startswith("/") or bool(_WINDOWS_ABS_RE.match(str(path)))


def _simple_casefold(text: str) -> str:
    return "".join(cf if len(cf) == 1 else ch.lower() for ch in text for cf in (ch.casefold(),))


def _path_forms(path: Path) -> list[Path]:
    if not _is_absolute_any_os(path):
        return []
    return [path, path.resolve()] if path.is_absolute() else [path]


def _collect_basetemp_ancestors(basetemp: Path, tmp_roots: set[Path], protected: set[Path]) -> list[Path]:
    if not _is_absolute_any_os(basetemp):
        return []
    non_root_tmp = [r for r in tmp_roots if r != Path("/")]
    forms: list[Path] = []
    for base in _path_forms(basetemp):
        forms.append(base)
        if any(base.is_relative_to(root) and base != root for root in non_root_tmp):
            current = base.parent
            while current not in tmp_roots and current not in protected and current != current.parent:
                forms.append(current)
                current = current.parent
        elif base.name.startswith("popen-gw") and base.parent not in protected and base.parent != base:
            forms.append(base.parent)
    return forms


def _path_string_variants(path: Path) -> list[str]:
    variants: list[str] = []
    for raw in (str(path), path.as_posix()):
        cleaned = raw.rstrip("/\\")
        if cleaned and cleaned not in variants:
            variants.append(cleaned)
        if "\\" in cleaned:
            doubled = cleaned.replace("\\", "\\\\")
            if doubled not in variants:
                variants.append(doubled)
    return variants


def _collect_cwd_forms(root_resolved: Path, cwd: Path | None) -> list[Path]:
    if cwd is not None and not _is_absolute_any_os(cwd):
        return []
    base_cwd = cwd or Path.cwd()
    resolved_cwd = base_cwd.resolve()
    if resolved_cwd != root_resolved:
        return []
    cwd_forms = [base_cwd, resolved_cwd]
    if pwd := os.environ.get("PWD"):
        try:
            pwd_path = Path(pwd)
            if pwd_path.is_absolute() and pwd_path.resolve() == resolved_cwd:
                cwd_forms.append(pwd_path)
        except (OSError, ValueError):
            pass
    return cwd_forms


def _collect_tmp_forms(
    tmp_root: Path,
    basetemp: Path | None,
    test_tmp: Path | None,
    protected: set[Path],
) -> list[Path]:
    tmp_root_forms = _path_forms(tmp_root)
    tmp_roots = {*tmp_root_forms, Path("/")}
    tmp_forms: list[Path] = list(tmp_root_forms)
    if basetemp is not None:
        tmp_forms.extend(_collect_basetemp_ancestors(basetemp, tmp_roots, protected))
    if test_tmp is not None:
        tmp_forms.extend(_path_forms(test_tmp))
    return tmp_forms


class PathScrubber:
    """Deterministic longest-prefix scrubber for repo, home, and pytest temp paths."""

    def __init__(  # noqa: PLR0913 # keep keyword-only path overrides compatible for callers and tests
        self,
        *,
        rootpath: Path,
        raw_rootpath: Path | None = None,
        cwd: Path | None = None,
        home: Path | None = None,
        basetemp: Path | None = None,
        tmpdir: Path | None = None,
        test_tmp: Path | None = None,
        case_insensitive: bool = os.name == "nt",
    ) -> None:
        """Build a prefix scrubber for repository, home, and pytest temporary paths."""
        self._case_insensitive = case_insensitive
        root_forms = _path_forms(rootpath)
        root_resolved = rootpath.resolve()
        cwd_forms = _collect_cwd_forms(root_resolved, cwd)
        home_dir = home if home is not None else safe_home()
        home_forms = _path_forms(home_dir) if home_dir is not None else []
        protected = {Path("/"), *root_forms, *home_forms}
        tmp_forms = _collect_tmp_forms(tmpdir or Path(tempfile.gettempdir()), basetemp, test_tmp, protected)

        entries: list[tuple[Path, str, str]] = [
            *((p, "", ".") for p in root_forms),
            *((p, "", ".") for p in (_path_forms(raw_rootpath) if raw_rootpath is not None else ())),
            *((p, "", ".") for p in cwd_forms),
            *((p, "~/", "~") for p in home_forms),
            *((p, "<tmp>/", "<tmp>") for p in tmp_forms),
        ]
        candidates: dict[str, tuple[str, str]] = {}
        pattern_raws: list[str] = []
        for path, prefix_repl, bare_repl in entries:
            for raw in _path_string_variants(path):
                key = _simple_casefold(raw) if case_insensitive else raw
                if key not in candidates:
                    candidates[key] = (prefix_repl, bare_repl)
                    pattern_raws.append(raw)

        self._repls: dict[str, tuple[str, str]] = candidates
        ordered = sorted(pattern_raws, key=len, reverse=True)
        self._ordered_raws: tuple[str, ...] = tuple(ordered) if case_insensitive else ()
        if ordered:
            joined = "|".join(re.escape(raw) for raw in ordered)
            flags = re.IGNORECASE if case_insensitive else 0
            self._pattern: re.Pattern[str] | None = re.compile(
                rf"(?<![A-Za-z0-9._-])({joined})(?:(\\\\|[/\\])|(?=$|[^A-Za-z0-9._/\\-]))",
                flags,
            )
        else:
            self._pattern = None

    def _lookup_repl(self, matched: str) -> tuple[str, str]:
        key = _simple_casefold(matched) if self._case_insensitive else matched
        repl = self._repls.get(key)
        if repl is not None:
            return repl
        for raw in self._ordered_raws:
            if re.fullmatch(re.escape(raw), matched, re.IGNORECASE):
                return self._repls[_simple_casefold(raw)]
        raise KeyError(matched)

    def scrub(self, text: str) -> str:
        """Replace configured absolute paths and pytest temp prefixes with portable placeholders."""
        if not text:
            return text
        result = text
        if self._pattern is not None:
            result = self._pattern.sub(
                lambda m: self._lookup_repl(m.group(1))[0 if m.group(2) else 1],
                result,
            )
        return _PYTEST_TEMP_SUFFIX_RE.sub("<tmp>", result)


def has_unsafe_unicode(text: str) -> bool:
    """Return True when text contains ANSI escapes or Unicode Cc, Cf, Cs, Zl, or Zp characters."""
    return "\x1b" in text or any(unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp") for ch in text)


def strip_unsafe_unicode(text: str, *, multiline: bool = False) -> str:
    """Strip ANSI escapes and Unicode Cc, Cf (including Tag chars), Cs (surrogates), and Zl/Zp characters."""
    cleaned = _ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    out: list[str] = []
    for ch in cleaned:
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Cs"):
            continue
        if cat in ("Zl", "Zp"):
            out.append("\n" if multiline else " ")
            continue
        if cat == "Cc":
            if ch == "\n":
                out.append("\n" if multiline else " ")
            elif ch == "\t":
                out.append("    " if multiline else " ")
            continue
        out.append(ch)
    result = "".join(out)
    if not multiline:
        result = re.sub(r"[ ]{2,}", " ", result).strip()
    return result


def strip_html_comments(text: str) -> str:
    """Remove HTML comments to a fixed point and neutralize any remaining comment openers."""
    previous = None
    current = text
    while current != previous:
        previous = current
        current = _HTML_COMMENT_RE.sub("", current)
    return current.replace("<!--", "&lt;!--")


def truncate_text(text: str, max_len: int) -> str:
    """Deterministically bound string length with an explicit marker."""
    if max_len <= 0 or len(text) <= max_len:
        return text
    keep = max(0, max_len - len(TRUNCATION_MARKER))
    return f"{text[:keep].rstrip()}{TRUNCATION_MARKER}"


def sanitize_heading_text(text: str, scrubber: PathScrubber, *, max_len: int = MAX_STRING_LEN) -> str:
    """Sanitize authored heading text (title/module/section) before JSON and Markdown emission."""
    cleaned = strip_html_comments(strip_unsafe_unicode(text, multiline=False))
    return truncate_text(scrubber.scrub(cleaned).strip(), max_len)


def _strip_single_trailing_period(line: str) -> str:
    if line.endswith(".") and not line.endswith(".."):
        return line[:-1]
    return line


def split_pep257_docstring(raw: str | None) -> tuple[str | None, str]:
    """Split a docstring into (first_line_heading, remaining_dedented_body)."""
    if not raw:
        return None, ""
    dedented = textwrap.dedent(raw).strip()
    if not dedented:
        return None, ""
    first, sep, rest = dedented.partition("\n")
    heading = _strip_single_trailing_period(first.strip())
    body = textwrap.dedent(rest).strip() if sep else ""
    return heading or None, body


def sanitize_docstring(raw: str, scrubber: PathScrubber) -> str:
    """Sanitize a docstring body to clean, scrubbed plain text for the data model and JSON."""
    if not raw:
        return ""
    text = textwrap.dedent(raw).strip()
    text = strip_unsafe_unicode(text, multiline=True)
    text = scrubber.scrub(text)
    text = strip_html_comments(text)
    text = truncate_text(text, MAX_SUMMARY_LEN)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _strip_test_affixes(name: str) -> str:
    if name.startswith("test_") and len(name) > 5:
        return name[5:]
    if name.endswith("_test") and len(name) > 5:
        return name[:-5]
    return name


def _normalize_class_segment(class_name: str) -> str:
    raw = class_name[4:] if class_name.startswith("Test") and len(class_name) > 4 else class_name
    expanded = CAMEL_BOUNDARY_RE.sub("-", raw)
    return re.sub(r"[^A-Za-z0-9]+", "-", expanded.upper()).strip("-")


def derive_module_slug(rel_path_from_claims_root: Path) -> str:
    """Derive a validated flat slug from a test path relative to `--claims-root`."""
    parts = list(rel_path_from_claims_root.with_suffix("").parts)
    if not parts:
        raise ValueError(f"Cannot derive module slug from empty path: {rel_path_from_claims_root}")
    parts[-1] = _strip_test_affixes(parts[-1])
    cleaned: list[str] = []
    for part in parts:
        norm = re.sub(r"[^a-z0-9-]+", "-", part.lower().replace("_", "-")).strip("-")
        if norm:
            cleaned.append(norm)
    slug = re.sub(r"-{2,}", "-", "-".join(cleaned)).strip("-")
    if not slug or not VALID_SLUG_RE.fullmatch(slug) or slug in RESERVED_SLUGS:
        raise ValueError(
            f"Invalid or reserved claim module slug {slug!r} derived from {rel_path_from_claims_root.as_posix()!r}"
        )
    return slug


def derive_claim_id(module_slug: str, func_name: str, *, class_name: str | None = None) -> str:
    """Derive an uppercase-hyphen claim ID from module slug, optional class, and `def test_*` name."""
    prefix = re.sub(r"-{2,}", "-", module_slug.upper().replace("_", "-")).strip("-")
    raw_body = _strip_test_affixes(func_name)
    body = re.sub(r"[^A-Za-z0-9]+", "-", raw_body.upper()).strip("-")
    cls_part = _normalize_class_segment(class_name) if class_name else ""

    if cls_part and cls_part != prefix and not body.startswith(f"{cls_part}-") and body != cls_part:
        combined = f"{cls_part}-{body}" if body else cls_part
    else:
        combined = body

    claim_id = (
        combined
        if combined == prefix or combined.startswith(f"{prefix}-")
        else (f"{prefix}-{combined}" if combined else prefix)
    )
    if not VALID_ID_RE.fullmatch(claim_id):
        raise ValueError(f"Derived claim ID {claim_id!r} exceeds bounds or contains invalid characters")
    return claim_id
