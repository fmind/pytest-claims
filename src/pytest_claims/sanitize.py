"""Eager secret redaction, path scrubbing, Unicode stripping, and Markdown/link escaping."""

from __future__ import annotations

import enum
import json
import math
import os
import re
import tempfile
import textwrap
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import override
from urllib.parse import quote

from pytest_claims.models import JsonScalar, JsonValue

REDACTED_PLACEHOLDER = "***"
TRUNCATION_MARKER = "... [truncated]"

MAX_STRING_LEN = 400
MAX_RAW_CAPTURE_LEN = 4096
MAX_SUMMARY_LEN = 4000
MAX_CASES_PER_CLAIM = 100
MAX_STEPS_PER_CASE = 100
MAX_STEP_DEPTH = 8
MAX_RECORDS_PER_CASE = 50
MAX_RECORD_DEPTH = 6
MAX_COLLECTION_ITEMS = 32
MAX_SECRET_HARVEST_NODES = 256
MAX_INDEX_JSON_BYTES = 1_048_576
MIN_TRANSIENT_SECRET_LEN = 4

VALID_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
VALID_SLUG_RE = re.compile(r"\A[a-z0-9-]+\Z")
GENERATED_FILE_RE = re.compile(r"\A(?:README\.md|json/index\.json|[a-z0-9-]+\.md|json/[a-z0-9-]+\.json)\Z")
RESERVED_SLUGS: frozenset[str] = frozenset({"context", "index", "readme"})

_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->|<!--.*", re.DOTALL)
_HTML_OPEN_RE = re.compile(r"<(?=[A-Za-z/?!])")
_SAFE_HTTPS_LINK_RE = re.compile(r"(?<![\\!])\[([^\]\[!\\<`]+)\]\((https://[^\s()<>\"'\\`]+)\)")
_ATX_HEADING_RE = re.compile(r"^( {0,3})(#{1,6})(\s+)")
_SETEXT_UNDERLINE_RE = re.compile(r"^( {0,3})(=+|-+)[ \t]*$")
_COL0_FENCE_RE = re.compile(r"^(`{3,}|~{3,})")
_CLOSING_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_INDENTED_FENCE_RE = re.compile(r"^( {1,3})(`{3,}|~{3,})")
_BLOCK_START_RE = re.compile(r"^(?:\s{0,3}(?:[-*+]\s|\d+[.)]\s|>\s?|#{1,6}\s|\[[^\]]+\]:|\||`{3,}|~{3,})|\s{4,})")
_PIPE_BS_RE = re.compile(r"(\\*)\|")
_PYTEST_TEMP_SUFFIX_RE = re.compile(
    r"<tmp>(?:/|\\|\\\\)pytest-of-[^/\\\s\"'<>]+(?:(?:/|\\|\\\\)pytest-(?:current|\d+))?(?:(?:/|\\|\\\\)popen-gw\d+)?"
)

_STRICT_SENSITIVE_WORDS: frozenset[str] = frozenset(
    {
        "apikey",
        "authorization",
        "bearer",
        "cookie",
        "credential",
        "dsn",
        "jwt",
        "passphrase",
        "passwd",
        "password",
        "secret",
    }
)
_AMBIENT_SENSITIVE_WORDS: frozenset[str] = frozenset({"auth", "session", "token"})
_NON_SECRET_METADATA_SUFFIXES: frozenset[str] = frozenset(
    {
        "count",
        "enabled",
        "len",
        "length",
        "limit",
        "max",
        "method",
        "min",
        "mode",
        "provider",
        "required",
        "scheme",
        "size",
        "state",
        "status",
        "total",
        "type",
    }
)
_SENSITIVE_BIGRAMS: frozenset[tuple[str, str]] = frozenset(
    {
        ("access", "key"),
        ("api", "key"),
        ("auth", "token"),
        ("client", "secret"),
        ("private", "key"),
        ("secret", "key"),
    }
)
_SENSITIVE_COMPOUNDS: tuple[str, ...] = (
    "apikey",
    "accesskey",
    "privatekey",
    "secretkey",
    "clientsecret",
    "authtoken",
)


@dataclass(frozen=True)
class MaskedValue:
    """Explicitly redacted value wrapper for `record()` calls."""

    raw: object

    @override
    def __repr__(self) -> str:
        return "masked('***')"


def _normalize_key_words(name: str) -> list[str]:
    expanded = _CAMEL_BOUNDARY_RE.sub(lambda m: f"{m.group(1) or m.group(3)}_{m.group(2) or m.group(4)}", name)
    raw_words = [part for part in re.split(r"[^A-Za-z0-9]+", expanded.lower()) if part]
    words: list[str] = []
    for raw in raw_words:
        base = re.sub(r"\d+$", "", raw) or raw
        if len(base) > 3 and base.endswith("s") and not base.endswith("ss"):
            base = base[:-1]
        words.append(base)
    return words


def _has_strict_secret_word(words: list[str]) -> bool:
    if any(word in _STRICT_SENSITIVE_WORDS for word in words):
        return True
    if any((words[idx], words[idx + 1]) in _SENSITIVE_BIGRAMS for idx in range(len(words) - 1)):
        return True
    collapsed = "".join(words)
    return any(compound in collapsed for compound in _SENSITIVE_COMPOUNDS)


def is_sensitive_key(name: str) -> bool:
    """Return True when a key matches sensitive segments across snake/kebab/camelCase."""
    words = _normalize_key_words(name)
    if not words:
        return False
    if _has_strict_secret_word(words):
        return True
    if any(word in _AMBIENT_SENSITIVE_WORDS for word in words):
        return not (len(words) >= 2 and words[-1] in _NON_SECRET_METADATA_SUFFIXES)
    return False


def should_mask_entry(name: str, value: object) -> bool:
    """Decide whether a recorded key/value pair should be auto-redacted."""
    if isinstance(value, MaskedValue):
        return True
    if not is_sensitive_key(name):
        return False
    words = _normalize_key_words(name)
    is_numeric_token_count = (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and "token" in words
        and not _has_strict_secret_word(words)
    )
    return not is_numeric_token_count


def _safe_home() -> Path | None:
    try:
        return Path.home()
    except RuntimeError:
        return None


def _collect_basetemp_ancestors(basetemp: Path, tmp_roots: set[Path], protected: set[Path]) -> list[Path]:
    non_root_tmp = [r for r in tmp_roots if r != Path("/")]
    forms: list[Path] = []
    for base in (basetemp, basetemp.resolve()):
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
    tmp_roots = {tmp_root, tmp_root.resolve(), Path("/")}
    tmp_forms: list[Path] = [tmp_root, tmp_root.resolve()]
    if basetemp is not None:
        tmp_forms.extend(_collect_basetemp_ancestors(basetemp, tmp_roots, protected))
    if test_tmp is not None:
        tmp_forms.extend([test_tmp, test_tmp.resolve()])
    return tmp_forms


class PathScrubber:
    """Deterministic longest-prefix scrubber for repo, home, and pytest temp paths."""

    def __init__(
        self,
        *,
        rootpath: Path,
        raw_rootpath: Path | None = None,
        cwd: Path | None = None,
        home: Path | None = None,
        basetemp: Path | None = None,
        tmpdir: Path | None = None,
        test_tmp: Path | None = None,
    ) -> None:
        root_resolved = rootpath.resolve()
        cwd_forms = _collect_cwd_forms(root_resolved, cwd)
        home_dir = home if home is not None else _safe_home()
        protected = {Path("/"), rootpath, root_resolved}
        if home_dir is not None:
            protected.update({home_dir, home_dir.resolve()})
        tmp_forms = _collect_tmp_forms(tmpdir or Path(tempfile.gettempdir()), basetemp, test_tmp, protected)

        entries: list[tuple[Path, str, str]] = [
            (rootpath, "", "."),
            (root_resolved, "", "."),
            *((p, "", ".") for p in ([raw_rootpath] if raw_rootpath is not None else [])),
            *((p, "", ".") for p in cwd_forms),
            *((p, "~/", "~") for p in ([home_dir, home_dir.resolve()] if home_dir is not None else [])),
            *((p, "<tmp>/", "<tmp>") for p in tmp_forms),
        ]
        candidates: dict[str, tuple[str, str]] = {}
        for path, prefix_repl, bare_repl in entries:
            for raw in _path_string_variants(path):
                candidates.setdefault(raw, (prefix_repl, bare_repl))

        self._repls = candidates
        if candidates:
            ordered = sorted(candidates, key=len, reverse=True)
            joined = "|".join(re.escape(raw) for raw in ordered)
            self._pattern: re.Pattern[str] | None = re.compile(
                rf"(?<![A-Za-z0-9._-])({joined})(?:(\\\\|[/\\])|(?=$|[^A-Za-z0-9._/\\-]))"
            )
        else:
            self._pattern = None

    def scrub(self, text: str) -> str:
        """Replace configured absolute paths and pytest temp prefixes with portable placeholders."""
        if not text:
            return text
        result = text
        if self._pattern is not None:
            result = self._pattern.sub(lambda m: self._repls[m.group(1)][0 if m.group(2) else 1], result)
        return _PYTEST_TEMP_SUFFIX_RE.sub("<tmp>", result)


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


def scrub_secrets(text: str, secret_values: set[str]) -> str:
    """Replace any recorded non-trivial secret strings with the redaction placeholder."""
    if not text or not secret_values:
        return text
    ordered = sorted(secret_values, key=len, reverse=True)
    for secret in ordered:
        if len(secret) >= MIN_TRANSIENT_SECRET_LEN and secret in text:
            text = text.replace(secret, REDACTED_PLACEHOLDER)
    return text


_BARE_PATH_PLACEHOLDERS: frozenset[str] = frozenset({".", "~", "~/", "<tmp>", "<tmp>/"})


def sanitize_single_line(
    text: str,
    scrubber: PathScrubber,
    *,
    max_len: int = MAX_STRING_LEN,
    secret_values: set[str] | None = None,
) -> str:
    """Strip unsafe Unicode first, then scrub paths and secrets, then bound length."""
    value = strip_unsafe_unicode(text, multiline=False)
    value = scrubber.scrub(value)
    if secret_values:
        augmented = set(secret_values)
        for secret in secret_values:
            scrubbed_secret = scrubber.scrub(secret)
            if (
                scrubbed_secret != secret
                and len(scrubbed_secret) >= MIN_TRANSIENT_SECRET_LEN
                and scrubbed_secret not in _BARE_PATH_PLACEHOLDERS
            ):
                augmented.add(scrubbed_secret)
        value = scrub_secrets(value, augmented)
    return truncate_text(value, max_len)


def sanitize_heading_text(text: str, scrubber: PathScrubber, *, max_len: int = MAX_STRING_LEN) -> str:
    """Sanitize authored heading text (title/module/section) before JSON and Markdown emission."""
    cleaned = strip_html_comments(strip_unsafe_unicode(text, multiline=False))
    return truncate_text(scrubber.scrub(cleaned).strip(), max_len)


def _add_secret_candidate(candidate: str, secret_sink: set[str]) -> None:
    if len(candidate) >= MIN_TRANSIENT_SECRET_LEN:
        secret_sink.add(candidate)


def _record_secret_string(raw: str, secret_sink: set[str]) -> None:
    _add_secret_candidate(raw, secret_sink)
    _add_secret_candidate(strip_unsafe_unicode(raw, multiline=False), secret_sink)
    _add_secret_candidate(repr(raw)[1:-1], secret_sink)
    json_escaped = json.dumps(raw, ensure_ascii=False)[1:-1]
    _add_secret_candidate(json_escaped, secret_sink)
    if "\n" in raw or "\r" in raw:
        for line in raw.splitlines():
            stripped_line = strip_unsafe_unicode(line, multiline=False)
            _add_secret_candidate(stripped_line, secret_sink)
            _add_secret_candidate(repr(line)[1:-1], secret_sink)


def _record_secret_bytes(raw_bytes: bytes, secret_sink: set[str]) -> None:
    decoded = raw_bytes.decode("utf-8", errors="ignore")
    _record_secret_string(decoded, secret_sink)
    repr_body = repr(raw_bytes)[2:-1]
    if repr_body != decoded:
        _record_secret_string(repr_body, secret_sink)


def _record_secret_leaf(raw: object, secret_sink: set[str]) -> bool:
    if isinstance(raw, str):
        _record_secret_string(raw, secret_sink)
        return True
    if isinstance(raw, (bytes, bytearray, memoryview)):
        _record_secret_bytes(bytes(raw), secret_sink)
        return True
    if isinstance(raw, Path):
        _record_secret_string(raw.as_posix(), secret_sink)
        raw_str = str(raw)
        if raw_str != raw.as_posix():
            _record_secret_string(raw_str, secret_sink)
        return True
    return False


def _record_secret(
    raw: object,
    secret_sink: set[str] | None,
    *,
    depth: int = 0,
    budget: list[int] | None = None,
) -> None:
    if secret_sink is None or depth > MAX_RECORD_DEPTH:
        return
    if budget is not None:
        if budget[0] <= 0:
            return
        budget[0] -= 1
    if isinstance(raw, MaskedValue):
        _record_secret(raw.raw, secret_sink, depth=depth + 1, budget=budget)
    elif isinstance(raw, enum.Enum):
        _record_secret(raw.value, secret_sink, depth=depth + 1, budget=budget)
    elif _record_secret_leaf(raw, secret_sink):
        return
    elif isinstance(raw, (Mapping, Sequence, AbstractSet)):
        children = raw.values() if isinstance(raw, Mapping) else raw
        for child in children:
            _record_secret(child, secret_sink, depth=depth + 1, budget=budget)


def _iter_harvest_children(value: object) -> Iterable[tuple[str | None, object]]:
    if isinstance(value, Mapping):
        return ((k if isinstance(k, str) else None, v) for k, v in value.items())
    if isinstance(value, (list, tuple, AbstractSet)):
        return ((None, item) for item in value)
    return ()


def harvest_secrets(
    value: object,
    secret_sink: set[str] | None,
    *,
    key: str | None = None,
    depth: int = 0,
    budget: list[int] | None = None,
) -> None:
    """Collect secrets from masked values and sensitive mapping entries up to a bounded node budget."""
    if secret_sink is None or depth > MAX_RECORD_DEPTH:
        return
    if budget is None:
        budget = [MAX_SECRET_HARVEST_NODES]
    if budget[0] <= 0:
        return
    budget[0] -= 1

    if isinstance(value, MaskedValue) or (key is not None and should_mask_entry(key, value)):
        _record_secret(value, secret_sink, depth=depth, budget=budget)
        return
    for child_key, child_val in _iter_harvest_children(value):
        if budget[0] <= 0:
            break
        harvest_secrets(child_val, secret_sink, key=child_key, depth=depth + 1, budget=budget)


def _normalize_scalar(
    value: object,
    scrubber: PathScrubber,
    *,
    allow_path: bool,
    secret_sink: set[str] | None,
    max_len: int = MAX_STRING_LEN,
) -> tuple[bool, JsonScalar]:
    if isinstance(value, MaskedValue):
        _record_secret(value.raw, secret_sink)
        return True, REDACTED_PLACEHOLDER
    if isinstance(value, enum.Enum):
        value = value.value
    if value is None:
        return True, None
    if isinstance(value, bool):
        return True, bool(value)
    if isinstance(value, int):
        return True, int(value)
    if isinstance(value, float):
        plain = float(value)
        return True, plain if math.isfinite(plain) else str(plain)
    if isinstance(value, str):
        return True, sanitize_single_line(value, scrubber, max_len=max_len)
    if allow_path and isinstance(value, Path):
        return True, sanitize_single_line(value.as_posix(), scrubber, max_len=max_len)
    return False, None


def normalize_parametrize_value(
    value: object,
    scrubber: PathScrubber,
    *,
    force_mask: bool = False,
    secret_sink: set[str] | None = None,
    max_len: int = MAX_STRING_LEN,
) -> tuple[bool, JsonValue]:
    """Normalize a `@pytest.mark.parametrize` value, ignoring complex fixture objects."""
    if isinstance(value, MaskedValue) or force_mask:
        _record_secret(value, secret_sink)
        return True, REDACTED_PLACEHOLDER
    ok, scalar = _normalize_scalar(value, scrubber, allow_path=False, secret_sink=secret_sink, max_len=max_len)
    if ok:
        return True, scalar
    if isinstance(value, (tuple, list)):
        items: list[JsonValue] = []
        budget = [MAX_SECRET_HARVEST_NODES]
        for idx, item in enumerate(value):
            if idx >= MAX_COLLECTION_ITEMS:
                if idx == MAX_COLLECTION_ITEMS:
                    items.append(TRUNCATION_MARKER)
                harvest_secrets(item, secret_sink, budget=budget)
                continue
            item_ok, item_val = _normalize_scalar(
                item, scrubber, allow_path=False, secret_sink=secret_sink, max_len=max_len
            )
            if not item_ok:
                for rest_item in value[idx:]:
                    if budget[0] <= 0:
                        break
                    harvest_secrets(rest_item, secret_sink, budget=budget)
                return False, None
            items.append(item_val)
        return True, items
    harvest_secrets(value, secret_sink)
    return False, None


def _normalize_record_mapping(
    mapping: Mapping[object, object],
    scrubber: PathScrubber,
    *,
    secret_sink: set[str] | None,
    max_len: int = MAX_STRING_LEN,
    depth: int = 0,
) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {}
    sorted_items = sorted(mapping.items(), key=lambda pair: str(pair[0]))
    budget = [MAX_SECRET_HARVEST_NODES]
    for idx, (raw_k, raw_v) in enumerate(sorted_items):
        if not isinstance(raw_k, str):
            msg = f"record() mapping keys must be str, got {type(raw_k).__name__}"
            raise TypeError(msg)
        if idx >= MAX_COLLECTION_ITEMS:
            if idx == MAX_COLLECTION_ITEMS:
                result["_truncated"] = TRUNCATION_MARKER
            harvest_secrets(raw_v, secret_sink, key=raw_k, depth=depth + 1, budget=budget)
            continue
        key = sanitize_single_line(raw_k, scrubber, max_len=128)
        if should_mask_entry(raw_k, raw_v):
            _record_secret(raw_v, secret_sink, budget=budget)
            result[key] = REDACTED_PLACEHOLDER
            continue
        result[key] = normalize_record_value(
            raw_v,
            scrubber,
            secret_sink=secret_sink,
            max_len=max_len,
            depth=depth + 1,
        )
    return result


def normalize_record_value(
    value: object,
    scrubber: PathScrubber,
    *,
    force_mask: bool = False,
    secret_sink: set[str] | None = None,
    max_len: int = MAX_STRING_LEN,
    depth: int = 0,
) -> JsonValue:
    """Normalize a `record()` value recursively, rejecting blind arbitrary object `repr()`."""
    if isinstance(value, MaskedValue) or force_mask:
        _record_secret(value, secret_sink)
        return REDACTED_PLACEHOLDER
    ok, scalar = _normalize_scalar(value, scrubber, allow_path=True, secret_sink=secret_sink, max_len=max_len)
    if ok:
        return scalar
    if depth >= MAX_RECORD_DEPTH:
        harvest_secrets(value, secret_sink, depth=depth)
        return TRUNCATION_MARKER
    if isinstance(value, (list, tuple, AbstractSet)):
        seq = sorted(value, key=lambda x: (type(x).__name__, str(x))) if isinstance(value, AbstractSet) else value
        items: list[JsonValue] = []
        budget = [MAX_SECRET_HARVEST_NODES]
        for idx, item in enumerate(seq):
            if idx >= MAX_COLLECTION_ITEMS:
                if idx == MAX_COLLECTION_ITEMS:
                    items.append(TRUNCATION_MARKER)
                harvest_secrets(item, secret_sink, depth=depth + 1, budget=budget)
                continue
            items.append(
                normalize_record_value(
                    item,
                    scrubber,
                    secret_sink=secret_sink,
                    max_len=max_len,
                    depth=depth + 1,
                )
            )
        return items
    if isinstance(value, Mapping):
        return _normalize_record_mapping(value, scrubber, secret_sink=secret_sink, max_len=max_len, depth=depth)
    msg = (
        f"record() accepts JSON-safe scalars, Path, sequences, or mappings, not {type(value).__name__}; "
        "pass an explicit deterministic string instead"
    )
    raise TypeError(msg)


def scrub_json_value(
    value: JsonValue,
    secret_values: set[str],
    scrubber: PathScrubber,
    *,
    max_len: int = MAX_STRING_LEN,
) -> JsonValue:
    """Recursively scrub transient secret strings and apply final length bounds to JSON values."""
    if isinstance(value, str):
        return sanitize_single_line(value, scrubber, max_len=max_len, secret_values=secret_values)
    if isinstance(value, list):
        return [scrub_json_value(item, secret_values, scrubber, max_len=max_len) for item in value]
    if isinstance(value, dict):
        return {
            sanitize_single_line(k, scrubber, max_len=128, secret_values=secret_values): scrub_json_value(
                v, secret_values, scrubber, max_len=max_len
            )
            for k, v in value.items()
        }
    return value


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
    return _SETEXT_UNDERLINE_RE.sub(lambda m: f"{m.group(1)}\\{m.group(2)}", rebuilt)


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


def _escape_md_inline_prose(text: str, *, at_start: bool) -> str:
    out: list[str] = []
    n = len(text)
    for idx, ch in enumerate(text):
        if ch == "_":
            intraword = idx > 0 and idx + 1 < n and text[idx - 1].isalnum() and text[idx + 1].isalnum()
            out.append(ch if intraword else "\\_")
        elif ch == "#":
            out.append("\\#" if at_start and not text[:idx].strip() else ch)
        elif ch in "\\`[]<>!*~":
            out.append(f"\\{ch}")
        else:
            out.append(ch)
    return "".join(out)


def escape_md_item_text(text: str) -> str:
    """Escape Markdown/HTML in bullet item text while preserving balanced inline code spans and mid-line `#`."""
    cleaned = strip_html_comments(text)
    return "".join(
        seg if is_code else _escape_md_inline_prose(seg, at_start=(idx == 0))
        for idx, (is_code, seg) in enumerate(split_inline_code_spans(cleaned))
    )


def escape_md_inline(text: str) -> str:
    """Escape Markdown structural, HTML, link, image, and table-pipe chars while preserving intraword underscores."""
    out: list[str] = []
    n = len(text)
    for idx, ch in enumerate(text):
        if ch == "_":
            intraword = idx > 0 and idx + 1 < n and text[idx - 1].isalnum() and text[idx + 1].isalnum()
            out.append(ch if intraword else "\\_")
        elif ch in "\\`[]<>!#*~|":
            out.append(f"\\{ch}")
        else:
            out.append(ch)
    return "".join(out)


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


def escape_md_table_cell(text: str) -> str:
    """Escape Markdown table cell prose while preserving inline code spans."""
    return escape_md_heading(text, escape_pipes=True)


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


def _strip_test_affixes(name: str) -> str:
    if name.startswith("test_") and len(name) > 5:
        return name[5:]
    if name.endswith("_test") and len(name) > 5:
        return name[:-5]
    return name


def _normalize_class_segment(class_name: str) -> str:
    raw = class_name[4:] if class_name.startswith("Test") and len(class_name) > 4 else class_name
    expanded = _CAMEL_BOUNDARY_RE.sub(lambda m: f"{m.group(1) or m.group(3)}-{m.group(2) or m.group(4)}", raw)
    return re.sub(r"[^A-Za-z0-9]+", "-", expanded.upper()).strip("-")


def derive_module_slug(rel_path_from_claims_root: Path) -> str:
    """Derive a validated flat slug from a test path relative to `--claims-root`."""
    parts = list(rel_path_from_claims_root.with_suffix("").parts)
    if not parts:
        msg = f"Cannot derive module slug from empty path: {rel_path_from_claims_root}"
        raise ValueError(msg)
    parts[-1] = _strip_test_affixes(parts[-1])
    cleaned: list[str] = []
    for part in parts:
        norm = re.sub(r"[^a-z0-9-]+", "-", part.lower().replace("_", "-")).strip("-")
        if norm:
            cleaned.append(norm)
    slug = re.sub(r"-{2,}", "-", "-".join(cleaned)).strip("-")
    if not slug or not VALID_SLUG_RE.fullmatch(slug) or slug in RESERVED_SLUGS:
        msg = f"Invalid or reserved claim module slug {slug!r} derived from {rel_path_from_claims_root.as_posix()!r}"
        raise ValueError(msg)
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

    claim_id = combined if combined == prefix or combined.startswith(f"{prefix}-") else f"{prefix}-{combined}"
    if not VALID_ID_RE.fullmatch(claim_id):
        msg = f"Derived claim ID {claim_id!r} exceeds bounds or contains invalid characters"
        raise ValueError(msg)
    return claim_id
