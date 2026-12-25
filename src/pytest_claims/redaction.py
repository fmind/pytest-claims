"""Worker-side secret detection, bounded harvesting, and linear KMP redaction."""

from __future__ import annotations

import enum
import json
import re
import struct
from collections import UserString
from collections.abc import Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path

from pytest_claims.api import MaskedValue
from pytest_claims.text import (
    CAMEL_BOUNDARY_RE,
    MAX_RAW_CAPTURE_LEN,
    MAX_STRING_LEN,
    TRUNCATION_MARKER,
    PathScrubber,
    strip_unsafe_unicode,
    truncate_text,
)

REDACTED_PLACEHOLDER = "***"
MAX_RECORD_DEPTH = 6
MAX_SECRET_HARVEST_NODES = 256
MIN_TRANSIENT_SECRET_LEN = 4
MIN_TRUNCATED_SECRET_PREFIX_LEN = 16
MIN_ELLIPSIS_PREFIX_LEN = 8
MIN_ELLIPSIS_SUFFIX_LEN = 6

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
_BARE_PATH_PLACEHOLDERS: frozenset[str] = frozenset({".", "~", "~/", "<tmp>", "<tmp>/"})
_NON_SEQUENCE_TYPES = (str, UserString, bytes, bytearray, memoryview)

__all__ = [
    "MAX_RECORD_DEPTH",
    "MAX_SECRET_HARVEST_NODES",
    "MIN_ELLIPSIS_PREFIX_LEN",
    "MIN_ELLIPSIS_SUFFIX_LEN",
    "MIN_TRANSIENT_SECRET_LEN",
    "MIN_TRUNCATED_SECRET_PREFIX_LEN",
    "REDACTED_PLACEHOLDER",
    "augment_secrets_with_scrubber",
    "bounded_bytes_prefix",
    "harvest_secrets",
    "is_general_sequence_or_set",
    "is_sensitive_key",
    "namedtuple_fields",
    "record_secret",
    "sanitize_single_line",
    "scrub_secrets",
    "should_mask_entry",
]


def _normalize_key_words(name: str) -> list[str]:
    cleaned = strip_unsafe_unicode(name, multiline=False)
    expanded = CAMEL_BOUNDARY_RE.sub(lambda m: f"{m.group(1) or m.group(3)}_{m.group(2) or m.group(4)}", cleaned)
    words: list[str] = []
    for raw in re.split(r"[^A-Za-z0-9]+", expanded.lower()):
        if not raw:
            continue
        base = re.sub(r"\d+$", "", raw) or raw
        if len(base) > 3 and base.endswith("s") and not base.endswith(("ss", "us")):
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
    return not (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and "token" in words
        and not _has_strict_secret_word(words)
    )


def _build_lps(pattern: str) -> list[int]:
    lps = [0] * len(pattern)
    length = 0
    idx = 1
    while idx < len(pattern):
        if pattern[idx] == pattern[length]:
            length += 1
            lps[idx] = length
            idx += 1
        elif length:
            length = lps[length - 1]
        else:
            idx += 1
    return lps


def _ellipsis_len_at(body: str, idx: int) -> int:
    if body.startswith("...", idx):
        return 3
    return 1 if body.startswith("\u2026", idx) else 0


def _ellipsis_match_end(
    body: str,
    idx: int,
    secret: str,
    matched: int,
    suffix_lens: list[int],
) -> int | None:
    ellipsis_len = _ellipsis_len_at(body, idx)
    n = len(body)
    after = idx + ellipsis_len
    max_tail = len(secret) - matched
    min_tail = 1 if matched >= MIN_TRUNCATED_SECRET_PREFIX_LEN else MIN_ELLIPSIS_SUFFIX_LEN
    tail_len = min(suffix_lens[after], max_tail) if after < n else 0
    if tail_len >= min_tail:
        return after + tail_len
    if ellipsis_len == 3:
        after_dots = after
        while after_dots < n and body[after_dots] == ".":
            after_dots += 1
        if after < after_dots < n:
            dot_tail = min(suffix_lens[after_dots], max_tail)
            if dot_tail >= min_tail:
                return after_dots + dot_tail
    return after if matched >= MIN_TRUNCATED_SECRET_PREFIX_LEN else None


def _scrub_truncated_secret(body: str, secret: str) -> str:
    if secret[:MIN_ELLIPSIS_PREFIX_LEN] not in body:
        return body
    lps = _build_lps(secret)
    suffix_lens: list[int] | None = None
    sec_len = len(secret)
    out: list[str] = []
    emit_from = 0
    matched = 0
    idx = 0
    while idx < len(body):
        if matched >= MIN_ELLIPSIS_PREFIX_LEN and _ellipsis_len_at(body, idx):
            suffix_lens = suffix_lens or _suffix_match_lengths(body, secret)
            end = _ellipsis_match_end(body, idx, secret, matched, suffix_lens)
            if end is not None:
                out.append(body[emit_from : idx - matched])
                out.append(REDACTED_PLACEHOLDER)
                idx = end
                emit_from = end
                matched = 0
                continue
        ch = body[idx]
        while matched > 0 and secret[matched] != ch:
            matched = lps[matched - 1]
        if secret[matched] == ch:
            matched += 1
        if matched == sec_len:
            out.append(body[emit_from : idx + 1 - matched])
            out.append(REDACTED_PLACEHOLDER)
            emit_from = idx + 1
            matched = 0
        idx += 1
    if matched >= MIN_TRUNCATED_SECRET_PREFIX_LEN:
        out.append(body[emit_from : len(body) - matched])
        out.append(REDACTED_PLACEHOLDER)
        return "".join(out)
    if emit_from == 0:
        return body
    out.append(body[emit_from:])
    return "".join(out)


def _suffix_match_lengths(body: str, secret: str) -> list[int]:
    """Return `lens` where `lens[i]` is the longest suffix of `secret` starting at `body[i]` in linear time."""
    rev_secret = secret[::-1]
    lps = _build_lps(rev_secret)
    pat_len = len(rev_secret)
    n = len(body)
    lens = [0] * n
    matched = 0
    for r_idx, ch in enumerate(body[::-1]):
        while matched > 0 and rev_secret[matched] != ch:
            matched = lps[matched - 1]
        if rev_secret[matched] == ch:
            matched += 1
        lens[n - 1 - r_idx] = matched
        if matched == pat_len:
            matched = lps[matched - 1]
    return lens


def _find_next_ellipsis(body: str, start: int) -> tuple[int, int]:
    ascii_pos = body.find("...", start)
    uni_pos = body.find("\u2026", start)
    if ascii_pos == -1:
        return uni_pos, 1
    if uni_pos == -1 or ascii_pos < uni_pos:
        return ascii_pos, 3
    return uni_pos, 1


def _scrub_ellipsis_suffix(body: str, secret: str) -> str:
    min_suffix = MIN_ELLIPSIS_PREFIX_LEN
    if len(secret) < min_suffix or secret[-min_suffix:] not in body:
        return body
    n = len(body)
    suffix_lens = _suffix_match_lengths(body, secret)
    out: list[str] = []
    emit_from = 0
    search = 0
    while search < n:
        pos, ell_len = _find_next_ellipsis(body, search)
        if pos == -1:
            break
        after = pos + ell_len
        matched = suffix_lens[after] if after < n else 0
        if matched < min_suffix:
            search = pos + 1
            continue
        replace_start = after
        for k in range(min(MIN_ELLIPSIS_PREFIX_LEN - 1, pos - emit_from), MIN_TRANSIENT_SECRET_LEN - 1, -1):
            if secret.startswith(body[pos - k : pos]):
                replace_start = pos - k
                break
        out.append(body[emit_from:replace_start])
        out.append(REDACTED_PLACEHOLDER)
        emit_from = after + matched
        search = emit_from
    if emit_from == 0:
        return body
    out.append(body[emit_from:])
    return "".join(out)


def scrub_secrets(text: str, secret_values: set[str]) -> str:
    """Replace any recorded non-trivial secret strings (including truncated or ellipsized fragments)."""
    if not text or not secret_values:
        return text
    for secret in sorted(secret_values, key=len, reverse=True):
        if len(secret) < MIN_TRANSIENT_SECRET_LEN:
            continue
        if secret in text:
            text = text.replace(secret, REDACTED_PLACEHOLDER)
        if len(secret) >= MIN_ELLIPSIS_PREFIX_LEN:
            has_marker = text.endswith(TRUNCATION_MARKER)
            body = text.removesuffix(TRUNCATION_MARKER) if has_marker else text
            scrubbed_body = _scrub_ellipsis_suffix(_scrub_truncated_secret(body, secret), secret)
            if scrubbed_body != body:
                text = f"{scrubbed_body}{TRUNCATION_MARKER if has_marker else ''}"
    return text


def augment_secrets_with_scrubber(secret_values: Iterable[str], scrubber: PathScrubber) -> set[str]:
    """Extend recorded secret strings with path-scrubbed variants once before batch scrubbing."""
    augmented = set(secret_values)
    for secret in tuple(augmented):
        scrubbed_secret = scrubber.scrub(secret)
        if (
            scrubbed_secret != secret
            and len(scrubbed_secret) >= MIN_TRANSIENT_SECRET_LEN
            and scrubbed_secret not in _BARE_PATH_PLACEHOLDERS
        ):
            augmented.add(scrubbed_secret)
    return augmented


def sanitize_single_line(
    text: str,
    scrubber: PathScrubber,
    *,
    max_len: int = MAX_STRING_LEN,
    secret_values: set[str] | None = None,
    pre_augmented: bool = False,
) -> str:
    """Strip unsafe Unicode first, then scrub paths and secrets, then bound length."""
    value = scrubber.scrub(strip_unsafe_unicode(text, multiline=False))
    if secret_values:
        augmented = secret_values if pre_augmented else augment_secrets_with_scrubber(secret_values, scrubber)
        value = scrub_secrets(value, augmented)
    return truncate_text(value, max_len)


def _add_secret_candidate(candidate: str, secret_sink: set[str]) -> None:
    if len(candidate) >= MIN_TRANSIENT_SECRET_LEN:
        secret_sink.add(candidate)


def _add_repr_variants(text: str, secret_sink: set[str]) -> None:
    _add_secret_candidate(text, secret_sink)
    text_repr = repr(text)
    quote_char, repr_body = text_repr[0], text_repr[1:-1]
    _add_secret_candidate(repr_body, secret_sink)
    if quote_char == '"' and "'" in text:
        _add_secret_candidate(repr_body.replace("'", "\\'"), secret_sink)
    elif quote_char == "'" and '"' in text:
        _add_secret_candidate(repr_body.replace('"', '\\"'), secret_sink)


def _add_escaped_variants(raw: str, secret_sink: set[str]) -> None:
    _add_repr_variants(raw, secret_sink)
    json_utf8 = json.dumps(raw, ensure_ascii=False)[1:-1]
    if json_utf8 != raw:
        _add_repr_variants(json_utf8, secret_sink)
    json_ascii = json.dumps(raw, ensure_ascii=True)[1:-1]
    if json_ascii != raw and json_ascii != json_utf8:
        _add_repr_variants(json_ascii, secret_sink)
    if not raw.isascii():
        unicode_esc = raw.encode("unicode_escape").decode("ascii")
        if unicode_esc != raw:
            _add_repr_variants(unicode_esc, secret_sink)


def _iter_nd_coords(shape: tuple[int, ...]) -> Iterator[tuple[int, ...]]:
    if not shape or any(dim <= 0 for dim in shape):
        return
    coords = [0] * len(shape)
    last_axis = len(shape) - 1
    while True:
        yield tuple(coords)
        axis = last_axis
        while axis >= 0:
            coords[axis] += 1
            if coords[axis] < shape[axis]:
                break
            coords[axis] = 0
            axis -= 1
        if axis < 0:
            return


def _copy_nd_memoryview_prefix(view: memoryview, out: bytearray, max_bytes: int) -> None:
    if view.shape is None:
        if view.nbytes <= max_bytes:
            out.extend(view.tobytes()[: max_bytes - len(out)])
        return
    fmt = view.format
    is_byte = fmt == "B"
    for coord in _iter_nd_coords(view.shape):
        val = view[coord]
        if is_byte:
            out.append(int(val))
        else:
            try:
                out.extend(struct.pack(fmt, val))
            except struct.error:
                return
        if len(out) >= max_bytes:
            return


def _copy_memoryview_prefix(view: memoryview, out: bytearray, max_bytes: int) -> None:
    remaining = max_bytes - len(out)
    if remaining <= 0 or view.nbytes == 0:
        return
    if view.c_contiguous:
        out.extend(view.cast("B")[:remaining])
        return
    if view.ndim == 0:
        out.extend(view.tobytes()[:remaining])
        return
    if view.ndim == 1:
        count = max(1, (remaining + view.itemsize - 1) // max(1, view.itemsize))
        out.extend(view[:count].tobytes()[:remaining])
        return
    _copy_nd_memoryview_prefix(view, out, max_bytes)


def bounded_bytes_prefix(
    raw: bytes | bytearray | memoryview,
    max_bytes: int = MAX_RAW_CAPTURE_LEN,
) -> bytes:
    """Return at most the first `max_bytes` bytes without copying unbounded buffers."""
    if max_bytes <= 0:
        return b""
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw[:max_bytes])
    out = bytearray()
    _copy_memoryview_prefix(raw, out, max_bytes)
    return bytes(out[:max_bytes])


def _record_secret_string(raw: str, secret_sink: set[str]) -> None:
    _add_escaped_variants(raw, secret_sink)
    stripped = strip_unsafe_unicode(raw, multiline=False)
    if stripped != raw:
        _add_escaped_variants(stripped, secret_sink)
    if "\n" in raw or "\r" in raw:
        for line in raw.splitlines():
            _add_escaped_variants(line, secret_sink)
            stripped_line = strip_unsafe_unicode(line, multiline=False)
            if stripped_line != line:
                _add_escaped_variants(stripped_line, secret_sink)


def _record_secret_leaf(raw: object, secret_sink: set[str]) -> bool:
    if isinstance(raw, (str, UserString)):
        _record_secret_string(str(raw), secret_sink)
        return True
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bounded_bytes_prefix(raw)
        decoded = raw_bytes.decode("utf-8", errors="ignore")
        _record_secret_string(decoded, secret_sink)
        repr_body = repr(raw_bytes)[2:-1]
        if repr_body != decoded:
            _record_secret_string(repr_body, secret_sink)
        return True
    if isinstance(raw, Path):
        _record_secret_string(raw.as_posix(), secret_sink)
        raw_str = str(raw)
        if raw_str != raw.as_posix():
            _record_secret_string(raw_str, secret_sink)
        return True
    return False


def namedtuple_fields(value: object) -> tuple[str, ...] | None:
    """Return validated field names when `value` is a NamedTuple instance, else `None`."""
    if not isinstance(value, tuple):
        return None
    raw_fields = getattr(value, "_fields", None)
    if not isinstance(raw_fields, tuple) or len(raw_fields) != len(value):
        return None
    names = tuple(f for f in raw_fields if isinstance(f, str))
    return names if len(names) == len(value) else None


def record_secret(
    raw: object,
    secret_sink: set[str] | None,
    *,
    depth: int = 0,
    budget: list[int] | None = None,
) -> None:
    """Recursively register string/bytes/Path secret forms within depth and node budgets."""
    if secret_sink is None or depth > MAX_RECORD_DEPTH:
        return
    if budget is not None:
        if budget[0] <= 0:
            return
        budget[0] -= 1
    if isinstance(raw, MaskedValue):
        record_secret(raw.raw, secret_sink, depth=depth + 1, budget=budget)
    elif isinstance(raw, enum.Enum):
        record_secret(raw.value, secret_sink, depth=depth + 1, budget=budget)
    elif _record_secret_leaf(raw, secret_sink):
        return
    elif isinstance(raw, (Mapping, Sequence, AbstractSet)):
        children = raw.values() if isinstance(raw, Mapping) else raw
        for child in children:
            record_secret(child, secret_sink, depth=depth + 1, budget=budget)


def is_general_sequence_or_set(value: object) -> bool:
    """Return True for non-text, non-bytes sequences and sets."""
    return isinstance(value, (Sequence, AbstractSet)) and not isinstance(value, _NON_SEQUENCE_TYPES)


def _iter_harvest_children(value: object) -> Iterable[tuple[str | None, object]]:
    if isinstance(value, Mapping):
        return ((k if isinstance(k, str) else None, v) for k, v in value.items())
    if (fields := namedtuple_fields(value)) is not None and isinstance(value, tuple):
        return zip(fields, value, strict=True)
    if is_general_sequence_or_set(value) and isinstance(value, Iterable):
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
    """Collect secrets from masked values and sensitive mapping or NamedTuple entries within a node budget."""
    if secret_sink is None or depth > MAX_RECORD_DEPTH:
        return
    if budget is None:
        budget = [MAX_SECRET_HARVEST_NODES]
    if budget[0] <= 0:
        return
    budget[0] -= 1

    if isinstance(value, MaskedValue) or (key is not None and should_mask_entry(key, value)):
        record_secret(value, secret_sink, depth=depth, budget=budget)
        return
    for child_key, child_val in _iter_harvest_children(value):
        if budget[0] <= 0:
            break
        harvest_secrets(child_val, secret_sink, key=child_key, depth=depth + 1, budget=budget)
