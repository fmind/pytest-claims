"""Worker-side sensitive-key detection and bounded secret harvesting."""

from __future__ import annotations

import base64
import enum
import json
import re
import struct
from collections import UserString
from collections.abc import Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from pytest_claims._model.models import MaskedValue
from pytest_claims._sanitize.kmp import (
    MIN_ELLIPSIS_PREFIX_LEN,
    MIN_ELLIPSIS_SUFFIX_LEN,
    MIN_TRANSIENT_SECRET_LEN,
    MIN_TRUNCATED_SECRET_PREFIX_LEN,
    REDACTED_PLACEHOLDER,
    augment_secrets_with_scrubber,
    sanitize_single_line,
    scrub_secrets,
)
from pytest_claims._sanitize.text import (
    CAMEL_BOUNDARY_RE,
    MAX_RAW_CAPTURE_LEN,
    strip_unsafe_unicode,
)

MAX_RECORD_DEPTH = 6
MAX_SECRET_HARVEST_NODES = 256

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
_NON_SEQUENCE_TYPES = (str, UserString, bytes, bytearray, memoryview)
_INLINE_AUTH_RE = re.compile(r"(?i)\b(bearer|basic)\s+([^\s'\"<>]+)")

__all__ = [
    "MAX_RECORD_DEPTH",
    "MAX_SECRET_HARVEST_NODES",
    "MIN_ELLIPSIS_PREFIX_LEN",
    "MIN_ELLIPSIS_SUFFIX_LEN",
    "MIN_TRANSIENT_SECRET_LEN",
    "MIN_TRUNCATED_SECRET_PREFIX_LEN",
    "REDACTED_PLACEHOLDER",
    "CaseNameSecretCtx",
    "augment_secrets_with_scrubber",
    "bounded_bytes_prefix",
    "collect_case_name_secrets",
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
    expanded = CAMEL_BOUNDARY_RE.sub("_", cleaned)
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


def _record_secret_string(raw: str, secret_sink: set[str], budget: list[int]) -> None:
    bounded = raw[:MAX_RAW_CAPTURE_LEN]
    _add_escaped_variants(bounded, secret_sink)
    stripped = strip_unsafe_unicode(bounded, multiline=False)
    if stripped != bounded:
        _add_escaped_variants(stripped, secret_sink)
    if "\n" in bounded or "\r" in bounded:
        for line in bounded.splitlines():
            if budget[0] <= 0:
                break
            budget[0] -= 1
            _add_escaped_variants(line, secret_sink)
            stripped_line = strip_unsafe_unicode(line, multiline=False)
            if stripped_line != line:
                _add_escaped_variants(stripped_line, secret_sink)


def _record_secret_leaf(raw: object, secret_sink: set[str], budget: list[int]) -> bool:
    if isinstance(raw, (str, UserString)):
        _record_secret_string(str(raw), secret_sink, budget)
        return True
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw_bytes = bounded_bytes_prefix(raw)
        decoded = raw_bytes.decode("utf-8", errors="ignore")
        _record_secret_string(decoded, secret_sink, budget)
        repr_body = repr(raw_bytes)[2:-1]
        if repr_body != decoded:
            _record_secret_string(repr_body, secret_sink, budget)
        return True
    if isinstance(raw, Path):
        _record_secret_string(raw.as_posix(), secret_sink, budget)
        raw_str = str(raw)
        if raw_str != raw.as_posix():
            _record_secret_string(raw_str, secret_sink, budget)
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
    if budget is None:
        budget = [MAX_SECRET_HARVEST_NODES]
    if budget[0] <= 0:
        return
    budget[0] -= 1
    if isinstance(raw, MaskedValue):
        record_secret(raw.raw, secret_sink, depth=depth + 1, budget=budget)
    elif isinstance(raw, enum.Enum):
        record_secret(raw.value, secret_sink, depth=depth + 1, budget=budget)
    elif _record_secret_leaf(raw, secret_sink, budget):
        return
    elif depth < MAX_RECORD_DEPTH and isinstance(raw, (Mapping, Sequence, AbstractSet)):
        children = raw.values() if isinstance(raw, Mapping) else raw
        for child in children:
            if budget[0] <= 0:
                break
            record_secret(child, secret_sink, depth=depth + 1, budget=budget)


def is_general_sequence_or_set(value: object) -> bool:
    """Return True for non-text, non-bytes sequences and sets."""
    return isinstance(value, (Sequence, AbstractSet)) and not isinstance(value, _NON_SEQUENCE_TYPES)


def _iter_harvest_children(value: object) -> Iterable[tuple[str | None, object]]:
    if isinstance(value, Mapping):
        return ((str(k) if isinstance(k, (str, UserString)) else None, v) for k, v in value.items())
    if (fields := namedtuple_fields(value)) is not None and isinstance(value, tuple):
        return zip(fields, value, strict=True)
    if is_general_sequence_or_set(value) and isinstance(value, Iterable):
        return ((None, item) for item in value)
    return ()


def _record_basic_decoded(token: str, secret_sink: set[str], budget: list[int]) -> None:
    try:
        decoded = base64.b64decode(token).decode("utf-8", errors="ignore")
    except Exception:  # noqa: BLE001 # ignore malformed base64 in untrusted text
        return
    if not decoded:
        return
    _record_secret_string(decoded, secret_sink, budget)
    if ":" in decoded:
        user, pw = decoded.split(":", 1)
        if user:
            _record_secret_string(user, secret_sink, budget)
        if pw:
            _record_secret_string(pw, secret_sink, budget)


def _record_raw_and_decoded(raw_val: str, decoded_val: str, secret_sink: set[str], budget: list[int]) -> None:
    if raw_val:
        _record_secret_string(raw_val, secret_sink, budget)
    if decoded_val and decoded_val != raw_val:
        _record_secret_string(decoded_val, secret_sink, budget)


def _harvest_qsl_secrets(raw_qsl: str, secret_sink: set[str], budget: list[int]) -> None:
    if not raw_qsl or "=" not in raw_qsl:
        return
    for raw_part in raw_qsl.split("&"):
        if budget[0] <= 0:
            return
        if "=" not in raw_part:
            continue
        raw_k, raw_v = raw_part.split("=", 1)
        if is_sensitive_key(unquote_plus(raw_k)):
            _record_raw_and_decoded(raw_v, unquote_plus(raw_v), secret_sink, budget)
    for k, v in parse_qsl(raw_qsl, keep_blank_values=True):
        if budget[0] <= 0:
            return
        if v and is_sensitive_key(k):
            _record_secret_string(v, secret_sink, budget)


def _harvest_url_secrets(bounded: str, secret_sink: set[str], budget: list[int]) -> None:
    if "://" not in bounded and not (bounded.startswith("/") and ("?" in bounded or "#" in bounded)):
        return
    try:
        parsed = urlsplit(bounded)
    except ValueError:
        return
    for cred in (parsed.username, parsed.password):
        if cred and budget[0] > 0:
            _record_raw_and_decoded(cred, unquote(cred), secret_sink, budget)
    _harvest_qsl_secrets(parsed.query, secret_sink, budget)
    _harvest_qsl_secrets(parsed.fragment, secret_sink, budget)


def _harvest_text_secrets(raw: str, secret_sink: set[str], budget: list[int]) -> None:
    bounded = raw[:MAX_RAW_CAPTURE_LEN]
    if not bounded:
        return
    for match in _INLINE_AUTH_RE.finditer(bounded):
        if budget[0] <= 0:
            return
        scheme, token = match.group(1), match.group(2).rstrip(".,;)]}")
        if not token:
            continue
        _record_secret_string(token, secret_sink, budget)
        if scheme.lower() == "basic":
            _record_basic_decoded(token, secret_sink, budget)
    _harvest_url_secrets(bounded, secret_sink, budget)


def _harvest_exception_secrets(exc: BaseException, secret_sink: set[str], depth: int, budget: list[int]) -> None:
    _harvest_text_secrets(str(exc), secret_sink, budget)
    if depth >= MAX_RECORD_DEPTH:
        return
    for arg in exc.args:
        if budget[0] <= 0:
            break
        harvest_secrets(arg, secret_sink, depth=depth + 1, budget=budget)


def harvest_secrets(
    value: object,
    secret_sink: set[str] | None,
    *,
    key: str | None = None,
    depth: int = 0,
    budget: list[int] | None = None,
) -> None:
    """Collect secrets from masked values, sensitive mappings, URLs, inline auth, and exceptions within a node budget."""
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
    if isinstance(value, (str, UserString)):
        _harvest_text_secrets(str(value), secret_sink, budget)
        return
    if isinstance(value, BaseException):
        _harvest_exception_secrets(value, secret_sink, depth, budget)
        return
    if depth >= MAX_RECORD_DEPTH:
        return
    for child_key, child_val in _iter_harvest_children(value):
        if budget[0] <= 0:
            break
        harvest_secrets(child_val, secret_sink, key=child_key, depth=depth + 1, budget=budget)


@dataclass(slots=True)
class CaseNameSecretCtx:
    """Bounded short/long secret sinks collected for scrubbing parametrized case names."""

    short_out: set[str]
    long_out: set[str]
    budget: list[int]


def _add_case_name_secret_str(text: str, short_out: set[str], long_out: set[str]) -> None:
    bounded = text[:MAX_RAW_CAPTURE_LEN]
    if not bounded:
        return
    for candidate in (
        bounded,
        strip_unsafe_unicode(bounded, multiline=False),
        bounded.encode("unicode_escape").decode("ascii")[:MAX_RAW_CAPTURE_LEN] if not bounded.isascii() else "",
    ):
        if not candidate:
            continue
        if len(candidate) < MIN_TRANSIENT_SECRET_LEN:
            if len(short_out) < MAX_SECRET_HARVEST_NODES:
                short_out.add(candidate)
        elif len(long_out) < MAX_SECRET_HARVEST_NODES:
            long_out.add(candidate)


def _collect_case_name_secret_leaf(raw_val: object, short_out: set[str], long_out: set[str]) -> None:
    if isinstance(raw_val, (bool, int, float, str, UserString)):
        _add_case_name_secret_str(str(raw_val), short_out, long_out)
    elif isinstance(raw_val, (bytes, bytearray, memoryview)):
        raw_bytes = bounded_bytes_prefix(raw_val)
        _add_case_name_secret_str(raw_bytes.decode("utf-8", errors="ignore"), short_out, long_out)
        _add_case_name_secret_str(repr(raw_bytes)[2:-1], short_out, long_out)
    elif isinstance(raw_val, Path):
        _add_case_name_secret_str(raw_val.as_posix(), short_out, long_out)
        _add_case_name_secret_str(str(raw_val), short_out, long_out)


def _collect_case_name_children(
    raw_val: object,
    ctx: CaseNameSecretCtx,
    *,
    force: bool,
    depth: int,
) -> None:
    if depth >= MAX_RECORD_DEPTH:
        return
    for child_key, child_val in _iter_harvest_children(raw_val):
        if ctx.budget[0] <= 0:
            break
        child_force = force or (child_key is not None and should_mask_entry(child_key, child_val))
        collect_case_name_secrets(child_val, ctx, force=child_force, depth=depth + 1)


def collect_case_name_secrets(
    raw_val: object,
    ctx: CaseNameSecretCtx,
    *,
    force: bool = False,
    depth: int = 0,
) -> None:
    """Collect short and long secret representations for scrubbing parametrized case names."""
    if depth > MAX_RECORD_DEPTH or ctx.budget[0] <= 0:
        return
    if len(ctx.short_out) >= MAX_SECRET_HARVEST_NODES and len(ctx.long_out) >= MAX_SECRET_HARVEST_NODES:
        ctx.budget[0] = 0
        return
    ctx.budget[0] -= 1
    if isinstance(raw_val, MaskedValue):
        collect_case_name_secrets(raw_val.raw, ctx, force=True, depth=depth + 1)
        return
    if isinstance(raw_val, enum.Enum):
        if force:
            _add_case_name_secret_str(str(raw_val), ctx.short_out, ctx.long_out)
        collect_case_name_secrets(raw_val.value, ctx, force=force, depth=depth + 1)
        return
    if isinstance(raw_val, Mapping) or (is_general_sequence_or_set(raw_val) and isinstance(raw_val, Iterable)):
        _collect_case_name_children(raw_val, ctx, force=force, depth=depth)
        return
    if force:
        _collect_case_name_secret_leaf(raw_val, ctx.short_out, ctx.long_out)
