"""Eager worker-side secret redaction and value normalization."""

from __future__ import annotations

import enum
import json
import math
import re
from collections import UserString
from collections.abc import Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path

from pytest_claims.api import MaskedValue
from pytest_claims.models import RESERVED_SLUGS, VALID_ID_RE, VALID_SLUG_RE, JsonScalar, JsonValue
from pytest_claims.text import (
    CAMEL_BOUNDARY_RE,
    MAX_RAW_CAPTURE_LEN,
    MAX_STRING_LEN,
    MAX_SUMMARY_LEN,
    TRUNCATION_MARKER,
    PathScrubber,
    derive_claim_id,
    derive_module_slug,
    has_unsafe_unicode,
    sanitize_docstring,
    sanitize_heading_text,
    split_pep257_docstring,
    strip_html_comments,
    strip_unsafe_unicode,
    truncate_text,
)

REDACTED_PLACEHOLDER = "***"

MAX_RECORD_DEPTH = 6
MAX_COLLECTION_ITEMS = 32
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
    "MAX_COLLECTION_ITEMS",
    "MAX_RAW_CAPTURE_LEN",
    "MAX_RECORD_DEPTH",
    "MAX_SECRET_HARVEST_NODES",
    "MAX_STRING_LEN",
    "MAX_SUMMARY_LEN",
    "MIN_TRANSIENT_SECRET_LEN",
    "MIN_TRUNCATED_SECRET_PREFIX_LEN",
    "REDACTED_PLACEHOLDER",
    "RESERVED_SLUGS",
    "TRUNCATION_MARKER",
    "VALID_ID_RE",
    "VALID_SLUG_RE",
    "MaskedValue",
    "PathScrubber",
    "derive_claim_id",
    "derive_module_slug",
    "harvest_secrets",
    "has_unsafe_unicode",
    "is_sensitive_key",
    "normalize_parametrize_value",
    "normalize_record_value",
    "sanitize_docstring",
    "sanitize_heading_text",
    "sanitize_single_line",
    "scrub_json_value",
    "scrub_secrets",
    "should_mask_entry",
    "split_pep257_docstring",
    "strip_html_comments",
    "strip_unsafe_unicode",
    "truncate_text",
]


def _normalize_key_words(name: str) -> list[str]:
    cleaned = strip_unsafe_unicode(name, multiline=False)
    expanded = CAMEL_BOUNDARY_RE.sub(lambda m: f"{m.group(1) or m.group(3)}_{m.group(2) or m.group(4)}", cleaned)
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


def _match_ellipsis_tail(body: str, after: int, secret: str, prefix_len: int, *, min_tail: int) -> int:
    max_tail = min(len(secret) - prefix_len, len(body) - after)
    if max_tail < min_tail:
        return 0
    first_after = body[after]
    sec_len = len(secret)
    for tail_len in range(max_tail, min_tail - 1, -1):
        if secret[sec_len - tail_len] == first_after and body.startswith(secret[sec_len - tail_len :], after):
            return tail_len
    return 0


def _ellipsis_match_end(body: str, idx: int, secret: str, matched: int) -> int | None:
    if matched < MIN_ELLIPSIS_PREFIX_LEN:
        return None
    if body.startswith("...", idx):
        ellipsis_len = 3
    elif body.startswith("\u2026", idx):
        ellipsis_len = 1
    else:
        return None
    after = idx + ellipsis_len
    min_tail = 1 if matched >= MIN_TRUNCATED_SECRET_PREFIX_LEN else MIN_ELLIPSIS_SUFFIX_LEN
    tail_len = _match_ellipsis_tail(body, after, secret, matched, min_tail=min_tail)
    if tail_len >= MIN_ELLIPSIS_SUFFIX_LEN or matched >= MIN_TRUNCATED_SECRET_PREFIX_LEN:
        return after + tail_len
    return None


def _scrub_truncated_secret(body: str, secret: str) -> str:
    if secret[:MIN_ELLIPSIS_PREFIX_LEN] not in body:
        return body
    lps = _build_lps(secret)
    sec_len = len(secret)
    out: list[str] = []
    emit_from = 0
    matched = 0
    idx = 0
    while idx < len(body):
        end = _ellipsis_match_end(body, idx, secret, matched)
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


def scrub_secrets(text: str, secret_values: set[str]) -> str:
    """Replace any recorded non-trivial secret strings (including truncated or ellipsized fragments)."""
    if not text or not secret_values:
        return text
    ordered = sorted(secret_values, key=len, reverse=True)
    for secret in ordered:
        if len(secret) < MIN_TRANSIENT_SECRET_LEN:
            continue
        if secret in text:
            text = text.replace(secret, REDACTED_PLACEHOLDER)
        if len(secret) >= MIN_ELLIPSIS_PREFIX_LEN:
            has_marker = text.endswith(TRUNCATION_MARKER)
            body = text.removesuffix(TRUNCATION_MARKER) if has_marker else text
            scrubbed_body = _scrub_truncated_secret(body, secret)
            if scrubbed_body != body:
                text = f"{scrubbed_body}{TRUNCATION_MARKER if has_marker else ''}"
    return text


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
    if isinstance(raw, (str, UserString)):
        _record_secret_string(str(raw), secret_sink)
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


def _is_general_sequence_or_set(value: object) -> bool:
    return isinstance(value, (Sequence, AbstractSet)) and not isinstance(value, _NON_SEQUENCE_TYPES)


def _iter_harvest_children(value: object) -> Iterable[tuple[str | None, object]]:
    if isinstance(value, Mapping):
        return ((k if isinstance(k, str) else None, v) for k, v in value.items())
    if _is_general_sequence_or_set(value) and isinstance(value, Iterable):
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


def _normalize_primitive_scalar(
    value: object,
    scrubber: PathScrubber,
    *,
    allow_path: bool,
    max_len: int,
) -> tuple[bool, JsonScalar]:
    if value is None or isinstance(value, bool):
        return True, bool(value) if value is not None else None
    if isinstance(value, int):
        return True, int(value)
    if isinstance(value, float):
        plain = float(value)
        return True, plain if math.isfinite(plain) else str(plain)
    if isinstance(value, (str, UserString)):
        return True, sanitize_single_line(str(value), scrubber, max_len=max_len)
    if allow_path and isinstance(value, Path):
        return True, sanitize_single_line(value.as_posix(), scrubber, max_len=max_len)
    return False, None


def _normalize_scalar(
    value: object,
    scrubber: PathScrubber,
    *,
    allow_path: bool,
    secret_sink: set[str] | None,
    max_len: int = MAX_STRING_LEN,
) -> tuple[bool, JsonScalar]:
    if isinstance(value, MaskedValue):
        _record_secret(value.raw, secret_sink, budget=[MAX_SECRET_HARVEST_NODES])
        return True, REDACTED_PLACEHOLDER
    if isinstance(value, enum.Enum):
        value = value.value
    return _normalize_primitive_scalar(value, scrubber, allow_path=allow_path, max_len=max_len)


def _normalize_parametrize_seq(
    value: tuple[object, ...] | list[object],
    scrubber: PathScrubber,
    *,
    secret_sink: set[str] | None,
    max_len: int,
) -> tuple[bool, JsonValue]:
    items: list[JsonValue] = []
    budget = [MAX_SECRET_HARVEST_NODES]
    for idx, item in enumerate(value):
        if idx >= MAX_COLLECTION_ITEMS:
            if idx == MAX_COLLECTION_ITEMS:
                items.append(TRUNCATION_MARKER)
            if budget[0] <= 0:
                break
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
        _record_secret(value, secret_sink, budget=[MAX_SECRET_HARVEST_NODES])
        return True, REDACTED_PLACEHOLDER
    ok, scalar = _normalize_scalar(value, scrubber, allow_path=False, secret_sink=secret_sink, max_len=max_len)
    if ok:
        return True, scalar
    if isinstance(value, (tuple, list)):
        return _normalize_parametrize_seq(value, scrubber, secret_sink=secret_sink, max_len=max_len)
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
            raise TypeError(f"record() mapping keys must be str, got {type(raw_k).__name__}")
        if idx >= MAX_COLLECTION_ITEMS:
            if idx == MAX_COLLECTION_ITEMS:
                result["_truncated"] = TRUNCATION_MARKER
            harvest_secrets(raw_v, secret_sink, key=raw_k, depth=depth + 1, budget=budget)
            continue
        key = sanitize_single_line(raw_k, scrubber, max_len=max_len)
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


def normalize_record_value(  # noqa: PLR0913 # keep keyword-only options compatible for callers and tests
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
        _record_secret(value, secret_sink, budget=[MAX_SECRET_HARVEST_NODES])
        return REDACTED_PLACEHOLDER
    ok, scalar = _normalize_scalar(value, scrubber, allow_path=True, secret_sink=secret_sink, max_len=max_len)
    if ok:
        return scalar
    if depth >= MAX_RECORD_DEPTH:
        harvest_secrets(value, secret_sink, depth=depth)
        return TRUNCATION_MARKER
    if _is_general_sequence_or_set(value) and isinstance(value, Iterable):
        seq = sorted(value, key=lambda x: (type(x).__name__, str(x))) if isinstance(value, AbstractSet) else value
        items: list[JsonValue] = []
        budget = [MAX_SECRET_HARVEST_NODES]
        for idx, item in enumerate(seq):
            if idx >= MAX_COLLECTION_ITEMS:
                if idx == MAX_COLLECTION_ITEMS:
                    items.append(TRUNCATION_MARKER)
                if budget[0] <= 0:
                    break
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
    raise TypeError(
        f"record() accepts JSON-safe scalars, Path, sequences, or mappings, not {type(value).__name__}; "
        "pass an explicit deterministic string instead"
    )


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
