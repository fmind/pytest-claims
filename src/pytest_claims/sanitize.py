"""Worker-side value normalization and bounded JSON scrubbing."""

from __future__ import annotations

import enum
import json
import math
from collections import UserString
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from pathlib import Path

from pytest_claims.api import MaskedValue
from pytest_claims.models import JsonScalar, JsonValue
from pytest_claims.redaction import (
    MAX_RECORD_DEPTH,
    MAX_SECRET_HARVEST_NODES,
    REDACTED_PLACEHOLDER,
    harvest_secrets,
    is_general_sequence_or_set,
    namedtuple_fields,
    record_secret,
    sanitize_single_line,
    should_mask_entry,
)
from pytest_claims.text import MAX_STRING_LEN, TRUNCATION_MARKER, PathScrubber

MAX_COLLECTION_ITEMS = 32

__all__ = [
    "MAX_COLLECTION_ITEMS",
    "MAX_RECORD_DEPTH",
    "normalize_parametrize_value",
    "normalize_record_value",
    "scrub_json_value",
]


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
        record_secret(value.raw, secret_sink, budget=[MAX_SECRET_HARVEST_NODES])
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
    fields = namedtuple_fields(value)
    budget = [MAX_SECRET_HARVEST_NODES]
    for idx, item in enumerate(value):
        field_name = fields[idx] if fields is not None else None
        if idx >= MAX_COLLECTION_ITEMS:
            if idx == MAX_COLLECTION_ITEMS:
                items.append(TRUNCATION_MARKER)
            if budget[0] <= 0:
                break
            harvest_secrets(item, secret_sink, key=field_name, budget=budget)
            continue
        if field_name is not None and should_mask_entry(field_name, item):
            record_secret(item, secret_sink, budget=budget)
            items.append(REDACTED_PLACEHOLDER)
            continue
        item_ok, item_val = _normalize_scalar(
            item, scrubber, allow_path=False, secret_sink=secret_sink, max_len=max_len
        )
        if not item_ok:
            for rest_idx in range(idx, len(value)):
                if budget[0] <= 0:
                    break
                rest_field = fields[rest_idx] if fields is not None else None
                harvest_secrets(value[rest_idx], secret_sink, key=rest_field, budget=budget)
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
        record_secret(value, secret_sink, budget=[MAX_SECRET_HARVEST_NODES])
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
    budget = [MAX_SECRET_HARVEST_NODES]
    for idx, (raw_k, raw_v) in enumerate(sorted(mapping.items(), key=lambda pair: str(pair[0]))):
        if not isinstance(raw_k, str):
            raise TypeError(f"record() mapping keys must be str, got {type(raw_k).__name__}")
        if idx >= MAX_COLLECTION_ITEMS:
            if idx == MAX_COLLECTION_ITEMS:
                result["_truncated"] = TRUNCATION_MARKER
            harvest_secrets(raw_v, secret_sink, key=raw_k, depth=depth + 1, budget=budget)
            continue
        key = sanitize_single_line(raw_k, scrubber, max_len=max_len)
        if should_mask_entry(raw_k, raw_v):
            record_secret(raw_v, secret_sink, budget=budget)
            result[key] = REDACTED_PLACEHOLDER
            continue
        result[key] = normalize_record_value(raw_v, scrubber, secret_sink=secret_sink, max_len=max_len, depth=depth + 1)
    return result


def _scrub_presort_str(item: object, scrubber: PathScrubber) -> str:
    if isinstance(item, Path):
        return scrubber.scrub(item.as_posix())
    if isinstance(item, (str, UserString)):
        return scrubber.scrub(str(item))
    if isinstance(item, tuple):
        return "(" + ", ".join(f"{type(el).__name__}:{_scrub_presort_str(el, scrubber)}" for el in item) + ")"
    return scrubber.scrub(str(item))


def _set_presort_key(item: object, scrubber: PathScrubber) -> tuple[str, str]:
    return (type(item).__name__, _scrub_presort_str(item, scrubber))


def _normalize_record_seq_or_set(
    value: Iterable[object],
    scrubber: PathScrubber,
    *,
    secret_sink: set[str] | None,
    max_len: int,
    depth: int,
) -> list[JsonValue]:
    is_set = isinstance(value, AbstractSet)
    fields = namedtuple_fields(value)
    seq: Iterable[object] = (
        sorted(value, key=lambda x: _set_presort_key(x, scrubber))
        if isinstance(value, AbstractSet) and len(value) > MAX_COLLECTION_ITEMS
        else value
    )
    items: list[JsonValue] = []
    budget = [MAX_SECRET_HARVEST_NODES]
    for idx, item in enumerate(seq):
        field_name = fields[idx] if fields is not None else None
        if idx >= MAX_COLLECTION_ITEMS:
            if idx == MAX_COLLECTION_ITEMS:
                items.append(TRUNCATION_MARKER)
            if budget[0] <= 0:
                break
            harvest_secrets(item, secret_sink, key=field_name, depth=depth + 1, budget=budget)
            continue
        if field_name is not None and should_mask_entry(field_name, item):
            record_secret(item, secret_sink, budget=budget)
            items.append(REDACTED_PLACEHOLDER)
            continue
        items.append(normalize_record_value(item, scrubber, secret_sink=secret_sink, max_len=max_len, depth=depth + 1))
    if is_set:
        truncated = items.pop() if len(items) > MAX_COLLECTION_ITEMS and items[-1] == TRUNCATION_MARKER else None
        items.sort(key=lambda entry: json.dumps(entry, sort_keys=True, separators=(",", ":"), allow_nan=False))
        if truncated is not None:
            items.append(truncated)
    return items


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
        record_secret(value, secret_sink, budget=[MAX_SECRET_HARVEST_NODES])
        return REDACTED_PLACEHOLDER
    ok, scalar = _normalize_scalar(value, scrubber, allow_path=True, secret_sink=secret_sink, max_len=max_len)
    if ok:
        return scalar
    if depth >= MAX_RECORD_DEPTH:
        harvest_secrets(value, secret_sink, depth=depth)
        return TRUNCATION_MARKER
    if is_general_sequence_or_set(value) and isinstance(value, Iterable):
        return _normalize_record_seq_or_set(value, scrubber, secret_sink=secret_sink, max_len=max_len, depth=depth)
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
    pre_augmented: bool = False,
) -> JsonValue:
    """Recursively scrub transient secret strings and apply final length bounds to JSON values."""
    if isinstance(value, str):
        return sanitize_single_line(
            value, scrubber, max_len=max_len, secret_values=secret_values, pre_augmented=pre_augmented
        )
    if isinstance(value, list):
        return [
            scrub_json_value(item, secret_values, scrubber, max_len=max_len, pre_augmented=pre_augmented)
            for item in value
        ]
    if isinstance(value, dict):
        return {
            sanitize_single_line(
                k, scrubber, max_len=128, secret_values=secret_values, pre_augmented=pre_augmented
            ): scrub_json_value(v, secret_values, scrubber, max_len=max_len, pre_augmented=pre_augmented)
            for k, v in value.items()
        }
    return value
