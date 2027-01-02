"""Worker-side value normalization, eager validation, and bounded JSON scrubbing."""

from __future__ import annotations

import enum
import itertools
import json
import math
from collections import UserString
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path

from pytest_claims._model.models import JsonScalar, JsonValue, MaskedValue
from pytest_claims._sanitize.redaction import (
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
from pytest_claims._sanitize.text import MAX_STRING_LEN, TRUNCATION_MARKER, PathScrubber

MAX_COLLECTION_ITEMS = 32
MAX_NORMALIZE_NODES = 2048
_MAX_PRESORT_NODES = 64

__all__ = [
    "MAX_COLLECTION_ITEMS",
    "normalize_parametrize_value",
    "normalize_record_value",
    "scrub_json_value",
    "set_presort_key",
    "validate_record_value",
]


def _is_valid_record_scalar(value: object) -> bool:
    if isinstance(value, enum.Enum):
        value = value.value
    return value is None or isinstance(value, (bool, int, float, str, UserString, Path))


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


@dataclass(slots=True)
class _NormCtx:
    scrubber: PathScrubber
    secret_sink: set[str] | None
    max_len: int
    node_budget: list[int]
    harvest_budget: list[int]
    strict: bool


def _normalize_scalar(value: object, ctx: _NormCtx) -> tuple[bool, JsonScalar]:
    if isinstance(value, enum.Enum):
        value = value.value
    return _normalize_primitive_scalar(value, ctx.scrubber, allow_path=True, max_len=ctx.max_len)


def _harvest_mapping_tail(
    mapping: Mapping[object, object],
    keys: list[str],
    start_idx: int,
    ctx: _NormCtx,
    *,
    depth: int,
) -> None:
    for rest_k in keys[start_idx:]:
        if ctx.harvest_budget[0] <= 0:
            break
        harvest_secrets(mapping[rest_k], ctx.secret_sink, key=rest_k, depth=depth + 1, budget=ctx.harvest_budget)


def _collect_sorted_str_keys(mapping: Mapping[object, object], *, strict: bool) -> list[str] | None:
    raw_keys: list[str] = []
    for raw_k in mapping:
        if not isinstance(raw_k, str):
            if strict:
                raise TypeError(f"record() mapping keys must be str, got {type(raw_k).__name__}")
            return None
        raw_keys.append(raw_k)
    return sorted(raw_keys)


def _normalize_mapping(
    mapping: Mapping[object, object],
    ctx: _NormCtx,
    *,
    depth: int,
) -> tuple[bool, JsonValue]:
    sorted_keys = _collect_sorted_str_keys(mapping, strict=ctx.strict)
    if sorted_keys is None:
        harvest_secrets(mapping, ctx.secret_sink, depth=depth, budget=ctx.harvest_budget)
        return False, None
    result: dict[str, JsonValue] = {}
    for idx, raw_k in enumerate(sorted_keys):
        if idx >= MAX_COLLECTION_ITEMS:
            result["_truncated"] = TRUNCATION_MARKER
            _harvest_mapping_tail(mapping, sorted_keys, idx, ctx, depth=depth)
            break
        raw_v = mapping[raw_k]
        key = sanitize_single_line(raw_k, ctx.scrubber, max_len=ctx.max_len)
        if should_mask_entry(raw_k, raw_v):
            record_secret(raw_v, ctx.secret_sink, budget=ctx.harvest_budget)
            result[key] = REDACTED_PLACEHOLDER
            continue
        item_ok, item_val = _normalize_impl(raw_v, ctx, depth=depth + 1)
        if not item_ok:
            _harvest_mapping_tail(mapping, sorted_keys, idx + 1, ctx, depth=depth)
            return False, None
        result[key] = item_val
    return True, result


def _harvest_seq_tail(
    tail: Iterable[object],
    tail_fields: tuple[str, ...] | None,
    ctx: _NormCtx,
    *,
    depth: int,
) -> None:
    for rest_idx, rest_item in enumerate(tail):
        if ctx.harvest_budget[0] <= 0:
            break
        rest_field = tail_fields[rest_idx] if tail_fields is not None and rest_idx < len(tail_fields) else None
        harvest_secrets(rest_item, ctx.secret_sink, key=rest_field, depth=depth + 1, budget=ctx.harvest_budget)


def _sort_normalized_set_items(items: list[JsonValue]) -> None:
    truncated = items.pop() if len(items) > MAX_COLLECTION_ITEMS and items[-1] == TRUNCATION_MARKER else None
    items.sort(key=lambda entry: json.dumps(entry, sort_keys=True, separators=(",", ":"), allow_nan=False))
    if truncated is not None:
        items.append(truncated)


def _normalize_seq(
    value: Iterable[object],
    ctx: _NormCtx,
    *,
    depth: int,
) -> tuple[bool, JsonValue]:
    is_set = isinstance(value, AbstractSet)
    fields = namedtuple_fields(value)
    seq: Iterable[object] = (
        sorted(value, key=lambda x: set_presort_key(x, ctx.scrubber))
        if isinstance(value, AbstractSet) and len(value) > MAX_COLLECTION_ITEMS
        else value
    )
    items: list[JsonValue] = []
    it = iter(seq)
    for idx, item in enumerate(it):
        field_name = fields[idx] if fields is not None else None
        if idx >= MAX_COLLECTION_ITEMS:
            items.append(TRUNCATION_MARKER)
            tail_fields = fields[idx:] if fields is not None else None
            _harvest_seq_tail(itertools.chain((item,), it), tail_fields, ctx, depth=depth)
            break
        if field_name is not None and should_mask_entry(field_name, item):
            record_secret(item, ctx.secret_sink, budget=ctx.harvest_budget)
            items.append(REDACTED_PLACEHOLDER)
            continue
        item_ok, item_val = _normalize_impl(item, ctx, depth=depth + 1)
        if not item_ok:
            tail_fields = fields[idx + 1 :] if fields is not None else None
            _harvest_seq_tail(it, tail_fields, ctx, depth=depth)
            return False, None
        items.append(item_val)
    if is_set:
        _sort_normalized_set_items(items)
    return True, items


def _reject_unsupported_value(value: object, ctx: _NormCtx, *, depth: int) -> tuple[bool, JsonValue]:
    if ctx.strict:
        raise TypeError(
            f"record() accepts JSON-safe scalars, Path, sequences, or mappings, not {type(value).__name__}; "
            "pass an explicit deterministic string instead"
        )
    harvest_secrets(value, ctx.secret_sink, depth=depth, budget=ctx.harvest_budget)
    return False, None


def _normalize_container(value: object, ctx: _NormCtx, *, depth: int) -> tuple[bool, JsonValue]:
    if depth >= MAX_RECORD_DEPTH:
        harvest_secrets(value, ctx.secret_sink, depth=depth, budget=ctx.harvest_budget)
        return True, TRUNCATION_MARKER
    if is_general_sequence_or_set(value) and isinstance(value, Iterable):
        return _normalize_seq(value, ctx, depth=depth)
    if isinstance(value, Mapping):
        return _normalize_mapping(value, ctx, depth=depth)
    return _reject_unsupported_value(value, ctx, depth=depth)


def _normalize_impl(
    value: object,
    ctx: _NormCtx,
    *,
    force_mask: bool = False,
    depth: int,
) -> tuple[bool, JsonValue]:
    if isinstance(value, MaskedValue) or force_mask:
        record_secret(value, ctx.secret_sink, budget=ctx.harvest_budget)
        return True, REDACTED_PLACEHOLDER
    if ctx.node_budget[0] <= 0:
        harvest_secrets(value, ctx.secret_sink, depth=depth, budget=ctx.harvest_budget)
        return True, TRUNCATION_MARKER
    ctx.node_budget[0] -= 1
    ok, scalar = _normalize_scalar(value, ctx)
    if ok:
        return True, scalar
    return _normalize_container(value, ctx, depth=depth)


def _scrub_presort_tuple(
    item: tuple[object, ...],
    scrubber: PathScrubber | None,
    *,
    depth: int,
    budget: list[int],
) -> str:
    parts: list[str] = []
    for el in item:
        if budget[0] <= 0:
            parts.append(TRUNCATION_MARKER)
            break
        parts.append(f"{type(el).__name__}:{_scrub_presort_str(el, scrubber, depth=depth + 1, budget=budget)}")
    return "(" + ", ".join(parts) + ")"


def _scrub_presort_set(
    item: AbstractSet[object],
    scrubber: PathScrubber | None,
    *,
    depth: int,
    budget: list[int],
) -> str:
    members: list[str] = []
    truncated = False
    for el in item:
        if budget[0] <= 0:
            truncated = True
            break
        members.append(f"{type(el).__name__}:{_scrub_presort_str(el, scrubber, depth=depth + 1, budget=budget)}")
    members.sort()
    if truncated:
        members.append(TRUNCATION_MARKER)
    return "{" + ", ".join(members) + "}"


def _scrub_presort_str(
    item: object,
    scrubber: PathScrubber | None = None,
    *,
    depth: int = 0,
    budget: list[int] | None = None,
) -> str:
    if budget is None:
        budget = [_MAX_PRESORT_NODES]
    if depth >= MAX_RECORD_DEPTH or budget[0] <= 0:
        return TRUNCATION_MARKER
    budget[0] -= 1
    if isinstance(item, (tuple, AbstractSet)):
        if depth + 1 >= MAX_RECORD_DEPTH:
            return TRUNCATION_MARKER
        return (
            _scrub_presort_tuple(item, scrubber, depth=depth, budget=budget)
            if isinstance(item, tuple)
            else _scrub_presort_set(item, scrubber, depth=depth, budget=budget)
        )
    text = item.as_posix() if isinstance(item, Path) else str(item)
    return scrubber.scrub(text) if scrubber is not None else text


def set_presort_key(item: object, scrubber: PathScrubber | None = None) -> tuple[str, str]:
    """Return a deterministic, bounded presort key for `AbstractSet` truncation."""
    return (type(item).__name__, _scrub_presort_str(item, scrubber))


def normalize_parametrize_value(  # noqa: PLR0913 # keep keyword-only options compatible for callers and tests
    value: object,
    scrubber: PathScrubber,
    *,
    force_mask: bool = False,
    secret_sink: set[str] | None = None,
    max_len: int = MAX_STRING_LEN,
    depth: int = 0,
) -> tuple[bool, JsonValue]:
    """Normalize a `@pytest.mark.parametrize` JSON-safe value, ignoring opaque fixture objects."""
    ctx = _NormCtx(
        scrubber=scrubber,
        secret_sink=secret_sink,
        max_len=max_len,
        node_budget=[MAX_NORMALIZE_NODES],
        harvest_budget=[MAX_SECRET_HARVEST_NODES],
        strict=False,
    )
    return _normalize_impl(value, ctx, force_mask=force_mask, depth=depth)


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
    ctx = _NormCtx(
        scrubber=scrubber,
        secret_sink=secret_sink,
        max_len=max_len,
        node_budget=[MAX_NORMALIZE_NODES],
        harvest_budget=[MAX_SECRET_HARVEST_NODES],
        strict=True,
    )
    _, result = _normalize_impl(value, ctx, force_mask=force_mask, depth=depth)
    return result


def _validate_record_mapping(
    mapping: Mapping[object, object],
    *,
    scrubber: PathScrubber | None,
    depth: int,
    budget: list[int],
) -> None:
    sorted_keys = _collect_sorted_str_keys(mapping, strict=True)
    if sorted_keys is None:
        return
    for raw_k in sorted_keys[:MAX_COLLECTION_ITEMS]:
        if budget[0] <= 0:
            break
        _validate_record_impl(mapping[raw_k], key=raw_k, scrubber=scrubber, depth=depth + 1, budget=budget)


def _validate_record_sequence(
    value: Iterable[object],
    *,
    scrubber: PathScrubber | None,
    depth: int,
    budget: list[int],
) -> None:
    seq: Iterable[object] = (
        sorted(value, key=lambda x: set_presort_key(x, scrubber))
        if isinstance(value, AbstractSet) and len(value) > MAX_COLLECTION_ITEMS
        else value
    )
    fields = namedtuple_fields(value)
    for idx, item in enumerate(seq):
        if idx >= MAX_COLLECTION_ITEMS or budget[0] <= 0:
            break
        field_name = fields[idx] if fields is not None else None
        _validate_record_impl(item, key=field_name, scrubber=scrubber, depth=depth + 1, budget=budget)


def _validate_record_impl(
    value: object,
    *,
    key: str | None,
    scrubber: PathScrubber | None,
    depth: int,
    budget: list[int],
) -> None:
    if isinstance(value, MaskedValue) or (key is not None and should_mask_entry(key, value)):
        return
    if budget[0] <= 0:
        return
    budget[0] -= 1
    if _is_valid_record_scalar(value) or depth >= MAX_RECORD_DEPTH:
        return
    if is_general_sequence_or_set(value) and isinstance(value, Iterable):
        _validate_record_sequence(value, scrubber=scrubber, depth=depth, budget=budget)
        return
    if isinstance(value, Mapping):
        _validate_record_mapping(value, scrubber=scrubber, depth=depth, budget=budget)
        return
    raise TypeError(
        f"record() accepts JSON-safe scalars, Path, sequences, or mappings, not {type(value).__name__}; "
        "pass an explicit deterministic string instead"
    )


def validate_record_value(
    value: object,
    *,
    key: str | None = None,
    scrubber: PathScrubber | None = None,
) -> None:
    """Validate a `record()` value eagerly with exact parity to `normalize_record_value()`."""
    if isinstance(value, MaskedValue) or _is_valid_record_scalar(value):
        return
    _validate_record_impl(value, key=key, scrubber=scrubber, depth=0, budget=[MAX_NORMALIZE_NODES])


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
