"""Public strictly typed decorator and runtime recording helpers for `pytest-claims`."""

from __future__ import annotations

import enum
import threading
from collections import UserString
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast, overload, override

from pytest_claims.models import (
    CLAIM_MARKER,
    DeclaredStatus,
    validate_claim_id,
    validate_claim_reason,
    validate_claim_status,
    validate_claim_tags,
    validate_claim_title,
)

if TYPE_CHECKING:
    import pytest

MAX_STEPS_PER_CASE = 100
MAX_STEP_DEPTH = 8
MAX_RECORDS_PER_CASE = 50
_MAX_VALIDATE_DEPTH = 6
_MAX_VALIDATE_ITEMS = 32
_MAX_VALIDATE_NODES = 2048
_NON_SEQUENCE_TYPES = (str, UserString, bytes, bytearray, memoryview)


@dataclass(frozen=True, slots=True)
class MaskedValue:
    """Explicitly redacted value wrapper for `record()` calls."""

    raw: object

    @override
    def __repr__(self) -> str:
        return "masked('***')"


type RecordScalar = bool | int | float | str | Path | MaskedValue | enum.Enum | None
type RecordValue = RecordScalar | Sequence[RecordValue] | AbstractSet[RecordScalar] | Mapping[str, RecordValue]


class ActiveCollector(Protocol):
    """Protocol implemented by the per-test worker collector during `pytest_runtest_call`."""

    def add_record_text(self, value: object) -> None:
        """Record a positional note on the active claim."""
        ...

    def add_record_kw(self, key: str, value: object) -> None:
        """Record a keyword fact on the active claim."""
        ...

    def enter_step(self, title: str) -> AbstractContextManager[None]:
        """Return a context manager tracking a nested execution step."""
        ...


_ACTIVE_COLLECTOR: ContextVar[ActiveCollector | None] = ContextVar("pytest_claims_collector", default=None)
_THREAD_STATE = threading.local()

type CollectorTokens = tuple[Token[ActiveCollector | None], ActiveCollector | None]


def _get_active_collector() -> ActiveCollector | None:
    collector = _ACTIVE_COLLECTOR.get()
    if collector is not None:
        return collector
    return cast(ActiveCollector | None, getattr(_THREAD_STATE, "collector", None))


def bind_collector(collector: ActiveCollector) -> CollectorTokens:
    """Bind a per-test collector across both ContextVar and shared-loop thread fallback."""
    prev_thread_collector = cast(ActiveCollector | None, getattr(_THREAD_STATE, "collector", None))
    _THREAD_STATE.collector = collector
    return _ACTIVE_COLLECTOR.set(collector), prev_thread_collector


def reset_collector(tokens: CollectorTokens) -> None:
    """Restore previous ContextVar and thread-local collector bindings unconditionally."""
    collector_token, prev_thread_collector = tokens
    _THREAD_STATE.collector = prev_thread_collector
    _ACTIVE_COLLECTOR.reset(collector_token)


@overload
def claim[F: Callable[..., object]](title: F, /) -> F: ...


@overload
def claim(
    title: str | None = None,
    *,
    id: str | None = None,
    status: DeclaredStatus | None = None,
    reason: str | None = None,
    tags: tuple[str, ...] | list[str] = (),
) -> pytest.MarkDecorator: ...


def claim(
    title: str | Callable[..., object] | None = None,
    *,
    id: str | None = None,  # noqa: A002 # public keyword argument in @claim(id=...)
    status: DeclaredStatus | None = None,
    reason: str | None = None,
    tags: tuple[str, ...] | list[str] = (),
) -> pytest.MarkDecorator | Callable[..., object]:
    """Annotate a claim test (`@claim`, `@claim()`, or `@claim('Title', id=..., status=..., tags=...)`)."""
    import pytest  # noqa: PLC0415 # keep bare package import free of pytest startup cost

    mark_factory = cast("Callable[..., pytest.MarkDecorator]", getattr(pytest.mark, CLAIM_MARKER))
    if callable(title):
        if id is not None or status is not None or reason is not None or tags:
            raise ValueError("@claim cannot combine a decorated callable with keyword arguments")
        decorated: Callable[..., object] = mark_factory(title=None, id=None, status=None, reason=None, tags=())(title)
        return decorated
    clean_title = validate_claim_title(title)
    clean_id = validate_claim_id(id)
    clean_status = validate_claim_status(status)
    clean_reason = validate_claim_reason(reason)
    clean_tags = validate_claim_tags(tags)
    return mark_factory(title=clean_title, id=clean_id, status=clean_status, reason=clean_reason, tags=clean_tags)


def masked(value: object) -> MaskedValue:
    """Wrap a value passed to `record()` so it renders as `***` and scrubs errors and notes."""
    return MaskedValue(raw=value)


def _is_valid_record_scalar(value: object) -> bool:
    if isinstance(value, enum.Enum):
        value = value.value
    return value is None or isinstance(value, (bool, int, float, str, UserString, Path))


def _validate_record_mapping(mapping: Mapping[object, object], *, depth: int, budget: list[int]) -> None:
    raw_keys: list[str] = []
    for raw_k in mapping:
        if not isinstance(raw_k, str):
            raise TypeError(f"record() mapping keys must be str, got {type(raw_k).__name__}")
        raw_keys.append(raw_k)
    for raw_k in sorted(raw_keys)[:_MAX_VALIDATE_ITEMS]:
        if budget[0] <= 0:
            break
        _validate_record_value(mapping[raw_k], key=raw_k, depth=depth + 1, budget=budget)


def _validate_record_sequence(value: Iterable[object], *, depth: int, budget: list[int]) -> None:
    if isinstance(value, AbstractSet) and len(value) > _MAX_VALIDATE_ITEMS:
        from pytest_claims.sanitize import set_presort_key  # noqa: PLC0415 # lazy import avoids api/sanitize cycle

        value = sorted(value, key=set_presort_key)
    fields: tuple[str, ...] | None = None
    if isinstance(value, tuple):
        from pytest_claims.redaction import namedtuple_fields  # noqa: PLC0415 # lazy import keeps fast scalar path

        fields = namedtuple_fields(value)
    for idx, item in enumerate(value):
        if idx >= _MAX_VALIDATE_ITEMS or budget[0] <= 0:
            break
        field_name = fields[idx] if fields is not None else None
        _validate_record_value(item, key=field_name, depth=depth + 1, budget=budget)


def _validate_record_value(
    value: object,
    *,
    key: str | None = None,
    depth: int = 0,
    budget: list[int] | None = None,
) -> None:
    if isinstance(value, MaskedValue) or _is_valid_record_scalar(value):
        return
    if budget is None:
        budget = [_MAX_VALIDATE_NODES]
    if budget[0] <= 0 or depth >= _MAX_VALIDATE_DEPTH:
        return
    budget[0] -= 1
    if (
        isinstance(value, (Sequence, AbstractSet))
        and not isinstance(value, _NON_SEQUENCE_TYPES)
        and isinstance(value, Iterable)
    ):
        _validate_record_sequence(value, depth=depth, budget=budget)
        return
    if isinstance(value, Mapping):
        _validate_record_mapping(value, depth=depth, budget=budget)
        return
    if key is not None:
        from pytest_claims.redaction import should_mask_entry  # noqa: PLC0415 # lazy import keeps fast scalar path

        if should_mask_entry(key, value):
            return
    raise TypeError(
        f"record() accepts JSON-safe scalars, Path, sequences, or mappings, not {type(value).__name__}; "
        "pass an explicit deterministic string instead"
    )


def record(*args: RecordValue, **kwargs: RecordValue) -> None:
    """Record deterministic dynamic notes (*args) and key-value facts (**kwargs) on the active claim."""
    for arg in args:
        _validate_record_value(arg)
    for key, val in kwargs.items():
        _validate_record_value(val, key=key)
    collector = _get_active_collector()
    if collector is None:
        return
    for arg in args:
        collector.add_record_text(arg)
    for key, val in kwargs.items():
        collector.add_record_kw(key, val)


@contextmanager
def step(title: str) -> Generator[None]:
    """Record a nested execution step on the active claim (safe no-op when `--claims` is off)."""
    collector = _get_active_collector()
    if collector is None:
        yield
        return
    with collector.enter_step(title):
        yield
