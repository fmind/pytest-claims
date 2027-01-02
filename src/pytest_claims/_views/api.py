"""Public strictly typed decorator and runtime recording helpers for `pytest-claims`."""

from __future__ import annotations

import enum
import threading
from collections.abc import Callable, Generator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar, Token
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast, overload

from pytest_claims._model.models import (
    CLAIM_MARKER,
    DeclaredStatus,
    MaskedValue,
    validate_claim_id,
    validate_claim_reason,
    validate_claim_requires,
    validate_claim_status,
    validate_claim_tags,
    validate_claim_title,
)
from pytest_claims._sanitize.sanitize import validate_record_value

if TYPE_CHECKING:
    import pytest

    from pytest_claims._model.diagram_models import WireBoundary, WireEntity, WirePackages
    from pytest_claims._sanitize.text import PathScrubber

MAX_STEPS_PER_CASE = 100
MAX_STEP_DEPTH = 8
MAX_RECORDS_PER_CASE = 50

type RecordScalar = bool | int | float | str | Path | MaskedValue | enum.Enum | None
type RecordValue = RecordScalar | Sequence[RecordValue] | AbstractSet[RecordScalar] | Mapping[str, RecordValue]


class ActiveCollector(Protocol):
    """Protocol implemented by the per-test worker collector during `pytest_runtest_call`."""

    module_slug: str
    rootpath: Path

    def add_record_text(self, value: object) -> None:
        """Record a positional note on the active claim."""
        ...

    def add_record_kw(self, key: str, value: object) -> None:
        """Record a keyword fact on the active claim."""
        ...

    def enter_step(self, title: str) -> AbstractContextManager[None]:
        """Return a context manager tracking a nested execution step."""
        ...

    def harvest_value(self, value: object, *, key: str | None = None) -> None:
        """Selectively harvest secrets from an untrusted value."""
        ...

    def redact_values(self, *values: object) -> None:
        """Register explicit sensitive values for redaction across the active claim."""
        ...

    def add_boundary(self, boundary: WireBoundary) -> None:
        """Record a verified C4 boundary fact."""
        ...

    def add_entity(self, entity: WireEntity) -> None:
        """Record a verified ER entity fact."""
        ...

    def register_state(self, observer: object) -> None:
        """Register a live state machine observer."""
        ...

    def register_sequence(self, recorder: object) -> None:
        """Register a live sequence recorder."""
        ...

    def add_packages(self, packages: WirePackages) -> None:
        """Record a verified package architecture graph."""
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
    requires: tuple[str, ...] | list[str] = (),
) -> pytest.MarkDecorator: ...


def claim(  # noqa: PLR0913 # public @claim decorator keyword surface
    title: str | Callable[..., object] | None = None,
    *,
    id: str | None = None,  # noqa: A002 # public keyword argument in @claim(id=...)
    status: DeclaredStatus | None = None,
    reason: str | None = None,
    tags: tuple[str, ...] | list[str] = (),
    requires: tuple[str, ...] | list[str] = (),
) -> pytest.MarkDecorator | Callable[..., object]:
    """Annotate a claim test (`@claim`, `@claim()`, or `@claim('Title', id=..., status=..., tags=..., requires=...)`)."""
    import pytest  # noqa: PLC0415 # keep bare package import free of pytest startup cost

    mark_factory = cast("Callable[..., pytest.MarkDecorator]", getattr(pytest.mark, CLAIM_MARKER))
    if callable(title):
        if id is not None or status is not None or reason is not None or tags or requires:
            raise ValueError("@claim cannot combine a decorated callable with keyword arguments")
        decorated: Callable[..., object] = mark_factory(
            title=None, id=None, status=None, reason=None, tags=(), requires=()
        )(title)
        return decorated
    clean_title = validate_claim_title(title)
    clean_id = validate_claim_id(id)
    clean_status = validate_claim_status(status)
    clean_reason = validate_claim_reason(reason)
    clean_tags = validate_claim_tags(tags)
    clean_requires = validate_claim_requires(requires)
    return mark_factory(
        title=clean_title,
        id=clean_id,
        status=clean_status,
        reason=clean_reason,
        tags=clean_tags,
        requires=clean_requires,
    )


def masked(value: object) -> MaskedValue:
    """Wrap a value passed to `record()` so it renders as `***` and scrubs errors and notes."""
    return MaskedValue(raw=value)


def record(*args: RecordValue, **kwargs: RecordValue) -> None:
    """Record deterministic dynamic notes (*args) and key-value facts (**kwargs) on the active claim."""
    collector = _get_active_collector()
    scrubber = cast("PathScrubber | None", getattr(collector, "scrubber", None)) if collector is not None else None
    for arg in args:
        validate_record_value(arg, scrubber=scrubber)
    for key, val in kwargs.items():
        validate_record_value(val, key=key, scrubber=scrubber)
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


__all__ = [
    "MAX_RECORDS_PER_CASE",
    "MAX_STEPS_PER_CASE",
    "MAX_STEP_DEPTH",
    "ActiveCollector",
    "CollectorTokens",
    "MaskedValue",
    "RecordScalar",
    "RecordValue",
    "bind_collector",
    "claim",
    "masked",
    "record",
    "reset_collector",
    "step",
]
