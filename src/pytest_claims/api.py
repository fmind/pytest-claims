"""Public strictly typed decorator and runtime recording helpers for `pytest-claims`."""

from __future__ import annotations

import enum
import json
import threading
from collections.abc import Callable, Generator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast, overload

import pytest

from pytest_claims.models import (
    DECLARED_STATUSES,
    ClaimStatus,
    DeclaredStatus,
    JsonValue,
    RecordEntry,
    StepRecord,
    StepStatus,
)
from pytest_claims.sanitize import (
    MAX_RAW_CAPTURE_LEN,
    TRUNCATION_MARKER,
    VALID_ID_RE,
    MaskedValue,
    PathScrubber,
    harvest_secrets,
    normalize_record_value,
    sanitize_single_line,
    scrub_json_value,
    should_mask_entry,
)

CLAIM_MARKER = "claims"
MAX_STEPS_PER_CASE = 100
MAX_STEP_DEPTH = 8
MAX_RECORDS_PER_CASE = 50

type RecordScalar = bool | int | float | str | Path | MaskedValue | enum.Enum | None
type RecordValue = RecordScalar | Sequence[RecordValue] | AbstractSet[RecordScalar] | Mapping[str, RecordValue]
type _PendingRecord = tuple[Literal["text_str", "text_json", "kw"], str | None, JsonValue]


@dataclass
class _MutableStep:
    raw_title: str
    owner: CallCollector
    status: StepStatus = "passed"
    children: list[_MutableStep] = field(default_factory=list)

    def freeze(self, secret_values: set[str], scrubber: PathScrubber) -> StepRecord | None:
        """Convert to an immutable StepRecord with transient secret scrubbing before truncation."""
        clean_title = sanitize_single_line(self.raw_title, scrubber, secret_values=secret_values)
        frozen_children = tuple(
            child_rec for child in self.children if (child_rec := child.freeze(secret_values, scrubber)) is not None
        )
        if not clean_title and not frozen_children:
            return None
        return StepRecord(title=clean_title or "(unnamed step)", status=self.status, children=frozen_children)


class CallCollector:
    """Per-test execution collector bound during `pytest_runtest_call`."""

    def __init__(self, scrubber: PathScrubber, initial_secrets: set[str] | None = None) -> None:
        self.scrubber = scrubber
        self.top_steps: list[_MutableStep] = []
        self.step_count = 0
        self.steps_truncated = False
        self._pending_records: list[_PendingRecord] = []
        self.records_truncated = False
        self.secret_values: set[str] = set(initial_secrets) if initial_secrets else set()
        self.subtest_outcomes: list[tuple[ClaimStatus, str | None]] = []

    def add_subtest_outcome(self, status: ClaimStatus, raw_reason: str | None) -> None:
        """Buffer a mid-call pytest 9 subtest outcome for deferred scrubbing at call end."""
        self.subtest_outcomes.append((status, raw_reason))

    @property
    def has_failed_subtest(self) -> bool:
        """Return True when any buffered subtest failed."""
        return any(status == "broken" for status, _ in self.subtest_outcomes)

    @property
    def first_failed_subtest_reason(self) -> str | None:
        """Return the first raw failure reason recorded by a failing subtest."""
        for status, reason in self.subtest_outcomes:
            if status == "broken" and reason:
                return reason
        return None

    def add_record_text(self, value: object) -> None:
        """Record a positional note eagerly with unconditional secret harvesting and deferred scrubbing."""
        harvest_secrets(value, self.secret_values)
        if self.records_truncated:
            return
        if len(self._pending_records) >= MAX_RECORDS_PER_CASE:
            self._pending_records.append(("text_str", None, TRUNCATION_MARKER))
            self.records_truncated = True
            return
        if isinstance(value, str):
            raw_bounded = value[:MAX_RAW_CAPTURE_LEN]
            if not raw_bounded.strip():
                return
            self._pending_records.append(("text_str", None, raw_bounded))
            return
        norm = normalize_record_value(value, self.scrubber, secret_sink=self.secret_values, max_len=MAX_RAW_CAPTURE_LEN)
        if isinstance(norm, str):
            if norm:
                self._pending_records.append(("text_str", None, norm[:MAX_RAW_CAPTURE_LEN]))
            return
        self._pending_records.append(("text_json", None, norm))

    def add_record_kw(self, key: str, value: object) -> None:
        """Record a keyword fact eagerly with unconditional secret harvesting and sensitive-key masking."""
        harvest_secrets(value, self.secret_values, key=key)
        if self.records_truncated:
            return
        if len(self._pending_records) >= MAX_RECORDS_PER_CASE:
            self._pending_records.append(("text_str", None, TRUNCATION_MARKER))
            self.records_truncated = True
            return
        clean_key = sanitize_single_line(key, self.scrubber, max_len=MAX_RAW_CAPTURE_LEN)
        if not clean_key:
            return
        force_mask = should_mask_entry(key, value)
        norm = normalize_record_value(
            value, self.scrubber, force_mask=force_mask, secret_sink=self.secret_values, max_len=MAX_RAW_CAPTURE_LEN
        )
        self._pending_records.append(("kw", clean_key, norm))

    def freeze_steps(self) -> tuple[StepRecord, ...]:
        """Freeze steps with final transient secret scrubbing before truncation."""
        frozen = [rec for node in self.top_steps if (rec := node.freeze(self.secret_values, self.scrubber)) is not None]
        if self.steps_truncated:
            frozen.append(StepRecord(title=TRUNCATION_MARKER, status="passed"))
        return tuple(frozen)

    def freeze_records(self) -> tuple[RecordEntry, ...]:
        """Freeze records while scrubbing transient secrets across notes, structured values, and top-level keys."""
        frozen: list[RecordEntry] = []
        for kind, raw_key, raw_val in self._pending_records:
            if kind == "text_str":
                clean = sanitize_single_line(str(raw_val), self.scrubber, secret_values=self.secret_values)
                if clean:
                    frozen.append(RecordEntry(text=clean))
            elif kind == "text_json":
                scrubbed = scrub_json_value(raw_val, self.secret_values, self.scrubber, max_len=MAX_RAW_CAPTURE_LEN)
                encoded = json.dumps(scrubbed, sort_keys=True, allow_nan=False, ensure_ascii=False)
                clean = sanitize_single_line(encoded, self.scrubber, secret_values=self.secret_values)
                if clean:
                    frozen.append(RecordEntry(text=clean))
            elif raw_key is not None:
                clean_key = sanitize_single_line(raw_key, self.scrubber, max_len=128, secret_values=self.secret_values)
                if not clean_key:
                    continue
                scrubbed_val = scrub_json_value(raw_val, self.secret_values, self.scrubber)
                frozen.append(RecordEntry(key=clean_key, value=scrubbed_val))
        return tuple(frozen)


_ACTIVE_COLLECTOR: ContextVar[CallCollector | None] = ContextVar("pytest_claims_collector", default=None)
_STEP_STACK: ContextVar[tuple[_MutableStep, ...]] = ContextVar("pytest_claims_step_stack", default=())
_THREAD_STATE = threading.local()

type CollectorTokens = tuple[Token[CallCollector | None], Token[tuple[_MutableStep, ...]], CallCollector | None]


def _get_active_collector() -> CallCollector | None:
    collector = _ACTIVE_COLLECTOR.get()
    if collector is not None:
        return collector
    return cast(CallCollector | None, getattr(_THREAD_STATE, "collector", None))


def bind_collector(collector: CallCollector) -> CollectorTokens:
    """Bind a per-test collector across both ContextVar and shared-loop thread fallback."""
    prev_thread_collector = cast(CallCollector | None, getattr(_THREAD_STATE, "collector", None))
    _THREAD_STATE.collector = collector
    return _ACTIVE_COLLECTOR.set(collector), _STEP_STACK.set(()), prev_thread_collector


def reset_collector(tokens: CollectorTokens) -> None:
    """Restore previous ContextVar and thread-local collector bindings unconditionally."""
    collector_token, stack_token, prev_thread_collector = tokens
    _THREAD_STATE.collector = prev_thread_collector
    _STEP_STACK.reset(stack_token)
    _ACTIVE_COLLECTOR.reset(collector_token)


@overload
def claim[F: Callable[..., object]](title: F, /) -> F: ...


@overload
def claim(
    title: str | None = None,
    *,
    id: str | None = None,
    status: DeclaredStatus = "implemented",
    reason: str | None = None,
    tags: tuple[str, ...] | list[str] = (),
) -> pytest.MarkDecorator: ...


def claim(
    title: str | Callable[..., object] | None = None,
    *,
    id: str | None = None,
    status: DeclaredStatus | None = None,
    reason: str | None = None,
    tags: tuple[str, ...] | list[str] = (),
) -> pytest.MarkDecorator | Callable[..., object]:
    """Annotate a claim test (`@claim`, `@claim()`, or `@claim('Title', id=..., status=..., tags=...)`)."""
    if callable(title):
        if id is not None or status is not None or reason is not None or tags:
            msg = "@claim cannot combine a decorated callable with keyword arguments"
            raise ValueError(msg)
        marker = cast(pytest.MarkDecorator, getattr(pytest.mark, CLAIM_MARKER))(
            title=None,
            id=None,
            status=None,
            reason=None,
            tags=(),
        )
        return marker(title)
    if status is not None and status not in DECLARED_STATUSES:
        msg = f"Invalid claim status {status!r}; expected one of: implemented, todo, skipped"
        raise ValueError(msg)
    if id is not None and not VALID_ID_RE.fullmatch(id):
        msg = f"Invalid claim id {id!r}; must match {VALID_ID_RE.pattern}"
        raise ValueError(msg)
    return cast(pytest.MarkDecorator, getattr(pytest.mark, CLAIM_MARKER))(
        title=title,
        id=id,
        status=status,
        reason=reason,
        tags=tags,
    )


def masked(value: object) -> MaskedValue:
    """Wrap a value passed to `record()` so it renders as `***` and scrubs errors and notes."""
    return MaskedValue(raw=value)


def record(*args: RecordValue, **kwargs: RecordValue) -> None:
    """Record deterministic dynamic notes (*args) and key-value facts (**kwargs) on the active claim."""
    collector = _get_active_collector()
    if collector is None:
        return
    for arg in args:
        collector.add_record_text(arg)
    for key, val in kwargs.items():
        collector.add_record_kw(key, val)


@contextmanager
def step(title: str) -> Generator[None, None, None]:
    """Record a nested execution step on the active claim (safe no-op when `--claims` is off)."""
    collector = _get_active_collector()
    if collector is None:
        yield
        return

    stack = _STEP_STACK.get()
    if stack and stack[-1].owner is not collector:
        stack = ()
    if collector.step_count >= MAX_STEPS_PER_CASE:
        collector.steps_truncated = True
        yield
        return
    if len(stack) >= MAX_STEP_DEPTH:
        yield
        return

    node = _MutableStep(raw_title=title[:MAX_RAW_CAPTURE_LEN], owner=collector)
    collector.step_count += 1
    if stack:
        stack[-1].children.append(node)
    else:
        collector.top_steps.append(node)

    token = _STEP_STACK.set((*stack, node))
    try:
        yield
    except pytest.skip.Exception:
        node.status = "skipped"
        raise
    except BaseException:
        node.status = "failed"
        raise
    finally:
        _STEP_STACK.reset(token)
