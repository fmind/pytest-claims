"""Worker-side per-test step and record collector with bounded secret retention."""

from __future__ import annotations

import json
from collections.abc import Generator, Iterable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

import pytest

from pytest_claims.api import MAX_RECORDS_PER_CASE, MAX_STEP_DEPTH, MAX_STEPS_PER_CASE
from pytest_claims.models import ClaimStatus, JsonValue, RecordEntry, StepRecord, StepStatus
from pytest_claims.redaction import (
    augment_secrets_with_scrubber,
    harvest_secrets,
    sanitize_single_line,
    should_mask_entry,
)
from pytest_claims.sanitize import normalize_record_value, scrub_json_value
from pytest_claims.text import MAX_RAW_CAPTURE_LEN, TRUNCATION_MARKER, PathScrubber

MAX_SECRETS_PER_CASE = 1024

type _PendingRecord = tuple[str, str | None, JsonValue]


@dataclass(slots=True)
class _MutableStep:
    raw_title: str
    owner: CallCollector
    status: StepStatus = "passed"
    children: list[_MutableStep] = field(default_factory=list)

    def freeze(self, effective_secrets: set[str], scrubber: PathScrubber) -> StepRecord | None:
        clean_title = sanitize_single_line(
            self.raw_title, scrubber, secret_values=effective_secrets, pre_augmented=True
        )
        frozen_children = tuple(
            child_rec for child in self.children if (child_rec := child.freeze(effective_secrets, scrubber)) is not None
        )
        if not clean_title and not frozen_children:
            return None
        return StepRecord(title=clean_title or "(unnamed step)", status=self.status, children=frozen_children)


_STEP_STACK: ContextVar[tuple[_MutableStep, ...]] = ContextVar("pytest_claims_step_stack", default=())


class CallCollector:
    """Per-test execution collector bound during `pytest_runtest_call`."""

    def __init__(
        self,
        scrubber: PathScrubber,
        initial_secrets: set[str] | None = None,
        *,
        secrets_only: bool = False,
    ) -> None:
        """Create a collector bound to a single test call and its scrubber."""
        self.scrubber = scrubber
        self.secrets_only = secrets_only
        self.top_steps: list[_MutableStep] = []
        self.step_count = 0
        self.steps_truncated = False
        self._pending_records: list[_PendingRecord] = []
        self.records_truncated = False
        self._initial_secrets: frozenset[str] = frozenset(initial_secrets) if initial_secrets else frozenset()
        self._dynamic_secrets: dict[str, None] = {}
        self.subtest_outcomes: list[tuple[ClaimStatus, str | None]] = []

    @property
    def secret_values(self) -> set[str]:
        """Return retained static secrets plus bounded most-recent dynamic secrets."""
        return set(self._initial_secrets) | self._dynamic_secrets.keys()

    def _remember_secrets(self, items: Iterable[str]) -> None:
        # LRU mode (secrets_only) inserts longest last to survive front-eviction;
        # fixed-cap mode inserts longest first so full secrets win over short fragments.
        ordered = sorted(items, key=(lambda s: (len(s), s)) if self.secrets_only else (lambda s: (-len(s), s)))
        for secret in ordered:
            if secret in self._initial_secrets:
                continue
            if secret in self._dynamic_secrets:
                if self.secrets_only:
                    del self._dynamic_secrets[secret]
                    self._dynamic_secrets[secret] = None
                continue
            if self.secrets_only:
                self._dynamic_secrets[secret] = None
                while len(self._dynamic_secrets) > MAX_SECRETS_PER_CASE:
                    del self._dynamic_secrets[next(iter(self._dynamic_secrets))]
            elif len(self._dynamic_secrets) < MAX_SECRETS_PER_CASE:
                self._dynamic_secrets[secret] = None

    def _harvest_only(self, value: object, *, key: str | None = None) -> None:
        batch: set[str] = set()
        harvest_secrets(value, batch, key=key)
        self._remember_secrets(batch)

    def add_subtest_outcome(self, status: ClaimStatus, raw_reason: str | None) -> None:
        """Buffer a mid-call pytest 9 subtest outcome for deferred scrubbing at call end."""
        self.subtest_outcomes.append((status, raw_reason))

    def add_record_text(self, value: object) -> None:
        """Record a positional note eagerly with unconditional secret harvesting and deferred scrubbing."""
        if isinstance(value, str):
            if self.secrets_only or self.records_truncated:
                return
            if len(self._pending_records) >= MAX_RECORDS_PER_CASE:
                self._pending_records.append(("text_str", None, TRUNCATION_MARKER))
                self.records_truncated = True
                return
            raw_bounded = value[:MAX_RAW_CAPTURE_LEN]
            if raw_bounded.strip():
                self._pending_records.append(("text_str", None, raw_bounded))
            return
        if self.secrets_only or self.records_truncated:
            self._harvest_only(value)
            return
        if len(self._pending_records) >= MAX_RECORDS_PER_CASE:
            self._harvest_only(value)
            self._pending_records.append(("text_str", None, TRUNCATION_MARKER))
            self.records_truncated = True
            return
        norm_secrets: set[str] = set()
        norm = normalize_record_value(value, self.scrubber, secret_sink=norm_secrets, max_len=MAX_RAW_CAPTURE_LEN)
        self._remember_secrets(norm_secrets)
        if isinstance(norm, str):
            if norm:
                self._pending_records.append(("text_str", None, norm[:MAX_RAW_CAPTURE_LEN]))
            return
        self._pending_records.append(("text_json", None, norm))

    def add_record_kw(self, key: str, value: object) -> None:
        """Record a keyword fact eagerly with unconditional secret harvesting and sensitive-key masking."""
        if self.secrets_only or self.records_truncated:
            self._harvest_only(value, key=key)
            return
        if len(self._pending_records) >= MAX_RECORDS_PER_CASE:
            self._harvest_only(value, key=key)
            self._pending_records.append(("text_str", None, TRUNCATION_MARKER))
            self.records_truncated = True
            return
        clean_key = sanitize_single_line(key, self.scrubber, max_len=MAX_RAW_CAPTURE_LEN)
        if not clean_key:
            self._harvest_only(value, key=key)
            return
        force_mask = should_mask_entry(key, value)
        norm_secrets: set[str] = set()
        norm = normalize_record_value(
            value, self.scrubber, force_mask=force_mask, secret_sink=norm_secrets, max_len=MAX_RAW_CAPTURE_LEN
        )
        self._remember_secrets(norm_secrets)
        self._pending_records.append(("kw", clean_key, norm))

    @contextmanager
    def enter_step(self, title: str) -> Generator[None]:
        """Track a nested execution step bounded by `MAX_STEPS_PER_CASE` and `MAX_STEP_DEPTH`."""
        if self.secrets_only:
            yield
            return
        stack = _STEP_STACK.get()
        if stack and stack[-1].owner is not self:
            stack = ()
        if self.step_count >= MAX_STEPS_PER_CASE:
            self.steps_truncated = True
            yield
            return
        if len(stack) >= MAX_STEP_DEPTH:
            yield
            return

        node = _MutableStep(raw_title=title[:MAX_RAW_CAPTURE_LEN], owner=self)
        self.step_count += 1
        if stack:
            stack[-1].children.append(node)
        else:
            self.top_steps.append(node)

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

    def freeze_steps(self) -> tuple[StepRecord, ...]:
        """Freeze steps with final transient secret scrubbing before truncation."""
        if self.secrets_only:
            return ()
        effective_secrets = augment_secrets_with_scrubber(self.secret_values, self.scrubber)
        frozen = [rec for node in self.top_steps if (rec := node.freeze(effective_secrets, self.scrubber)) is not None]
        if self.steps_truncated:
            frozen.append(StepRecord(title=TRUNCATION_MARKER, status="passed"))
        return tuple(frozen)

    def freeze_records(self) -> tuple[RecordEntry, ...]:
        """Freeze records while scrubbing transient secrets across notes, structured values, and top-level keys."""
        if self.secrets_only:
            return ()
        effective_secrets = augment_secrets_with_scrubber(self.secret_values, self.scrubber)
        frozen: list[RecordEntry] = []
        for kind, raw_key, raw_val in self._pending_records:
            if kind == "text_str":
                clean = sanitize_single_line(
                    str(raw_val), self.scrubber, secret_values=effective_secrets, pre_augmented=True
                )
                if clean:
                    frozen.append(RecordEntry(text=clean))
            elif kind == "text_json":
                scrubbed = scrub_json_value(
                    raw_val, effective_secrets, self.scrubber, max_len=MAX_RAW_CAPTURE_LEN, pre_augmented=True
                )
                encoded = json.dumps(scrubbed, sort_keys=True, allow_nan=False, ensure_ascii=False)
                clean = sanitize_single_line(
                    encoded, self.scrubber, secret_values=effective_secrets, pre_augmented=True
                )
                if clean:
                    frozen.append(RecordEntry(text=clean))
            elif raw_key is not None:
                clean_key = sanitize_single_line(
                    raw_key, self.scrubber, max_len=128, secret_values=effective_secrets, pre_augmented=True
                )
                if not clean_key:
                    continue
                scrubbed_val = scrub_json_value(raw_val, effective_secrets, self.scrubber, pre_augmented=True)
                frozen.append(RecordEntry(key=clean_key, value=scrubbed_val))
        return tuple(frozen)
