"""Worker-side collector, metadata extraction, and phase classification for `pytest-claims`."""

from __future__ import annotations

import inspect
import json
import os
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import pytest

from pytest_claims.api import MAX_RECORDS_PER_CASE, MAX_STEP_DEPTH, MAX_STEPS_PER_CASE
from pytest_claims.models import (
    STATUS_SEVERITY,
    ClaimStatus,
    DeclaredStatus,
    JsonValue,
    RecordEntry,
    SourceLocation,
    StepRecord,
    StepStatus,
    worst_status,
)
from pytest_claims.sanitize import (
    harvest_secrets,
    normalize_parametrize_value,
    normalize_record_value,
    sanitize_single_line,
    scrub_json_value,
    should_mask_entry,
)
from pytest_claims.text import (
    MAX_RAW_CAPTURE_LEN,
    TRUNCATION_MARKER,
    PathScrubber,
    derive_claim_id,
    derive_module_slug,
    has_unsafe_unicode,
    sanitize_docstring,
    sanitize_heading_text,
    split_pep257_docstring,
)

type _PendingRecord = tuple[str, str | None, JsonValue]


class ClaimMarkData(Protocol):
    """Minimal read-only mark protocol consumed by worker metadata builders."""

    @property
    def has_mark(self) -> bool:
        """Return True when the item carries a `@claim` mark."""

    @property
    def title(self) -> str | None:
        """Return optional explicit claim title."""

    @property
    def claim_id(self) -> str | None:
        """Return optional explicit claim ID."""

    @property
    def status(self) -> DeclaredStatus:
        """Return effective declared status."""

    @property
    def base_status(self) -> DeclaredStatus:
        """Return base declared status before per-param overrides."""

    @property
    def reason(self) -> str | None:
        """Return optional declared reason."""

    @property
    def tags(self) -> tuple[str, ...]:
        """Return normalized claim tags."""


@dataclass(slots=True)
class _MutableStep:
    raw_title: str
    owner: CallCollector
    status: StepStatus = "passed"
    children: list[_MutableStep] = field(default_factory=list)

    def freeze(self, secret_values: set[str], scrubber: PathScrubber) -> StepRecord | None:
        clean_title = sanitize_single_line(self.raw_title, scrubber, secret_values=secret_values)
        frozen_children = tuple(
            child_rec for child in self.children if (child_rec := child.freeze(secret_values, scrubber)) is not None
        )
        if not clean_title and not frozen_children:
            return None
        return StepRecord(title=clean_title or "(unnamed step)", status=self.status, children=frozen_children)


_STEP_STACK: ContextVar[tuple[_MutableStep, ...]] = ContextVar("pytest_claims_step_stack", default=())


class CallCollector:
    """Per-test execution collector bound during `pytest_runtest_call`."""

    def __init__(self, scrubber: PathScrubber, initial_secrets: set[str] | None = None) -> None:
        """Create a collector bound to a single test call and its scrubber."""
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

    @contextmanager
    def enter_step(self, title: str) -> Generator[None]:
        """Track a nested execution step bounded by `MAX_STEPS_PER_CASE` and `MAX_STEP_DEPTH`."""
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


@dataclass(frozen=True, slots=True)
class ParsedClaimMeta:
    """Validated per-item claim metadata ready for worker execution and serialization."""

    slug: str
    module_title: str
    module_description: str
    section: str | None
    section_description: str
    claim_id: str
    id_explicit: bool
    title: str
    summary: str
    declared_status: DeclaredStatus
    base_declared_status: DeclaredStatus
    declared_reason: str | None
    tags: tuple[str, ...]
    source: SourceLocation | None
    qualname: str
    is_parametrized: bool
    is_hypothesis: bool
    params: tuple[tuple[str, JsonValue], ...]
    param_secrets: frozenset[str]

    def to_wire_dict(self, *, scrubbed_params: tuple[tuple[str, JsonValue], ...] | None = None) -> dict[str, object]:
        """Serialize to an execnet-safe primitive dictionary for `user_properties`."""
        params_out = self.params if scrubbed_params is None else scrubbed_params
        return {
            "base_declared_status": self.base_declared_status,
            "claim_id": self.claim_id,
            "declared_status": self.declared_status,
            "id_explicit": self.id_explicit,
            "is_parametrized": self.is_parametrized,
            "module_description": self.module_description,
            "module_title": self.module_title,
            "params": [[k, v] for k, v in params_out],
            "qualname": self.qualname,
            "section": self.section,
            "section_description": self.section_description,
            "slug": self.slug,
            "source": self.source.to_dict() if self.source is not None else None,
            "summary": self.summary,
            "tags": list(self.tags),
            "title": self.title,
        }


@dataclass(slots=True)
class CollectionState:
    """Per-session validation state tracking slug, ID, and owner signature uniqueness."""

    rootpath: Path
    claims_root: Path
    include_source_lines: bool
    scrubber: PathScrubber
    slug_sources: dict[str, Path] = field(default_factory=dict)
    id_owners: dict[str, tuple[str, str]] = field(default_factory=dict)
    owner_signatures: dict[tuple[str, str], tuple[str, str, str, str | None]] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PhaseContext:
    """Context bundled for single-phase claim outcome classification."""

    meta: ParsedClaimMeta
    scrubber: PathScrubber
    secrets: set[str]
    subtest_outcomes: Sequence[tuple[ClaimStatus, str | None]] = ()


def _get_module_heading(item: pytest.Item, scrubber: PathScrubber) -> tuple[str, str]:
    raw_mod_doc = inspect.getdoc(getattr(item, "module", None))
    heading_raw, body = split_pep257_docstring(raw_mod_doc)
    if heading_raw is None:
        raise pytest.UsageError(f"Claim module {item.path} must define a module docstring")
    title = sanitize_heading_text(heading_raw, scrubber)
    if not title:
        raise pytest.UsageError(f"Claim module {item.path} heading is empty after sanitization")
    return title, sanitize_docstring(body, scrubber)


def _get_section_heading(item: pytest.Item, scrubber: PathScrubber) -> tuple[str | None, str]:
    cls = getattr(item, "cls", None)
    if cls is None:
        return None, ""
    raw_cls_doc = inspect.getdoc(cls)
    heading_raw, body = split_pep257_docstring(raw_cls_doc)
    if heading_raw is None:
        raise pytest.UsageError(f"Claim class {cls.__name__} in {item.path} must define a class docstring")
    heading = sanitize_heading_text(heading_raw, scrubber)
    if not heading:
        raise pytest.UsageError(f"Claim class {cls.__name__} in {item.path} heading is empty after sanitization")
    return heading, sanitize_docstring(body, scrubber)


def _resolve_source_location(item: pytest.Item, rootpath: Path, *, include_lines: bool) -> SourceLocation | None:
    root_resolved = rootpath.resolve()
    item_resolved = item.path.resolve()
    if not item_resolved.is_relative_to(root_resolved):
        return None
    rel_posix = item_resolved.relative_to(root_resolved).as_posix()
    if has_unsafe_unicode(rel_posix):
        raise pytest.UsageError(f"Claim source path {rel_posix!r} contains unsafe control or formatting characters")
    line: int | None = None
    if include_lines:
        _, lineno, _ = item.location
        line = (lineno + 1) if lineno is not None and lineno >= 0 else None
    return SourceLocation(path=rel_posix, line=line)


def _extract_parametrize_params(
    item: pytest.Item,
    scrubber: PathScrubber,
) -> tuple[bool, tuple[tuple[str, JsonValue], ...], frozenset[str]]:
    callspec = getattr(item, "callspec", None)
    if callspec is None:
        return False, (), frozenset()
    secret_sink: set[str] = set()
    captured: list[tuple[str, JsonValue]] = []
    for key in sorted(callspec.params):
        clean_key = sanitize_single_line(str(key), scrubber, max_len=MAX_RAW_CAPTURE_LEN)
        raw_val = callspec.params[key]
        ok, norm = normalize_parametrize_value(
            raw_val,
            scrubber,
            force_mask=should_mask_entry(str(key), raw_val),
            secret_sink=secret_sink,
            max_len=MAX_RAW_CAPTURE_LEN,
        )
        if ok:
            captured.append((clean_key, norm))
    captured = [(k, scrub_json_value(v, secret_sink, scrubber, max_len=MAX_RAW_CAPTURE_LEN)) for k, v in captured]
    return True, tuple(captured), frozenset(secret_sink)


def is_hypothesis_item(item: pytest.Item) -> bool:
    """Return True when the collected item wraps a Hypothesis property test."""
    obj = getattr(item, "obj", None)
    return bool(getattr(obj, "is_hypothesis_test", False))


def _coerce_path_value(raw: object) -> Path | None:
    if isinstance(raw, Path):
        return raw
    if isinstance(raw, os.PathLike):
        return Path(os.fspath(raw))
    return None


def extract_cached_tmp_path(item: pytest.Item) -> Path | None:
    """Return the item's `tmp_path` or `tmpdir`, including transitive wrapper fixtures, without running setup."""
    funcargs = getattr(item, "funcargs", None)
    if isinstance(funcargs, Mapping):
        for name in ("tmp_path", "tmpdir"):
            if (path := _coerce_path_value(funcargs.get(name))) is not None:
                return path
    fixtureinfo = getattr(item, "_fixtureinfo", None)
    name2defs = getattr(fixtureinfo, "name2fixturedefs", None)
    if not isinstance(name2defs, Mapping):
        return None
    for name in ("tmp_path", "tmpdir"):
        defs = name2defs.get(name)
        if not defs:
            continue
        cached = getattr(defs[-1], "cached_result", None)
        if isinstance(cached, tuple) and len(cached) >= 1 and (path := _coerce_path_value(cached[0])) is not None:
            return path
    return None


def _resolve_claim_heading(
    item: pytest.Item,
    parsed: ClaimMarkData,
    scrubber: PathScrubber,
) -> tuple[str, str]:
    raw_doc = inspect.getdoc(getattr(item, "obj", None))
    if parsed.title is not None:
        title = sanitize_heading_text(parsed.title, scrubber)
        summary = sanitize_docstring(raw_doc or "", scrubber)
    else:
        doc_heading, doc_body = split_pep257_docstring(raw_doc)
        if doc_heading is None:
            raise pytest.UsageError(f"Claim {item.nodeid} must provide @claim('Title') or a test docstring")
        title = sanitize_heading_text(doc_heading, scrubber)
        summary = sanitize_docstring(doc_body, scrubber)
    if not title:
        raise pytest.UsageError(f"Claim {item.nodeid} heading is empty after sanitization")
    return title, summary


def build_claim_meta(item: pytest.Item, parsed: ClaimMarkData, state: CollectionState) -> ParsedClaimMeta:
    """Validate and construct immutable claim metadata for a collected claim test."""
    if not parsed.has_mark:
        raise pytest.UsageError(f"Claim test {item.nodeid} under {state.claims_root} must be decorated with @claim")

    rel_from_root = item.path.resolve().relative_to(state.claims_root)
    try:
        slug = derive_module_slug(rel_from_root)
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc

    folded_slug = slug.casefold()
    if folded_slug in state.slug_sources and state.slug_sources[folded_slug] != item.path.resolve():
        raise pytest.UsageError(
            f"Claim module slug collision {slug!r} between {state.slug_sources[folded_slug]} and {item.path}"
        )
    state.slug_sources[folded_slug] = item.path.resolve()

    mod_title, mod_desc = _get_module_heading(item, state.scrubber)
    section, section_desc = _get_section_heading(item, state.scrubber)
    cls = getattr(item, "cls", None)
    func_name = str(getattr(item, "originalname", None) or item.name)
    try:
        claim_id = parsed.claim_id or derive_claim_id(slug, func_name, class_name=cls.__name__ if cls else None)
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc

    source = _resolve_source_location(item, state.rootpath, include_lines=state.include_source_lines)
    qualname = f"{cls.__qualname__}.{func_name}" if cls is not None else func_name
    owner_key = (source.path if source is not None else item.path.as_posix(), qualname)
    if claim_id in state.id_owners and state.id_owners[claim_id] != owner_key:
        raise pytest.UsageError(
            f"Duplicate claim ID {claim_id!r} shared by {state.id_owners[claim_id]} and {owner_key}"
        )
    state.id_owners[claim_id] = owner_key

    title, summary = _resolve_claim_heading(item, parsed, state.scrubber)
    sig = (claim_id, title, summary, section)
    if owner_key in state.owner_signatures and state.owner_signatures[owner_key] != sig:
        raise pytest.UsageError(
            f"Conflicting per-case @claim metadata on {item.nodeid}; cases must share one id, title, and section"
        )
    state.owner_signatures[owner_key] = sig

    is_parametrized, params, param_secrets = _extract_parametrize_params(item, state.scrubber)
    clean_tags = tuple(
        cleaned for tag in parsed.tags if (cleaned := sanitize_single_line(tag, state.scrubber, max_len=64))
    )
    clean_reason = sanitize_single_line(parsed.reason, state.scrubber) if parsed.reason is not None else None
    return ParsedClaimMeta(
        slug=slug,
        module_title=mod_title,
        module_description=mod_desc,
        section=section,
        section_description=section_desc,
        claim_id=claim_id,
        id_explicit=parsed.claim_id is not None,
        title=title,
        summary=summary,
        declared_status=parsed.status,
        base_declared_status=parsed.base_status,
        declared_reason=clean_reason,
        tags=clean_tags,
        source=source,
        qualname=qualname,
        is_parametrized=is_parametrized,
        is_hypothesis=is_hypothesis_item(item),
        params=params,
        param_secrets=param_secrets,
    )


def extract_first_error_line(report: pytest.TestReport, call: pytest.CallInfo[Any]) -> str | None:
    """Return a compact single-line summary of the failure or skip reason."""
    cap = MAX_RAW_CAPTURE_LEN * 4
    if call.excinfo is not None:
        exc_type = call.excinfo.typename
        exc_msg = str(call.excinfo.value).strip()
        if exc_msg:
            first_line = exc_msg.splitlines()[0].strip()[:cap]
            return first_line if exc_type in ("AssertionError", "Skipped") else f"{exc_type}: {first_line}"
        return exc_type
    longrepr = report.longrepr
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        return str(longrepr[2]).strip()[:cap]
    if report.longreprtext:
        for line in report.longreprtext.splitlines():
            stripped = line.strip()
            if stripped:
                return stripped[:cap]
    return None


def _extract_xfail_message(call: pytest.CallInfo[Any]) -> str:
    if call.excinfo is None:
        return ""
    raw = str(call.excinfo.value).strip()
    return raw.splitlines()[0].strip() if raw else ""


def classify_subtest_raw(report: pytest.TestReport, call: pytest.CallInfo[Any]) -> tuple[ClaimStatus, str | None]:
    """Classify a mid-call pytest 9 subtest report without premature secret truncation."""
    if call.excinfo is None:
        return "implemented", None
    if call.excinfo.errisinstance(pytest.skip.Exception):
        return "skipped", extract_first_error_line(report, call) or "skipped"
    if call.excinfo.errisinstance(pytest.xfail.Exception):
        raw_msg = _extract_xfail_message(call)
        return "skipped", f"xfail: {raw_msg}" if raw_msg else "xfail"
    return "broken", extract_first_error_line(report, call) or "subtest failed"


def _classify_non_call(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    ctx: PhaseContext,
) -> tuple[ClaimStatus, str | None]:
    if call.excinfo is None:
        return "implemented", None
    if call.excinfo.errisinstance(pytest.skip.Exception):
        raw_reason = extract_first_error_line(report, call) or ctx.meta.declared_reason or "skipped"
        return "skipped", sanitize_single_line(raw_reason, ctx.scrubber, secret_values=ctx.secrets)
    if call.excinfo.errisinstance(pytest.xfail.Exception) and call.when == "setup":
        raw_msg = _extract_xfail_message(call) or ctx.meta.declared_reason or ""
        if ctx.meta.declared_status == "todo":
            return "todo", sanitize_single_line(raw_msg or "todo", ctx.scrubber, secret_values=ctx.secrets)
        reason = f"xfail: {raw_msg}" if raw_msg else "xfail"
        return "skipped", sanitize_single_line(reason, ctx.scrubber, secret_values=ctx.secrets)
    raw_reason = extract_first_error_line(report, call) or f"{call.when} failed"
    return "broken", sanitize_single_line(raw_reason, ctx.scrubber, secret_values=ctx.secrets)


def _classify_todo_call(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    ctx: PhaseContext,
) -> tuple[ClaimStatus, str | None]:
    has_failed_subtest = any(st == "broken" for st, _ in ctx.subtest_outcomes)
    if call.excinfo is None and not has_failed_subtest:
        return "broken", "todo claim unexpectedly passed; remove status='todo'"
    if call.excinfo is not None and call.excinfo.errisinstance(pytest.skip.Exception):
        raw_reason = extract_first_error_line(report, call) or "skipped"
        return "skipped", sanitize_single_line(raw_reason, ctx.scrubber, secret_values=ctx.secrets)
    wasxfail = getattr(report, "wasxfail", None)
    xfail_note = str(wasxfail).removeprefix("reason: ").strip() if wasxfail is not None else ""
    raw_reason = ctx.meta.declared_reason or xfail_note or "todo"
    return "todo", sanitize_single_line(raw_reason, ctx.scrubber, secret_values=ctx.secrets)


def classify_phase(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    ctx: PhaseContext,
) -> tuple[ClaimStatus, str | None]:
    """Classify a single setup, call, or teardown report into `(status, scrubbed_reason)`."""
    if call.when != "call":
        return _classify_non_call(report, call, ctx)
    if ctx.meta.declared_status == "todo":
        return _classify_todo_call(report, call, ctx)

    wasxfail = getattr(report, "wasxfail", None)
    if report.skipped:
        if wasxfail is not None:
            xfail_msg = str(wasxfail).removeprefix("reason: ").strip()
            raw_reason = f"xfail: {xfail_msg}" if xfail_msg else "xfail"
        else:
            raw_reason = extract_first_error_line(report, call) or ctx.meta.declared_reason or "skipped"
        phase_status: ClaimStatus = "skipped"
        phase_reason: str | None = sanitize_single_line(raw_reason, ctx.scrubber, secret_values=ctx.secrets)
    elif report.failed:
        raw_reason = extract_first_error_line(report, call) or "claim failed"
        phase_status = "broken"
        phase_reason = sanitize_single_line(raw_reason, ctx.scrubber, secret_values=ctx.secrets)
    else:
        phase_status = "implemented"
        phase_reason = None

    if ctx.subtest_outcomes:
        worst = worst_status([phase_status, *(st for st, _ in ctx.subtest_outcomes)])
        if STATUS_SEVERITY[worst] > STATUS_SEVERITY[phase_status]:
            phase_status = worst
            chosen_raw = next((r for st, r in ctx.subtest_outcomes if st == worst and r), None)
            phase_reason = (
                sanitize_single_line(chosen_raw, ctx.scrubber, secret_values=ctx.secrets) if chosen_raw else None
            )
    return phase_status, phase_reason
