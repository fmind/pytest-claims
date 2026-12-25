"""Worker-side metadata extraction and phase classification for `pytest-claims`."""

from __future__ import annotations

import enum
import inspect
import os
import re
from collections import UserString
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest

from pytest_claims.api import MaskedValue
from pytest_claims.collector import CallCollector
from pytest_claims.markers import ParsedMark, extract_first_error_line
from pytest_claims.models import STATUS_SEVERITY, ClaimStatus, JsonValue, SourceLocation, worst_status
from pytest_claims.redaction import (
    MAX_RECORD_DEPTH,
    MAX_SECRET_HARVEST_NODES,
    MIN_TRANSIENT_SECRET_LEN,
    REDACTED_PLACEHOLDER,
    bounded_bytes_prefix,
    is_general_sequence_or_set,
    namedtuple_fields,
    sanitize_single_line,
    should_mask_entry,
)
from pytest_claims.sanitize import normalize_parametrize_value, scrub_json_value
from pytest_claims.text import (
    MAX_RAW_CAPTURE_LEN,
    PathScrubber,
    derive_claim_id,
    derive_module_slug,
    has_unsafe_unicode,
    sanitize_docstring,
    sanitize_heading_text,
    split_pep257_docstring,
    strip_unsafe_unicode,
)
from pytest_claims.wire import ClaimWireMeta

__all__ = [
    "CallCollector",
    "CollectionState",
    "ParsedClaimMeta",
    "PhaseContext",
    "build_claim_meta",
    "classify_phase",
    "classify_subtest_raw",
    "extract_cached_tmp_path",
    "is_hypothesis_item",
]


@dataclass(frozen=True, slots=True)
class ParsedClaimMeta:
    """Validated per-item claim metadata ready for worker execution and serialization."""

    wire: ClaimWireMeta
    declared_reason: str | None
    is_hypothesis: bool
    param_secrets: frozenset[str]

    def to_wire_meta(
        self,
        *,
        scrubbed_params: tuple[tuple[str, JsonValue], ...] | None = None,
        scrubbed_case_id: str | None = None,
    ) -> ClaimWireMeta:
        """Build the typed wire metadata envelope ready for `user_properties`."""
        if scrubbed_params is None and scrubbed_case_id is None:
            return self.wire
        updates: dict[str, object] = {}
        if scrubbed_params is not None:
            updates["params"] = scrubbed_params
        if scrubbed_case_id is not None:
            updates["case_id"] = scrubbed_case_id
        return replace(self.wire, **updates)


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
    pre_augmented: bool = False


def _get_module_heading(item: pytest.Item, scrubber: PathScrubber) -> tuple[str, str]:
    heading_raw, body = split_pep257_docstring(inspect.getdoc(getattr(item, "module", None)))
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
    heading_raw, body = split_pep257_docstring(inspect.getdoc(cls))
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


def _add_case_id_secret_str(text: str, short_out: set[str], long_out: set[str]) -> None:
    if not text:
        return
    for candidate in (
        text,
        strip_unsafe_unicode(text, multiline=False),
        text.encode("unicode_escape").decode("ascii") if not text.isascii() else "",
    ):
        if not candidate:
            continue
        if len(candidate) < MIN_TRANSIENT_SECRET_LEN:
            if len(short_out) < MAX_SECRET_HARVEST_NODES:
                short_out.add(candidate)
        elif len(long_out) < MAX_SECRET_HARVEST_NODES:
            long_out.add(candidate)


def _collect_case_id_secret_leaf(raw_val: object, short_out: set[str], long_out: set[str]) -> None:
    if isinstance(raw_val, (bool, int, float, str, UserString)):
        _add_case_id_secret_str(str(raw_val), short_out, long_out)
    elif isinstance(raw_val, (bytes, bytearray, memoryview)):
        raw_bytes = bounded_bytes_prefix(raw_val)
        _add_case_id_secret_str(raw_bytes.decode("utf-8", errors="ignore"), short_out, long_out)
        _add_case_id_secret_str(repr(raw_bytes)[2:-1], short_out, long_out)
    elif isinstance(raw_val, Path):
        _add_case_id_secret_str(raw_val.as_posix(), short_out, long_out)
        _add_case_id_secret_str(str(raw_val), short_out, long_out)


@dataclass(slots=True)
class _CaseIdSecretCtx:
    short_out: set[str]
    long_out: set[str]
    budget: list[int]


def _collect_case_id_secret_mapping(
    raw_val: Mapping[object, object],
    ctx: _CaseIdSecretCtx,
    *,
    force: bool,
    depth: int,
) -> None:
    for k, v in raw_val.items():
        if ctx.budget[0] <= 0:
            break
        child_force = force or (isinstance(k, (str, UserString)) and should_mask_entry(str(k), v))
        _collect_case_id_secrets(v, ctx, force=child_force, depth=depth + 1)


def _collect_case_id_secret_seq(
    raw_val: Iterable[object],
    ctx: _CaseIdSecretCtx,
    *,
    force: bool,
    depth: int,
) -> None:
    fields = namedtuple_fields(raw_val)
    for idx, item in enumerate(raw_val):
        if ctx.budget[0] <= 0:
            break
        field_name = fields[idx] if fields is not None else None
        child_force = force or (field_name is not None and should_mask_entry(field_name, item))
        _collect_case_id_secrets(item, ctx, force=child_force, depth=depth + 1)


def _collect_case_id_secrets(
    raw_val: object,
    ctx: _CaseIdSecretCtx,
    *,
    force: bool = False,
    depth: int = 0,
) -> None:
    if depth > MAX_RECORD_DEPTH or ctx.budget[0] <= 0:
        return
    if len(ctx.short_out) >= MAX_SECRET_HARVEST_NODES and len(ctx.long_out) >= MAX_SECRET_HARVEST_NODES:
        return
    ctx.budget[0] -= 1
    if isinstance(raw_val, MaskedValue):
        _collect_case_id_secrets(raw_val.raw, ctx, force=True, depth=depth + 1)
        return
    if isinstance(raw_val, enum.Enum):
        if force:
            _add_case_id_secret_str(str(raw_val), ctx.short_out, ctx.long_out)
        _collect_case_id_secrets(raw_val.value, ctx, force=force, depth=depth + 1)
        return
    if isinstance(raw_val, Mapping):
        _collect_case_id_secret_mapping(raw_val, ctx, force=force, depth=depth)
        return
    if is_general_sequence_or_set(raw_val) and isinstance(raw_val, Iterable):
        _collect_case_id_secret_seq(raw_val, ctx, force=force, depth=depth)
        return
    if force:
        _collect_case_id_secret_leaf(raw_val, ctx.short_out, ctx.long_out)


def _scrub_case_id(
    raw_id: str,
    short_secrets: set[str],
    case_id_long_secrets: set[str],
    scrubber: PathScrubber,
) -> str | None:
    if not raw_id:
        return None
    raw_clean = strip_unsafe_unicode(raw_id, multiline=False)
    if not raw_clean:
        return None
    if raw_clean in short_secrets or raw_clean in case_id_long_secrets:
        return REDACTED_PLACEHOLDER
    cleaned = sanitize_single_line(raw_clean, scrubber, max_len=MAX_RAW_CAPTURE_LEN, secret_values=case_id_long_secrets)
    if cleaned and short_secrets:
        ordered = sorted(short_secrets, key=lambda s: (-len(s), s))
        pattern = re.compile(
            r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(s) for s in ordered) + r")(?:(?![A-Za-z0-9])|(?=\d+$))"
        )
        cleaned = pattern.sub(REDACTED_PLACEHOLDER, cleaned)
    return cleaned or None


def _extract_parametrize_params(
    item: pytest.Item,
    scrubber: PathScrubber,
) -> tuple[bool, str | None, tuple[tuple[str, JsonValue], ...], frozenset[str]]:
    callspec = getattr(item, "callspec", None)
    if callspec is None:
        return False, None, (), frozenset()
    secret_sink: set[str] = set()
    short_secrets: set[str] = set()
    long_secrets: set[str] = set()
    captured: list[tuple[str, JsonValue]] = []
    for key in sorted(callspec.params):
        clean_key = sanitize_single_line(str(key), scrubber, max_len=MAX_RAW_CAPTURE_LEN)
        raw_val = callspec.params[key]
        is_masked = should_mask_entry(str(key), raw_val)
        _collect_case_id_secrets(
            raw_val,
            _CaseIdSecretCtx(short_secrets, long_secrets, [MAX_SECRET_HARVEST_NODES]),
            force=is_masked,
        )
        ok, norm = normalize_parametrize_value(
            raw_val,
            scrubber,
            force_mask=is_masked,
            secret_sink=secret_sink,
            max_len=MAX_RAW_CAPTURE_LEN,
        )
        if ok:
            captured.append((clean_key, norm))
    captured = [(k, scrub_json_value(v, secret_sink, scrubber, max_len=MAX_RAW_CAPTURE_LEN)) for k, v in captured]
    raw_id = getattr(callspec, "id", None)
    case_id = (
        _scrub_case_id(str(raw_id), short_secrets, secret_sink | long_secrets, scrubber) if raw_id is not None else None
    )
    return True, case_id, tuple(captured), frozenset(secret_sink)


def is_hypothesis_item(item: pytest.Item) -> bool:
    """Return True when the collected item wraps a Hypothesis property test."""
    obj = getattr(item, "obj", None)
    return bool(getattr(obj, "is_hypothesis_test", False))


def _coerce_path_value(raw: object) -> Path | None:
    if isinstance(raw, Path):
        return raw
    if isinstance(raw, os.PathLike):
        fs = os.fspath(raw)
        return Path(fs) if isinstance(fs, str) else None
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
        if not isinstance(defs, Sequence) or not defs:
            continue
        cached = getattr(defs[-1], "cached_result", None)
        if isinstance(cached, tuple) and len(cached) >= 1 and (path := _coerce_path_value(cached[0])) is not None:
            return path
    return None


def _resolve_claim_heading(item: pytest.Item, parsed: ParsedMark, scrubber: PathScrubber) -> tuple[str, str]:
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


def build_claim_meta(item: pytest.Item, parsed: ParsedMark, state: CollectionState) -> ParsedClaimMeta:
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

    is_parametrized, case_id, params, param_secrets = _extract_parametrize_params(item, state.scrubber)
    clean_tags = tuple(
        cleaned for tag in parsed.tags if (cleaned := sanitize_single_line(tag, state.scrubber, max_len=64))
    )
    clean_reason = sanitize_single_line(parsed.reason, state.scrubber) if parsed.reason is not None else None
    wire = ClaimWireMeta(
        base_declared_status=parsed.base_status,
        case_id=case_id,
        claim_id=claim_id,
        declared_status=parsed.status,
        id_explicit=parsed.claim_id is not None,
        is_parametrized=is_parametrized,
        module_description=mod_desc,
        module_title=mod_title,
        params=params,
        qualname=qualname,
        section=section,
        section_description=section_desc,
        slug=slug,
        source=source,
        summary=summary,
        tags=clean_tags,
        title=title,
    )
    return ParsedClaimMeta(
        wire=wire,
        declared_reason=clean_reason,
        is_hypothesis=is_hypothesis_item(item),
        param_secrets=param_secrets,
    )


def _extract_xfail_message(call: pytest.CallInfo[Any]) -> str:
    if call.excinfo is None:
        return ""
    raw = str(call.excinfo.value).strip()
    return raw.splitlines()[0].strip() if raw else ""


def classify_subtest_raw(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    *,
    is_todo: bool = False,
) -> tuple[ClaimStatus, str | None]:
    """Classify a mid-call pytest 9 subtest report without premature secret truncation."""
    if call.excinfo is None:
        return "implemented", None
    if call.excinfo.errisinstance(pytest.skip.Exception):
        return "skipped", extract_first_error_line(report, call) or "skipped"
    if call.excinfo.errisinstance(pytest.xfail.Exception):
        raw_msg = _extract_xfail_message(call)
        return "skipped", f"xfail: {raw_msg}" if raw_msg else "xfail"
    wasxfail = getattr(report, "wasxfail", None)
    if not is_todo and report.skipped and wasxfail is not None:
        xfail_msg = str(wasxfail).removeprefix("reason: ").strip()
        return "skipped", f"xfail: {xfail_msg}" if xfail_msg else "xfail"
    return "broken", extract_first_error_line(report, call) or "subtest failed"


def _scrub_reason(raw_reason: str, ctx: PhaseContext) -> str:
    return sanitize_single_line(raw_reason, ctx.scrubber, secret_values=ctx.secrets, pre_augmented=ctx.pre_augmented)


def _classify_non_call(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    ctx: PhaseContext,
) -> tuple[ClaimStatus, str | None]:
    if call.excinfo is None:
        return "implemented", None
    if call.excinfo.errisinstance(pytest.skip.Exception):
        raw_reason = extract_first_error_line(report, call) or ctx.meta.declared_reason or "skipped"
        return "skipped", _scrub_reason(raw_reason, ctx)
    if call.excinfo.errisinstance(pytest.xfail.Exception) and call.when == "setup":
        raw_msg = _extract_xfail_message(call) or ctx.meta.declared_reason or ""
        if ctx.meta.wire.declared_status == "todo":
            return "todo", _scrub_reason(raw_msg or "todo", ctx)
        reason = f"xfail: {raw_msg}" if raw_msg else "xfail"
        return "skipped", _scrub_reason(reason, ctx)
    raw_reason = extract_first_error_line(report, call) or f"{call.when} failed"
    return "broken", _scrub_reason(raw_reason, ctx)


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
        return "skipped", _scrub_reason(raw_reason, ctx)
    wasxfail = getattr(report, "wasxfail", None)
    xfail_note = str(wasxfail).removeprefix("reason: ").strip() if wasxfail is not None else ""
    raw_reason = ctx.meta.declared_reason or xfail_note or "todo"
    return "todo", _scrub_reason(raw_reason, ctx)


def classify_phase(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    ctx: PhaseContext,
) -> tuple[ClaimStatus, str | None]:
    """Classify a single setup, call, or teardown report into `(status, scrubbed_reason)`."""
    if call.when != "call":
        return _classify_non_call(report, call, ctx)
    if ctx.meta.wire.declared_status == "todo":
        return _classify_todo_call(report, call, ctx)

    wasxfail = getattr(report, "wasxfail", None)
    if report.skipped:
        if wasxfail is not None:
            xfail_msg = str(wasxfail).removeprefix("reason: ").strip()
            raw_reason = f"xfail: {xfail_msg}" if xfail_msg else "xfail"
        else:
            raw_reason = extract_first_error_line(report, call) or ctx.meta.declared_reason or "skipped"
        phase_status: ClaimStatus = "skipped"
        phase_reason: str | None = _scrub_reason(raw_reason, ctx)
    elif report.failed:
        raw_reason = extract_first_error_line(report, call) or "claim failed"
        phase_status = "broken"
        phase_reason = _scrub_reason(raw_reason, ctx)
    else:
        phase_status = "implemented"
        phase_reason = None

    if ctx.subtest_outcomes:
        worst = worst_status([phase_status, *(st for st, _ in ctx.subtest_outcomes)])
        if STATUS_SEVERITY[worst] > STATUS_SEVERITY[phase_status]:
            phase_status = worst
            chosen_raw = next((r for st, r in ctx.subtest_outcomes if st == worst and r), None)
            phase_reason = _scrub_reason(chosen_raw, ctx) if chosen_raw else None
    return phase_status, phase_reason
