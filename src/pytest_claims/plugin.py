"""Pytest11 plugin hooks for `pytest-claims` with always-on lifecycle checks and xdist aggregation."""

from __future__ import annotations

import inspect
import json
from collections.abc import Generator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import pytest

from pytest_claims.api import (
    CLAIM_MARKER,
    CallCollector,
    bind_collector,
    reset_collector,
)
from pytest_claims.models import (
    DECLARED_STATUSES,
    DEFAULT_FORMATS,
    STATUS_SEVERITY,
    VALID_FORMATS,
    CaseRecord,
    ClaimRecord,
    ClaimStatus,
    DeclaredStatus,
    IndexReport,
    JsonValue,
    ModuleReport,
    ModuleSummary,
    OpenItem,
    OutputFormat,
    RecordEntry,
    SourceLocation,
    StatusCounts,
    StepRecord,
    TagSummary,
    worst_status,
)
from pytest_claims.render import (
    compute_module_claim_anchors,
    extract_module_summary,
    render_index_json,
    render_index_markdown,
    render_module_json,
    render_module_markdown,
)
from pytest_claims.sanitize import (
    MAX_CASES_PER_CLAIM,
    MAX_RAW_CAPTURE_LEN,
    VALID_ID_RE,
    PathScrubber,
    derive_claim_id,
    derive_module_slug,
    normalize_parametrize_value,
    sanitize_docstring,
    sanitize_heading_text,
    sanitize_single_line,
    scrub_json_value,
    should_mask_entry,
    split_pep257_docstring,
)
from pytest_claims.storage import (
    INDEX_JSON_REL,
    INDEX_MD_REL,
    JSON_SUBDIR,
    check_claims_dir_with_diff,
    confine_subdir,
    has_context_file,
    write_claims_dir,
)

_USER_PROP_KEY = "pytest_claims"
_CLAIM_META_KEY: pytest.StashKey[_ParsedClaimMeta] = pytest.StashKey()
_COLLECTOR_KEY: pytest.StashKey[CallCollector] = pytest.StashKey()
_META_SENT_KEY: pytest.StashKey[bool] = pytest.StashKey()
_IN_CALL_KEY: pytest.StashKey[bool] = pytest.StashKey()
_TODO_ITEM_KEY: pytest.StashKey[bool] = pytest.StashKey()
_TODO_SUBTEST_FAIL_KEY: pytest.StashKey[str] = pytest.StashKey()
_NARROWING_OPTION_NAMES = (
    "keyword",
    "lf",
    "failedfirst",
    "newfirst",
    "stepwise",
    "deselect",
    "ignore_glob",
    "collectonly",
)


@dataclass(frozen=True)
class _ParsedMark:
    has_mark: bool
    title: str | None
    claim_id: str | None
    status: DeclaredStatus
    base_status: DeclaredStatus
    reason: str | None
    tags: tuple[str, ...]


@dataclass(frozen=True)
class _ParsedClaimMeta:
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

    def to_wire_dict(self, *, scrubbed_params: tuple[tuple[str, JsonValue], ...] | None = None) -> dict[str, Any]:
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


@dataclass
class _NodeExecution:
    meta: dict[str, Any] | None = None
    statuses: list[ClaimStatus] = field(default_factory=list)
    steps: tuple[StepRecord, ...] = ()
    records: tuple[RecordEntry, ...] = ()
    reason: str | None = None
    reason_severity: int = -1


def _validate_single_mark(
    mark: pytest.Mark,
    nodeid: str,
) -> tuple[str | None, str | None, DeclaredStatus | None, str | None, tuple[str, ...]]:
    if len(mark.args) > 1:
        msg = f"@claim on {nodeid} accepts at most one positional argument (title)"
        raise pytest.UsageError(msg)
    raw_title = mark.args[0] if mark.args else mark.kwargs.get("title")
    if raw_title is not None and (not isinstance(raw_title, str) or not raw_title.strip()):
        msg = f"@claim title on {nodeid} must be a non-empty string"
        raise pytest.UsageError(msg)
    raw_id = mark.kwargs.get("id")
    if raw_id is not None and (not isinstance(raw_id, str) or not VALID_ID_RE.fullmatch(raw_id)):
        msg = f"@claim id on {nodeid} must match {VALID_ID_RE.pattern}, got {raw_id!r}"
        raise pytest.UsageError(msg)
    raw_status = mark.kwargs.get("status")
    if raw_status is not None and (not isinstance(raw_status, str) or raw_status not in DECLARED_STATUSES):
        msg = f"@claim status on {nodeid} must be one of implemented, todo, skipped; got {raw_status!r}"
        raise pytest.UsageError(msg)
    raw_reason = mark.kwargs.get("reason")
    if raw_reason is not None and not isinstance(raw_reason, str):
        msg = f"@claim reason on {nodeid} must be a string"
        raise pytest.UsageError(msg)
    raw_tags = mark.kwargs.get("tags", ())
    if not isinstance(raw_tags, (tuple, list)) or not all(isinstance(t, str) and t.strip() for t in raw_tags):
        msg = f"@claim tags on {nodeid} must be a tuple or list of non-empty strings"
        raise pytest.UsageError(msg)
    tags = tuple(sorted({t.strip() for t in raw_tags}))
    status = cast(DeclaredStatus | None, raw_status)
    return raw_title.strip() if raw_title else None, raw_id, status, raw_reason, tags


def _parse_claim_mark(item: pytest.Item) -> _ParsedMark:
    callspec = getattr(item, "callspec", None)
    raw_param_marks = getattr(callspec, "marks", ()) if callspec is not None else ()
    param_marks = [m for m in raw_param_marks if m.name == CLAIM_MARKER]
    param_ids = {id(m) for m in param_marks}
    base_marks = [m for m in item.iter_markers(name=CLAIM_MARKER) if id(m) not in param_ids]

    if not base_marks and not param_marks:
        return _ParsedMark(False, None, None, "implemented", "implemented", None, ())
    if len(base_marks) > 1:
        msg = f"Multiple @claim decorators on {item.nodeid}; use only one @claim per test"
        raise pytest.UsageError(msg)
    if len(param_marks) > 1:
        msg = f"Multiple @claim marks on parameter for {item.nodeid}; use only one per case"
        raise pytest.UsageError(msg)

    if base_marks and param_marks:
        b_title, b_id, b_status, b_reason, b_tags = _validate_single_mark(base_marks[0], item.nodeid)
        p_title, p_id, p_status, p_reason, p_tags = _validate_single_mark(param_marks[0], item.nodeid)
        if p_title is not None or p_id is not None:
            msg = (
                f"Per-case @claim mark on {item.nodeid} may only override status, reason, or tags "
                "(do not set title or id per parameter)"
            )
            raise pytest.UsageError(msg)
        base_status: DeclaredStatus = b_status if b_status is not None else "implemented"
        effective_status: DeclaredStatus = p_status if p_status is not None else base_status
        merged_tags = tuple(sorted(set(b_tags) | set(p_tags)))
        merged_reason = p_reason if p_reason is not None else b_reason
        return _ParsedMark(True, b_title, b_id, effective_status, base_status, merged_reason, merged_tags)

    active = base_marks[0] if base_marks else param_marks[0]
    title, claim_id, raw_status, reason, tags = _validate_single_mark(active, item.nodeid)
    resolved_status: DeclaredStatus = raw_status if raw_status is not None else "implemented"
    return _ParsedMark(True, title, claim_id, resolved_status, resolved_status, reason, tags)


def _check_conflicting_lifecycle_marks(item: pytest.Item, status: DeclaredStatus) -> None:
    if status == "implemented":
        return
    conflicting = [name for name in ("skip", "skipif", "xfail") if item.get_closest_marker(name) is not None]
    if conflicting:
        joined = ", ".join(conflicting)
        msg = f"@claim(status={status!r}) on {item.nodeid} conflicts with explicit pytest.mark.{joined}"
        raise pytest.UsageError(msg)


def _get_module_heading(item: pytest.Item, scrubber: PathScrubber) -> tuple[str, str]:
    raw_mod_doc = inspect.getdoc(getattr(item, "module", None))
    heading_raw, body = split_pep257_docstring(raw_mod_doc)
    if heading_raw is None:
        msg = f"Claim module {item.path} must define a module docstring"
        raise pytest.UsageError(msg)
    title = sanitize_heading_text(heading_raw, scrubber)
    if not title:
        msg = f"Claim module {item.path} heading is empty after sanitization"
        raise pytest.UsageError(msg)
    return title, sanitize_docstring(body, scrubber)


def _get_section_heading(item: pytest.Item, scrubber: PathScrubber) -> tuple[str | None, str]:
    cls = getattr(item, "cls", None)
    if cls is None:
        return None, ""
    raw_cls_doc = inspect.getdoc(cls)
    heading_raw, body = split_pep257_docstring(raw_cls_doc)
    if heading_raw is None:
        msg = f"Claim class {cls.__name__} in {item.path} must define a class docstring"
        raise pytest.UsageError(msg)
    heading = sanitize_heading_text(heading_raw, scrubber)
    if not heading:
        msg = f"Claim class {cls.__name__} in {item.path} heading is empty after sanitization"
        raise pytest.UsageError(msg)
    return heading, sanitize_docstring(body, scrubber)


def _resolve_source_location(item: pytest.Item, rootpath: Path, *, include_lines: bool) -> SourceLocation | None:
    root_resolved = rootpath.resolve()
    item_resolved = item.path.resolve()
    if not item_resolved.is_relative_to(root_resolved):
        return None
    rel_posix = item_resolved.relative_to(root_resolved).as_posix()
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
        clean_key = sanitize_single_line(str(key), scrubber, max_len=128)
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


def _extract_first_error_line(report: pytest.TestReport, call: pytest.CallInfo[Any]) -> str | None:
    if call.excinfo is not None:
        exc_type = call.excinfo.typename
        exc_msg = str(call.excinfo.value).strip()
        if exc_msg:
            first_line = exc_msg.splitlines()[0].strip()
            return first_line if exc_type in ("AssertionError", "Skipped") else f"{exc_type}: {first_line}"
        return exc_type
    longrepr = report.longrepr
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        return str(longrepr[2]).strip()
    if report.longreprtext:
        for line in report.longreprtext.splitlines():
            stripped = line.strip()
            if stripped:
                return stripped
    return None


def _is_hypothesis_item(item: pytest.Item) -> bool:
    obj = getattr(item, "obj", None)
    return bool(getattr(obj, "is_hypothesis_test", False))


def _is_target_covering_claims_root(config: pytest.Config, claims_root: Path) -> bool:
    raw_args = list(config.args)
    if not raw_args:
        return True
    inv_dir = Path(config.invocation_params.dir).resolve()
    covers_root = False
    for raw in raw_args:
        if "::" in raw:
            return False
        candidate = (inv_dir / raw).resolve()
        if candidate == claims_root or claims_root.is_relative_to(candidate):
            covers_root = True
        elif candidate.is_relative_to(claims_root):
            return False
    return covers_root


def _ignore_overlaps_claims_root(config: pytest.Config, claims_root: Path) -> bool:
    ignores = getattr(config.option, "ignore", None)
    if not ignores:
        return False
    inv_dir = Path(config.invocation_params.dir).resolve()
    for raw in ignores:
        candidate = (inv_dir / str(raw)).resolve()
        if candidate == claims_root or candidate.is_relative_to(claims_root) or claims_root.is_relative_to(candidate):
            return True
    return False


def _collect_report_under_claims_root(report: pytest.CollectReport, rootpath: Path, claims_root: Path) -> bool:
    raw_fspath = getattr(report, "fspath", None)
    if raw_fspath:
        try:
            candidate = Path(str(raw_fspath))
            if not candidate.is_absolute():
                candidate = rootpath / candidate
            resolved = candidate.resolve()
            if resolved == claims_root or resolved.is_relative_to(claims_root):
                return True
        except OSError:
            pass
    node_head = report.nodeid.split("::", 1)[0]
    if node_head:
        try:
            resolved = (rootpath / node_head).resolve()
            if resolved == claims_root or resolved.is_relative_to(claims_root):
                return True
        except OSError:
            pass
    return False


def _classify_subtest_raw(report: pytest.TestReport, call: pytest.CallInfo[Any]) -> tuple[ClaimStatus, str | None]:
    if call.excinfo is None:
        return "implemented", None
    if call.excinfo.errisinstance(pytest.skip.Exception):
        return "skipped", _extract_first_error_line(report, call) or "skipped"
    if call.excinfo.errisinstance(pytest.xfail.Exception):
        raw_msg = _extract_first_error_line(report, call) or ""
        return "skipped", f"xfail: {raw_msg}" if raw_msg else "xfail"
    return "broken", _extract_first_error_line(report, call) or "subtest failed"


def _classify_non_call(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    meta: _ParsedClaimMeta,
    scrubber: PathScrubber,
    secrets: set[str],
) -> tuple[ClaimStatus, str | None]:
    if call.excinfo is None:
        return "implemented", None
    if call.excinfo.errisinstance(pytest.skip.Exception):
        raw_reason = _extract_first_error_line(report, call) or meta.declared_reason or "skipped"
        return "skipped", sanitize_single_line(raw_reason, scrubber, secret_values=secrets)
    if call.excinfo.errisinstance(pytest.xfail.Exception) and call.when == "setup":
        raw_msg = _extract_first_error_line(report, call) or meta.declared_reason or ""
        if meta.declared_status == "todo":
            return "todo", sanitize_single_line(raw_msg or "todo", scrubber, secret_values=secrets)
        reason = f"xfail: {raw_msg}" if raw_msg else "xfail"
        return "skipped", sanitize_single_line(reason, scrubber, secret_values=secrets)
    raw_reason = _extract_first_error_line(report, call) or f"{call.when} failed"
    return "broken", sanitize_single_line(raw_reason, scrubber, secret_values=secrets)


def _classify_todo_call(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    meta: _ParsedClaimMeta,
    scrubber: PathScrubber,
    secrets: set[str],
    *,
    has_failed_subtest: bool = False,
) -> tuple[ClaimStatus, str | None]:
    if call.excinfo is None and not has_failed_subtest:
        return "broken", "todo claim unexpectedly passed; remove status='todo'"
    if call.excinfo is not None and call.excinfo.errisinstance(pytest.skip.Exception):
        raw_reason = _extract_first_error_line(report, call) or "skipped"
        return "skipped", sanitize_single_line(raw_reason, scrubber, secret_values=secrets)
    wasxfail = getattr(report, "wasxfail", None)
    xfail_note = str(wasxfail).removeprefix("reason: ").strip() if wasxfail is not None else ""
    raw_reason = meta.declared_reason or xfail_note or "todo"
    return "todo", sanitize_single_line(raw_reason, scrubber, secret_values=secrets)


def _classify_phase(
    report: pytest.TestReport,
    call: pytest.CallInfo[Any],
    meta: _ParsedClaimMeta,
    scrubber: PathScrubber,
    secrets: set[str],
    *,
    subtest_outcomes: Sequence[tuple[ClaimStatus, str | None]] = (),
) -> tuple[ClaimStatus, str | None]:
    if call.when != "call":
        return _classify_non_call(report, call, meta, scrubber, secrets)
    if meta.declared_status == "todo":
        has_failed_subtest = any(st == "broken" for st, _ in subtest_outcomes)
        return _classify_todo_call(report, call, meta, scrubber, secrets, has_failed_subtest=has_failed_subtest)

    wasxfail = getattr(report, "wasxfail", None)
    if report.skipped:
        if wasxfail is not None:
            xfail_msg = str(wasxfail).removeprefix("reason: ").strip()
            raw_reason = f"xfail: {xfail_msg}" if xfail_msg else "xfail"
        else:
            raw_reason = _extract_first_error_line(report, call) or meta.declared_reason or "skipped"
        phase_status: ClaimStatus = "skipped"
        phase_reason: str | None = sanitize_single_line(raw_reason, scrubber, secret_values=secrets)
    elif report.failed:
        raw_reason = _extract_first_error_line(report, call) or "claim failed"
        phase_status = "broken"
        phase_reason = sanitize_single_line(raw_reason, scrubber, secret_values=secrets)
    else:
        phase_status = "implemented"
        phase_reason = None

    if subtest_outcomes:
        all_statuses: list[ClaimStatus] = [phase_status, *(st for st, _ in subtest_outcomes)]
        worst = worst_status(all_statuses)
        if STATUS_SEVERITY[worst] > STATUS_SEVERITY[phase_status]:
            phase_status = worst
            chosen_raw = next((r for st, r in subtest_outcomes if st == worst and r), None)
            phase_reason = sanitize_single_line(chosen_raw, scrubber, secret_values=secrets) if chosen_raw else None
    return phase_status, phase_reason


def _case_sort_key(case: CaseRecord) -> tuple[str, str, str, str, str]:
    steps_key = json.dumps([s.to_dict() for s in case.steps], sort_keys=True, separators=(",", ":"), allow_nan=False)
    recs_key = json.dumps([r.to_dict() for r in case.records], sort_keys=True, separators=(",", ":"), allow_nan=False)
    return (case.canonical_params_key(), case.status, case.reason or "", steps_key, recs_key)


def _parse_forbidden_fixtures(raw: object) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        tokens = [part.strip() for part in raw.replace(",", "\n").splitlines() if part.strip()]
    elif isinstance(raw, Sequence):
        tokens = [part.strip() for entry in raw for part in str(entry).replace(",", "\n").splitlines() if part.strip()]
    else:
        msg = f"Invalid claims_forbid_fixtures configuration: {raw!r}; expected list of fixture names"
        raise pytest.UsageError(msg)
    return frozenset(tokens)


class _AlwaysOnLifecyclePlugin:
    """Lightweight always-on plugin validating `@claim` placement and translating `todo`/`skipped`."""

    def __init__(
        self,
        config: pytest.Config,
        *,
        reporting_enabled: bool,
        forbid_fixtures: frozenset[str] = frozenset(),
    ) -> None:
        self.config = config
        self.raw_rootpath = Path(config.rootpath)
        self.reporting_enabled = reporting_enabled
        self.forbid_fixtures = forbid_fixtures
        self._resolved_claims_root: Path | None = None

    def _get_claims_root(self) -> tuple[str, Path]:
        raw_root_opt = self.config.getoption("--claims-root")
        raw_root = str(self.config.getini("claims_root")) if raw_root_opt is None else str(raw_root_opt)
        if self._resolved_claims_root is None:
            try:
                self._resolved_claims_root = confine_subdir(self.raw_rootpath, raw_root, option_name="--claims-root")
            except ValueError as exc:
                raise pytest.UsageError(str(exc)) from exc
        return raw_root, self._resolved_claims_root

    @pytest.hookimpl(tryfirst=True)
    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        del session, config
        for item in items:
            if self.forbid_fixtures:
                _, claims_root = self._get_claims_root()
                if item.path.resolve().is_relative_to(claims_root):
                    fixturenames = set(getattr(item, "fixturenames", ()))
                    forbidden = sorted(fixturenames & self.forbid_fixtures)
                    if forbidden:
                        joined = ", ".join(forbidden)
                        msg = (
                            f"Claim test {item.nodeid} uses forbidden fixture(s): {joined}; "
                            "remove them or update claims_forbid_fixtures"
                        )
                        raise pytest.UsageError(msg)
            parsed = _parse_claim_mark(item)
            if not parsed.has_mark:
                continue
            raw_root, claims_root = self._get_claims_root()
            if not item.path.resolve().is_relative_to(claims_root):
                msg = (
                    f"@claim test {item.nodeid} is outside claims root ({raw_root}); "
                    f"move it under {raw_root} or configure claims_root"
                )
                raise pytest.UsageError(msg)
            _check_conflicting_lifecycle_marks(item, parsed.status)
            if parsed.status == "todo":
                item.stash[_TODO_ITEM_KEY] = True
                item.add_marker(pytest.mark.xfail(strict=True, reason=parsed.reason or "todo"))
            elif parsed.status == "skipped":
                item.add_marker(pytest.mark.skip(reason=parsed.reason or "skipped"))

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Generator[None, Any, None]:
        if self.reporting_enabled or _TODO_ITEM_KEY not in item.stash:
            yield
            return
        item.stash[_IN_CALL_KEY] = True
        try:
            outcome = yield
        finally:
            item.stash[_IN_CALL_KEY] = False
        if outcome.excinfo is None and _TODO_SUBTEST_FAIL_KEY in item.stash:
            outcome.force_exception(AssertionError(item.stash[_TODO_SUBTEST_FAIL_KEY]))

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo[Any]) -> Generator[None, Any, None]:
        outcome = yield
        if self.reporting_enabled or call.when != "call" or not item.stash.get(_IN_CALL_KEY, False):
            return
        if _TODO_ITEM_KEY not in item.stash or call.excinfo is None:
            return
        if call.excinfo.errisinstance(pytest.skip.Exception) or call.excinfo.errisinstance(pytest.xfail.Exception):
            return
        report = cast(pytest.TestReport, outcome.get_result())
        if _TODO_SUBTEST_FAIL_KEY not in item.stash:
            item.stash[_TODO_SUBTEST_FAIL_KEY] = _extract_first_error_line(report, call) or "subtest failed"


def _parse_claims_formats(raw: object) -> tuple[OutputFormat, ...]:
    if raw is None:
        return DEFAULT_FORMATS
    if isinstance(raw, str):
        tokens = [part.strip().lower() for part in raw.replace(",", "\n").splitlines() if part.strip()]
    elif isinstance(raw, Sequence):
        tokens = [str(part).strip().lower() for part in raw if str(part).strip()]
    else:
        msg = f"Invalid claims_formats configuration: {raw!r}; expected list of 'markdown' and/or 'json'"
        raise pytest.UsageError(msg)
    if not tokens:
        msg = "claims_formats must include at least one format ('markdown' or 'json')"
        raise pytest.UsageError(msg)
    unknown = sorted({t for t in tokens if t not in VALID_FORMATS})
    if unknown:
        joined = ", ".join(repr(u) for u in unknown)
        msg = f"Invalid claims_formats value(s): {joined}; expected 'markdown' and/or 'json'"
        raise pytest.UsageError(msg)
    token_set = set(tokens)
    result: list[OutputFormat] = []
    if "json" in token_set:
        result.append("json")
    if "markdown" in token_set:
        result.append("markdown")
    return tuple(result)


class ClaimsReporter:
    """Session reporter registered only when `--claims`, `--claims-check`, or `--claims-preview` is active."""

    def __init__(
        self,
        config: pytest.Config,
        *,
        check_only: bool,
        preview_only: bool,
        draft: bool,
        claims_root: Path,
        claims_dir: Path,
        formats: tuple[OutputFormat, ...],
    ) -> None:
        self.config = config
        self.raw_rootpath = Path(config.rootpath)
        self.rootpath = self.raw_rootpath.resolve()
        self.check_only = check_only
        self.preview_only = preview_only
        self.draft = draft
        self.claims_root = claims_root
        self.claims_dir = claims_dir
        self.formats = formats
        self.include_source_lines = bool(config.getini("claims_source_lines"))

        self._scrubber: PathScrubber | None = None
        self._initial_claim_count = 0
        self._collected_claim_nodeids: set[str] = set()
        self._executions: dict[str, _NodeExecution] = {}
        self._deselected_claim_count = 0
        self._collection_errors = 0
        self._collection_skipped = 0
        self._internal_error = False
        self._worker_crashed = False
        self._force_fail = False
        self._summary_lines: list[str] = []
        self._summary_diff: str = ""
        self._summary_preview: list[tuple[str, str]] = []

    def _get_scrubber(self, *, test_tmp: Path | None = None) -> PathScrubber:
        if test_tmp is not None:
            raw_basetemp = getattr(self.config.option, "basetemp", None)
            basetemp = Path(str(raw_basetemp)) if raw_basetemp else None
            return PathScrubber(
                rootpath=self.rootpath,
                raw_rootpath=self.raw_rootpath,
                basetemp=basetemp,
                test_tmp=test_tmp,
            )
        if self._scrubber is None:
            raw_basetemp = getattr(self.config.option, "basetemp", None)
            basetemp = Path(str(raw_basetemp)) if raw_basetemp else None
            self._scrubber = PathScrubber(
                rootpath=self.rootpath,
                raw_rootpath=self.raw_rootpath,
                basetemp=basetemp,
            )
        return self._scrubber

    def _build_claim_meta(
        self,
        item: pytest.Item,
        *,
        scrubber: PathScrubber,
        slug_sources: dict[str, Path],
        id_owners: dict[str, tuple[str, str]],
        owner_signatures: dict[tuple[str, str], tuple[str, str, str, str | None]],
        parsed: _ParsedMark,
    ) -> _ParsedClaimMeta:
        if not parsed.has_mark:
            msg = f"Claim test {item.nodeid} under {self.claims_root} must be decorated with @claim"
            raise pytest.UsageError(msg)

        rel_from_root = item.path.resolve().relative_to(self.claims_root)
        try:
            slug = derive_module_slug(rel_from_root)
        except ValueError as exc:
            raise pytest.UsageError(str(exc)) from exc

        folded_slug = slug.casefold()
        if folded_slug in slug_sources and slug_sources[folded_slug] != item.path.resolve():
            msg = f"Claim module slug collision {slug!r} between {slug_sources[folded_slug]} and {item.path}"
            raise pytest.UsageError(msg)
        slug_sources[folded_slug] = item.path.resolve()

        mod_title, mod_desc = _get_module_heading(item, scrubber)
        section, section_desc = _get_section_heading(item, scrubber)

        cls = getattr(item, "cls", None)
        func_name = str(getattr(item, "originalname", None) or item.name)
        try:
            claim_id = parsed.claim_id or derive_claim_id(slug, func_name, class_name=cls.__name__ if cls else None)
        except ValueError as exc:
            raise pytest.UsageError(str(exc)) from exc

        source = _resolve_source_location(item, self.rootpath, include_lines=self.include_source_lines)
        qualname = f"{cls.__qualname__}.{func_name}" if cls is not None else func_name
        owner_key = (source.path if source is not None else item.path.as_posix(), qualname)
        if claim_id in id_owners and id_owners[claim_id] != owner_key:
            msg = f"Duplicate claim ID {claim_id!r} shared by {id_owners[claim_id]} and {owner_key}"
            raise pytest.UsageError(msg)
        id_owners[claim_id] = owner_key

        raw_doc = inspect.getdoc(getattr(item, "obj", None))
        if parsed.title is not None:
            title = sanitize_heading_text(parsed.title, scrubber)
            summary = sanitize_docstring(raw_doc or "", scrubber)
        else:
            doc_heading, doc_body = split_pep257_docstring(raw_doc)
            if doc_heading is None:
                msg = f"Claim {item.nodeid} must provide @claim('Title') or a test docstring"
                raise pytest.UsageError(msg)
            title = sanitize_heading_text(doc_heading, scrubber)
            summary = sanitize_docstring(doc_body, scrubber)
        if not title:
            msg = f"Claim {item.nodeid} heading is empty after sanitization"
            raise pytest.UsageError(msg)

        sig = (claim_id, title, summary, section)
        if owner_key in owner_signatures and owner_signatures[owner_key] != sig:
            msg = f"Conflicting per-case @claim metadata on {item.nodeid}; cases must share one id, title, and section"
            raise pytest.UsageError(msg)
        owner_signatures[owner_key] = sig

        is_parametrized, params, param_secrets = _extract_parametrize_params(item, scrubber)
        clean_tags = tuple(
            cleaned for tag in parsed.tags if (cleaned := sanitize_single_line(tag, scrubber, max_len=64))
        )
        clean_reason = sanitize_single_line(parsed.reason, scrubber) if parsed.reason is not None else None
        return _ParsedClaimMeta(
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
            is_hypothesis=_is_hypothesis_item(item),
            params=params,
            param_secrets=param_secrets,
        )

    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        del session, config
        scrubber = self._get_scrubber()
        slug_sources: dict[str, Path] = {}
        id_owners: dict[str, tuple[str, str]] = {}
        owner_signatures: dict[tuple[str, str], tuple[str, str, str, str | None]] = {}

        for item in items:
            if not item.path.resolve().is_relative_to(self.claims_root):
                continue
            parsed = _parse_claim_mark(item)
            meta = self._build_claim_meta(
                item,
                scrubber=scrubber,
                slug_sources=slug_sources,
                id_owners=id_owners,
                owner_signatures=owner_signatures,
                parsed=parsed,
            )
            item.stash[_CLAIM_META_KEY] = meta
            self._initial_claim_count += 1

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        for item in session.items:
            if _CLAIM_META_KEY in item.stash:
                self._collected_claim_nodeids.add(item.nodeid)

    def pytest_deselected(self, items: Sequence[pytest.Item]) -> None:
        for item in items:
            if _CLAIM_META_KEY in item.stash or item.path.resolve().is_relative_to(self.claims_root):
                self._deselected_claim_count += 1

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.failed:
            self._collection_errors += 1
        elif report.skipped and _collect_report_under_claims_root(report, self.rootpath, self.claims_root):
            self._collection_skipped += 1

    def pytest_internalerror(self, excrepr: object, excinfo: object) -> None:
        del excrepr, excinfo
        self._internal_error = True

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node: Any, error: object | None) -> None:
        if error is not None:
            self._worker_crashed = True
        workeroutput = getattr(node, "workeroutput", None)
        if isinstance(workeroutput, Mapping):
            raw_collected = workeroutput.get("pytest_claims_collected")
            if isinstance(raw_collected, list):
                self._collected_claim_nodeids.update(str(nid) for nid in raw_collected)
            raw_initial = workeroutput.get("pytest_claims_initial_count")
            if isinstance(raw_initial, int):
                self._initial_claim_count = max(self._initial_claim_count, raw_initial)
            raw_deselected = workeroutput.get("pytest_claims_deselected")
            if isinstance(raw_deselected, int):
                self._deselected_claim_count += raw_deselected
            raw_skipped = workeroutput.get("pytest_claims_collection_skipped")
            if isinstance(raw_skipped, int):
                self._collection_skipped += raw_skipped

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Generator[None, Any, None]:
        meta = item.stash.get(_CLAIM_META_KEY, None)
        if meta is None or meta.is_hypothesis:
            yield
            return
        funcargs = getattr(item, "funcargs", None)
        raw_tmp = funcargs.get("tmp_path") if isinstance(funcargs, Mapping) else None
        test_tmp = raw_tmp if isinstance(raw_tmp, Path) else None
        collector = CallCollector(self._get_scrubber(test_tmp=test_tmp), initial_secrets=set(meta.param_secrets))
        item.stash[_COLLECTOR_KEY] = collector
        item.stash[_IN_CALL_KEY] = True
        tokens = bind_collector(collector)
        try:
            outcome = yield
        finally:
            item.stash[_IN_CALL_KEY] = False
            reset_collector(tokens)
        if meta.declared_status == "todo" and outcome.excinfo is None and collector.has_failed_subtest:
            outcome.force_exception(AssertionError(collector.first_failed_subtest_reason or "subtest failed"))

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo[Any]) -> Generator[None, Any, None]:
        outcome = yield
        meta = item.stash.get(_CLAIM_META_KEY, None)
        if meta is None:
            return

        report = cast(pytest.TestReport, outcome.get_result())
        collector = item.stash.get(_COLLECTOR_KEY, None)

        # Mid-call pytest 9 subtest reports are buffered on the collector so secrets collected later still scrub them.
        if call.when == "call" and item.stash.get(_IN_CALL_KEY, False):
            if collector is not None:
                sub_status, sub_raw_reason = _classify_subtest_raw(report, call)
                collector.add_subtest_outcome(sub_status, sub_raw_reason)
            return

        secrets = set(meta.param_secrets)
        if collector is not None:
            secrets.update(collector.secret_values)

        scrubber = collector.scrubber if collector is not None else self._get_scrubber()
        subtest_outcomes = collector.subtest_outcomes if (call.when == "call" and collector is not None) else ()
        phase_status, phase_reason = _classify_phase(
            report, call, meta, scrubber, secrets, subtest_outcomes=subtest_outcomes
        )
        steps = collector.freeze_steps() if (call.when == "call" and collector is not None) else ()
        records = collector.freeze_records() if (call.when == "call" and collector is not None) else ()

        if call.when == "teardown" and _COLLECTOR_KEY in item.stash:
            del item.stash[_COLLECTOR_KEY]

        payload: dict[str, Any] = {
            "reason": phase_reason,
            "records": [entry.to_dict() for entry in records],
            "status": phase_status,
            "steps": [step.to_dict() for step in steps],
            "when": call.when,
        }
        # Defer attaching meta until `call` (or `setup` if setup failed/skipped, with `teardown` fallback) so runtime
        # secrets recorded during the test scrub `meta.params` before leaving the worker.
        should_send_meta = not item.stash.get(_META_SENT_KEY, False) and (call.when != "setup" or not report.passed)
        if should_send_meta:
            scrubbed_params = tuple(
                (
                    sanitize_single_line(k, scrubber, max_len=128, secret_values=secrets),
                    scrub_json_value(v, secrets, scrubber),
                )
                for k, v in meta.params
            )
            payload["meta"] = meta.to_wire_dict(scrubbed_params=scrubbed_params)
            item.stash[_META_SENT_KEY] = True
        report.user_properties.append((_USER_PROP_KEY, payload))

    def _extract_payload(self, report: pytest.TestReport) -> dict[str, Any] | None:
        payload: dict[str, Any] | None = None
        for key, value in report.user_properties:
            if key == _USER_PROP_KEY and isinstance(value, dict):
                payload = value
        return payload

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if hasattr(self.config, "workerinput"):
            return
        payload = self._extract_payload(report)
        if payload is None:
            return

        node_exec = self._executions.setdefault(report.nodeid, _NodeExecution())
        if "meta" in payload and isinstance(payload["meta"], dict):
            node_exec.meta = payload["meta"]

        phase_status = cast(ClaimStatus, payload["status"])
        node_exec.statuses.append(phase_status)
        if phase_status == "broken":
            self._force_fail = True

        if str(payload.get("when", "")) == "call":
            raw_steps = payload.get("steps")
            if isinstance(raw_steps, list):
                node_exec.steps = tuple(StepRecord.from_dict(s) for s in raw_steps if isinstance(s, Mapping))
            raw_records = payload.get("records")
            if isinstance(raw_records, list):
                node_exec.records = tuple(RecordEntry.from_dict(r) for r in raw_records if isinstance(r, Mapping))

        phase_reason = payload.get("reason")
        if isinstance(phase_reason, str) and phase_reason:
            sev = STATUS_SEVERITY[phase_status]
            if node_exec.reason is None or sev > node_exec.reason_severity:
                node_exec.reason = phase_reason
                node_exec.reason_severity = sev

    def _partial_run_reason(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> str | None:
        if exitstatus in (
            pytest.ExitCode.INTERRUPTED,
            pytest.ExitCode.INTERNAL_ERROR,
            pytest.ExitCode.USAGE_ERROR,
            pytest.ExitCode.NO_TESTS_COLLECTED,
        ):
            return f"session exited with status {exitstatus}"
        if (
            session.shouldstop
            or session.shouldfail
            or self._internal_error
            or self._worker_crashed
            or self._collection_errors > 0
        ):
            return "run was interrupted, errored, or stopped early"
        if self._collection_skipped > 0:
            return f"{self._collection_skipped} claim module(s) were skipped during collection"
        if self._deselected_claim_count > 0:
            return f"{self._deselected_claim_count} claim test(s) were deselected"
        for opt_name in _NARROWING_OPTION_NAMES:
            if getattr(self.config.option, opt_name, None):
                return f"narrowing option '{opt_name}' is active"
        if _ignore_overlaps_claims_root(self.config, self.claims_root):
            return "narrowing option 'ignore' overlaps --claims-root"
        if not _is_target_covering_claims_root(self.config, self.claims_root):
            return "CLI targets are narrower than --claims-root"
        expected = max(len(self._collected_claim_nodeids), self._initial_claim_count)
        if len(self._executions) < expected:
            return f"only {len(self._executions)} of {expected} collected claim tests executed"
        return None

    def _group_executions_by_owner(self) -> dict[tuple[str, str], list[_NodeExecution]]:
        grouped_claims: dict[tuple[str, str], list[_NodeExecution]] = {}
        id_owners: dict[str, tuple[str, str]] = {}
        for node_exec in self._executions.values():
            if node_exec.meta is None:
                continue
            meta = node_exec.meta
            source_dict = meta.get("source")
            source_path = str(source_dict["path"]) if isinstance(source_dict, Mapping) else str(meta["slug"])
            owner_key = (source_path, str(meta["qualname"]))
            claim_id = str(meta["claim_id"])
            if claim_id in id_owners and id_owners[claim_id] != owner_key:
                msg = f"Duplicate claim ID {claim_id!r} shared by {id_owners[claim_id]} and {owner_key}"
                raise ValueError(msg)
            id_owners[claim_id] = owner_key
            grouped_claims.setdefault(owner_key, []).append(node_exec)
        return grouped_claims

    @staticmethod
    def _build_claim_record(
        owner_key: tuple[str, str],
        owner_execs: list[_NodeExecution],
    ) -> tuple[str, str, str, ClaimRecord] | None:
        paired: list[tuple[CaseRecord, dict[str, Any]]] = []
        for ex in owner_execs:
            if ex.meta is None:
                continue
            raw_params = ex.meta.get("params", [])
            params = tuple((str(pair[0]), cast(JsonValue, pair[1])) for pair in raw_params)
            case = CaseRecord(
                params=params,
                status=worst_status(ex.statuses or ["implemented"]),
                steps=ex.steps,
                records=ex.records,
                reason=ex.reason,
            )
            paired.append((case, ex.meta))
        if not paired:
            return None
        paired.sort(key=lambda pair: _case_sort_key(pair[0]))
        all_cases = [pair[0] for pair in paired]
        meta = paired[0][1]
        expected_sig = (
            str(meta["claim_id"]),
            str(meta["title"]),
            str(meta["summary"]),
            cast(str | None, meta.get("section")),
        )
        for _, other_meta in paired[1:]:
            other_sig = (
                str(other_meta["claim_id"]),
                str(other_meta["title"]),
                str(other_meta["summary"]),
                cast(str | None, other_meta.get("section")),
            )
            if other_sig != expected_sig:
                msg = f"Conflicting per-case claim metadata for {owner_key}"
                raise ValueError(msg)

        claim_status = worst_status(case.status for case in all_cases)
        omitted_cases = max(0, len(all_cases) - MAX_CASES_PER_CLAIM)
        if omitted_cases > 0:
            prioritized = sorted(all_cases, key=lambda c: (-STATUS_SEVERITY[c.status], _case_sort_key(c)))[
                :MAX_CASES_PER_CLAIM
            ]
            bounded_cases = tuple(sorted(prioritized, key=_case_sort_key))
        else:
            bounded_cases = tuple(all_cases)

        all_tags = tuple(sorted({str(tag) for _, ex_meta in paired for tag in ex_meta.get("tags", [])}))
        source = SourceLocation.from_dict(cast(Mapping[str, Any] | None, meta.get("source")))
        declared = cast(DeclaredStatus, meta.get("base_declared_status", meta["declared_status"]))
        claim_record = ClaimRecord(
            id=str(meta["claim_id"]),
            id_explicit=bool(meta.get("id_explicit")),
            title=str(meta["title"]),
            summary=str(meta["summary"]),
            section=cast(str | None, meta.get("section")),
            section_description=str(meta.get("section_description", "")),
            declared_status=declared,
            status=claim_status,
            tags=all_tags,
            source=source,
            qualname=str(meta["qualname"]),
            is_parametrized=bool(meta.get("is_parametrized")),
            cases=bounded_cases,
            omitted_cases=omitted_cases,
        )
        return str(meta["slug"]), str(meta["module_title"]), str(meta["module_description"]), claim_record

    def _build_reports(self) -> tuple[list[ModuleReport], IndexReport]:
        by_module: dict[str, list[ClaimRecord]] = {}
        module_info: dict[str, tuple[str, str]] = {}
        for owner_key, owner_execs in self._group_executions_by_owner().items():
            built = self._build_claim_record(owner_key, owner_execs)
            if built is None:
                continue
            slug, mod_title, mod_desc, claim_record = built
            module_info[slug] = (mod_title, mod_desc)
            by_module.setdefault(slug, []).append(claim_record)

        modules: list[ModuleReport] = []
        for slug in sorted(by_module):
            claims = sorted(
                by_module[slug],
                key=lambda c: (
                    0 if c.section is None else 1,
                    c.section or "",
                    c.id,
                    c.title,
                    c.source.path if c.source is not None else "",
                    c.qualname,
                ),
            )
            mod_title, mod_desc = module_info[slug]
            counts = StatusCounts.from_statuses(c.status for c in claims)
            modules.append(
                ModuleReport(slug=slug, title=mod_title, description=mod_desc, counts=counts, claims=tuple(claims))
            )

        return modules, self._build_index_report(modules)

    @staticmethod
    def _collect_open_items(modules: Sequence[ModuleReport]) -> tuple[OpenItem, ...]:
        open_items: list[OpenItem] = []
        for mod in modules:
            anchors = compute_module_claim_anchors(mod)
            for claim in mod.claims:
                if claim.status not in ("broken", "todo"):
                    continue
                reason = next(
                    (case.reason for case in claim.cases if case.status == claim.status and case.reason),
                    next((case.reason for case in claim.cases if case.reason), None),
                )
                open_items.append(
                    OpenItem(
                        module_slug=mod.slug,
                        module_title=mod.title,
                        claim_id=claim.id,
                        id_explicit=claim.id_explicit,
                        title=claim.title,
                        status=claim.status,
                        anchor=anchors.get(claim.id, ""),
                        reason=reason,
                    )
                )
        open_items.sort(key=lambda item: (-STATUS_SEVERITY[item.status], item.module_slug, item.claim_id, item.title))
        return tuple(open_items)

    @staticmethod
    def _collect_tag_summaries(modules: Sequence[ModuleReport]) -> tuple[TagSummary, ...]:
        by_tag: dict[str, list[ClaimStatus]] = {}
        for mod in modules:
            for claim in mod.claims:
                for tag in claim.tags:
                    by_tag.setdefault(tag, []).append(claim.status)
        return tuple(TagSummary(tag=tag, counts=StatusCounts.from_statuses(by_tag[tag])) for tag in sorted(by_tag))

    def _build_index_report(self, modules: Sequence[ModuleReport]) -> IndexReport:
        all_statuses = [c.status for mod in modules for c in mod.claims]
        return IndexReport(
            counts=StatusCounts.from_statuses(all_statuses),
            modules=tuple(
                ModuleSummary(
                    slug=m.slug,
                    title=m.title,
                    counts=m.counts,
                    summary=extract_module_summary(m.description),
                )
                for m in modules
            ),
            open_items=self._collect_open_items(modules),
            tags=self._collect_tag_summaries(modules),
            formats=self.formats,
        )

    def _note(self, message: str) -> None:
        self._summary_lines.append(message)

    def _fail_session(self, session: pytest.Session, message: str) -> None:
        self._note(message)
        if session.exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED

    def _format_rel_claims_dir(self) -> str:
        try:
            return self.claims_dir.relative_to(self.rootpath).as_posix()
        except ValueError:
            return self.claims_dir.as_posix()

    def _build_output_files(self, modules: Sequence[ModuleReport], index: IndexReport) -> dict[str, str]:
        files: dict[str, str] = {}
        if "markdown" in self.formats:
            files[INDEX_MD_REL] = render_index_markdown(index, has_context=has_context_file(self.claims_dir))
            for mod in modules:
                files[f"{mod.slug}.md"] = render_module_markdown(
                    mod, rootpath=self.rootpath, claims_dir=self.claims_dir
                )
        if "json" in self.formats:
            files[INDEX_JSON_REL] = render_index_json(index)
            for mod in modules:
                files[f"{JSON_SUBDIR}/{mod.slug}.json"] = render_module_json(mod)
        return files

    def _emit_preview(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> None:
        if (
            exitstatus
            in (
                pytest.ExitCode.INTERRUPTED,
                pytest.ExitCode.INTERNAL_ERROR,
                pytest.ExitCode.USAGE_ERROR,
            )
            or self._internal_error
            or self._worker_crashed
            or self._collection_errors > 0
        ):
            self._note("skipped preview due to collection or session error.")
            return
        try:
            modules, index = self._build_reports()
        except ValueError as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return
        if not modules:
            self._note("preview: no claim tests executed (no files written).")
            return
        counts = index.counts
        self._note(
            f"preview {len(modules)} module(s) ({counts.total} claim(s): "
            f"{counts.implemented} implemented, {counts.todo} todo, "
            f"{counts.skipped} skipped, {counts.broken} broken; no files written)"
        )
        if len(modules) > 1:
            self._summary_preview.append(
                (INDEX_MD_REL, render_index_markdown(index, has_context=has_context_file(self.claims_dir)))
            )
        for mod in modules:
            rendered = render_module_markdown(mod, rootpath=self.rootpath, claims_dir=self.claims_dir)
            self._summary_preview.append((f"{mod.slug}.md", rendered))

    def _emit_reports(self, session: pytest.Session) -> None:
        if not self.claims_root.is_dir():
            self._fail_session(
                session,
                f"claims root directory does not exist ({self.claims_root}); refusing to overwrite claims/.",
            )
            return

        try:
            modules, index = self._build_reports()
        except ValueError as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return

        if not self.draft and index.counts.total == 0:
            self._fail_session(
                session,
                "zero claims executed under --claims-root; refusing to overwrite existing claims/ "
                "(pass --claims-draft for empty suites).",
            )
            return

        files = self._build_output_files(modules, index)
        has_json = "json" in self.formats
        rel_dir = self._format_rel_claims_dir()
        counts = index.counts
        try:
            if self.check_only:
                diffs, unified = check_claims_dir_with_diff(self.claims_dir, self.rootpath, files, has_json=has_json)
                if diffs:
                    summary = ", ".join(diffs)
                    self._summary_diff = unified
                    self._fail_session(
                        session,
                        f"claims reports are out of date ({summary}); regenerate with --claims.",
                    )
                    return
                self._note(
                    f"verified {len(modules)} module(s) ({counts.total} claim(s): "
                    f"{counts.implemented} implemented, {counts.todo} todo, "
                    f"{counts.skipped} skipped, {counts.broken} broken) in {rel_dir}/"
                )
            else:
                write_claims_dir(self.claims_dir, self.rootpath, files, has_json=has_json)
                self._note(
                    f"wrote {len(modules)} module(s) ({counts.total} claim(s): "
                    f"{counts.implemented} implemented, {counts.todo} todo, "
                    f"{counts.skipped} skipped, {counts.broken} broken) to {rel_dir}/"
                )
        except (OSError, RuntimeError, ValueError) as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return

        if not self.draft and counts.implemented == 0 and counts.broken == 0:
            self._fail_session(
                session,
                "zero implemented claims executed; add implemented claims or pass --claims-draft for all-todo suites.",
            )

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> None:
        if hasattr(self.config, "workerinput"):
            workeroutput = getattr(self.config, "workeroutput", None)
            if isinstance(workeroutput, dict):
                workeroutput["pytest_claims_collected"] = sorted(self._collected_claim_nodeids)
                workeroutput["pytest_claims_initial_count"] = self._initial_claim_count
                workeroutput["pytest_claims_deselected"] = self._deselected_claim_count
                workeroutput["pytest_claims_collection_skipped"] = self._collection_skipped
            return

        if self._force_fail and session.exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED

        if self.preview_only:
            self._emit_preview(session, exitstatus)
            return

        partial_reason = self._partial_run_reason(session, exitstatus)
        if partial_reason is not None:
            if self.check_only:
                self._fail_session(session, f"cannot verify reports on a partial run ({partial_reason}).")
            else:
                self._note(f"skipped writing reports ({partial_reason}).")
            return

        self._emit_reports(session)

    def pytest_terminal_summary(
        self,
        terminalreporter: Any,
        exitstatus: pytest.ExitCode,
        config: pytest.Config,
    ) -> None:
        del exitstatus
        if hasattr(config, "workerinput"):
            return
        if not self._summary_lines and not self._summary_diff and not self._summary_preview:
            return
        if hasattr(terminalreporter, "write_sep"):
            terminalreporter.write_sep("-", "pytest-claims")
        for line in self._summary_lines:
            terminalreporter.write_line(f"pytest-claims: {line}")
        if self._summary_diff:
            for diff_line in self._summary_diff.splitlines():
                terminalreporter.write_line(diff_line)
        for label, rendered in self._summary_preview:
            terminalreporter.write_line(f"--- preview: {label} ---")
            for preview_line in rendered.rstrip("\n").splitlines():
                terminalreporter.write_line(preview_line)


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register CLI flags and typed ini options for `pytest-claims`."""
    group = parser.getgroup("claims")
    group.addoption(
        "--claims",
        action="store_true",
        default=False,
        help="Generate deterministic Markdown and JSON claim reports into --claims-dir.",
    )
    group.addoption(
        "--claims-check",
        action="store_true",
        default=False,
        help="Verify existing claim reports match without writing to disk.",
    )
    group.addoption(
        "--claims-preview",
        action="store_true",
        default=False,
        help="Print rendered Markdown claim previews to stdout without writing to disk (supports partial runs).",
    )
    group.addoption(
        "--claims-dir",
        action="store",
        default=None,
        help="Output subdirectory inside repo root for claim reports (requires --claims, --claims-check, or --claims-preview).",
    )
    group.addoption(
        "--claims-root",
        action="store",
        default=None,
        help="Subdirectory inside repo root containing claim tests (requires --claims, --claims-check, or --claims-preview).",
    )
    group.addoption(
        "--claims-draft",
        action="store_true",
        default=False,
        help="Allow clean full runs with zero implemented claims (requires --claims or --claims-check).",
    )
    parser.addini(
        "claims_root",
        "Subdirectory inside repo root containing claim tests.",
        type="string",
        default="tests/claims",
    )
    parser.addini(
        "claims_dir",
        "Output subdirectory inside repo root for claim reports.",
        type="string",
        default="claims",
    )
    parser.addini(
        "claims_formats",
        "Output formats to emit: markdown and/or json (default: both).",
        type="linelist",
        default=["markdown", "json"],
    )
    parser.addini(
        "claims_source_lines",
        "Include #L<line> source line numbers in generated Markdown and JSON reports.",
        type="bool",
        default=False,
    )
    parser.addini(
        "claims_forbid_fixtures",
        "Fixture names forbidden inside claim tests (e.g. monkeypatch).",
        type="linelist",
        default=[],
    )


def pytest_configure(config: pytest.Config) -> None:
    """Register the claim marker unconditionally and register reporting hooks only when enabled."""
    config.addinivalue_line(
        "markers",
        f"{CLAIM_MARKER}(title=None, *, id=None, status='implemented', reason=None, tags=()): mark a claim test.",
    )
    raw_claims = bool(config.getoption("--claims"))
    check_only = bool(config.getoption("--claims-check"))
    preview_only = bool(config.getoption("--claims-preview"))
    raw_dir_opt = config.getoption("--claims-dir")
    raw_root_opt = config.getoption("--claims-root")
    draft = bool(config.getoption("--claims-draft"))

    active_modes = [
        flag
        for flag, active in (
            ("--claims", raw_claims),
            ("--claims-check", check_only),
            ("--claims-preview", preview_only),
        )
        if active
    ]
    if len(active_modes) > 1:
        msg = f"{' and '.join(active_modes)} are mutually exclusive"
        raise pytest.UsageError(msg)

    enabled = bool(active_modes)
    if not enabled:
        for flag, active in (
            ("--claims-dir", raw_dir_opt is not None),
            ("--claims-root", raw_root_opt is not None),
            ("--claims-draft", draft),
        ):
            if active:
                msg = f"{flag} requires --claims, --claims-check, or --claims-preview"
                raise pytest.UsageError(msg)
    elif preview_only and draft:
        msg = "--claims-draft cannot be combined with --claims-preview"
        raise pytest.UsageError(msg)

    forbid_fixtures = _parse_forbidden_fixtures(config.getini("claims_forbid_fixtures"))

    if not config.pluginmanager.has_plugin("pytest-claims-lifecycle"):
        config.pluginmanager.register(
            _AlwaysOnLifecyclePlugin(config, reporting_enabled=enabled, forbid_fixtures=forbid_fixtures),
            name="pytest-claims-lifecycle",
        )

    if enabled and not config.pluginmanager.has_plugin("pytest-claims-reporter"):
        raw_rootpath = Path(config.rootpath)
        raw_root = str(config.getini("claims_root")) if raw_root_opt is None else str(raw_root_opt)
        raw_dir = str(config.getini("claims_dir")) if raw_dir_opt is None else str(raw_dir_opt)
        formats = _parse_claims_formats(config.getini("claims_formats"))
        try:
            claims_root = confine_subdir(raw_rootpath, raw_root, option_name="--claims-root")
            claims_dir = confine_subdir(raw_rootpath, raw_dir, option_name="--claims-dir")
        except ValueError as exc:
            raise pytest.UsageError(str(exc)) from exc
        config.pluginmanager.register(
            ClaimsReporter(
                config,
                check_only=check_only,
                preview_only=preview_only,
                draft=draft,
                claims_root=claims_root,
                claims_dir=claims_dir,
                formats=formats,
            ),
            name="pytest-claims-reporter",
        )
