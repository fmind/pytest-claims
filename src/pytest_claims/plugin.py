"""Pytest11 entry point with always-on lifecycle guards and lazy reporting registration."""

from __future__ import annotations

import re
from collections.abc import Callable, Generator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, NoReturn, cast

import pytest

CLAIM_MARKER = "claims"
_VALID_FORMATS: frozenset[str] = frozenset({"json", "markdown"})
_VALID_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")

type _DeclaredStatus = Literal["implemented", "todo", "skipped"]
type _OutputFormat = Literal["json", "markdown"]

PARSED_MARK_KEY: pytest.StashKey[ParsedMark] = pytest.StashKey()
IN_CALL_KEY: pytest.StashKey[bool] = pytest.StashKey()
TODO_ITEM_KEY: pytest.StashKey[bool] = pytest.StashKey()
_TODO_SUBTEST_FAIL_KEY: pytest.StashKey[str] = pytest.StashKey()


@dataclass(frozen=True, slots=True)
class ParsedMark:
    """Validated `@claim` mark metadata parsed during collection."""

    has_mark: bool
    title: str | None
    claim_id: str | None
    status: _DeclaredStatus
    base_status: _DeclaredStatus
    reason: str | None
    tags: tuple[str, ...]


def _parse_mark_status(raw_status: object, nodeid: str) -> _DeclaredStatus | None:
    if raw_status is None:
        return None
    if raw_status == "implemented":
        return "implemented"
    if raw_status == "todo":
        return "todo"
    if raw_status == "skipped":
        return "skipped"
    raise pytest.UsageError(f"@claim status on {nodeid} must be one of implemented, todo, skipped; got {raw_status!r}")


def _parse_mark_tags(raw_tags: object, nodeid: str) -> tuple[str, ...]:
    if not isinstance(raw_tags, (tuple, list)):
        raise pytest.UsageError(f"@claim tags on {nodeid} must be a tuple or list of non-empty strings")
    clean_tags: list[str] = []
    for tag in raw_tags:
        if not isinstance(tag, str) or not tag.strip():
            raise pytest.UsageError(f"@claim tags on {nodeid} must be a tuple or list of non-empty strings")
        clean_tags.append(tag.strip())
    return tuple(sorted(set(clean_tags)))


def _validate_single_mark(
    mark: pytest.Mark,
    nodeid: str,
) -> tuple[str | None, str | None, _DeclaredStatus | None, str | None, tuple[str, ...]]:
    if len(mark.args) > 1:
        raise pytest.UsageError(f"@claim on {nodeid} accepts at most one positional argument (title)")
    raw_title = mark.args[0] if mark.args else mark.kwargs.get("title")
    title_out: str | None = None
    if raw_title is not None:
        if not isinstance(raw_title, str) or not raw_title.strip():
            raise pytest.UsageError(f"@claim title on {nodeid} must be a non-empty string")
        title_out = str(raw_title).strip()
    raw_id = mark.kwargs.get("id")
    id_out: str | None = None
    if raw_id is not None:
        if not isinstance(raw_id, str) or not _VALID_ID_RE.fullmatch(raw_id):
            raise pytest.UsageError(f"@claim id on {nodeid} must match {_VALID_ID_RE.pattern}, got {raw_id!r}")
        id_out = str(raw_id)
    status = _parse_mark_status(mark.kwargs.get("status"), nodeid)
    raw_reason = mark.kwargs.get("reason")
    reason_out: str | None = None
    if raw_reason is not None:
        if not isinstance(raw_reason, str):
            raise pytest.UsageError(f"@claim reason on {nodeid} must be a string")
        reason_out = str(raw_reason)
    tags = _parse_mark_tags(mark.kwargs.get("tags", ()), nodeid)
    return title_out, id_out, status, reason_out, tags


def parse_claim_mark(item: pytest.Item) -> ParsedMark:
    """Extract and validate base and per-parameter `@claim` markers on an item."""
    callspec = getattr(item, "callspec", None)
    raw_param_marks = getattr(callspec, "marks", ()) if callspec is not None else ()
    param_marks = [m for m in raw_param_marks if m.name == CLAIM_MARKER]
    param_ids = {id(m) for m in param_marks}
    base_marks = [m for m in item.iter_markers(name=CLAIM_MARKER) if id(m) not in param_ids]

    if not base_marks and not param_marks:
        return ParsedMark(
            has_mark=False,
            title=None,
            claim_id=None,
            status="implemented",
            base_status="implemented",
            reason=None,
            tags=(),
        )
    if len(base_marks) > 1:
        raise pytest.UsageError(f"Multiple @claim decorators on {item.nodeid}; use only one @claim per test")
    if len(param_marks) > 1:
        raise pytest.UsageError(f"Multiple @claim marks on parameter for {item.nodeid}; use only one per case")

    if base_marks and param_marks:
        b_title, b_id, b_status, b_reason, b_tags = _validate_single_mark(base_marks[0], item.nodeid)
        p_title, p_id, p_status, p_reason, p_tags = _validate_single_mark(param_marks[0], item.nodeid)
        if p_title is not None or p_id is not None:
            raise pytest.UsageError(
                f"Per-case @claim mark on {item.nodeid} may only override status, reason, or tags "
                "(do not set title or id per parameter)"
            )
        base_status: _DeclaredStatus = b_status if b_status is not None else "implemented"
        effective_status: _DeclaredStatus = p_status if p_status is not None else base_status
        merged_tags = tuple(sorted(set(b_tags) | set(p_tags)))
        merged_reason = p_reason if p_reason is not None else b_reason
        return ParsedMark(
            has_mark=True,
            title=b_title,
            claim_id=b_id,
            status=effective_status,
            base_status=base_status,
            reason=merged_reason,
            tags=merged_tags,
        )

    active = base_marks[0] if base_marks else param_marks[0]
    title, claim_id, raw_status, reason, tags = _validate_single_mark(active, item.nodeid)
    resolved_status: _DeclaredStatus = raw_status if raw_status is not None else "implemented"
    return ParsedMark(
        has_mark=True,
        title=title,
        claim_id=claim_id,
        status=resolved_status,
        base_status=resolved_status,
        reason=reason,
        tags=tags,
    )


def _check_conflicting_lifecycle_marks(item: pytest.Item, status: _DeclaredStatus) -> None:
    if status == "implemented":
        return
    conflicting = [name for name in ("skip", "skipif", "xfail") if item.get_closest_marker(name) is not None]
    if conflicting:
        joined = ", ".join(conflicting)
        raise pytest.UsageError(
            f"@claim(status={status!r}) on {item.nodeid} conflicts with explicit pytest.mark.{joined}"
        )


def _first_error_line(report: pytest.TestReport, call: pytest.CallInfo[Any]) -> str | None:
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


def _clear_todo_subtest_xpass(item: pytest.Item, call: pytest.CallInfo[Any], report: pytest.TestReport) -> None:
    if TODO_ITEM_KEY in item.stash and call.excinfo is None and report.failed and not item.config.option.runxfail:
        report.outcome = "passed"
        report.longrepr = None


def _parse_forbidden_fixtures(raw: object) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        tokens = [part.strip() for part in raw.replace(",", "\n").splitlines() if part.strip()]
    elif isinstance(raw, Sequence):
        tokens = [part.strip() for entry in raw for part in str(entry).replace(",", "\n").splitlines() if part.strip()]
    else:
        raise pytest.UsageError(
            f"Invalid claims_forbid_fixtures configuration: {raw!r}; expected list of fixture names"
        )
    return frozenset(tokens)


def _parse_claims_formats(raw: object) -> tuple[_OutputFormat, ...]:
    if raw is None:
        return ("json", "markdown")
    if isinstance(raw, str):
        tokens = [part.strip().lower() for part in raw.replace(",", "\n").splitlines() if part.strip()]
    elif isinstance(raw, Sequence):
        tokens = [str(part).strip().lower() for part in raw if str(part).strip()]
    else:
        raise pytest.UsageError(
            f"Invalid claims_formats configuration: {raw!r}; expected list of 'markdown' and/or 'json'"
        )
    if not tokens:
        raise pytest.UsageError("claims_formats must include at least one format ('markdown' or 'json')")
    unknown = sorted({t for t in tokens if t not in _VALID_FORMATS})
    if unknown:
        joined = ", ".join(repr(u) for u in unknown)
        raise pytest.UsageError(f"Invalid claims_formats value(s): {joined}; expected 'markdown' and/or 'json'")
    token_set = set(tokens)
    result: list[_OutputFormat] = []
    if "json" in token_set:
        result.append("json")
    if "markdown" in token_set:
        result.append("markdown")
    return tuple(result)


class _AlwaysOnLifecyclePlugin:
    """Lightweight always-on plugin validating `@claim` placement, forbidden fixtures, and `todo`/`subtests`."""

    def __init__(
        self,
        config: pytest.Config,
        *,
        forbid_fixtures: frozenset[str] = frozenset(),
        claims_root: Path | None = None,
    ) -> None:
        self.config = config
        self.raw_rootpath = Path(config.rootpath)
        self.forbid_fixtures = forbid_fixtures
        self._resolved_claims_root: Path | None = claims_root
        self._active_claim_nodeid: str | None = None

    def _get_claims_root(self) -> tuple[str, Path]:
        raw_root_opt = self.config.getoption("--claims-root")
        raw_root = str(self.config.getini("claims_root")) if raw_root_opt is None else str(raw_root_opt)
        if self._resolved_claims_root is None:
            from pytest_claims.storage import confine_subdir  # noqa: PLC0415 # keep plain pytest startup lightweight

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
        """Enforce placement and forbidden-fixture guards and apply `todo`/`skipped` markers."""
        del session, config
        for item in items:
            if self.forbid_fixtures:
                _, claims_root = self._get_claims_root()
                if item.path.resolve().is_relative_to(claims_root):
                    fixturenames = set(getattr(item, "fixturenames", ()))
                    forbidden = sorted(fixturenames & self.forbid_fixtures)
                    if forbidden:
                        joined = ", ".join(forbidden)
                        raise pytest.UsageError(
                            f"Claim test {item.nodeid} uses forbidden fixture(s): {joined}; "
                            "remove them or update claims_forbid_fixtures"
                        )
            parsed = parse_claim_mark(item)
            item.stash[PARSED_MARK_KEY] = parsed
            if not parsed.has_mark:
                continue
            raw_root, claims_root = self._get_claims_root()
            if not item.path.resolve().is_relative_to(claims_root):
                raise pytest.UsageError(
                    f"@claim test {item.nodeid} is outside claims root ({raw_root}); "
                    f"move it under {raw_root} or configure claims_root"
                )
            _check_conflicting_lifecycle_marks(item, parsed.status)
            if parsed.status == "todo":
                item.stash[TODO_ITEM_KEY] = True
                item.add_marker(pytest.mark.xfail(strict=True, reason=parsed.reason or "todo"))
            elif parsed.status == "skipped":
                item.add_marker(pytest.mark.skip(reason=parsed.reason or "skipped"))

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_protocol(
        self,
        item: pytest.Item,
        nextitem: pytest.Item | None,
    ) -> Generator[None, Any]:
        """Track the active claim node ID for dynamic forbidden-fixture checks."""
        del nextitem
        if not self.forbid_fixtures:
            yield
            return
        _, claims_root = self._get_claims_root()
        if not item.path.resolve().is_relative_to(claims_root):
            yield
            return
        prev = self._active_claim_nodeid
        self._active_claim_nodeid = item.nodeid
        try:
            yield
        finally:
            self._active_claim_nodeid = prev

    @staticmethod
    def _abort_forbidden_fixture(nodeid: str, fixture_name: str) -> NoReturn:
        pytest.exit(
            f"Claim test {nodeid} uses forbidden fixture(s): {fixture_name}; "
            "remove them or update claims_forbid_fixtures",
            returncode=pytest.ExitCode.USAGE_ERROR,
        )

    def _guard_request(self, request: pytest.FixtureRequest, nodeid: str) -> Callable[[], None]:
        orig = request.getfixturevalue
        forbid = self.forbid_fixtures

        def _checked_getfixturevalue(argname: str) -> Any:
            if argname in forbid:
                self._abort_forbidden_fixture(nodeid, argname)
            return orig(argname)

        cast(Any, request).getfixturevalue = _checked_getfixturevalue

        def _restore() -> None:
            cast(Any, request).getfixturevalue = orig

        return _restore

    def _maybe_guard_item_request(self, item: pytest.Item) -> Callable[[], None] | None:
        if not self.forbid_fixtures or self._active_claim_nodeid is None:
            return None
        funcargs = getattr(item, "funcargs", None)
        req = funcargs.get("request") if isinstance(funcargs, Mapping) else None
        if isinstance(req, pytest.FixtureRequest):
            return self._guard_request(req, self._active_claim_nodeid)
        return None

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_fixture_setup(
        self,
        fixturedef: pytest.FixtureDef[Any],
        request: pytest.FixtureRequest,
    ) -> Generator[None, Any]:
        """Reject forbidden fixtures resolved statically or dynamically during claim setup."""
        if not self.forbid_fixtures:
            yield
            return
        nodeid = self._active_claim_nodeid
        if nodeid is None:
            _, claims_root = self._get_claims_root()
            req_path = getattr(request, "path", None)
            if isinstance(req_path, Path) and req_path.resolve().is_relative_to(claims_root):
                nodeid = str(getattr(request.node, "nodeid", req_path))
        if nodeid is None:
            yield
            return
        if fixturedef.argname in self.forbid_fixtures:
            self._abort_forbidden_fixture(nodeid, fixturedef.argname)
        restore = self._guard_request(request, nodeid)
        try:
            yield
        finally:
            restore()

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Generator[None, Any]:
        """Own `IN_CALL_KEY` bracketing and promote failed `todo` subtests unconditionally."""
        restore_req = self._maybe_guard_item_request(item)
        try:
            if TODO_ITEM_KEY not in item.stash and not self.config.pluginmanager.has_plugin("pytest-claims-reporter"):
                yield
                return
            if _TODO_SUBTEST_FAIL_KEY in item.stash:
                del item.stash[_TODO_SUBTEST_FAIL_KEY]
            item.stash[IN_CALL_KEY] = True
            try:
                outcome = yield
            finally:
                item.stash[IN_CALL_KEY] = False
                subtest_fail = item.stash.get(_TODO_SUBTEST_FAIL_KEY, None)
                if _TODO_SUBTEST_FAIL_KEY in item.stash:
                    del item.stash[_TODO_SUBTEST_FAIL_KEY]
            if TODO_ITEM_KEY in item.stash and outcome.excinfo is None and subtest_fail is not None:
                outcome.force_exception(AssertionError(subtest_fail))
        finally:
            if restore_req is not None:
                restore_req()

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo[Any]) -> Generator[None, Any]:
        """Clear strict xpass on passing `todo` subtests and latch the first failing subtest reason."""
        outcome = yield
        if call.when != "call" or not item.stash.get(IN_CALL_KEY, False):
            return
        report = cast(pytest.TestReport, outcome.get_result())
        _clear_todo_subtest_xpass(item, call, report)
        if TODO_ITEM_KEY not in item.stash or call.excinfo is None:
            return
        if call.excinfo.errisinstance(pytest.skip.Exception) or call.excinfo.errisinstance(pytest.xfail.Exception):
            return
        if _TODO_SUBTEST_FAIL_KEY not in item.stash:
            item.stash[_TODO_SUBTEST_FAIL_KEY] = _first_error_line(report, call) or "subtest failed"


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
        raise pytest.UsageError(f"{' and '.join(active_modes)} are mutually exclusive")

    enabled = bool(active_modes)
    if not enabled:
        for flag, active in (
            ("--claims-dir", raw_dir_opt is not None),
            ("--claims-root", raw_root_opt is not None),
            ("--claims-draft", draft),
        ):
            if active:
                raise pytest.UsageError(f"{flag} requires --claims, --claims-check, or --claims-preview")
    elif preview_only and draft:
        raise pytest.UsageError("--claims-draft cannot be combined with --claims-preview")

    forbid_fixtures = _parse_forbidden_fixtures(config.getini("claims_forbid_fixtures"))
    claims_root: Path | None = None
    claims_dir: Path | None = None
    formats: tuple[_OutputFormat, ...] = ("json", "markdown")

    if enabled:
        from pytest_claims.storage import confine_subdir  # noqa: PLC0415 # avoid loading storage on plain pytest runs

        raw_rootpath = Path(config.rootpath)
        raw_root = str(config.getini("claims_root")) if raw_root_opt is None else str(raw_root_opt)
        raw_dir = str(config.getini("claims_dir")) if raw_dir_opt is None else str(raw_dir_opt)
        formats = _parse_claims_formats(config.getini("claims_formats"))
        try:
            claims_root = confine_subdir(raw_rootpath, raw_root, option_name="--claims-root")
            claims_dir = confine_subdir(raw_rootpath, raw_dir, option_name="--claims-dir")
        except ValueError as exc:
            raise pytest.UsageError(str(exc)) from exc

    if not config.pluginmanager.has_plugin("pytest-claims-lifecycle"):
        config.pluginmanager.register(
            _AlwaysOnLifecyclePlugin(
                config,
                forbid_fixtures=forbid_fixtures,
                claims_root=claims_root,
            ),
            name="pytest-claims-lifecycle",
        )

    if (
        enabled
        and claims_root is not None
        and claims_dir is not None
        and not config.pluginmanager.has_plugin("pytest-claims-reporter")
    ):
        from pytest_claims.reporter import (  # noqa: PLC0415 # avoid loading reporting stack on plain pytest runs
            ClaimsReporter,
            ReporterConfig,
        )

        config.pluginmanager.register(
            ClaimsReporter(
                config,
                ReporterConfig(
                    check_only=check_only,
                    preview_only=preview_only,
                    draft=draft,
                    claims_root=claims_root,
                    claims_dir=claims_dir,
                    formats=formats,
                    in_call_key=IN_CALL_KEY,
                    parsed_mark_key=PARSED_MARK_KEY,
                    parse_claim_mark=parse_claim_mark,
                ),
            ),
            name="pytest-claims-reporter",
        )
