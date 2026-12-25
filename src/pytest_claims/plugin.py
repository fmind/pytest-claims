"""Pytest11 entry point with always-on lifecycle guards and lazy reporting registration."""

from __future__ import annotations

from collections.abc import Callable, Generator, Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn, cast

import pytest

from pytest_claims.markers import (
    IN_CALL_KEY,
    PARSED_MARK_KEY,
    TODO_ITEM_KEY,
    extract_first_error_line,
    parse_claim_mark,
)
from pytest_claims.models import CLAIM_MARKER, VALID_FORMATS, DeclaredStatus, OutputFormat

_TODO_SUBTEST_FAIL_KEY: pytest.StashKey[str] = pytest.StashKey()
_GUARD_PLUGINS: list[_AlwaysOnLifecyclePlugin] = []
_ORIG_GETFIXTUREVALUE: list[Callable[[pytest.FixtureRequest, str], Any]] = []


def _check_conflicting_lifecycle_marks(item: pytest.Item, status: DeclaredStatus) -> None:
    if status == "implemented":
        return
    conflicting = [name for name in ("skip", "skipif", "xfail") if item.get_closest_marker(name) is not None]
    if conflicting:
        joined = ", ".join(conflicting)
        raise pytest.UsageError(
            f"@claim(status={status!r}) on {item.nodeid} conflicts with explicit pytest.mark.{joined}"
        )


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


def _parse_claims_formats(raw: object) -> tuple[OutputFormat, ...]:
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
    unknown = sorted({t for t in tokens if t not in VALID_FORMATS})
    if unknown:
        joined = ", ".join(repr(u) for u in unknown)
        raise pytest.UsageError(f"Invalid claims_formats value(s): {joined}; expected 'markdown' and/or 'json'")
    token_set = set(tokens)
    result: list[OutputFormat] = []
    if "json" in token_set:
        result.append("json")
    if "markdown" in token_set:
        result.append("markdown")
    return tuple(result)


def _guarded_getfixturevalue(request: pytest.FixtureRequest, argname: str) -> Any:
    req_config = getattr(request, "config", None)
    for plugin in _GUARD_PLUGINS:
        if plugin.config is req_config:
            plugin.check_dynamic_fixture(request, argname)
            break
    return _ORIG_GETFIXTUREVALUE[0](request, argname)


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
        self._under_claims_root_cache: dict[Path, bool] = {}
        self._active_claim_nodeid: str | None = None
        self._fixture_setup_stack: list[pytest.FixtureDef[Any]] = []
        self._tainted_fixtures: dict[object, str] = {}

    def install_fixture_guard(self) -> None:
        """Install a config-scoped `FixtureRequest.getfixturevalue` wrapper when forbidden fixtures exist."""
        if not self.forbid_fixtures:
            return
        if self not in _GUARD_PLUGINS:
            _GUARD_PLUGINS.append(self)
        if not _ORIG_GETFIXTUREVALUE:
            _ORIG_GETFIXTUREVALUE.append(pytest.FixtureRequest.getfixturevalue)
            cast(Any, pytest.FixtureRequest).getfixturevalue = _guarded_getfixturevalue

    def uninstall_fixture_guard(self) -> None:
        """Remove this config's guard and restore `FixtureRequest.getfixturevalue` when safe."""
        if self in _GUARD_PLUGINS:
            _GUARD_PLUGINS.remove(self)
        if (
            not _GUARD_PLUGINS
            and _ORIG_GETFIXTUREVALUE
            and pytest.FixtureRequest.getfixturevalue is _guarded_getfixturevalue
        ):
            cast(Any, pytest.FixtureRequest).getfixturevalue = _ORIG_GETFIXTUREVALUE.pop()

    def _get_claims_root(self) -> tuple[str, Path]:
        raw_root_opt = self.config.getoption("--claims-root")
        raw_root = str(self.config.getini("claims_root")) if raw_root_opt is None else str(raw_root_opt)
        if self._resolved_claims_root is None:
            from pytest_claims.fs import confine_subdir  # noqa: PLC0415 # keep plain pytest startup lightweight

            try:
                self._resolved_claims_root = confine_subdir(self.raw_rootpath, raw_root, option_name="--claims-root")
            except ValueError as exc:
                raise pytest.UsageError(str(exc)) from exc
        return raw_root, self._resolved_claims_root

    def _is_under_claims_root(self, path: Path) -> bool:
        cached = self._under_claims_root_cache.get(path)
        if cached is not None:
            return cached
        _, claims_root = self._get_claims_root()
        result = path.resolve().is_relative_to(claims_root)
        self._under_claims_root_cache[path] = result
        return result

    @staticmethod
    def _abort_forbidden_fixture(nodeid: str, fixture_name: str) -> NoReturn:
        pytest.exit(
            f"Claim test {nodeid} uses forbidden fixture(s): {fixture_name}; "
            "remove them or update claims_forbid_fixtures",
            returncode=pytest.ExitCode.USAGE_ERROR,
        )

    def _get_all_defs(self, argname: str, node: object, fm: object) -> Sequence[object] | None:
        name2defs = getattr(getattr(node, "_fixtureinfo", None), "name2fixturedefs", None)
        if isinstance(name2defs, Mapping):
            defs = name2defs.get(argname)
            if isinstance(defs, Sequence) and not isinstance(defs, (str, bytes)) and defs:
                return defs
        getfixturedefs = getattr(fm, "getfixturedefs", None)
        if callable(getfixturedefs):
            extra_defs = getfixturedefs(argname, node)
            if isinstance(extra_defs, Sequence) and not isinstance(extra_defs, (str, bytes)) and extra_defs:
                return extra_defs
        return None

    def _lookup_dep(
        self,
        dep: str,
        fdef: object,
        node: object,
        fm: object,
        shadow_defs: Sequence[object] | None,
    ) -> tuple[object, Sequence[object]] | None:
        if dep == getattr(fdef, "argname", None):
            all_defs = shadow_defs if shadow_defs is not None else self._get_all_defs(dep, node, fm)
            if not all_defs:
                return None
            for idx, candidate in enumerate(all_defs):
                if candidate is fdef:
                    return (all_defs[idx - 1], all_defs[:idx]) if idx > 0 else None
            return None
        dep_defs = self._get_all_defs(dep, node, fm)
        return (dep_defs[-1], dep_defs) if dep_defs else None

    def _find_tainted_transitive(
        self,
        fdef: object,
        node: object,
        fm: object,
        seen: set[object],
        shadow_defs: Sequence[object] | None = None,
    ) -> str | None:
        if fdef in seen:
            return None
        seen.add(fdef)
        argname = getattr(fdef, "argname", None)
        if isinstance(argname, str) and argname in self.forbid_fixtures:
            return argname
        if (bad := self._tainted_fixtures.get(fdef)) is not None:
            return bad
        argnames = getattr(fdef, "argnames", ())
        if isinstance(argnames, Sequence) and not isinstance(argnames, (str, bytes)):
            for dep in argnames:
                if not isinstance(dep, str):
                    continue
                if dep in self.forbid_fixtures:
                    return dep
                if (resolved := self._lookup_dep(dep, fdef, node, fm, shadow_defs)) is not None:
                    dep_fdef, dep_shadow = resolved
                    if (
                        bad := self._find_tainted_transitive(dep_fdef, node, fm, seen, shadow_defs=dep_shadow)
                    ) is not None:
                        return bad
        return None

    def _resolve_tainted_name(self, request: pytest.FixtureRequest, argname: str) -> str | None:
        if argname in self.forbid_fixtures:
            return argname
        node = getattr(request, "_pyfuncitem", None) or getattr(request, "node", None)
        fm = getattr(request, "_fixturemanager", None)
        all_defs = self._get_all_defs(argname, node, fm) if node is not None else None
        if not all_defs:
            return None
        target_fdef, target_shadow = all_defs[-1], all_defs
        if getattr(request, "fixturename", None) == argname:
            top = self._fixture_setup_stack[-1] if self._fixture_setup_stack else None
            current_fdef = top if getattr(top, "argname", None) == argname else getattr(request, "_fixturedef", None)
            if current_fdef is not None:
                resolved = self._lookup_dep(argname, current_fdef, node, fm, all_defs)
                if resolved is None:
                    return None
                target_fdef, target_shadow = resolved
            elif len(all_defs) > 1:
                target_fdef, target_shadow = all_defs[-2], all_defs[:-1]
        return self._find_tainted_transitive(target_fdef, node, fm, set(), shadow_defs=target_shadow)

    def _taint_setup_stack(self, forbidden_name: str) -> None:
        for fdef in self._fixture_setup_stack:
            self._tainted_fixtures.setdefault(fdef, forbidden_name)

    def check_dynamic_fixture(self, request: pytest.FixtureRequest, argname: str) -> None:
        """Reject dynamic `getfixturevalue()` on claims and taint enclosing higher-scope fixtures on unit tests."""
        bad_name = self._resolve_tainted_name(request, argname)
        if bad_name is None:
            return
        if self._active_claim_nodeid is not None:
            self._abort_forbidden_fixture(self._active_claim_nodeid, bad_name)
        self._taint_setup_stack(bad_name)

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
            if self.forbid_fixtures and self._is_under_claims_root(item.path):
                forbidden = sorted(set(getattr(item, "fixturenames", ())) & self.forbid_fixtures)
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
            raw_root, _ = self._get_claims_root()
            if not self._is_under_claims_root(item.path):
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
        """Track the active claim node ID across setup, call, subtests, and teardown."""
        del nextitem
        if not self.forbid_fixtures or not self._is_under_claims_root(item.path):
            yield
            return
        fixtureinfo = getattr(item, "_fixtureinfo", None)
        name2defs = getattr(fixtureinfo, "name2fixturedefs", None)
        fm = getattr(getattr(item, "session", None), "_fixturemanager", None)
        if isinstance(name2defs, Mapping):
            seen: set[object] = set()
            for defs in name2defs.values():
                if not isinstance(defs, Sequence) or isinstance(defs, (str, bytes)) or not defs:
                    continue
                if (bad := self._find_tainted_transitive(defs[-1], item, fm, seen, shadow_defs=defs)) is not None:
                    self._abort_forbidden_fixture(item.nodeid, bad)
        prev = self._active_claim_nodeid
        self._active_claim_nodeid = item.nodeid
        try:
            yield
        finally:
            self._active_claim_nodeid = prev

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_fixture_setup(
        self,
        fixturedef: pytest.FixtureDef[Any],
        request: pytest.FixtureRequest,
    ) -> Generator[None, Any]:
        """Reject forbidden or tainted fixtures on claims and propagate taint across higher-scope setups."""
        if not self.forbid_fixtures:
            yield
            return
        nodeid = self._active_claim_nodeid
        if nodeid is None:
            req_path = getattr(request, "path", None)
            if isinstance(req_path, Path) and self._is_under_claims_root(req_path):
                nodeid = str(getattr(request.node, "nodeid", req_path))
        target_node = getattr(request, "_pyfuncitem", None) or request.node
        fm = getattr(request, "_fixturemanager", None)
        shadow = self._get_all_defs(fixturedef.argname, target_node, fm)
        bad_name = self._find_tainted_transitive(fixturedef, target_node, fm, set(), shadow_defs=shadow)
        if bad_name is not None:
            if nodeid is not None:
                self._abort_forbidden_fixture(nodeid, bad_name)
            self._tainted_fixtures.setdefault(fixturedef, bad_name)
            self._taint_setup_stack(bad_name)
        self._fixture_setup_stack.append(fixturedef)
        try:
            yield
        finally:
            self._fixture_setup_stack.pop()

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Generator[None, Any]:
        """Own `IN_CALL_KEY` bracketing and promote failed `todo` subtests unconditionally."""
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

    # tryfirst=True ensures post-yield runs after `_pytest.skipping.pytest_runtest_makereport`.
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
            item.stash[_TODO_SUBTEST_FAIL_KEY] = extract_first_error_line(report, call) or "subtest failed"

    def pytest_unconfigure(self, config: pytest.Config) -> None:
        """Restore `FixtureRequest.getfixturevalue` when this session tears down."""
        del config
        self.uninstall_fixture_guard()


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
        "claims_root", "Subdirectory inside repo root containing claim tests.", type="string", default="tests/claims"
    )
    parser.addini(
        "claims_dir", "Output subdirectory inside repo root for claim reports.", type="string", default="claims"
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


def _validate_cli_modes(config: pytest.Config) -> tuple[bool, bool, bool, bool]:
    raw_claims = bool(config.getoption("--claims"))
    check_only = bool(config.getoption("--claims-check"))
    preview_only = bool(config.getoption("--claims-preview"))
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
    if not active_modes:
        for flag, opt in (("--claims-dir", "--claims-dir"), ("--claims-root", "--claims-root")):
            if config.getoption(opt) is not None:
                raise pytest.UsageError(f"{flag} requires --claims, --claims-check, or --claims-preview")
        if draft:
            raise pytest.UsageError("--claims-draft requires --claims or --claims-check")
    elif preview_only and draft:
        raise pytest.UsageError("--claims-draft cannot be combined with --claims-preview")
    return bool(active_modes), check_only, preview_only, draft


def pytest_configure(config: pytest.Config) -> None:
    """Register the claim marker unconditionally and register reporting hooks only when enabled."""
    config.addinivalue_line(
        "markers",
        f"{CLAIM_MARKER}(title=None, *, id=None, status='implemented', reason=None, tags=()): mark a claim test.",
    )
    enabled, check_only, preview_only, draft = _validate_cli_modes(config)
    raw_dir_opt = config.getoption("--claims-dir")
    raw_root_opt = config.getoption("--claims-root")

    forbid_fixtures = _parse_forbidden_fixtures(config.getini("claims_forbid_fixtures"))
    claims_root: Path | None = None
    claims_dir: Path | None = None
    formats: tuple[OutputFormat, ...] = ("json", "markdown")

    if enabled:
        from pytest_claims.fs import confine_subdir  # noqa: PLC0415 # avoid loading fs on plain pytest runs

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
        lifecycle = _AlwaysOnLifecyclePlugin(config, forbid_fixtures=forbid_fixtures, claims_root=claims_root)
        lifecycle.install_fixture_guard()
        config.pluginmanager.register(lifecycle, name="pytest-claims-lifecycle")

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
                ),
            ),
            name="pytest-claims-reporter",
        )
