"""Pytest11 entry point with always-on lifecycle guards and lazy reporting registration."""

from __future__ import annotations

from collections.abc import Generator, Sequence
from pathlib import Path
from typing import Any, Literal, cast

import pytest

from pytest_claims.markers import PARSED_MARK_KEY, TODO_ITEM_KEY, extract_first_error_line, parse_claim_mark
from pytest_claims.models import CLAIM_MARKER, DeclaredStatus

type PreviewFormat = Literal["markdown", "json"]

_TODO_IN_CALL_KEY: pytest.StashKey[bool] = pytest.StashKey()
_TODO_SUBTEST_FAIL_KEY: pytest.StashKey[str] = pytest.StashKey()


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


def _split_ini_tokens(raw: object, *, option_name: str, expected: str) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [part.strip() for part in raw.replace(",", "\n").splitlines() if part.strip()]
    if isinstance(raw, Sequence):
        return [part.strip() for entry in raw for part in str(entry).replace(",", "\n").splitlines() if part.strip()]
    raise pytest.UsageError(f"Invalid {option_name} configuration: {raw!r}; expected {expected}")


def _parse_forbidden_fixtures(raw: object) -> frozenset[str]:
    return frozenset(_split_ini_tokens(raw, option_name="claims_forbid_fixtures", expected="list of fixture names"))


class _AlwaysOnLifecyclePlugin:
    """Lightweight always-on plugin validating `@claim` placement and `todo`/`subtests` semantics."""

    def __init__(self, config: pytest.Config, *, claims_root: Path | None = None) -> None:
        self.config = config
        self.raw_rootpath = Path(config.rootpath)
        self._resolved_claims_root: Path | None = claims_root
        self._under_claims_root_cache: dict[Path, bool] = {}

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

    @pytest.hookimpl(tryfirst=True)
    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        """Enforce placement guards and apply `todo`/`skipped` markers."""
        del session, config
        for item in items:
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

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Generator[None, Any]:
        """Promote failed `todo` subtests unconditionally without coupling to the reporter."""
        if TODO_ITEM_KEY not in item.stash:
            yield
            return
        if _TODO_SUBTEST_FAIL_KEY in item.stash:
            del item.stash[_TODO_SUBTEST_FAIL_KEY]
        item.stash[_TODO_IN_CALL_KEY] = True
        try:
            outcome = yield
        finally:
            item.stash[_TODO_IN_CALL_KEY] = False
            subtest_fail = item.stash.get(_TODO_SUBTEST_FAIL_KEY, None)
            if _TODO_SUBTEST_FAIL_KEY in item.stash:
                del item.stash[_TODO_SUBTEST_FAIL_KEY]
        if outcome.excinfo is None and subtest_fail is not None:
            outcome.force_exception(AssertionError(subtest_fail))

    # tryfirst=True ensures post-yield runs after `_pytest.skipping.pytest_runtest_makereport`.
    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo[Any]) -> Generator[None, Any]:
        """Clear strict xpass on passing `todo` subtests and latch the first failing subtest reason."""
        outcome = yield
        if call.when != "call" or not item.stash.get(_TODO_IN_CALL_KEY, False):
            return
        report = cast(pytest.TestReport, outcome.get_result())
        _clear_todo_subtest_xpass(item, call, report)
        if call.excinfo is None:
            return
        if call.excinfo.errisinstance(pytest.skip.Exception) or call.excinfo.errisinstance(pytest.xfail.Exception):
            return
        if _TODO_SUBTEST_FAIL_KEY not in item.stash:
            item.stash[_TODO_SUBTEST_FAIL_KEY] = extract_first_error_line(report, call) or "subtest failed"


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(
    early_config: pytest.Config,
    parser: pytest.Parser,
    args: list[str],
) -> None:
    """Rewrite bare `--claims-preview` to `--claims-preview=markdown` unless followed by a format."""
    del early_config, parser
    for idx, arg in enumerate(args):
        if arg == "--":
            break
        if arg == "--claims-preview":
            next_arg = args[idx + 1] if idx + 1 < len(args) else None
            if next_arg is None or next_arg.lower() not in ("markdown", "json"):
                args[idx] = "--claims-preview=markdown"


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register CLI flags and typed ini options for `pytest-claims`."""
    group = parser.getgroup("claims")
    group.addoption(
        "--claims",
        action="store_true",
        default=False,
        help="Generate deterministic JSON and Markdown claim reports into --claims-dir.",
    )
    group.addoption(
        "--claims-check",
        action="store_true",
        default=False,
        help="Verify existing claim reports match without writing to disk.",
    )
    group.addoption(
        "--claims-preview",
        nargs="?",
        const="markdown",
        default=None,
        metavar="FORMAT",
        help="Print rendered claim previews (markdown or json) to stdout without writing to disk.",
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
        "claims_markdown",
        "Emit Markdown living specifications alongside JSON reports (default: true).",
        type="bool",
        default=True,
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


def _parse_preview_format(raw: object) -> PreviewFormat | None:
    if raw is None:
        return None
    normalized = str(raw).strip().lower()
    if normalized == "markdown":
        return "markdown"
    if normalized == "json":
        return "json"
    raise pytest.UsageError(f"Invalid --claims-preview format {raw!r}; expected 'markdown' or 'json'")


def _validate_cli_modes(config: pytest.Config) -> tuple[bool, bool, PreviewFormat | None, bool]:
    raw_claims = bool(config.getoption("--claims"))
    check_only = bool(config.getoption("--claims-check"))
    preview_format = _parse_preview_format(config.getoption("--claims-preview"))
    draft = bool(config.getoption("--claims-draft"))
    active_modes = [
        flag
        for flag, active in (
            ("--claims", raw_claims),
            ("--claims-check", check_only),
            ("--claims-preview", preview_format is not None),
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
    elif preview_format is not None and draft:
        raise pytest.UsageError("--claims-draft cannot be combined with --claims-preview")
    return bool(active_modes), check_only, preview_format, draft


def pytest_configure(config: pytest.Config) -> None:
    """Register the claim marker unconditionally and register optional plugins only when enabled."""
    config.addinivalue_line(
        "markers",
        f"{CLAIM_MARKER}(title=None, *, id=None, status='implemented', reason=None, tags=()): mark a claim test.",
    )
    enabled, check_only, preview_format, draft = _validate_cli_modes(config)
    raw_dir_opt = config.getoption("--claims-dir")
    raw_root_opt = config.getoption("--claims-root")

    forbid_fixtures = _parse_forbidden_fixtures(config.getini("claims_forbid_fixtures"))
    claims_root: Path | None = None
    claims_dir: Path | None = None
    markdown = bool(config.getini("claims_markdown"))

    if enabled:
        from pytest_claims.fs import confine_subdir  # noqa: PLC0415 # avoid loading fs on plain pytest runs

        raw_rootpath = Path(config.rootpath)
        raw_root = str(config.getini("claims_root")) if raw_root_opt is None else str(raw_root_opt)
        raw_dir = str(config.getini("claims_dir")) if raw_dir_opt is None else str(raw_dir_opt)
        try:
            claims_root = confine_subdir(raw_rootpath, raw_root, option_name="--claims-root")
            claims_dir = confine_subdir(raw_rootpath, raw_dir, option_name="--claims-dir")
        except ValueError as exc:
            raise pytest.UsageError(str(exc)) from exc

    if not config.pluginmanager.has_plugin("pytest-claims-lifecycle"):
        lifecycle = _AlwaysOnLifecyclePlugin(config, claims_root=claims_root)
        config.pluginmanager.register(lifecycle, name="pytest-claims-lifecycle")

    if forbid_fixtures and not config.pluginmanager.has_plugin("pytest-claims-fixture-guard"):
        from pytest_claims.fixture_guard import (  # noqa: PLC0415 # avoid loading guard unless configured
            FixtureGuardPlugin,
        )

        guard = FixtureGuardPlugin(config, forbid_fixtures=forbid_fixtures, claims_root=claims_root)
        config.pluginmanager.register(guard, name="pytest-claims-fixture-guard")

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
                    preview_format=preview_format,
                    draft=draft,
                    claims_root=claims_root,
                    claims_dir=claims_dir,
                    markdown=markdown,
                ),
            ),
            name="pytest-claims-reporter",
        )
