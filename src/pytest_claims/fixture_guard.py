"""Opt-in forbidden-fixture guard plugin registered only when `claims_forbid_fixtures` is set."""

from __future__ import annotations

from collections.abc import Callable, Generator, Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn, cast

import pytest

_GUARD_PLUGINS: list[FixtureGuardPlugin] = []
_ORIG_GETFIXTUREVALUE: list[Callable[[pytest.FixtureRequest, str], Any]] = []
_PATCH_INSTALLED: list[bool] = [False]


def _guarded_getfixturevalue(request: pytest.FixtureRequest, argname: str) -> Any:
    req_config = getattr(request, "config", None)
    for plugin in _GUARD_PLUGINS:
        if plugin.config is req_config:
            plugin.check_dynamic_fixture(request, argname)
            break
    return _ORIG_GETFIXTUREVALUE[0](request, argname)


class FixtureGuardPlugin:
    """Enforce `claims_forbid_fixtures` statically, dynamically, and across cached fixture taint."""

    def __init__(
        self,
        config: pytest.Config,
        *,
        forbid_fixtures: frozenset[str],
        claims_root: Path | None = None,
    ) -> None:
        """Initialize the opt-in forbidden-fixture guard for one pytest session."""
        self.config = config
        self.raw_rootpath = Path(config.rootpath)
        self.forbid_fixtures = forbid_fixtures
        self._resolved_claims_root: Path | None = claims_root
        self._under_claims_root_cache: dict[Path, bool] = {}
        self._active_claim_nodeid: str | None = None
        self._fixture_setup_stack: list[pytest.FixtureDef[Any]] = []
        self._tainted_fixtures: dict[object, str] = {}

    def install_fixture_guard(self) -> None:
        """Install a config-scoped `FixtureRequest.getfixturevalue` wrapper without double-wrapping."""
        if not self.forbid_fixtures:
            return
        if self not in _GUARD_PLUGINS:
            _GUARD_PLUGINS.append(self)
        if not _PATCH_INSTALLED[0]:
            _ORIG_GETFIXTUREVALUE[:] = [pytest.FixtureRequest.getfixturevalue]
            cast(Any, pytest.FixtureRequest).getfixturevalue = _guarded_getfixturevalue
            _PATCH_INSTALLED[0] = True

    def uninstall_fixture_guard(self) -> None:
        """Remove this config's guard and restore `FixtureRequest.getfixturevalue` when not re-wrapped."""
        if self in _GUARD_PLUGINS:
            _GUARD_PLUGINS.remove(self)
        if (
            not _GUARD_PLUGINS
            and _PATCH_INSTALLED[0]
            and pytest.FixtureRequest.getfixturevalue is _guarded_getfixturevalue
        ):
            cast(Any, pytest.FixtureRequest).getfixturevalue = _ORIG_GETFIXTUREVALUE.pop()
            _PATCH_INSTALLED[0] = False

    def _get_claims_root(self) -> Path:
        if self._resolved_claims_root is None:
            from pytest_claims.fs import confine_subdir  # noqa: PLC0415 # keep startup lightweight

            raw_root_opt = self.config.getoption("--claims-root")
            raw_root = str(self.config.getini("claims_root")) if raw_root_opt is None else str(raw_root_opt)
            try:
                self._resolved_claims_root = confine_subdir(self.raw_rootpath, raw_root, option_name="--claims-root")
            except ValueError as exc:
                raise pytest.UsageError(str(exc)) from exc
        return self._resolved_claims_root

    def _is_under_claims_root(self, path: Path) -> bool:
        cached = self._under_claims_root_cache.get(path)
        if cached is not None:
            return cached
        result = path.resolve().is_relative_to(self._get_claims_root())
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
        """Reject direct forbidden fixtures on items under `claims_root` during collection."""
        del session, config
        for item in items:
            if self._is_under_claims_root(item.path):
                forbidden = sorted(set(getattr(item, "fixturenames", ())) & self.forbid_fixtures)
                if forbidden:
                    joined = ", ".join(forbidden)
                    raise pytest.UsageError(
                        f"Claim test {item.nodeid} uses forbidden fixture(s): {joined}; "
                        "remove them or update claims_forbid_fixtures"
                    )

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_protocol(
        self,
        item: pytest.Item,
        nextitem: pytest.Item | None,
    ) -> Generator[None, Any]:
        """Track the active claim node ID across setup, call, subtests, and teardown."""
        del nextitem
        if not self._is_under_claims_root(item.path):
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

    def pytest_unconfigure(self, config: pytest.Config) -> None:
        """Restore `FixtureRequest.getfixturevalue` when this session tears down."""
        del config
        self.uninstall_fixture_guard()
