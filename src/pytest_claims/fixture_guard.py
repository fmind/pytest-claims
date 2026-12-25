"""Opt-in forbidden-fixture guard plugin using public pytest APIs only."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any, NoReturn

import pytest


class FixtureGuardPlugin:
    """Enforce `claims_forbid_fixtures` statically at collection and dynamically on setup."""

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

    @pytest.hookimpl(tryfirst=True)
    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        """Reject forbidden static, transitive, and autouse fixtures under `claims_root`."""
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
        prev = self._active_claim_nodeid
        self._active_claim_nodeid = item.nodeid
        try:
            yield
        finally:
            self._active_claim_nodeid = prev

    @pytest.hookimpl(tryfirst=True)
    def pytest_fixture_setup(
        self,
        fixturedef: pytest.FixtureDef[Any],
        request: pytest.FixtureRequest,
    ) -> None:
        """Abort when a claim dynamically sets up an uncached forbidden fixture."""
        if fixturedef.argname not in self.forbid_fixtures:
            return
        nodeid = self._active_claim_nodeid
        if nodeid is None:
            req_path = getattr(request, "path", None)
            if isinstance(req_path, Path) and self._is_under_claims_root(req_path):
                nodeid = str(getattr(request.node, "nodeid", req_path))
        if nodeid is not None:
            self._abort_forbidden_fixture(nodeid, fixturedef.argname)
