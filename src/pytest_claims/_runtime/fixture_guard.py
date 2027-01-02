"""Opt-in forbidden-fixture guard plugin using public pytest APIs only."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any, NoReturn

import pytest

from pytest_claims._runtime.markers import ClaimsRootMatcher


class FixtureGuardPlugin:
    """Enforce `claims_forbid_fixtures` statically at collection and dynamically on setup."""

    def __init__(
        self,
        config: pytest.Config,
        *,
        forbid_fixtures: frozenset[str],
        root_matcher: ClaimsRootMatcher | None = None,
        claims_root: Path | None = None,
    ) -> None:
        """Initialize the opt-in forbidden-fixture guard for one pytest session."""
        self.config = config
        self.forbid_fixtures = forbid_fixtures
        self._root_matcher = root_matcher or ClaimsRootMatcher(config, claims_root=claims_root)
        self._active_claim_nodeid: str | None = None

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
            if self._root_matcher.contains(item.path):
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
        if not self._root_matcher.contains(item.path):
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
            if isinstance(req_path, Path) and self._root_matcher.contains(req_path):
                nodeid = str(getattr(request.node, "nodeid", req_path))
        if nodeid is not None:
            self._abort_forbidden_fixture(nodeid, fixturedef.argname)
