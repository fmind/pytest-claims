"""Deterministic Suite"""

from __future__ import annotations

import pytest

from pytest_claims import claim


@claim
@pytest.mark.parametrize("case", ["zeta", "alpha"])
def test_cases(case: str) -> None:
    """Parametrized cases sort deterministically."""
    assert case in {"alpha", "zeta"}
