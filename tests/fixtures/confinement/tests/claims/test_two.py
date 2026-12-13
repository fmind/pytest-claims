"""Module Two"""

from __future__ import annotations

from pytest_claims import claim


@claim
def test_second() -> None:
    """Second claim."""
    assert True
