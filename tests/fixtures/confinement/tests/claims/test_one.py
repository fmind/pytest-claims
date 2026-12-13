"""Module One"""

from __future__ import annotations

from pytest_claims import claim


@claim
def test_first() -> None:
    """First claim."""
    assert True
