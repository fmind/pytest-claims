"""Turn pytest acceptance specs into deterministic Markdown and JSON claim reports."""

from __future__ import annotations

from pathlib import Path

from pytest_claims.api import RecordValue, claim, masked, record, step
from pytest_claims.models import SCHEMA_VERSION
from pytest_claims.sanitize import MaskedValue


def schema_path() -> Path:
    """Return the path to the packaged Draft 2020-12 JSON Schema (`schemas/v1.json`)."""
    return Path(__file__).resolve().parent / "schemas" / "v1.json"


__all__ = [
    "SCHEMA_VERSION",
    "MaskedValue",
    "RecordValue",
    "claim",
    "masked",
    "record",
    "schema_path",
    "step",
]
