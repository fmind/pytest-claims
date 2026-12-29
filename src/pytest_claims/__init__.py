"""Turn pytest acceptance specs into deterministic Markdown and JSON claim reports."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from pytest_claims.api import MaskedValue, RecordValue, claim, masked, record, step
from pytest_claims.models import SCHEMA_VERSION

if TYPE_CHECKING:
    __version__: str

logging.getLogger(__name__).addHandler(logging.NullHandler())


def __getattr__(name: str) -> str:
    """Resolve package version lazily so normal imports skip `importlib.metadata`."""
    if name == "__version__":
        from importlib.metadata import version  # noqa: PLC0415 # keep bare import free of importlib.metadata

        return version("pytest-claims")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def schema_path() -> Path:
    """Return the path to the packaged Draft 2020-12 JSON Schema (`schemas/v2.json`)."""
    return Path(__file__).resolve().parent / "schemas" / "v2.json"


__all__ = [
    "SCHEMA_VERSION",
    "MaskedValue",
    "RecordValue",
    "__version__",
    "claim",
    "masked",
    "record",
    "schema_path",
    "step",
]
