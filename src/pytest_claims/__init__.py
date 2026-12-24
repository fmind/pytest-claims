"""Turn pytest acceptance specs into deterministic Markdown and JSON claim reports."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pytest_claims.api import MaskedValue, RecordValue, claim, masked, record, step
    from pytest_claims.models import SCHEMA_VERSION


def schema_path() -> Path:
    """Return the path to the packaged Draft 2020-12 JSON Schema (`schemas/v1.json`)."""
    return Path(__file__).resolve().parent / "schemas" / "v1.json"


_LAZY_EXPORTS: dict[str, str] = {
    "MaskedValue": "pytest_claims.api",
    "RecordValue": "pytest_claims.api",
    "SCHEMA_VERSION": "pytest_claims.models",
    "claim": "pytest_claims.api",
    "masked": "pytest_claims.api",
    "record": "pytest_claims.api",
    "step": "pytest_claims.api",
}


def __getattr__(name: str) -> object:
    module_name = _LAZY_EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib  # noqa: PLC0415 # PEP 562 lazy re-export keeps import pytest_claims fast

    value: object = getattr(importlib.import_module(module_name), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted([*globals(), *__all__])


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
