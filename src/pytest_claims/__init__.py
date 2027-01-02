"""Turn pytest black-box acceptance tests into deterministic living specifications, grounded Mermaid diagrams, and JSON reports."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from pytest_claims._model.models import SCHEMA_VERSION
from pytest_claims._storage.diff import ClaimDiffEntry, SemanticDiff, diff_dirs
from pytest_claims._views.api import MaskedValue, RecordValue, claim, masked, record, step
from pytest_claims._views.entities import (
    KEY_PK,
    KEY_UK,
    Entity,
    EntityConstraint,
    EntityKey,
    Relationship,
    constrain,
    key,
    rel,
)
from pytest_claims._views.rules import Rule, accept, reject, rules
from pytest_claims._views.views import (
    INBOUND,
    OUTBOUND,
    STORE,
    Boundary,
    CallDone,
    SequenceRecorder,
    StateMachine,
    StateObserver,
    System,
    sequence,
)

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
    """Return the path to the packaged Draft 2020-12 JSON Schema (`schemas/v4.json`)."""
    return Path(__file__).resolve().parent / "schemas" / "v4.json"


__all__ = [
    "INBOUND",
    "KEY_PK",
    "KEY_UK",
    "OUTBOUND",
    "SCHEMA_VERSION",
    "STORE",
    "Boundary",
    "CallDone",
    "ClaimDiffEntry",
    "Entity",
    "EntityConstraint",
    "EntityKey",
    "MaskedValue",
    "RecordValue",
    "Relationship",
    "Rule",
    "SemanticDiff",
    "SequenceRecorder",
    "StateMachine",
    "StateObserver",
    "System",
    "__version__",
    "accept",
    "claim",
    "constrain",
    "diff_dirs",
    "key",
    "masked",
    "record",
    "reject",
    "rel",
    "rules",
    "schema_path",
    "sequence",
    "step",
]
