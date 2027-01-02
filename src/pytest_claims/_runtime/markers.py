"""Shared `@claim` mark parsing, stash keys, and compact error-line extraction."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from pytest_claims._model.models import (
    CLAIM_MARKER,
    MAX_RAW_CAPTURE_LEN,
    DeclaredStatus,
    validate_claim_id,
    validate_claim_reason,
    validate_claim_requires,
    validate_claim_status,
    validate_claim_tags,
    validate_claim_title,
)
from pytest_claims._storage.fs import confine_subdir

PARSED_MARK_KEY: pytest.StashKey[ParsedMark] = pytest.StashKey()
TODO_ITEM_KEY: pytest.StashKey[bool] = pytest.StashKey()


class ClaimsRootMatcher:
    """Lazy confined `claims_root` resolver and path-membership cache shared across session plugins."""

    def __init__(self, config: pytest.Config, *, claims_root: Path | None = None) -> None:
        """Create a shared matcher for one pytest session."""
        self.config = config
        self.raw_rootpath = Path(config.rootpath)
        self._resolved_claims_root: Path | None = claims_root.resolve() if claims_root is not None else None
        self._membership_cache: dict[Path, bool] = {}

    def get_claims_root(self) -> tuple[str, Path]:
        """Return `(raw_configured_root, confined_resolved_root)`, validating lazily on first access."""
        raw_root_opt = self.config.getoption("--claims-root")
        raw_root = str(self.config.getini("claims_root")) if raw_root_opt is None else str(raw_root_opt)
        if self._resolved_claims_root is None:
            try:
                self._resolved_claims_root = confine_subdir(self.raw_rootpath, raw_root, option_name="--claims-root")
            except ValueError as exc:
                raise pytest.UsageError(str(exc)) from exc
        return raw_root, self._resolved_claims_root

    def contains(self, path: Path) -> bool:
        """Return True when `path` resolves inside the confined `claims_root`."""
        cached = self._membership_cache.get(path)
        if cached is not None:
            return cached
        claims_root = self._resolved_claims_root
        if claims_root is None:
            _, claims_root = self.get_claims_root()
        result = path.resolve().is_relative_to(claims_root)
        self._membership_cache[path] = result
        return result


@dataclass(frozen=True, slots=True)
class ParsedMark:
    """Validated `@claim` mark metadata parsed during collection."""

    has_mark: bool
    title: str | None
    claim_id: str | None
    status: DeclaredStatus
    base_status: DeclaredStatus
    reason: str | None
    tags: tuple[str, ...]
    requires: tuple[str, ...] = ()


def _validate_single_mark(
    mark: pytest.Mark,
    nodeid: str,
) -> tuple[str | None, str | None, DeclaredStatus | None, str | None, tuple[str, ...], tuple[str, ...]]:
    if len(mark.args) > 1:
        raise pytest.UsageError(f"@claim on {nodeid} accepts at most one positional argument (title)")
    raw_title = mark.args[0] if mark.args else mark.kwargs.get("title")
    try:
        title_out = validate_claim_title(raw_title, context=nodeid)
        id_out = validate_claim_id(mark.kwargs.get("id"), context=nodeid)
        status = validate_claim_status(mark.kwargs.get("status"), context=nodeid)
        reason_out = validate_claim_reason(mark.kwargs.get("reason"), context=nodeid)
        tags = validate_claim_tags(mark.kwargs.get("tags", ()), context=nodeid)
        requires = validate_claim_requires(mark.kwargs.get("requires", ()), context=nodeid)
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc
    return title_out, id_out, status, reason_out, tags, requires


def parse_claim_mark(item: pytest.Item) -> ParsedMark:
    """Extract and validate base and per-parameter `@claim` markers on an item."""
    callspec = getattr(item, "callspec", None)
    raw_param_marks = getattr(callspec, "marks", ()) if callspec is not None else ()
    param_marks = [m for m in raw_param_marks if m.name == CLAIM_MARKER]
    param_ids = {id(m) for m in param_marks}
    base_marks = [m for m in item.iter_markers(name=CLAIM_MARKER) if id(m) not in param_ids]

    if not base_marks and not param_marks:
        return ParsedMark(
            has_mark=False,
            title=None,
            claim_id=None,
            status="implemented",
            base_status="implemented",
            reason=None,
            tags=(),
        )
    if len(base_marks) > 1:
        raise pytest.UsageError(f"Multiple @claim decorators on {item.nodeid}; use only one @claim per test")
    if len(param_marks) > 1:
        raise pytest.UsageError(f"Multiple @claim marks on parameter for {item.nodeid}; use only one per case")

    if base_marks and param_marks:
        b_title, b_id, b_status, b_reason, b_tags, b_requires = _validate_single_mark(base_marks[0], item.nodeid)
        p_title, p_id, p_status, p_reason, p_tags, p_requires = _validate_single_mark(param_marks[0], item.nodeid)
        if p_title is not None or p_id is not None or p_requires:
            raise pytest.UsageError(
                f"Per-case @claim mark on {item.nodeid} may only override status, reason, or tags "
                "(do not set title, id, or requires per parameter)"
            )
        base_status: DeclaredStatus = b_status if b_status is not None else "implemented"
        effective_status: DeclaredStatus = p_status if p_status is not None else base_status
        merged_tags = tuple(sorted(set(b_tags) | set(p_tags)))
        merged_reason = p_reason if p_reason is not None else b_reason
        return ParsedMark(
            has_mark=True,
            title=b_title,
            claim_id=b_id,
            status=effective_status,
            base_status=base_status,
            reason=merged_reason,
            tags=merged_tags,
            requires=b_requires,
        )

    active = base_marks[0] if base_marks else param_marks[0]
    title, claim_id, raw_status, reason, tags, requires = _validate_single_mark(active, item.nodeid)
    resolved_status: DeclaredStatus = raw_status if raw_status is not None else "implemented"
    return ParsedMark(
        has_mark=True,
        title=title,
        claim_id=claim_id,
        status=resolved_status,
        base_status=resolved_status,
        reason=reason,
        tags=tags,
        requires=requires,
    )


def extract_first_error_line(report: pytest.TestReport, call: pytest.CallInfo[Any]) -> str | None:
    """Return a bounded single-line summary of the failure or skip reason."""
    if call.excinfo is not None:
        exc_type = call.excinfo.typename
        exc_msg = str(call.excinfo.value)[:MAX_RAW_CAPTURE_LEN].strip()
        if exc_msg:
            first_line = exc_msg.splitlines()[0].strip()
            return first_line if exc_type in ("AssertionError", "Skipped") else f"{exc_type}: {first_line}"
        return exc_type
    longrepr = report.longrepr
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        return str(longrepr[2])[:MAX_RAW_CAPTURE_LEN].strip()
    if report.longreprtext:
        for line in report.longreprtext[:MAX_RAW_CAPTURE_LEN].splitlines():
            stripped = line.strip()
            if stripped:
                return stripped
    return None
