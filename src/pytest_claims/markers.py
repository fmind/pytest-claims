"""Shared `@claim` mark parsing, stash keys, and compact error-line extraction."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from pytest_claims.models import CLAIM_MARKER, VALID_ID_RE, DeclaredStatus

MAX_ERROR_LINE_LEN = 16_384

PARSED_MARK_KEY: pytest.StashKey[ParsedMark] = pytest.StashKey()
IN_CALL_KEY: pytest.StashKey[bool] = pytest.StashKey()
TODO_ITEM_KEY: pytest.StashKey[bool] = pytest.StashKey()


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


def _parse_mark_status(raw_status: object, nodeid: str) -> DeclaredStatus | None:
    if raw_status is None:
        return None
    if raw_status == "implemented":
        return "implemented"
    if raw_status == "todo":
        return "todo"
    if raw_status == "skipped":
        return "skipped"
    raise pytest.UsageError(f"@claim status on {nodeid} must be one of implemented, todo, skipped; got {raw_status!r}")


def _parse_mark_tags(raw_tags: object, nodeid: str) -> tuple[str, ...]:
    if not isinstance(raw_tags, (tuple, list)):
        raise pytest.UsageError(f"@claim tags on {nodeid} must be a tuple or list of non-empty strings")
    clean_tags: list[str] = []
    for tag in raw_tags:
        if not isinstance(tag, str) or not tag.strip():
            raise pytest.UsageError(f"@claim tags on {nodeid} must be a tuple or list of non-empty strings")
        clean_tags.append(tag.strip())
    return tuple(sorted(set(clean_tags)))


def _validate_single_mark(
    mark: pytest.Mark,
    nodeid: str,
) -> tuple[str | None, str | None, DeclaredStatus | None, str | None, tuple[str, ...]]:
    if len(mark.args) > 1:
        raise pytest.UsageError(f"@claim on {nodeid} accepts at most one positional argument (title)")
    raw_title = mark.args[0] if mark.args else mark.kwargs.get("title")
    title_out: str | None = None
    if raw_title is not None:
        if not isinstance(raw_title, str) or not raw_title.strip():
            raise pytest.UsageError(f"@claim title on {nodeid} must be a non-empty string")
        title_out = str(raw_title).strip()
    raw_id = mark.kwargs.get("id")
    id_out: str | None = None
    if raw_id is not None:
        if not isinstance(raw_id, str) or not VALID_ID_RE.fullmatch(raw_id):
            raise pytest.UsageError(f"@claim id on {nodeid} must match {VALID_ID_RE.pattern}, got {raw_id!r}")
        id_out = str(raw_id)
    status = _parse_mark_status(mark.kwargs.get("status"), nodeid)
    raw_reason = mark.kwargs.get("reason")
    reason_out: str | None = None
    if raw_reason is not None:
        if not isinstance(raw_reason, str):
            raise pytest.UsageError(f"@claim reason on {nodeid} must be a string")
        reason_out = str(raw_reason)
    tags = _parse_mark_tags(mark.kwargs.get("tags", ()), nodeid)
    return title_out, id_out, status, reason_out, tags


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
        b_title, b_id, b_status, b_reason, b_tags = _validate_single_mark(base_marks[0], item.nodeid)
        p_title, p_id, p_status, p_reason, p_tags = _validate_single_mark(param_marks[0], item.nodeid)
        if p_title is not None or p_id is not None:
            raise pytest.UsageError(
                f"Per-case @claim mark on {item.nodeid} may only override status, reason, or tags "
                "(do not set title or id per parameter)"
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
        )

    active = base_marks[0] if base_marks else param_marks[0]
    title, claim_id, raw_status, reason, tags = _validate_single_mark(active, item.nodeid)
    resolved_status: DeclaredStatus = raw_status if raw_status is not None else "implemented"
    return ParsedMark(
        has_mark=True,
        title=title,
        claim_id=claim_id,
        status=resolved_status,
        base_status=resolved_status,
        reason=reason,
        tags=tags,
    )


def extract_first_error_line(report: pytest.TestReport, call: pytest.CallInfo[Any]) -> str | None:
    """Return a bounded single-line summary of the failure or skip reason."""
    if call.excinfo is not None:
        exc_type = call.excinfo.typename
        exc_msg = str(call.excinfo.value).strip()
        if exc_msg:
            first_line = exc_msg.splitlines()[0].strip()[:MAX_ERROR_LINE_LEN]
            return first_line if exc_type in ("AssertionError", "Skipped") else f"{exc_type}: {first_line}"
        return exc_type
    longrepr = report.longrepr
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        return str(longrepr[2]).strip()[:MAX_ERROR_LINE_LEN]
    if report.longreprtext:
        for line in report.longreprtext.splitlines():
            stripped = line.strip()
            if stripped:
                return stripped[:MAX_ERROR_LINE_LEN]
    return None
