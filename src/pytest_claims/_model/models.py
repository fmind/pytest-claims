"""Frozen data models for deterministic Markdown and JSON claim reports."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal, override

SCHEMA_VERSION = 4
CLAIM_MARKER = "claims"
MAX_RAW_CAPTURE_LEN = 4096
MAX_REQUIRES_PER_CLAIM = 32

DeclaredStatus = Literal["implemented", "todo", "skipped"]
ClaimStatus = Literal["implemented", "todo", "skipped", "broken"]
StepStatus = Literal["passed", "failed", "skipped"]
DiagramKind = Literal["boundaries", "entities", "packages", "sequences", "states"]

STATUS_SEVERITY: dict[ClaimStatus, int] = {
    "implemented": 0,
    "skipped": 1,
    "todo": 2,
    "broken": 3,
}

VALID_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
VALID_SLUG_RE = re.compile(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\Z")
RESERVED_SLUGS: frozenset[str] = frozenset({"context", "diagrams", "index", "readme", "requirements"})

type JsonScalar = bool | int | float | str | None
type JsonValue = JsonScalar | list[JsonValue] | dict[str, JsonValue]


def coerce_json_value(raw: object) -> JsonValue:
    """Coerce untrusted primitive payloads into JSON-safe values."""
    if raw is None or isinstance(raw, (bool, int, float, str)):
        return raw
    if isinstance(raw, list):
        return [coerce_json_value(item) for item in raw]
    if isinstance(raw, Mapping):
        return {str(k): coerce_json_value(v) for k, v in raw.items()}
    return str(raw)


def worst_status(statuses: Iterable[ClaimStatus]) -> ClaimStatus:
    """Return the highest-severity claim status using broken > todo > skipped > implemented."""
    result: ClaimStatus = "implemented"
    for status in statuses:
        if STATUS_SEVERITY[status] > STATUS_SEVERITY[result]:
            result = status
    return result


def validate_claim_title(raw_title: object, *, context: str | None = None) -> str | None:
    """Validate and normalize an optional `@claim` title string."""
    if raw_title is None:
        return None
    if not isinstance(raw_title, str) or not raw_title.strip():
        msg = (
            f"@claim title on {context} must be a non-empty string"
            if context is not None
            else f"Invalid claim title {raw_title!r}; must be a non-empty string"
        )
        raise ValueError(msg)
    return raw_title.strip()


def validate_claim_id(raw_id: object, *, context: str | None = None) -> str | None:
    """Validate an optional `@claim` identifier against `VALID_ID_RE`."""
    if raw_id is None:
        return None
    if not isinstance(raw_id, str) or not VALID_ID_RE.fullmatch(raw_id):
        msg = (
            f"@claim id on {context} must match {VALID_ID_RE.pattern}, got {raw_id!r}"
            if context is not None
            else f"Invalid claim id {raw_id!r}; must match {VALID_ID_RE.pattern}"
        )
        raise ValueError(msg)
    return raw_id


def validate_claim_status(raw_status: object, *, context: str | None = None) -> DeclaredStatus | None:
    """Validate an optional declared `@claim` lifecycle status."""
    if raw_status is None:
        return None
    if raw_status == "implemented":
        return "implemented"
    if raw_status == "todo":
        return "todo"
    if raw_status == "skipped":
        return "skipped"
    msg = (
        f"@claim status on {context} must be one of implemented, todo, skipped; got {raw_status!r}"
        if context is not None
        else f"Invalid claim status {raw_status!r}; expected one of: implemented, todo, skipped"
    )
    raise ValueError(msg)


def validate_claim_reason(raw_reason: object, *, context: str | None = None) -> str | None:
    """Validate an optional `@claim` reason string."""
    if raw_reason is None:
        return None
    if not isinstance(raw_reason, str):
        msg = (
            f"@claim reason on {context} must be a string"
            if context is not None
            else f"Invalid claim reason {raw_reason!r}; must be a string"
        )
        raise ValueError(msg)  # noqa: TRY004 # preserve ValueError contract for @claim API
    return raw_reason


def validate_claim_tags(raw_tags: object, *, context: str | None = None) -> tuple[str, ...]:
    """Validate and sort `@claim` tags from a tuple or list of non-empty strings."""
    msg = (
        f"@claim tags on {context} must be a tuple or list of non-empty strings"
        if context is not None
        else "Invalid claim tags; must be a tuple or list of non-empty strings"
    )
    if not isinstance(raw_tags, (tuple, list)):
        raise ValueError(msg)  # noqa: TRY004 # preserve ValueError contract for @claim API
    clean_tags: list[str] = []
    for tag in raw_tags:
        if not isinstance(tag, str) or not tag.strip():
            raise ValueError(msg)
        clean_tags.append(tag.strip())
    return tuple(sorted(set(clean_tags)))


def validate_claim_requires(raw_requires: object, *, context: str | None = None) -> tuple[str, ...]:
    """Validate and sort `@claim` prerequisite IDs from a tuple or list of valid claim IDs."""
    msg = (
        f"@claim requires on {context} must be a tuple or list of valid claim IDs"
        if context is not None
        else "Invalid claim requires; must be a tuple or list of valid claim IDs"
    )
    if not isinstance(raw_requires, (tuple, list)):
        raise ValueError(msg)  # noqa: TRY004 # preserve ValueError contract for @claim API
    clean_ids: list[str] = []
    for req in raw_requires:
        if not isinstance(req, str) or not VALID_ID_RE.fullmatch(req):
            raise ValueError(msg)
        clean_ids.append(req)
    unique = tuple(sorted(set(clean_ids)))
    if len(unique) > MAX_REQUIRES_PER_CLAIM:
        cap_msg = (
            f"@claim requires on {context} exceeds maximum of {MAX_REQUIRES_PER_CLAIM} prerequisites"
            if context is not None
            else f"Invalid claim requires; exceeds maximum of {MAX_REQUIRES_PER_CLAIM} prerequisites"
        )
        raise ValueError(cap_msg)
    return unique


@dataclass(frozen=True, slots=True)
class MaskedValue:
    """Explicitly redacted value wrapper for `record()` calls."""

    raw: object

    @override
    def __repr__(self) -> str:
        return "masked('***')"


@dataclass(frozen=True, slots=True)
class RecordEntry:
    """One recorded dynamic note (*args) or key-value fact (**kwargs) inside a case."""

    text: str | None = None
    key: str | None = None
    value: JsonValue = None

    def to_dict(self) -> dict[str, object]:
        """Serialize to an execnet-safe and JSON-safe dictionary."""
        if self.key is not None:
            return {"key": self.key, "value": self.value}
        return {"text": self.text or ""}

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> RecordEntry:
        """Deserialize from a primitive mapping."""
        raw_key = data.get("key")
        if raw_key is not None:
            return cls(key=str(raw_key), value=coerce_json_value(data.get("value")))
        return cls(text=str(data.get("text", "")))


@dataclass(frozen=True, slots=True)
class StepRecord:
    """One recorded execution step with optional nested child steps."""

    title: str
    status: StepStatus
    children: tuple[StepRecord, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to a primitive dictionary."""
        payload: dict[str, object] = {"status": self.status, "title": self.title}
        if self.children:
            payload["children"] = [child.to_dict() for child in self.children]
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> StepRecord:
        """Deserialize from a primitive mapping."""
        raw_status = str(data.get("status", "failed"))
        status: StepStatus
        if raw_status == "passed":
            status = "passed"
        elif raw_status == "skipped":
            status = "skipped"
        else:
            status = "failed"
        raw_children = data.get("children")
        children = (
            tuple(cls.from_dict(child) for child in raw_children if isinstance(child, Mapping))
            if isinstance(raw_children, list)
            else ()
        )
        return cls(title=str(data.get("title", "")), status=status, children=children)


@dataclass(frozen=True, slots=True)
class SourceLocation:
    """Repo-relative POSIX source file and optional 1-based line number."""

    path: str
    line: int | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {"path": self.path}
        if self.line is not None:
            payload["line"] = self.line
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object] | None) -> SourceLocation | None:
        """Deserialize from a primitive mapping."""
        if not isinstance(data, Mapping) or not data.get("path"):
            return None
        raw_line = data.get("line")
        line = int(raw_line) if isinstance(raw_line, int) and not isinstance(raw_line, bool) else None
        return cls(path=str(data["path"]), line=line)


@dataclass(frozen=True, slots=True)
class CaseRecord:
    """One executed test instance under a claim (single run or one parametrized case)."""

    params: tuple[tuple[str, JsonValue], ...]
    status: ClaimStatus
    steps: tuple[StepRecord, ...] = ()
    records: tuple[RecordEntry, ...] = ()
    reason: str | None = None
    case_id: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "params": dict(self.params),
            "reason": self.reason,
            "records": [entry.to_dict() for entry in self.records],
            "status": self.status,
            "steps": [step.to_dict() for step in self.steps],
        }
        if self.case_id:
            payload["case_id"] = self.case_id
        return payload


@dataclass(frozen=True, slots=True)
class ClaimRecord:
    """One grouped claim entry combining authored metadata and runtime case evidence."""

    id: str
    title: str
    summary: str
    section: str | None
    section_description: str
    declared_status: DeclaredStatus
    status: ClaimStatus
    tags: tuple[str, ...]
    source: SourceLocation | None
    qualname: str
    is_parametrized: bool
    cases: tuple[CaseRecord, ...]
    id_explicit: bool = False
    omitted_cases: int = 0
    requires: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to `json/<slug>.json` claim representation."""
        payload: dict[str, object] = {
            "cases": [case.to_dict() for case in self.cases],
            "declared_status": self.declared_status,
            "id": self.id,
            "id_explicit": self.id_explicit,
            "qualname": self.qualname,
            "section": self.section,
            "source": self.source.to_dict() if self.source is not None else None,
            "status": self.status,
            "summary": self.summary,
            "tags": list(self.tags),
            "title": self.title,
        }
        if self.requires:
            payload["requires"] = list(self.requires)
        if self.section_description:
            payload["section_description"] = self.section_description
        if self.omitted_cases > 0:
            payload["omitted_cases"] = self.omitted_cases
        return payload


@dataclass(frozen=True, slots=True)
class StatusCounts:
    """Aggregate claim counts across the 4-state outcome enum."""

    total: int
    implemented: int
    todo: int
    skipped: int
    broken: int

    @classmethod
    def from_statuses(cls, statuses: Iterable[ClaimStatus]) -> StatusCounts:
        """Compute counts from an iterable of claim outcomes."""
        counts = {"implemented": 0, "todo": 0, "skipped": 0, "broken": 0}
        for status in statuses:
            counts[status] += 1
        total = sum(counts.values())
        return cls(
            total=total,
            implemented=counts["implemented"],
            todo=counts["todo"],
            skipped=counts["skipped"],
            broken=counts["broken"],
        )

    def to_dict(self) -> dict[str, int]:
        """Serialize to JSON counts dictionary."""
        return {
            "broken": self.broken,
            "implemented": self.implemented,
            "skipped": self.skipped,
            "todo": self.todo,
            "total": self.total,
        }


@dataclass(frozen=True, slots=True)
class ModuleReport:
    """One module's normalized claim report."""

    slug: str
    title: str
    description: str
    counts: StatusCounts
    claims: tuple[ClaimRecord, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialize to `json/<slug>.json` payload."""
        return {
            "claims": [claim.to_dict() for claim in self.claims],
            "counts": self.counts.to_dict(),
            "description": self.description,
            "schema_version": SCHEMA_VERSION,
            "slug": self.slug,
            "title": self.title,
        }


@dataclass(frozen=True, slots=True)
class ModuleSummary:
    """Summary row for one module in `claims/json/index.json` and `claims/README.md`."""

    slug: str
    title: str
    counts: StatusCounts
    summary: str = ""

    def to_dict(self, *, include_markdown: bool = True) -> dict[str, object]:
        """Serialize to `json/index.json` module entry with paths relative to `--claims-dir`."""
        payload: dict[str, object] = {
            "counts": self.counts.to_dict(),
            "json": f"json/{self.slug}.json",
            "slug": self.slug,
            "title": self.title,
        }
        if include_markdown:
            payload["markdown"] = f"{self.slug}.md"
        if self.summary:
            payload["summary"] = self.summary
        return payload


@dataclass(frozen=True, slots=True)
class OpenItem:
    """Non-implemented (`broken`, `todo`, or `skipped`) claim surfaced in index reports."""

    module_slug: str
    module_title: str
    claim_id: str
    id_explicit: bool
    title: str
    status: ClaimStatus
    reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize to `json/index.json` open-item entry."""
        return {
            "id": self.claim_id,
            "id_explicit": self.id_explicit,
            "module_slug": self.module_slug,
            "module_title": self.module_title,
            "reason": self.reason,
            "status": self.status,
            "title": self.title,
        }


@dataclass(frozen=True, slots=True)
class TagSummary:
    """Cross-module tag summary row in `claims/json/index.json` and `claims/README.md`."""

    tag: str
    counts: StatusCounts

    def to_dict(self) -> dict[str, object]:
        """Serialize to `json/index.json` tag entry."""
        return {
            "counts": self.counts.to_dict(),
            "tag": self.tag,
        }


@dataclass(frozen=True, slots=True)
class DiagramSummary:
    """Diagram group summary row stored in `claims/json/index.json`."""

    slug: str
    title: str
    kinds: tuple[DiagramKind, ...]
    claims: int
    markdown: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "claims": self.claims,
            "kinds": list(self.kinds),
            "slug": self.slug,
            "title": self.title,
        }
        if self.markdown:
            payload["markdown"] = self.markdown
        return payload


@dataclass(frozen=True, slots=True)
class IndexReport:
    """Root index payload for `claims/json/index.json` and `claims/README.md`."""

    counts: StatusCounts
    modules: tuple[ModuleSummary, ...]
    open_items: tuple[OpenItem, ...] = ()
    tags: tuple[TagSummary, ...] = ()
    markdown: bool = True
    requirements_markdown: str | None = None
    diagrams: tuple[DiagramSummary, ...] = ()
    diagrams_json: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize to `json/index.json` payload."""
        payload: dict[str, object] = {
            "counts": self.counts.to_dict(),
            "markdown": self.markdown,
            "modules": [module.to_dict(include_markdown=self.markdown) for module in self.modules],
            "open_items": [item.to_dict() for item in self.open_items],
            "schema_version": SCHEMA_VERSION,
            "tags": [tag.to_dict() for tag in self.tags],
        }
        if self.diagrams:
            payload["diagrams"] = [d.to_dict() for d in self.diagrams]
        if self.diagrams_json is not None:
            payload["diagrams_json"] = self.diagrams_json
        if self.requirements_markdown is not None:
            payload["requirements_markdown"] = self.requirements_markdown
        return payload


__all__ = [
    "CLAIM_MARKER",
    "MAX_REQUIRES_PER_CLAIM",
    "RESERVED_SLUGS",
    "SCHEMA_VERSION",
    "STATUS_SEVERITY",
    "VALID_ID_RE",
    "VALID_SLUG_RE",
    "CaseRecord",
    "ClaimRecord",
    "ClaimStatus",
    "DeclaredStatus",
    "DiagramKind",
    "DiagramSummary",
    "IndexReport",
    "JsonScalar",
    "JsonValue",
    "MaskedValue",
    "ModuleReport",
    "ModuleSummary",
    "OpenItem",
    "RecordEntry",
    "SourceLocation",
    "StatusCounts",
    "StepRecord",
    "StepStatus",
    "TagSummary",
    "coerce_json_value",
    "validate_claim_id",
    "validate_claim_reason",
    "validate_claim_requires",
    "validate_claim_status",
    "validate_claim_tags",
    "validate_claim_title",
    "worst_status",
]
