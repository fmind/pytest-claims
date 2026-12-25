"""Frozen data models for deterministic Markdown and JSON claim reports."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal

SCHEMA_VERSION = 1
CLAIM_MARKER = "claims"

OutputFormat = Literal["json", "markdown"]
VALID_FORMATS: frozenset[str] = frozenset({"json", "markdown"})
DEFAULT_FORMATS: tuple[OutputFormat, ...] = ("json", "markdown")

DeclaredStatus = Literal["implemented", "todo", "skipped"]
ClaimStatus = Literal["implemented", "todo", "skipped", "broken"]
StepStatus = Literal["passed", "failed", "skipped"]

DECLARED_STATUSES: frozenset[str] = frozenset({"implemented", "todo", "skipped"})
STATUS_SEVERITY: dict[ClaimStatus, int] = {
    "implemented": 0,
    "skipped": 1,
    "todo": 2,
    "broken": 3,
}

VALID_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
VALID_SLUG_RE = re.compile(r"\A[a-z0-9-]+\Z")
RESERVED_SLUGS: frozenset[str] = frozenset({"context", "index", "readme"})

type JsonScalar = bool | int | float | str | None
type JsonValue = JsonScalar | list[JsonValue] | dict[str, JsonValue]


def worst_status(statuses: Iterable[ClaimStatus]) -> ClaimStatus:
    """Return the highest-severity claim status using broken > todo > skipped > implemented."""
    result: ClaimStatus = "implemented"
    for status in statuses:
        if STATUS_SEVERITY[status] > STATUS_SEVERITY[result]:
            result = status
    return result


def _parse_declared_status(raw: object) -> DeclaredStatus:
    if raw == "implemented":
        return "implemented"
    if raw == "todo":
        return "todo"
    if raw == "skipped":
        return "skipped"
    raise ValueError(f"Invalid declared claim status: {raw!r}")


def _parse_claim_status(raw: object) -> ClaimStatus:
    if raw == "implemented":
        return "implemented"
    if raw == "todo":
        return "todo"
    if raw == "skipped":
        return "skipped"
    if raw == "broken":
        return "broken"
    raise ValueError(f"Invalid claim status: {raw!r}")


def coerce_json_value(raw: object) -> JsonValue:
    """Coerce untrusted primitive payloads into JSON-safe values."""
    if raw is None or isinstance(raw, (bool, int, float, str)):
        return raw
    if isinstance(raw, list):
        return [coerce_json_value(item) for item in raw]
    if isinstance(raw, Mapping):
        return {str(k): coerce_json_value(v) for k, v in raw.items()}
    return str(raw)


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

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        return {
            "params": dict(self.params),
            "reason": self.reason,
            "records": [entry.to_dict() for entry in self.records],
            "status": self.status,
            "steps": [step.to_dict() for step in self.steps],
        }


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
    """Non-implemented (`broken` or `todo`) claim surfaced in `claims/README.md` and `claims/json/index.json`."""

    module_slug: str
    module_title: str
    claim_id: str
    id_explicit: bool
    title: str
    status: ClaimStatus
    anchor: str
    reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize to `json/index.json` open-item entry."""
        return {
            "anchor": self.anchor,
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
class ClaimWireMeta:
    """Validated worker-to-controller claim metadata wire envelope."""

    base_declared_status: DeclaredStatus
    claim_id: str
    declared_status: DeclaredStatus
    id_explicit: bool
    is_parametrized: bool
    module_description: str
    module_title: str
    params: tuple[tuple[str, JsonValue], ...]
    qualname: str
    section: str | None
    section_description: str
    slug: str
    source: SourceLocation | None
    summary: str
    tags: tuple[str, ...]
    title: str

    def to_dict(self) -> dict[str, object]:
        """Serialize to an execnet-safe primitive dictionary for `user_properties`."""
        return {
            "base_declared_status": self.base_declared_status,
            "claim_id": self.claim_id,
            "declared_status": self.declared_status,
            "id_explicit": self.id_explicit,
            "is_parametrized": self.is_parametrized,
            "module_description": self.module_description,
            "module_title": self.module_title,
            "params": [[k, v] for k, v in self.params],
            "qualname": self.qualname,
            "section": self.section,
            "section_description": self.section_description,
            "slug": self.slug,
            "source": self.source.to_dict() if self.source is not None else None,
            "summary": self.summary,
            "tags": list(self.tags),
            "title": self.title,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> ClaimWireMeta:
        """Deserialize and validate a wire metadata mapping."""
        raw_params = data.get("params")
        params: tuple[tuple[str, JsonValue], ...] = (
            tuple(
                (str(pair[0]), coerce_json_value(pair[1]))
                for pair in raw_params
                if isinstance(pair, (list, tuple)) and len(pair) == 2
            )
            if isinstance(raw_params, list)
            else ()
        )
        raw_tags = data.get("tags")
        tags = tuple(str(tag) for tag in raw_tags) if isinstance(raw_tags, list) else ()
        raw_source = data.get("source")
        source = SourceLocation.from_dict(raw_source) if isinstance(raw_source, Mapping) else None
        raw_section = data.get("section")
        declared = _parse_declared_status(data["declared_status"])
        base_declared = _parse_declared_status(data.get("base_declared_status", declared))
        return cls(
            base_declared_status=base_declared,
            claim_id=str(data["claim_id"]),
            declared_status=declared,
            id_explicit=bool(data.get("id_explicit")),
            is_parametrized=bool(data.get("is_parametrized")),
            module_description=str(data.get("module_description", "")),
            module_title=str(data["module_title"]),
            params=params,
            qualname=str(data["qualname"]),
            section=str(raw_section) if raw_section is not None else None,
            section_description=str(data.get("section_description", "")),
            slug=str(data["slug"]),
            source=source,
            summary=str(data.get("summary", "")),
            tags=tags,
            title=str(data["title"]),
        )


@dataclass(frozen=True, slots=True)
class PhasePayload:
    """Validated worker-to-controller single-phase report envelope."""

    when: str
    status: ClaimStatus
    reason: str | None = None
    steps: tuple[StepRecord, ...] = ()
    records: tuple[RecordEntry, ...] = ()
    meta: ClaimWireMeta | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize to an execnet-safe primitive dictionary for `user_properties`."""
        payload: dict[str, object] = {
            "reason": self.reason,
            "records": [entry.to_dict() for entry in self.records],
            "status": self.status,
            "steps": [step.to_dict() for step in self.steps],
            "when": self.when,
        }
        if self.meta is not None:
            payload["meta"] = self.meta.to_dict()
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> PhasePayload:
        """Deserialize and validate a phase payload mapping."""
        raw_steps = data.get("steps")
        steps = (
            tuple(StepRecord.from_dict(s) for s in raw_steps if isinstance(s, Mapping))
            if isinstance(raw_steps, list)
            else ()
        )
        raw_records = data.get("records")
        records = (
            tuple(RecordEntry.from_dict(r) for r in raw_records if isinstance(r, Mapping))
            if isinstance(raw_records, list)
            else ()
        )
        raw_meta = data.get("meta")
        meta = ClaimWireMeta.from_dict(raw_meta) if isinstance(raw_meta, Mapping) else None
        raw_reason = data.get("reason")
        return cls(
            when=str(data.get("when", "")),
            status=_parse_claim_status(data["status"]),
            reason=raw_reason if isinstance(raw_reason, str) and raw_reason else None,
            steps=steps,
            records=records,
            meta=meta,
        )


@dataclass(frozen=True, slots=True)
class IndexReport:
    """Root index payload for `claims/json/index.json` and `claims/README.md`."""

    counts: StatusCounts
    modules: tuple[ModuleSummary, ...]
    open_items: tuple[OpenItem, ...] = ()
    tags: tuple[TagSummary, ...] = ()
    formats: tuple[OutputFormat, ...] = DEFAULT_FORMATS

    def to_dict(self) -> dict[str, object]:
        """Serialize to `json/index.json` payload."""
        include_markdown = "markdown" in self.formats
        return {
            "counts": self.counts.to_dict(),
            "formats": list(self.formats),
            "modules": [module.to_dict(include_markdown=include_markdown) for module in self.modules],
            "open_items": [item.to_dict() for item in self.open_items],
            "schema_version": SCHEMA_VERSION,
            "tags": [tag.to_dict() for tag in self.tags],
        }
