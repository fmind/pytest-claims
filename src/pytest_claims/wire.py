"""Worker-to-controller wire envelopes and primitive JSON coercion codecs."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from pytest_claims.models import (
    ClaimStatus,
    DeclaredStatus,
    JsonValue,
    RecordEntry,
    SourceLocation,
    StepRecord,
)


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
