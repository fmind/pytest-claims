"""Worker-to-controller wire envelopes and primitive JSON coercion codecs."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from pytest_claims._model.diagram_models import EventSemantics
from pytest_claims._model.models import (
    ClaimStatus,
    DeclaredStatus,
    JsonValue,
    RecordEntry,
    SourceLocation,
    StepRecord,
    coerce_json_value,
    validate_claim_status,
)


def _parse_declared_status(raw: object) -> DeclaredStatus:
    try:
        parsed = validate_claim_status(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid declared claim status: {raw!r}") from exc
    if parsed is None:
        raise ValueError(f"Invalid declared claim status: {raw!r}")
    return parsed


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
    case_id: str | None = None
    requires: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to an execnet-safe primitive dictionary for `user_properties`."""
        return {
            "base_declared_status": self.base_declared_status,
            "case_id": self.case_id,
            "claim_id": self.claim_id,
            "declared_status": self.declared_status,
            "id_explicit": self.id_explicit,
            "is_parametrized": self.is_parametrized,
            "module_description": self.module_description,
            "module_title": self.module_title,
            "params": [[k, v] for k, v in self.params],
            "qualname": self.qualname,
            "requires": list(self.requires),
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
        raw_requires = data.get("requires")
        requires = tuple(str(req) for req in raw_requires) if isinstance(raw_requires, list) else ()
        raw_source = data.get("source")
        source = SourceLocation.from_dict(raw_source) if isinstance(raw_source, Mapping) else None
        raw_section = data.get("section")
        raw_case_id = data.get("case_id")
        case_id = raw_case_id if isinstance(raw_case_id, str) and raw_case_id else None
        declared = _parse_declared_status(data["declared_status"])
        base_declared = _parse_declared_status(data.get("base_declared_status", declared))
        return cls(
            base_declared_status=base_declared,
            case_id=case_id,
            claim_id=str(data["claim_id"]),
            declared_status=declared,
            id_explicit=bool(data.get("id_explicit")),
            is_parametrized=bool(data.get("is_parametrized")),
            module_description=str(data.get("module_description", "")),
            module_title=str(data["module_title"]),
            params=params,
            qualname=str(data["qualname"]),
            requires=requires,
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
    semantics: EventSemantics | None = None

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
        if self.semantics is not None and not self.semantics.is_empty:
            payload["semantics"] = self.semantics.to_dict()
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
        raw_sem = data.get("semantics")
        semantics = EventSemantics.from_dict(raw_sem) if isinstance(raw_sem, Mapping) else None
        raw_reason = data.get("reason")
        return cls(
            when=str(data.get("when", "")),
            status=_parse_claim_status(data["status"]),
            reason=raw_reason if isinstance(raw_reason, str) and raw_reason else None,
            steps=steps,
            records=records,
            meta=meta,
            semantics=semantics if (semantics is not None and not semantics.is_empty) else None,
        )
