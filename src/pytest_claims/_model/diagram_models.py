"""Frozen data models, caps, and DAG reduction helpers for grounded diagram views."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from pytest_claims._model.models import (
    RESERVED_SLUGS,
    SCHEMA_VERSION,
    VALID_SLUG_RE,
    DiagramKind,
    SourceLocation,
)

RuleKind = Literal["accept", "reject"]
BoundaryKind = Literal["inbound", "outbound", "store"]
EntityKeyKind = Literal["FK", "PK", "UK"]
SequenceMessageKind = Literal["call", "return"]

KIND_BOUNDARIES: DiagramKind = "boundaries"
KIND_ENTITIES: DiagramKind = "entities"
KIND_PACKAGES: DiagramKind = "packages"
KIND_SEQUENCES: DiagramKind = "sequences"
KIND_STATES: DiagramKind = "states"

MAX_DIAGRAM_GROUP_LEN = 64
MAX_BOUNDARIES_PER_CASE = 16
MAX_BOUNDARY_CAPABILITIES = 64
MAX_ENTITIES_PER_CASE = 16
MAX_ENTITY_ATTRS = 64
MAX_ENTITY_RELS = 32
MAX_RULES_PER_ITEM = 32
MAX_STATES_PER_CASE = 8
MAX_DECLARED_STATES = 64
MAX_TRANSITIONS_PER_CASE = 64
MAX_SEQUENCES_PER_CASE = 8
MAX_MESSAGES_PER_SEQUENCE = 40
MAX_PACKAGES_PER_CASE = 4
MAX_LAYER_PACKAGES = 128
MAX_PACKAGE_EDGES = 512
MAX_EXTERNAL_DEPS = 256
MAX_PACKAGE_EXCEPTIONS = 64
MAX_PACKAGE_POLICIES = 64

_ACRONYMS: frozenset[str] = frozenset(
    {"api", "cli", "db", "grpc", "http", "id", "io", "json", "mcp", "sdk", "sql", "ui"}
)
_NON_SLUG_RE = re.compile(r"[^a-z0-9]+")
_MERMAID_RESERVED: frozenset[str] = frozenset(
    {
        "actor",
        "alt",
        "and",
        "as",
        "box",
        "break",
        "class",
        "classdef",
        "click",
        "critical",
        "deactivate",
        "direction",
        "else",
        "end",
        "graph",
        "linkstyle",
        "loop",
        "note",
        "opt",
        "option",
        "par",
        "participant",
        "rect",
        "state",
        "style",
        "subgraph",
    }
)


def sanitize_diagram_group(raw: str, default_slug: str) -> str:
    """Validate and normalize a diagram group slug, defaulting to `default_slug`."""
    trimmed = raw.strip().lower()
    if not trimmed:
        trimmed = default_slug.strip().lower()
    if not trimmed:
        raise ValueError("diagram group slug is required")
    if len(trimmed) > MAX_DIAGRAM_GROUP_LEN or not VALID_SLUG_RE.fullmatch(trimmed):
        raise ValueError(f"invalid diagram group slug {raw!r}; expected lowercase hyphen-slug up to 64 chars")
    if trimmed in RESERVED_SLUGS:
        raise ValueError(f"reserved diagram group slug {raw!r}")
    return trimmed


def title_from_slug(slug: str) -> str:
    """Convert a diagram group slug like `sdk` or `order-flow` into a readable title."""
    parts = [part for part in slug.split("-") if part]
    if not parts:
        return slug
    return " ".join(part.upper() if part in _ACRONYMS else part.capitalize() for part in parts)


def mermaid_id(raw: str) -> str:
    """Convert an arbitrary label into a safe Mermaid identifier."""
    cleaned = _NON_SLUG_RE.sub("_", raw.strip().lower()).strip("_")
    if not cleaned:
        cleaned = "node"
    if cleaned[0].isdigit() or cleaned in _MERMAID_RESERVED:
        cleaned = f"n_{cleaned}"
    return cleaned


@dataclass(frozen=True, slots=True)
class Provenance:
    """Traces a diagram fact back to the claim and source file that proved it."""

    claim_id: str
    module_slug: str
    source: SourceLocation | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {"claim_id": self.claim_id, "module_slug": self.module_slug}
        if self.source is not None:
            payload["source"] = self.source.to_dict()
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Provenance:
        """Deserialize from a primitive mapping."""
        raw_source = data.get("source")
        source = SourceLocation.from_dict(raw_source) if isinstance(raw_source, Mapping) else None
        return cls(claim_id=str(data["claim_id"]), module_slug=str(data["module_slug"]), source=source)


@dataclass(frozen=True, slots=True)
class VerifiedRule:
    """Pure, execution-grounded accept or reject rule proved by a passing callback."""

    kind: RuleKind
    label: str

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        return {"kind": self.kind, "label": self.label}

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> VerifiedRule:
        """Deserialize from a primitive mapping."""
        kind: RuleKind = "reject" if data.get("kind") == "reject" else "accept"
        return cls(kind=kind, label=str(data["label"]))


@dataclass(frozen=True, slots=True)
class EntityConstraintFact:
    """Execution-grounded rule optionally bound to entity attributes and ER key badges."""

    kind: RuleKind
    label: str
    fields: tuple[str, ...] = ()
    key: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {"kind": self.kind, "label": self.label}
        if self.fields:
            payload["fields"] = list(self.fields)
        if self.key:
            payload["key"] = self.key
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> EntityConstraintFact:
        """Deserialize from a primitive mapping."""
        kind: RuleKind = "reject" if data.get("kind") == "reject" else "accept"
        raw_fields = data.get("fields")
        fields = tuple(str(f) for f in raw_fields) if isinstance(raw_fields, list) else ()
        return cls(kind=kind, label=str(data["label"]), fields=fields, key=str(data.get("key", "")))


@dataclass(frozen=True, slots=True)
class BoundaryFact:
    """One runtime-verified inbound actor, outbound service, or persistent data store."""

    kind: BoundaryKind
    name: str
    peer: str
    rules: tuple[VerifiedRule, ...]
    transport: str = ""
    capabilities: tuple[str, ...] = ()
    provenance: tuple[Provenance, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "kind": self.kind,
            "name": self.name,
            "peer": self.peer,
            "rules": [r.to_dict() for r in self.rules],
        }
        if self.capabilities:
            payload["capabilities"] = list(self.capabilities)
        if self.provenance:
            payload["provenance"] = [p.to_dict() for p in self.provenance]
        if self.transport:
            payload["transport"] = self.transport
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> BoundaryFact:
        """Deserialize from a primitive mapping."""
        raw_kind = data.get("kind")
        kind: BoundaryKind = "inbound"
        if raw_kind == "outbound":
            kind = "outbound"
        elif raw_kind == "store":
            kind = "store"
        raw_rules = data.get("rules")
        rules = (
            tuple(VerifiedRule.from_dict(r) for r in raw_rules if isinstance(r, Mapping))
            if isinstance(raw_rules, list)
            else ()
        )
        raw_caps = data.get("capabilities")
        caps = tuple(str(c) for c in raw_caps) if isinstance(raw_caps, list) else ()
        raw_prov = data.get("provenance")
        prov = (
            tuple(Provenance.from_dict(p) for p in raw_prov if isinstance(p, Mapping))
            if isinstance(raw_prov, list)
            else ()
        )
        return cls(
            kind=kind,
            name=str(data["name"]),
            peer=str(data["peer"]),
            rules=rules,
            transport=str(data.get("transport", "")),
            capabilities=caps,
            provenance=prov,
        )


@dataclass(frozen=True, slots=True)
class EntityAttribute:
    """One projected attribute extracted from a verified Python model or dataclass."""

    name: str
    type: str
    nullable: bool = False
    keys: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {"name": self.name, "type": self.type}
        if self.keys:
            payload["keys"] = list(self.keys)
        if self.nullable:
            payload["nullable"] = True
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> EntityAttribute:
        """Deserialize from a primitive mapping."""
        raw_keys = data.get("keys")
        keys = tuple(str(k) for k in raw_keys) if isinstance(raw_keys, list) else ()
        return cls(
            name=str(data["name"]),
            type=str(data["type"]),
            nullable=bool(data.get("nullable", False)),
            keys=keys,
        )


@dataclass(frozen=True, slots=True)
class EntityRelationship:
    """Structural composition or type-checked foreign-key relation between entities."""

    from_entity: str
    label: str
    to: str
    from_field: str = ""
    target_field: str = ""
    to_namespace: str = ""
    foreign_key: bool = False
    many: bool = False
    optional: bool = False

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {"from": self.from_entity, "label": self.label, "to": self.to}
        if self.foreign_key:
            payload["foreign_key"] = True
        if self.from_field:
            payload["from_field"] = self.from_field
        if self.many:
            payload["many"] = True
        if self.optional:
            payload["optional"] = True
        if self.target_field:
            payload["target_field"] = self.target_field
        if self.to_namespace:
            payload["to_namespace"] = self.to_namespace
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> EntityRelationship:
        """Deserialize from a primitive mapping."""
        return cls(
            from_entity=str(data["from"]),
            label=str(data["label"]),
            to=str(data["to"]),
            from_field=str(data.get("from_field", "")),
            target_field=str(data.get("target_field", "")),
            to_namespace=str(data.get("to_namespace", "")),
            foreign_key=bool(data.get("foreign_key", False)),
            many=bool(data.get("many", False)),
            optional=bool(data.get("optional", False)),
        )


@dataclass(frozen=True, slots=True)
class EntityFact:
    """One verified domain entity, its projected attributes, constraints, and relationships."""

    name: str
    attributes: tuple[EntityAttribute, ...]
    constraints: tuple[EntityConstraintFact, ...]
    description: str = ""
    namespace: str = ""
    relationships: tuple[EntityRelationship, ...] = ()
    provenance: tuple[Provenance, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "attributes": [a.to_dict() for a in self.attributes],
            "constraints": [c.to_dict() for c in self.constraints],
            "name": self.name,
        }
        if self.description:
            payload["description"] = self.description
        if self.namespace:
            payload["namespace"] = self.namespace
        if self.provenance:
            payload["provenance"] = [p.to_dict() for p in self.provenance]
        if self.relationships:
            payload["relationships"] = [r.to_dict() for r in self.relationships]
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> EntityFact:
        """Deserialize from a primitive mapping."""
        raw_attrs = data.get("attributes")
        attrs = (
            tuple(EntityAttribute.from_dict(a) for a in raw_attrs if isinstance(a, Mapping))
            if isinstance(raw_attrs, list)
            else ()
        )
        raw_cons = data.get("constraints")
        cons = (
            tuple(EntityConstraintFact.from_dict(c) for c in raw_cons if isinstance(c, Mapping))
            if isinstance(raw_cons, list)
            else ()
        )
        raw_rels = data.get("relationships")
        rels = (
            tuple(EntityRelationship.from_dict(r) for r in raw_rels if isinstance(r, Mapping))
            if isinstance(raw_rels, list)
            else ()
        )
        raw_prov = data.get("provenance")
        prov = (
            tuple(Provenance.from_dict(p) for p in raw_prov if isinstance(p, Mapping))
            if isinstance(raw_prov, list)
            else ()
        )
        return cls(
            name=str(data["name"]),
            attributes=attrs,
            constraints=cons,
            description=str(data.get("description", "")),
            namespace=str(data.get("namespace", "")),
            relationships=rels,
            provenance=prov,
        )


@dataclass(frozen=True, slots=True)
class StateTransition:
    """One live-observed state transition, terminal exit, or rejected guard."""

    from_state: str
    trigger: str
    to_state: str
    rejected: bool = False
    terminal: bool = False
    provenance: tuple[Provenance, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {"from": self.from_state, "to": self.to_state, "trigger": self.trigger}
        if self.provenance:
            payload["provenance"] = [p.to_dict() for p in self.provenance]
        if self.rejected:
            payload["rejected"] = True
        if self.terminal:
            payload["terminal"] = True
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> StateTransition:
        """Deserialize from a primitive mapping."""
        raw_prov = data.get("provenance")
        prov = (
            tuple(Provenance.from_dict(p) for p in raw_prov if isinstance(p, Mapping))
            if isinstance(raw_prov, list)
            else ()
        )
        return cls(
            from_state=str(data["from"]),
            trigger=str(data["trigger"]),
            to_state=str(data["to"]),
            rejected=bool(data.get("rejected", False)),
            terminal=bool(data.get("terminal", False)),
            provenance=prov,
        )


@dataclass(frozen=True, slots=True)
class StateFact:
    """Named state machine diagram and its verified transitions."""

    name: str
    transitions: tuple[StateTransition, ...]
    namespace: str = ""
    unreached_states: tuple[str, ...] = ()
    provenance: tuple[Provenance, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "name": self.name,
            "transitions": [t.to_dict() for t in self.transitions],
        }
        if self.namespace:
            payload["namespace"] = self.namespace
        if self.provenance:
            payload["provenance"] = [p.to_dict() for p in self.provenance]
        if self.unreached_states:
            payload["unreached_states"] = list(self.unreached_states)
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> StateFact:
        """Deserialize from a primitive mapping."""
        raw_trs = data.get("transitions")
        trs = (
            tuple(StateTransition.from_dict(t) for t in raw_trs if isinstance(t, Mapping))
            if isinstance(raw_trs, list)
            else ()
        )
        raw_unreached = data.get("unreached_states")
        unreached = tuple(str(s) for s in raw_unreached) if isinstance(raw_unreached, list) else ()
        raw_prov = data.get("provenance")
        prov = (
            tuple(Provenance.from_dict(p) for p in raw_prov if isinstance(p, Mapping))
            if isinstance(raw_prov, list)
            else ()
        )
        return cls(
            name=str(data["name"]),
            transitions=trs,
            namespace=str(data.get("namespace", "")),
            unreached_states=unreached,
            provenance=prov,
        )


@dataclass(frozen=True, slots=True)
class SequenceMessage:
    """One runtime call or return message between two sequence participants."""

    from_actor: str
    kind: SequenceMessageKind
    label: str
    to_actor: str
    status: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "from": self.from_actor,
            "kind": self.kind,
            "label": self.label,
            "to": self.to_actor,
        }
        if self.status:
            payload["status"] = self.status
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> SequenceMessage:
        """Deserialize from a primitive mapping."""
        kind: SequenceMessageKind = "return" if data.get("kind") == "return" else "call"
        return cls(
            from_actor=str(data["from"]),
            kind=kind,
            label=str(data["label"]),
            to_actor=str(data["to"]),
            status=str(data.get("status", "")),
        )


@dataclass(frozen=True, slots=True)
class SequenceFact:
    """One single-branch runtime sequence captured from a passing claim."""

    title: str
    messages: tuple[SequenceMessage, ...]
    omitted_messages: int = 0
    provenance: tuple[Provenance, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "messages": [m.to_dict() for m in self.messages],
            "title": self.title,
        }
        if self.omitted_messages > 0:
            payload["omitted_messages"] = self.omitted_messages
        if self.provenance:
            payload["provenance"] = [p.to_dict() for p in self.provenance]
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> SequenceFact:
        """Deserialize from a primitive mapping."""
        raw_msgs = data.get("messages")
        msgs = (
            tuple(SequenceMessage.from_dict(m) for m in raw_msgs if isinstance(m, Mapping))
            if isinstance(raw_msgs, list)
            else ()
        )
        raw_prov = data.get("provenance")
        prov = (
            tuple(Provenance.from_dict(p) for p in raw_prov if isinstance(p, Mapping))
            if isinstance(raw_prov, list)
            else ()
        )
        raw_omitted = data.get("omitted_messages", 0)
        omitted = int(raw_omitted) if isinstance(raw_omitted, int) and not isinstance(raw_omitted, bool) else 0
        return cls(title=str(data["title"]), messages=msgs, omitted_messages=omitted, provenance=prov)


@dataclass(frozen=True, slots=True)
class PackageInfo:
    """One verified Python package or module and its docstring synopsis."""

    path: str
    layer: int = 0
    layer_name: str = ""
    description: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {"layer": self.layer, "path": self.path}
        if self.description:
            payload["description"] = self.description
        if self.layer_name:
            payload["layer_name"] = self.layer_name
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> PackageInfo:
        """Deserialize from a primitive mapping."""
        raw_layer = data.get("layer", 0)
        layer = int(raw_layer) if isinstance(raw_layer, int) and not isinstance(raw_layer, bool) else 0
        return cls(
            path=str(data["path"]),
            layer=layer,
            layer_name=str(data.get("layer_name", "")),
            description=str(data.get("description", "")),
        )


@dataclass(frozen=True, slots=True)
class PackageEdge:
    """One directed import edge between packages or to an external dependency."""

    from_pkg: str
    to_pkg: str

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        return {"from": self.from_pkg, "to": self.to_pkg}

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> PackageEdge:
        """Deserialize from a primitive mapping."""
        return cls(from_pkg=str(data["from"]), to_pkg=str(data["to"]))


@dataclass(frozen=True, slots=True)
class PackagesFact:
    """Verified acyclic Python package dependency graph, policies, and exclusions."""

    title: str
    packages: tuple[PackageInfo, ...]
    direct_edges: tuple[PackageEdge, ...]
    reduced_edges: tuple[PackageEdge, ...]
    policies: tuple[str, ...] = ()
    allowed_edges: tuple[PackageEdge, ...] = ()
    external_deps: tuple[PackageEdge, ...] = ()
    layer_exceptions: tuple[PackageEdge, ...] = ()
    ignored_packages: tuple[str, ...] = ()
    skipped_dirs: tuple[str, ...] = ()
    nested_modules: tuple[str, ...] = ()
    provenance: tuple[Provenance, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "direct_edges": [e.to_dict() for e in self.direct_edges],
            "packages": [p.to_dict() for p in self.packages],
            "reduced_edges": [e.to_dict() for e in self.reduced_edges],
            "title": self.title,
        }
        if self.allowed_edges:
            payload["allowed_edges"] = [e.to_dict() for e in self.allowed_edges]
        if self.external_deps:
            payload["external_deps"] = [e.to_dict() for e in self.external_deps]
        if self.ignored_packages:
            payload["ignored_packages"] = list(self.ignored_packages)
        if self.layer_exceptions:
            payload["layer_exceptions"] = [e.to_dict() for e in self.layer_exceptions]
        if self.nested_modules:
            payload["nested_modules"] = list(self.nested_modules)
        if self.policies:
            payload["policies"] = list(self.policies)
        if self.provenance:
            payload["provenance"] = [p.to_dict() for p in self.provenance]
        if self.skipped_dirs:
            payload["skipped_dirs"] = list(self.skipped_dirs)
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> PackagesFact:
        """Deserialize from a primitive mapping."""

        def _edges(key: str) -> tuple[PackageEdge, ...]:
            raw = data.get(key)
            return (
                tuple(PackageEdge.from_dict(e) for e in raw if isinstance(e, Mapping)) if isinstance(raw, list) else ()
            )

        def _strs(key: str) -> tuple[str, ...]:
            raw = data.get(key)
            return tuple(str(s) for s in raw) if isinstance(raw, list) else ()

        raw_pkgs = data.get("packages")
        pkgs = (
            tuple(PackageInfo.from_dict(p) for p in raw_pkgs if isinstance(p, Mapping))
            if isinstance(raw_pkgs, list)
            else ()
        )
        raw_prov = data.get("provenance")
        prov = (
            tuple(Provenance.from_dict(p) for p in raw_prov if isinstance(p, Mapping))
            if isinstance(raw_prov, list)
            else ()
        )
        return cls(
            title=str(data["title"]),
            packages=pkgs,
            direct_edges=_edges("direct_edges"),
            reduced_edges=_edges("reduced_edges"),
            policies=_strs("policies"),
            allowed_edges=_edges("allowed_edges"),
            external_deps=_edges("external_deps"),
            layer_exceptions=_edges("layer_exceptions"),
            ignored_packages=_strs("ignored_packages"),
            skipped_dirs=_strs("skipped_dirs"),
            nested_modules=_strs("nested_modules"),
            provenance=prov,
        )


@dataclass(frozen=True, slots=True)
class WireBoundary:
    """Wire envelope carrying one boundary fact plus group and system name."""

    boundary: BoundaryFact
    group: str = ""
    system: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to execnet-safe dict."""
        return {"boundary": self.boundary.to_dict(), "group": self.group, "system": self.system}

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> WireBoundary:
        """Deserialize from primitive mapping."""
        raw_b = data.get("boundary")
        if not isinstance(raw_b, Mapping):
            raise TypeError("Invalid WireBoundary payload")
        return cls(
            boundary=BoundaryFact.from_dict(raw_b), group=str(data.get("group", "")), system=str(data.get("system", ""))
        )


@dataclass(frozen=True, slots=True)
class WireEntity:
    """Wire envelope carrying one entity fact plus diagram group slug."""

    entity: EntityFact
    group: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to execnet-safe dict."""
        return {"entity": self.entity.to_dict(), "group": self.group}

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> WireEntity:
        """Deserialize from primitive mapping."""
        raw_e = data.get("entity")
        if not isinstance(raw_e, Mapping):
            raise TypeError("Invalid WireEntity payload")
        return cls(entity=EntityFact.from_dict(raw_e), group=str(data.get("group", "")))


@dataclass(frozen=True, slots=True)
class WireState:
    """Wire envelope carrying one state fact plus group and declared state space."""

    state: StateFact
    group: str = ""
    declared_states: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to execnet-safe dict."""
        payload: dict[str, object] = {"group": self.group, "state": self.state.to_dict()}
        if self.declared_states:
            payload["declared_states"] = list(self.declared_states)
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> WireState:
        """Deserialize from primitive mapping."""
        raw_s = data.get("state")
        if not isinstance(raw_s, Mapping):
            raise TypeError("Invalid WireState payload")
        raw_dec = data.get("declared_states")
        dec = tuple(str(s) for s in raw_dec) if isinstance(raw_dec, list) else ()
        return cls(state=StateFact.from_dict(raw_s), group=str(data.get("group", "")), declared_states=dec)


@dataclass(frozen=True, slots=True)
class WireSequence:
    """Wire envelope carrying one sequence fact plus diagram group slug."""

    sequence: SequenceFact
    group: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to execnet-safe dict."""
        return {"group": self.group, "sequence": self.sequence.to_dict()}

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> WireSequence:
        """Deserialize from primitive mapping."""
        raw_s = data.get("sequence")
        if not isinstance(raw_s, Mapping):
            raise TypeError("Invalid WireSequence payload")
        return cls(sequence=SequenceFact.from_dict(raw_s), group=str(data.get("group", "")))


@dataclass(frozen=True, slots=True)
class WirePackages:
    """Wire envelope carrying one packages fact plus diagram group slug."""

    packages: PackagesFact
    group: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to execnet-safe dict."""
        return {"group": self.group, "packages": self.packages.to_dict()}

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> WirePackages:
        """Deserialize from primitive mapping."""
        raw_p = data.get("packages")
        if not isinstance(raw_p, Mapping):
            raise TypeError("Invalid WirePackages payload")
        return cls(packages=PackagesFact.from_dict(raw_p), group=str(data.get("group", "")))


@dataclass(frozen=True, slots=True)
class EventSemantics:
    """Optional grounded semantic diagram facts emitted by one claim execution."""

    boundaries: tuple[WireBoundary, ...] = ()
    entities: tuple[WireEntity, ...] = ()
    packages: tuple[WirePackages, ...] = ()
    sequences: tuple[WireSequence, ...] = ()
    states: tuple[WireState, ...] = ()

    @property
    def is_empty(self) -> bool:
        """Return True when no semantic diagram facts were recorded."""
        return not (self.boundaries or self.entities or self.packages or self.sequences or self.states)

    def to_dict(self) -> dict[str, object]:
        """Serialize to execnet-safe dict."""
        payload: dict[str, object] = {}
        if self.boundaries:
            payload["boundaries"] = [b.to_dict() for b in self.boundaries]
        if self.entities:
            payload["entities"] = [e.to_dict() for e in self.entities]
        if self.packages:
            payload["packages"] = [p.to_dict() for p in self.packages]
        if self.sequences:
            payload["sequences"] = [s.to_dict() for s in self.sequences]
        if self.states:
            payload["states"] = [s.to_dict() for s in self.states]
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> EventSemantics:
        """Deserialize from primitive mapping."""
        raw_b = data.get("boundaries")
        raw_e = data.get("entities")
        raw_p = data.get("packages")
        raw_seq = data.get("sequences")
        raw_st = data.get("states")
        return cls(
            boundaries=tuple(WireBoundary.from_dict(x) for x in raw_b if isinstance(x, Mapping))
            if isinstance(raw_b, list)
            else (),
            entities=tuple(WireEntity.from_dict(x) for x in raw_e if isinstance(x, Mapping))
            if isinstance(raw_e, list)
            else (),
            packages=tuple(WirePackages.from_dict(x) for x in raw_p if isinstance(x, Mapping))
            if isinstance(raw_p, list)
            else (),
            sequences=tuple(WireSequence.from_dict(x) for x in raw_seq if isinstance(x, Mapping))
            if isinstance(raw_seq, list)
            else (),
            states=tuple(WireState.from_dict(x) for x in raw_st if isinstance(x, Mapping))
            if isinstance(raw_st, list)
            else (),
        )


@dataclass(frozen=True, slots=True)
class DiagramGroup:
    """Aggregated grounded semantic facts sharing one diagram group slug."""

    slug: str
    title: str
    kinds: tuple[DiagramKind, ...]
    system: str = ""
    boundaries: tuple[BoundaryFact, ...] = ()
    entities: tuple[EntityFact, ...] = ()
    packages: tuple[PackagesFact, ...] = ()
    sequences: tuple[SequenceFact, ...] = ()
    states: tuple[StateFact, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        payload: dict[str, object] = {
            "kinds": list(self.kinds),
            "slug": self.slug,
            "title": self.title,
        }
        if self.boundaries:
            payload["boundaries"] = [b.to_dict() for b in self.boundaries]
        if self.entities:
            payload["entities"] = [e.to_dict() for e in self.entities]
        if self.packages:
            payload["packages"] = [p.to_dict() for p in self.packages]
        if self.sequences:
            payload["sequences"] = [s.to_dict() for s in self.sequences]
        if self.states:
            payload["states"] = [s.to_dict() for s in self.states]
        if self.system:
            payload["system"] = self.system
        return payload


@dataclass(frozen=True, slots=True)
class DiagramsReport:
    """Root payload for `claims/json/diagrams.json`."""

    groups: tuple[DiagramGroup, ...]
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, object]:
        """Serialize to JSON representation."""
        return {
            "groups": [g.to_dict() for g in self.groups],
            "schema_version": self.schema_version,
        }


def _is_reachable_without_direct(adj: Mapping[str, set[str]], src: str, dst: str) -> bool:
    stack = [n for n in adj[src] if n != dst]
    seen_walk: set[str] = set(stack)
    while stack:
        cur = stack.pop()
        if cur == dst:
            return True
        for nxt in adj[cur]:
            if nxt not in seen_walk:
                seen_walk.add(nxt)
                stack.append(nxt)
    return False


def _verify_acyclic_graph(nodes: list[str], adj: Mapping[str, set[str]], indegree: dict[str, int]) -> None:
    queue: deque[str] = deque(n for n in nodes if indegree[n] == 0)
    visited = 0
    while queue:
        cur = queue.popleft()
        visited += 1
        for nxt in sorted(adj[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)
    if visited != len(nodes):
        raise ValueError("Package dependency cycle detected in internal imports")


def reduce_package_edges_acyclic(
    packages: Sequence[PackageInfo],
    direct_edges: Sequence[PackageEdge],
) -> tuple[PackageEdge, ...]:
    """Verify the package graph is acyclic and return its transitive reduction."""
    nodes = sorted({p.path for p in packages})
    node_set = set(nodes)
    adj: dict[str, set[str]] = {n: set() for n in nodes}
    indegree: dict[str, int] = dict.fromkeys(nodes, 0)
    unique_edges: list[PackageEdge] = []
    seen_edges: set[tuple[str, str]] = set()

    for edge in sorted(direct_edges, key=lambda e: (e.from_pkg, e.to_pkg)):
        if edge.from_pkg not in node_set or edge.to_pkg not in node_set:
            continue
        if edge.from_pkg == edge.to_pkg:
            raise ValueError(f"Package dependency cycle detected: {edge.from_pkg} -> {edge.to_pkg}")
        pair = (edge.from_pkg, edge.to_pkg)
        if pair in seen_edges:
            continue
        seen_edges.add(pair)
        unique_edges.append(edge)
        adj[edge.from_pkg].add(edge.to_pkg)
        indegree[edge.to_pkg] += 1

    _verify_acyclic_graph(nodes, adj, indegree)
    return tuple(edge for edge in unique_edges if not _is_reachable_without_direct(adj, edge.from_pkg, edge.to_pkg))
