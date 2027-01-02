"""Deterministic merging and validation of grounded semantic diagram facts across claims."""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from pytest_claims._model.diagram_models import (
    KIND_BOUNDARIES,
    KIND_ENTITIES,
    KIND_PACKAGES,
    KIND_SEQUENCES,
    KIND_STATES,
    MAX_DECLARED_STATES,
    BoundaryFact,
    DiagramGroup,
    DiagramsReport,
    EntityAttribute,
    EntityConstraintFact,
    EntityFact,
    EntityRelationship,
    EventSemantics,
    PackageEdge,
    PackageInfo,
    PackagesFact,
    Provenance,
    SequenceFact,
    StateFact,
    StateTransition,
    VerifiedRule,
    reduce_package_edges_acyclic,
    title_from_slug,
)
from pytest_claims._model.models import SCHEMA_VERSION, DiagramKind, DiagramSummary, SourceLocation

DEFAULT_SYSTEM_NAME = "System"


def _compact_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _merge_provenance(existing: list[Provenance], prov: Provenance) -> None:
    for idx, cur in enumerate(existing):
        if cur.module_slug == prov.module_slug and cur.claim_id == prov.claim_id:
            if cur.source is None and prov.source is not None:
                existing[idx] = prov
            return
    existing.append(prov)


def _sorted_provenance(items: Iterable[Provenance]) -> tuple[Provenance, ...]:
    return tuple(sorted(items, key=lambda p: (p.module_slug, p.claim_id)))


@dataclass(slots=True)
class _BoundaryAcc:
    fact: BoundaryFact
    capabilities: set[str]
    rules: dict[tuple[str, str], VerifiedRule]
    provenance: list[Provenance]


@dataclass(slots=True)
class _EntityAcc:
    name: str
    namespace: str
    description: str
    attributes: dict[str, EntityAttribute]
    attr_order: list[str]
    relationships: dict[tuple[str, str, str, str, str, str, bool, bool, bool], EntityRelationship]
    constraints: dict[tuple[str, str, tuple[str, ...], str], EntityConstraintFact]
    provenance: list[Provenance]


@dataclass(slots=True)
class _StateAcc:
    name: str
    namespace: str
    declared: set[str] = field(default_factory=set)
    transitions: dict[tuple[str, str, str, bool, bool], list[Provenance]] = field(default_factory=dict)
    provenance: list[Provenance] = field(default_factory=list)


@dataclass(slots=True)
class _SequenceAcc:
    fact: SequenceFact
    messages_sig: str
    provenance: list[Provenance]


@dataclass(slots=True)
class _PackagesAcc:
    title: str
    packages: dict[str, PackageInfo]
    direct_edges: set[tuple[str, str]]
    policies: set[str]
    allowed_edges: set[tuple[str, str]]
    external_deps: set[tuple[str, str]]
    layer_exceptions: set[tuple[str, str]]
    ignored_packages: set[str]
    skipped_dirs: set[str]
    nested_modules: set[str]
    provenance: list[Provenance]


@dataclass(slots=True)
class _GroupAcc:
    slug: str
    system: str = ""
    boundaries: dict[tuple[str, str], _BoundaryAcc] = field(default_factory=dict)
    entities: dict[tuple[str, str], _EntityAcc] = field(default_factory=dict)
    states: dict[tuple[str, str], _StateAcc] = field(default_factory=dict)
    sequences: dict[str, _SequenceAcc] = field(default_factory=dict)
    packages: dict[str, _PackagesAcc] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SemanticEventInput:
    """One passing claim case's semantic facts prepared for diagram compilation."""

    module_slug: str
    claim_id: str
    case_key: str
    source: SourceLocation | None
    semantics: EventSemantics


def _ingest_boundaries(gb: _GroupAcc, sem: EventSemantics, prov: Provenance) -> None:
    for wb in sem.boundaries:
        bf = wb.boundary
        if wb.system:
            if gb.system and gb.system != wb.system:
                raise ValueError(f"Conflicting system name in group {wb.group!r}: {gb.system!r} vs {wb.system!r}")
            gb.system = wb.system
        bkey = (bf.kind, bf.name)
        acc = gb.boundaries.get(bkey)
        if acc is None:
            gb.boundaries[bkey] = _BoundaryAcc(
                fact=bf,
                capabilities=set(bf.capabilities),
                rules={(r.kind, r.label): r for r in bf.rules},
                provenance=[prov],
            )
            continue
        if acc.fact.peer != bf.peer:
            raise ValueError(
                f"Conflicting peer for boundary {bf.name!r} in group {gb.slug!r}: {acc.fact.peer!r} vs {bf.peer!r}"
            )
        if bf.transport and acc.fact.transport and acc.fact.transport != bf.transport:
            raise ValueError(
                f"Conflicting transport for boundary {bf.name!r} in group {gb.slug!r}: "
                f"{acc.fact.transport!r} vs {bf.transport!r}"
            )
        if bf.transport and not acc.fact.transport:
            acc.fact = BoundaryFact(
                kind=acc.fact.kind,
                name=acc.fact.name,
                peer=acc.fact.peer,
                rules=acc.fact.rules,
                transport=bf.transport,
                capabilities=acc.fact.capabilities,
            )
        acc.capabilities.update(bf.capabilities)
        for rule in bf.rules:
            acc.rules[(rule.kind, rule.label)] = rule
        _merge_provenance(acc.provenance, prov)


def _ingest_entities(gb: _GroupAcc, sem: EventSemantics, prov: Provenance) -> None:
    for we in sem.entities:
        ent = we.entity
        ekey = (ent.namespace, ent.name)
        acc = gb.entities.get(ekey)
        if acc is None:
            acc = _EntityAcc(
                name=ent.name,
                namespace=ent.namespace,
                description=ent.description,
                attributes={},
                attr_order=[],
                relationships={},
                constraints={},
                provenance=[prov],
            )
            gb.entities[ekey] = acc
        else:
            if ent.description and not acc.description:
                acc.description = ent.description
            _merge_provenance(acc.provenance, prov)

        for attr in ent.attributes:
            prev = acc.attributes.get(attr.name)
            if prev is None:
                acc.attributes[attr.name] = attr
                acc.attr_order.append(attr.name)
            else:
                if prev.type != attr.type:
                    raise ValueError(
                        f"Conflicting attribute type for {ent.name}.{attr.name}: {prev.type!r} vs {attr.type!r}"
                    )
                merged_keys = tuple(sorted(set(prev.keys) | set(attr.keys)))
                acc.attributes[attr.name] = EntityAttribute(
                    name=prev.name,
                    type=prev.type,
                    nullable=prev.nullable or attr.nullable,
                    keys=merged_keys,
                )
        for rel in ent.relationships:
            rkey = (
                rel.from_entity,
                rel.from_field,
                rel.to_namespace,
                rel.to,
                rel.target_field,
                rel.label,
                rel.foreign_key,
                rel.many,
                rel.optional,
            )
            acc.relationships[rkey] = rel
        for con in ent.constraints:
            ckey = (con.kind, con.label, con.fields, con.key)
            acc.constraints[ckey] = con


def _ingest_states(gb: _GroupAcc, sem: EventSemantics, prov: Provenance) -> None:
    for ws in sem.states:
        sm = ws.state
        skey = (sm.namespace, sm.name)
        acc = gb.states.get(skey)
        if acc is None:
            acc = _StateAcc(name=sm.name, namespace=sm.namespace)
            gb.states[skey] = acc
        acc.declared.update(ws.declared_states)
        if len(acc.declared) > MAX_DECLARED_STATES:
            raise ValueError(f"State {sm.name!r} exceeds {MAX_DECLARED_STATES} declared states across claims")
        _merge_provenance(acc.provenance, prov)
        for tr in sm.transitions:
            tkey = (tr.from_state, tr.trigger, tr.to_state, tr.rejected, tr.terminal)
            prov_list = acc.transitions.setdefault(tkey, [])
            _merge_provenance(prov_list, prov)


def _ingest_sequences(gb: _GroupAcc, sem: EventSemantics, prov: Provenance) -> None:
    for wseq in sem.sequences:
        seq = wseq.sequence
        sig = _compact_json([m.to_dict() for m in seq.messages])
        acc = gb.sequences.get(seq.title)
        if acc is None:
            gb.sequences[seq.title] = _SequenceAcc(fact=seq, messages_sig=sig, provenance=[prov])
            continue
        if acc.messages_sig != sig or acc.fact.omitted_messages != seq.omitted_messages:
            raise ValueError(
                f"Conflicting sequence {seq.title!r} in group {gb.slug!r} (use distinct titles for distinct scenarios)"
            )
        _merge_provenance(acc.provenance, prov)


def _ingest_packages(gb: _GroupAcc, sem: EventSemantics, prov: Provenance) -> None:
    for wp in sem.packages:
        pf = wp.packages
        acc = gb.packages.get(pf.title)
        if acc is None:
            acc = _PackagesAcc(
                title=pf.title,
                packages={},
                direct_edges=set(),
                policies=set(),
                allowed_edges=set(),
                external_deps=set(),
                layer_exceptions=set(),
                ignored_packages=set(),
                skipped_dirs=set(),
                nested_modules=set(),
                provenance=[prov],
            )
            gb.packages[pf.title] = acc
        else:
            _merge_provenance(acc.provenance, prov)

        for pkg in pf.packages:
            prev = acc.packages.get(pkg.path)
            if prev is not None and (
                prev.layer != pkg.layer or (prev.layer_name and pkg.layer_name and prev.layer_name != pkg.layer_name)
            ):
                raise ValueError(f"Conflicting layer for package {pkg.path!r} in {pf.title!r}")
            if prev is None:
                acc.packages[pkg.path] = pkg
            else:
                acc.packages[pkg.path] = PackageInfo(
                    path=pkg.path,
                    layer=pkg.layer,
                    layer_name=prev.layer_name or pkg.layer_name,
                    description=prev.description or pkg.description,
                )
        acc.direct_edges.update((e.from_pkg, e.to_pkg) for e in pf.direct_edges)
        acc.policies.update(pf.policies)
        acc.allowed_edges.update((e.from_pkg, e.to_pkg) for e in pf.allowed_edges)
        acc.external_deps.update((e.from_pkg, e.to_pkg) for e in pf.external_deps)
        acc.layer_exceptions.update((e.from_pkg, e.to_pkg) for e in pf.layer_exceptions)
        acc.ignored_packages.update(pf.ignored_packages)
        acc.skipped_dirs.update(pf.skipped_dirs)
        acc.nested_modules.update(pf.nested_modules)


def _finalize_one_state(acc: _StateAcc, claim_set: set[tuple[str, str]]) -> StateFact:
    transitions: list[StateTransition] = []
    terminal_states: set[str] = set()
    reached: set[str] = set()
    for (from_s, trigger, to_s, rejected, terminal), prov_list in acc.transitions.items():
        sorted_prov = _sorted_provenance(prov_list)
        claim_set.update((p.module_slug, p.claim_id) for p in sorted_prov)
        transitions.append(
            StateTransition(
                from_state=from_s,
                trigger=trigger,
                to_state=to_s,
                rejected=rejected,
                terminal=terminal,
                provenance=sorted_prov,
            )
        )
        if terminal and not rejected:
            terminal_states.add(from_s)
        if not rejected:
            reached.update(s for s in (from_s, to_s) if s != "[*]")
    for tr in transitions:
        if not tr.rejected and not tr.terminal and tr.from_state in terminal_states:
            raise ValueError(
                f"State {acc.name!r} has outgoing transition {tr.from_state} -> {tr.to_state} "
                f"from terminal state {tr.from_state!r}"
            )
    transitions.sort(key=lambda t: (t.from_state, t.to_state, t.trigger, t.rejected, t.terminal))
    unreached = tuple(sorted(s for s in acc.declared if s not in reached))
    sm_prov = _sorted_provenance(acc.provenance)
    claim_set.update((p.module_slug, p.claim_id) for p in sm_prov)
    return StateFact(
        name=acc.name,
        namespace=acc.namespace,
        transitions=tuple(transitions),
        unreached_states=unreached,
        provenance=sm_prov,
    )


def _finalize_states(gb: _GroupAcc, claim_set: set[tuple[str, str]]) -> tuple[StateFact, ...]:
    return tuple(_finalize_one_state(gb.states[skey], claim_set) for skey in sorted(gb.states))


def _finalize_packages(gb: _GroupAcc, claim_set: set[tuple[str, str]]) -> tuple[PackagesFact, ...]:
    out: list[PackagesFact] = []
    for title in sorted(gb.packages):
        acc = gb.packages[title]
        pkgs = tuple(sorted(acc.packages.values(), key=lambda p: (-p.layer, p.path)))
        direct = tuple(PackageEdge(f, t) for f, t in sorted(acc.direct_edges))
        reduced = reduce_package_edges_acyclic(pkgs, direct)
        prov = _sorted_provenance(acc.provenance)
        claim_set.update((p.module_slug, p.claim_id) for p in prov)
        out.append(
            PackagesFact(
                title=acc.title,
                packages=pkgs,
                direct_edges=direct,
                reduced_edges=reduced,
                policies=tuple(sorted(acc.policies)),
                allowed_edges=tuple(PackageEdge(f, t) for f, t in sorted(acc.allowed_edges)),
                external_deps=tuple(PackageEdge(f, t) for f, t in sorted(acc.external_deps)),
                layer_exceptions=tuple(PackageEdge(f, t) for f, t in sorted(acc.layer_exceptions)),
                ignored_packages=tuple(sorted(acc.ignored_packages)),
                skipped_dirs=tuple(sorted(acc.skipped_dirs)),
                nested_modules=tuple(sorted(acc.nested_modules)),
                provenance=prov,
            )
        )
    return tuple(out)


def _finalize_boundaries(gb: _GroupAcc, claim_set: set[tuple[str, str]]) -> tuple[BoundaryFact, ...]:
    out: list[BoundaryFact] = []
    for bkey in sorted(gb.boundaries):
        acc = gb.boundaries[bkey]
        rules = tuple(sorted(acc.rules.values(), key=lambda r: (r.kind, r.label)))
        prov = _sorted_provenance(acc.provenance)
        claim_set.update((p.module_slug, p.claim_id) for p in prov)
        out.append(
            BoundaryFact(
                kind=acc.fact.kind,
                name=acc.fact.name,
                peer=acc.fact.peer,
                transport=acc.fact.transport,
                capabilities=tuple(sorted(acc.capabilities)),
                rules=rules,
                provenance=prov,
            )
        )
    return tuple(out)


def _finalize_entities(gb: _GroupAcc, claim_set: set[tuple[str, str]]) -> tuple[EntityFact, ...]:
    out: list[EntityFact] = []
    for ekey in sorted(gb.entities):
        acc = gb.entities[ekey]
        attrs = tuple(acc.attributes[name] for name in acc.attr_order)
        rels = tuple(
            sorted(
                acc.relationships.values(),
                key=lambda r: (
                    r.from_entity,
                    r.to_namespace,
                    r.to,
                    r.label,
                    r.from_field,
                    r.target_field,
                    r.foreign_key,
                    r.many,
                    r.optional,
                ),
            )
        )
        cons = tuple(sorted(acc.constraints.values(), key=lambda c: (c.fields, c.key, c.kind, c.label)))
        prov = _sorted_provenance(acc.provenance)
        claim_set.update((p.module_slug, p.claim_id) for p in prov)
        out.append(
            EntityFact(
                name=acc.name,
                namespace=acc.namespace,
                description=acc.description,
                attributes=attrs,
                relationships=rels,
                constraints=cons,
                provenance=prov,
            )
        )
    return tuple(out)


def _finalize_sequences(gb: _GroupAcc, claim_set: set[tuple[str, str]]) -> tuple[SequenceFact, ...]:
    out: list[SequenceFact] = []
    for title in sorted(gb.sequences):
        acc = gb.sequences[title]
        prov = _sorted_provenance(acc.provenance)
        claim_set.update((p.module_slug, p.claim_id) for p in prov)
        out.append(
            SequenceFact(
                title=acc.fact.title,
                messages=acc.fact.messages,
                omitted_messages=acc.fact.omitted_messages,
                provenance=prov,
            )
        )
    return tuple(out)


def _finalize_group(gb: _GroupAcc) -> tuple[DiagramGroup, int]:
    claim_set: set[tuple[str, str]] = set()
    packages_out = _finalize_packages(gb, claim_set)
    boundaries_out = _finalize_boundaries(gb, claim_set)
    entities_out = _finalize_entities(gb, claim_set)
    states_out = _finalize_states(gb, claim_set)
    sequences_out = _finalize_sequences(gb, claim_set)

    kinds: list[DiagramKind] = []
    if boundaries_out:
        kinds.append(KIND_BOUNDARIES)
    if entities_out:
        kinds.append(KIND_ENTITIES)
    if packages_out:
        kinds.append(KIND_PACKAGES)
    if sequences_out:
        kinds.append(KIND_SEQUENCES)
    if states_out:
        kinds.append(KIND_STATES)

    system_name = (gb.system or DEFAULT_SYSTEM_NAME) if boundaries_out else ""
    return (
        DiagramGroup(
            slug=gb.slug,
            title=title_from_slug(gb.slug),
            kinds=tuple(sorted(kinds)),
            system=system_name,
            boundaries=boundaries_out,
            entities=entities_out,
            packages=packages_out,
            sequences=sequences_out,
            states=states_out,
        ),
        len(claim_set),
    )


def _ingest_event(ev: SemanticEventInput, builders: dict[str, _GroupAcc]) -> None:
    if ev.semantics.is_empty:
        return
    prov = Provenance(claim_id=ev.claim_id, module_slug=ev.module_slug, source=ev.source)

    def _get(slug: str) -> _GroupAcc:
        gb = builders.get(slug)
        if gb is None:
            gb = _GroupAcc(slug=slug)
            builders[slug] = gb
        return gb

    for wb in ev.semantics.boundaries:
        _ingest_boundaries(_get(wb.group), EventSemantics(boundaries=(wb,)), prov)
    for we in ev.semantics.entities:
        _ingest_entities(_get(we.group), EventSemantics(entities=(we,)), prov)
    for ws in ev.semantics.states:
        _ingest_states(_get(ws.group), EventSemantics(states=(ws,)), prov)
    for wseq in ev.semantics.sequences:
        _ingest_sequences(_get(wseq.group), EventSemantics(sequences=(wseq,)), prov)
    for wp in ev.semantics.packages:
        _ingest_packages(_get(wp.group), EventSemantics(packages=(wp,)), prov)


def build_diagrams(
    events: Sequence[SemanticEventInput],
    *,
    markdown: bool = True,
) -> tuple[DiagramsReport | None, tuple[DiagramSummary, ...]]:
    """Merge verified semantic facts from passing claims into deterministic diagram groups."""
    builders: dict[str, _GroupAcc] = {}
    for ev in sorted(events, key=lambda e: (e.module_slug, e.claim_id, e.case_key)):
        _ingest_event(ev, builders)
    if not builders:
        return None, ()

    groups: list[DiagramGroup] = []
    summaries: list[DiagramSummary] = []
    for slug in sorted(builders):
        group, claim_count = _finalize_group(builders[slug])
        if not group.kinds:
            continue
        groups.append(group)
        summaries.append(
            DiagramSummary(
                slug=group.slug,
                title=group.title,
                kinds=group.kinds,
                claims=claim_count,
                markdown=f"diagrams/{group.slug}.md" if markdown else "",
            )
        )
    if not groups:
        return None, ()
    return DiagramsReport(groups=tuple(groups), schema_version=SCHEMA_VERSION), tuple(summaries)
