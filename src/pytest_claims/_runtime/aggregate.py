"""Pure, pytest-free controller report aggregation for `pytest-claims`."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from pytest_claims._model.diagram_merge import SemanticEventInput, build_diagrams
from pytest_claims._model.diagram_models import DiagramsReport, EventSemantics
from pytest_claims._model.models import (
    STATUS_SEVERITY,
    CaseRecord,
    ClaimRecord,
    ClaimStatus,
    DiagramSummary,
    IndexReport,
    ModuleReport,
    ModuleSummary,
    OpenItem,
    RecordEntry,
    StatusCounts,
    StepRecord,
    TagSummary,
    worst_status,
)
from pytest_claims._model.wire import ClaimWireMeta
from pytest_claims._render.requirements import validate_requirements
from pytest_claims._storage.storage import DIAGRAMS_JSON_REL, REQUIREMENTS_MD_REL

MAX_CASES_PER_CLAIM = 100


@dataclass(slots=True)
class NodeExecution:
    """Aggregated per-node execution payload collected across setup, call, and teardown phases."""

    meta: ClaimWireMeta | None = None
    statuses: list[ClaimStatus] = field(default_factory=list)
    steps: tuple[StepRecord, ...] = ()
    records: tuple[RecordEntry, ...] = ()
    semantics: EventSemantics | None = None
    reason: str | None = None
    reason_severity: int = -1


def canonical_params_key(case: CaseRecord) -> str:
    """Return a deterministic JSON sort key derived solely from scrubbed params."""
    return json.dumps(dict(case.params), sort_keys=True, separators=(",", ":"), allow_nan=False)


def extract_module_summary(description: str, *, max_len: int = 140) -> str:
    """Return a clean single-line summary from the first non-empty paragraph of a module description."""
    if not description:
        return ""
    first_block = description.strip().split("\n\n", 1)[0]
    collapsed = " ".join(line.strip() for line in first_block.splitlines() if line.strip())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


def case_sort_key(case: CaseRecord) -> tuple[str, str, str, str, str, str]:
    """Return a deterministic sort key for a single case record."""
    steps_key = json.dumps([s.to_dict() for s in case.steps], sort_keys=True, separators=(",", ":"), allow_nan=False)
    recs_key = json.dumps([r.to_dict() for r in case.records], sort_keys=True, separators=(",", ":"), allow_nan=False)
    return (canonical_params_key(case), case.case_id or "", case.status, case.reason or "", steps_key, recs_key)


def _group_executions_by_owner(
    executions: Mapping[str, NodeExecution],
) -> dict[tuple[str, str], list[NodeExecution]]:
    grouped_claims: dict[tuple[str, str], list[NodeExecution]] = {}
    id_owners: dict[str, tuple[str, str]] = {}
    for node_exec in executions.values():
        meta = node_exec.meta
        if meta is None:
            continue
        source_path = meta.source.path if meta.source is not None else meta.slug
        owner_key = (source_path, meta.qualname)
        if meta.claim_id in id_owners and id_owners[meta.claim_id] != owner_key:
            raise ValueError(
                f"Duplicate claim ID {meta.claim_id!r} shared by {id_owners[meta.claim_id]} and {owner_key}"
            )
        id_owners[meta.claim_id] = owner_key
        grouped_claims.setdefault(owner_key, []).append(node_exec)
    return grouped_claims


def _build_claim_record(
    owner_key: tuple[str, str],
    owner_execs: list[NodeExecution],
) -> tuple[str, str, str, ClaimRecord] | None:
    paired: list[tuple[CaseRecord, ClaimWireMeta]] = []
    for ex in owner_execs:
        if ex.meta is None:
            continue
        case = CaseRecord(
            params=ex.meta.params,
            status=worst_status(ex.statuses or ("implemented",)),
            steps=ex.steps,
            records=ex.records,
            reason=ex.reason,
            case_id=ex.meta.case_id,
        )
        paired.append((case, ex.meta))
    if not paired:
        return None
    paired.sort(key=lambda pair: case_sort_key(pair[0]))
    all_cases = [pair[0] for pair in paired]
    meta = paired[0][1]
    expected_sig = (meta.claim_id, meta.title, meta.summary, meta.section, meta.requires)
    for _, other_meta in paired[1:]:
        if (
            other_meta.claim_id,
            other_meta.title,
            other_meta.summary,
            other_meta.section,
            other_meta.requires,
        ) != expected_sig:
            raise ValueError(f"Conflicting per-case claim metadata for {owner_key}")

    claim_status = worst_status(case.status for case in all_cases)
    omitted_cases = max(0, len(all_cases) - MAX_CASES_PER_CLAIM)
    if omitted_cases > 0:
        prioritized = sorted(all_cases, key=lambda c: (-STATUS_SEVERITY[c.status], case_sort_key(c)))[
            :MAX_CASES_PER_CLAIM
        ]
        bounded_cases = tuple(sorted(prioritized, key=case_sort_key))
    else:
        bounded_cases = tuple(all_cases)

    all_tags = tuple(sorted({tag for _, ex_meta in paired for tag in ex_meta.tags}))
    claim_record = ClaimRecord(
        id=meta.claim_id,
        id_explicit=meta.id_explicit,
        title=meta.title,
        summary=meta.summary,
        section=meta.section,
        section_description=meta.section_description,
        declared_status=meta.base_declared_status,
        status=claim_status,
        tags=all_tags,
        source=meta.source,
        qualname=meta.qualname,
        is_parametrized=meta.is_parametrized,
        cases=bounded_cases,
        omitted_cases=omitted_cases,
        requires=meta.requires,
    )
    return meta.slug, meta.module_title, meta.module_description, claim_record


def _collect_open_items(modules: Sequence[ModuleReport]) -> tuple[OpenItem, ...]:
    open_items: list[OpenItem] = []
    for mod in modules:
        for claim in mod.claims:
            if claim.status not in ("broken", "todo", "skipped"):
                continue
            reason = next(
                (case.reason for case in claim.cases if case.status == claim.status and case.reason),
                next((case.reason for case in claim.cases if case.reason), None),
            )
            open_items.append(
                OpenItem(
                    module_slug=mod.slug,
                    module_title=mod.title,
                    claim_id=claim.id,
                    id_explicit=claim.id_explicit,
                    title=claim.title,
                    status=claim.status,
                    reason=reason,
                )
            )
    open_items.sort(key=lambda item: (-STATUS_SEVERITY[item.status], item.module_slug, item.claim_id, item.title))
    return tuple(open_items)


def _collect_tag_summaries(modules: Sequence[ModuleReport]) -> tuple[TagSummary, ...]:
    by_tag: dict[str, list[ClaimStatus]] = {}
    for mod in modules:
        for claim in mod.claims:
            for tag in claim.tags:
                by_tag.setdefault(tag, []).append(claim.status)
    return tuple(TagSummary(tag=tag, counts=StatusCounts.from_statuses(by_tag[tag])) for tag in sorted(by_tag))


def _build_index_report(
    modules: Sequence[ModuleReport],
    *,
    markdown: bool,
    requirements_markdown: str | None = None,
    diagrams: tuple[DiagramSummary, ...] = (),
    diagrams_json: str | None = None,
) -> IndexReport:
    return IndexReport(
        counts=StatusCounts.from_statuses(c.status for mod in modules for c in mod.claims),
        modules=tuple(
            ModuleSummary(
                slug=m.slug,
                title=m.title,
                counts=m.counts,
                summary=extract_module_summary(m.description),
            )
            for m in modules
        ),
        open_items=_collect_open_items(modules),
        tags=_collect_tag_summaries(modules),
        markdown=markdown,
        requirements_markdown=requirements_markdown,
        diagrams=diagrams,
        diagrams_json=diagrams_json,
    )


def _collect_semantic_inputs(
    grouped: Mapping[tuple[str, str], list[NodeExecution]],
    implemented_claims: set[tuple[str, str]],
) -> list[SemanticEventInput]:
    sem_inputs: list[SemanticEventInput] = []
    for owner_execs in grouped.values():
        for ex in owner_execs:
            meta = ex.meta
            if meta is None or ex.semantics is None or ex.semantics.is_empty:
                continue
            if worst_status(ex.statuses or ("implemented",)) != "implemented":
                continue
            if (meta.slug, meta.claim_id) not in implemented_claims:
                continue
            case_key = json.dumps(dict(meta.params), sort_keys=True, separators=(",", ":"), allow_nan=False)
            sem_inputs.append(
                SemanticEventInput(
                    module_slug=meta.slug,
                    claim_id=meta.claim_id,
                    case_key=f"{meta.case_id or ''}:{case_key}",
                    source=meta.source,
                    semantics=ex.semantics,
                )
            )
    return sem_inputs


def build_all_reports(
    executions: Mapping[str, NodeExecution],
    *,
    markdown: bool = True,
    strict_requirements: bool = True,
) -> tuple[list[ModuleReport], IndexReport, DiagramsReport | None]:
    """Aggregate normalized per-node executions into module, index, and grounded diagram reports."""
    by_module: dict[str, list[ClaimRecord]] = {}
    module_info: dict[str, tuple[str, str]] = {}
    grouped = _group_executions_by_owner(executions)
    for owner_key, owner_execs in grouped.items():
        built = _build_claim_record(owner_key, owner_execs)
        if built is None:
            continue
        slug, mod_title, mod_desc, claim_record = built
        module_info[slug] = (mod_title, mod_desc)
        by_module.setdefault(slug, []).append(claim_record)

    modules: list[ModuleReport] = []
    implemented_claims: set[tuple[str, str]] = set()
    for slug in sorted(by_module):
        claims = sorted(
            by_module[slug],
            key=lambda c: (
                0 if c.section is None else 1,
                c.section or "",
                c.id,
                c.title,
                c.source.path if c.source is not None else "",
                c.qualname,
            ),
        )
        implemented_claims.update((slug, c.id) for c in claims if c.status == "implemented")
        mod_title, mod_desc = module_info[slug]
        counts = StatusCounts.from_statuses(c.status for c in claims)
        modules.append(
            ModuleReport(slug=slug, title=mod_title, description=mod_desc, counts=counts, claims=tuple(claims))
        )

    diagrams_report, diagram_summaries = build_diagrams(
        _collect_semantic_inputs(grouped, implemented_claims), markdown=markdown
    )
    graph = validate_requirements(modules, strict=strict_requirements)
    req_md = REQUIREMENTS_MD_REL if (markdown and graph.has_resolved_edges) else None
    diag_json = DIAGRAMS_JSON_REL if diagrams_report is not None else None
    index = _build_index_report(
        modules,
        markdown=markdown,
        requirements_markdown=req_md,
        diagrams=diagram_summaries,
        diagrams_json=diag_json,
    )
    return modules, index, diagrams_report


def build_reports(
    executions: Mapping[str, NodeExecution],
    *,
    markdown: bool = True,
    strict_requirements: bool = True,
) -> tuple[list[ModuleReport], IndexReport]:
    """Aggregate normalized per-node executions into deterministic module and index reports."""
    modules, index, _ = build_all_reports(executions, markdown=markdown, strict_requirements=strict_requirements)
    return modules, index
