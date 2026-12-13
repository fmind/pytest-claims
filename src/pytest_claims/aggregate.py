"""Pure, pytest-free controller report aggregation for `pytest-claims`."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, cast

from pytest_claims.models import (
    STATUS_SEVERITY,
    CaseRecord,
    ClaimRecord,
    ClaimStatus,
    DeclaredStatus,
    IndexReport,
    JsonValue,
    ModuleReport,
    ModuleSummary,
    OpenItem,
    OutputFormat,
    RecordEntry,
    SourceLocation,
    StatusCounts,
    StepRecord,
    TagSummary,
    worst_status,
)
from pytest_claims.render import compute_module_claim_anchors, extract_module_summary

MAX_CASES_PER_CLAIM = 100


@dataclass
class NodeExecution:
    """Aggregated per-node execution payload collected across setup, call, and teardown phases."""

    meta: dict[str, Any] | None = None
    statuses: list[ClaimStatus] = field(default_factory=list)
    steps: tuple[StepRecord, ...] = ()
    records: tuple[RecordEntry, ...] = ()
    reason: str | None = None
    reason_severity: int = -1


def case_sort_key(case: CaseRecord) -> tuple[str, str, str, str, str]:
    """Return a deterministic sort key for a single case record."""
    steps_key = json.dumps([s.to_dict() for s in case.steps], sort_keys=True, separators=(",", ":"), allow_nan=False)
    recs_key = json.dumps([r.to_dict() for r in case.records], sort_keys=True, separators=(",", ":"), allow_nan=False)
    return (case.canonical_params_key(), case.status, case.reason or "", steps_key, recs_key)


def _group_executions_by_owner(
    executions: Mapping[str, NodeExecution],
) -> dict[tuple[str, str], list[NodeExecution]]:
    grouped_claims: dict[tuple[str, str], list[NodeExecution]] = {}
    id_owners: dict[str, tuple[str, str]] = {}
    for node_exec in executions.values():
        if node_exec.meta is None:
            continue
        meta = node_exec.meta
        source_dict = meta.get("source")
        source_path = str(source_dict["path"]) if isinstance(source_dict, Mapping) else str(meta["slug"])
        owner_key = (source_path, str(meta["qualname"]))
        claim_id = str(meta["claim_id"])
        if claim_id in id_owners and id_owners[claim_id] != owner_key:
            msg = f"Duplicate claim ID {claim_id!r} shared by {id_owners[claim_id]} and {owner_key}"
            raise ValueError(msg)
        id_owners[claim_id] = owner_key
        grouped_claims.setdefault(owner_key, []).append(node_exec)
    return grouped_claims


def _build_claim_record(
    owner_key: tuple[str, str],
    owner_execs: list[NodeExecution],
) -> tuple[str, str, str, ClaimRecord] | None:
    paired: list[tuple[CaseRecord, dict[str, Any]]] = []
    for ex in owner_execs:
        if ex.meta is None:
            continue
        raw_params = ex.meta.get("params", [])
        params = tuple((str(pair[0]), cast(JsonValue, pair[1])) for pair in raw_params)
        case = CaseRecord(
            params=params,
            status=worst_status(ex.statuses or ["implemented"]),
            steps=ex.steps,
            records=ex.records,
            reason=ex.reason,
        )
        paired.append((case, ex.meta))
    if not paired:
        return None
    paired.sort(key=lambda pair: case_sort_key(pair[0]))
    all_cases = [pair[0] for pair in paired]
    meta = paired[0][1]
    expected_sig = (
        str(meta["claim_id"]),
        str(meta["title"]),
        str(meta["summary"]),
        cast(str | None, meta.get("section")),
    )
    for _, other_meta in paired[1:]:
        other_sig = (
            str(other_meta["claim_id"]),
            str(other_meta["title"]),
            str(other_meta["summary"]),
            cast(str | None, other_meta.get("section")),
        )
        if other_sig != expected_sig:
            msg = f"Conflicting per-case claim metadata for {owner_key}"
            raise ValueError(msg)

    claim_status = worst_status(case.status for case in all_cases)
    omitted_cases = max(0, len(all_cases) - MAX_CASES_PER_CLAIM)
    if omitted_cases > 0:
        prioritized = sorted(all_cases, key=lambda c: (-STATUS_SEVERITY[c.status], case_sort_key(c)))[
            :MAX_CASES_PER_CLAIM
        ]
        bounded_cases = tuple(sorted(prioritized, key=case_sort_key))
    else:
        bounded_cases = tuple(all_cases)

    all_tags = tuple(sorted({str(tag) for _, ex_meta in paired for tag in ex_meta.get("tags", [])}))
    source = SourceLocation.from_dict(cast(Mapping[str, Any] | None, meta.get("source")))
    declared = cast(DeclaredStatus, meta.get("base_declared_status", meta["declared_status"]))
    claim_record = ClaimRecord(
        id=str(meta["claim_id"]),
        id_explicit=bool(meta.get("id_explicit")),
        title=str(meta["title"]),
        summary=str(meta["summary"]),
        section=cast(str | None, meta.get("section")),
        section_description=str(meta.get("section_description", "")),
        declared_status=declared,
        status=claim_status,
        tags=all_tags,
        source=source,
        qualname=str(meta["qualname"]),
        is_parametrized=bool(meta.get("is_parametrized")),
        cases=bounded_cases,
        omitted_cases=omitted_cases,
    )
    return str(meta["slug"]), str(meta["module_title"]), str(meta["module_description"]), claim_record


def _collect_open_items(modules: Sequence[ModuleReport]) -> tuple[OpenItem, ...]:
    open_items: list[OpenItem] = []
    for mod in modules:
        anchors = compute_module_claim_anchors(mod)
        for claim in mod.claims:
            if claim.status not in ("broken", "todo"):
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
                    anchor=anchors.get(claim.id, ""),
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


def _build_index_report(modules: Sequence[ModuleReport], *, formats: tuple[OutputFormat, ...]) -> IndexReport:
    all_statuses = [c.status for mod in modules for c in mod.claims]
    return IndexReport(
        counts=StatusCounts.from_statuses(all_statuses),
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
        formats=formats,
    )


def build_reports(
    executions: Mapping[str, NodeExecution],
    *,
    formats: tuple[OutputFormat, ...],
) -> tuple[list[ModuleReport], IndexReport]:
    """Aggregate normalized per-node executions into deterministic module and index reports."""
    by_module: dict[str, list[ClaimRecord]] = {}
    module_info: dict[str, tuple[str, str]] = {}
    for owner_key, owner_execs in _group_executions_by_owner(executions).items():
        built = _build_claim_record(owner_key, owner_execs)
        if built is None:
            continue
        slug, mod_title, mod_desc, claim_record = built
        module_info[slug] = (mod_title, mod_desc)
        by_module.setdefault(slug, []).append(claim_record)

    modules: list[ModuleReport] = []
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
        mod_title, mod_desc = module_info[slug]
        counts = StatusCounts.from_statuses(c.status for c in claims)
        modules.append(
            ModuleReport(slug=slug, title=mod_title, description=mod_desc, counts=counts, claims=tuple(claims))
        )

    return modules, _build_index_report(modules, formats=formats)
