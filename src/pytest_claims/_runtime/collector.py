"""Worker-side per-test step and record collector with bounded secret retention."""

from __future__ import annotations

import json
from collections.abc import Generator, Iterable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, cast

import pytest

from pytest_claims._model.diagram_models import (
    MAX_BOUNDARIES_PER_CASE,
    MAX_ENTITIES_PER_CASE,
    MAX_PACKAGES_PER_CASE,
    MAX_SEQUENCES_PER_CASE,
    MAX_STATES_PER_CASE,
    BoundaryFact,
    EntityAttribute,
    EntityConstraintFact,
    EntityFact,
    EntityRelationship,
    EventSemantics,
    PackageEdge,
    PackageInfo,
    PackagesFact,
    SequenceFact,
    SequenceMessage,
    StateFact,
    StateTransition,
    VerifiedRule,
    WireBoundary,
    WireEntity,
    WirePackages,
    WireSequence,
    WireState,
)
from pytest_claims._model.models import ClaimStatus, JsonValue, MaskedValue, RecordEntry, StepRecord, StepStatus
from pytest_claims._sanitize.redaction import (
    augment_secrets_with_scrubber,
    harvest_secrets,
    record_secret,
    sanitize_single_line,
    should_mask_entry,
)
from pytest_claims._sanitize.sanitize import normalize_record_value, scrub_json_value
from pytest_claims._sanitize.text import MAX_RAW_CAPTURE_LEN, TRUNCATION_MARKER, PathScrubber
from pytest_claims._views.api import MAX_RECORDS_PER_CASE, MAX_STEP_DEPTH, MAX_STEPS_PER_CASE

MAX_SECRETS_PER_CASE = 1024

type _PendingRecord = tuple[str, str | None, JsonValue]


class _FreezableState(Protocol):
    def freeze(self) -> WireState: ...


class _FreezableSequence(Protocol):
    def freeze(self) -> WireSequence: ...


@dataclass(slots=True)
class _MutableStep:
    raw_title: str
    owner: CallCollector
    status: StepStatus = "passed"
    children: list[_MutableStep] = field(default_factory=list)

    def freeze(self, effective_secrets: set[str], scrubber: PathScrubber) -> StepRecord | None:
        clean_title = sanitize_single_line(
            self.raw_title, scrubber, secret_values=effective_secrets, pre_augmented=True
        )
        frozen_children = tuple(
            child_rec for child in self.children if (child_rec := child.freeze(effective_secrets, scrubber)) is not None
        )
        if not clean_title and not frozen_children:
            return None
        return StepRecord(title=clean_title or "(unnamed step)", status=self.status, children=frozen_children)


_STEP_STACK: ContextVar[tuple[_MutableStep, ...]] = ContextVar("pytest_claims_step_stack", default=())


class CallCollector:
    """Per-test execution collector bound during `pytest_runtest_call`."""

    def __init__(
        self,
        scrubber: PathScrubber,
        initial_secrets: set[str] | None = None,
        *,
        secrets_only: bool = False,
        module_slug: str = "",
        rootpath: Path | None = None,
    ) -> None:
        """Create a collector bound to a single test call and its scrubber."""
        self.scrubber = scrubber
        self.secrets_only = secrets_only
        self.module_slug = module_slug
        self.rootpath = rootpath if rootpath is not None else Path.cwd()
        self.top_steps: list[_MutableStep] = []
        self.step_count = 0
        self.steps_truncated = False
        self._pending_records: list[_PendingRecord] = []
        self.records_truncated = False
        self._initial_secrets: frozenset[str] = frozenset(initial_secrets) if initial_secrets else frozenset()
        self._dynamic_secrets: dict[str, None] = {}
        self.subtest_outcomes: list[tuple[ClaimStatus, str | None]] = []
        self._boundaries: list[WireBoundary] = []
        self._entities: list[WireEntity] = []
        self._states: list[_FreezableState] = []
        self._sequences: list[_FreezableSequence] = []
        self._packages: list[WirePackages] = []

    @property
    def secret_values(self) -> set[str]:
        """Return retained static secrets plus bounded most-recent dynamic secrets."""
        return set(self._initial_secrets) | self._dynamic_secrets.keys()

    def _remember_secrets(self, items: Iterable[str]) -> None:
        # LRU mode (secrets_only) inserts longest last to survive front-eviction;
        # fixed-cap mode inserts longest first so full secrets win over short fragments.
        ordered = sorted(items, key=(lambda s: (len(s), s)) if self.secrets_only else (lambda s: (-len(s), s)))
        for secret in ordered:
            if secret in self._initial_secrets:
                continue
            if secret in self._dynamic_secrets:
                if self.secrets_only:
                    del self._dynamic_secrets[secret]
                    self._dynamic_secrets[secret] = None
                continue
            if self.secrets_only:
                self._dynamic_secrets[secret] = None
                while len(self._dynamic_secrets) > MAX_SECRETS_PER_CASE:
                    del self._dynamic_secrets[next(iter(self._dynamic_secrets))]
            elif len(self._dynamic_secrets) < MAX_SECRETS_PER_CASE:
                self._dynamic_secrets[secret] = None

    def _harvest_only(self, value: object, *, key: str | None = None) -> None:
        batch: set[str] = set()
        harvest_secrets(value, batch, key=key)
        self._remember_secrets(batch)

    def harvest_value(self, value: object, *, key: str | None = None) -> None:
        """Selectively harvest sensitive tokens from an untrusted value."""
        self._harvest_only(value, key=key)

    def redact_values(self, *values: object) -> None:
        """Register explicit sensitive values for redaction across the active claim."""
        batch: set[str] = set()
        for val in values:
            if isinstance(val, str):
                record_secret(val, batch)
                stripped = val.strip()
                if stripped and stripped != val:
                    record_secret(stripped, batch)
            else:
                record_secret(MaskedValue(raw=val), batch)
        self._remember_secrets(batch)

    def add_boundary(self, boundary: WireBoundary) -> None:
        """Record a verified C4 boundary fact."""
        if self.secrets_only:
            return
        if len(self._boundaries) >= MAX_BOUNDARIES_PER_CASE:
            raise ValueError(f"Boundary.verify: exceeded limit of {MAX_BOUNDARIES_PER_CASE} boundaries per claim")
        self._boundaries.append(boundary)

    def add_entity(self, entity: WireEntity) -> None:
        """Record a verified ER entity fact."""
        if self.secrets_only:
            return
        if len(self._entities) >= MAX_ENTITIES_PER_CASE:
            raise ValueError(f"Entity.verify: exceeded limit of {MAX_ENTITIES_PER_CASE} entities per claim")
        self._entities.append(entity)

    def register_state(self, observer: object) -> None:
        """Register a live state machine observer."""
        if self.secrets_only:
            return
        if len(self._states) >= MAX_STATES_PER_CASE:
            raise ValueError(f"StateMachine.observe: exceeded limit of {MAX_STATES_PER_CASE} state diagrams per claim")
        self._states.append(cast("_FreezableState", observer))

    def register_sequence(self, recorder: object) -> None:
        """Register a live sequence recorder."""
        if self.secrets_only:
            return
        if len(self._sequences) >= MAX_SEQUENCES_PER_CASE:
            raise ValueError(f"sequence: exceeded limit of {MAX_SEQUENCES_PER_CASE} sequences per claim")
        self._sequences.append(cast("_FreezableSequence", recorder))

    def add_packages(self, packages: WirePackages) -> None:
        """Record a verified package architecture graph."""
        if self.secrets_only:
            return
        if len(self._packages) >= MAX_PACKAGES_PER_CASE:
            raise ValueError(f"check_packages: exceeded limit of {MAX_PACKAGES_PER_CASE} package graphs per claim")
        self._packages.append(packages)

    def validate_semantics(self) -> None:
        """Fail closed if any registered state observer or sequence recorded zero events on a passing claim."""
        if self.secrets_only:
            return
        for obs in self._states:
            obs.freeze()
        for seq in self._sequences:
            seq.freeze()

    def freeze_semantics(self) -> EventSemantics | None:
        """Freeze and eagerly scrub all grounded semantic diagram facts collected during the call."""
        if self.secrets_only:
            return None
        if not (self._boundaries or self._entities or self._states or self._sequences or self._packages):
            return None
        effective = augment_secrets_with_scrubber(self.secret_values, self.scrubber)

        def _clean(text: str, *, max_len: int = 400) -> str:
            return sanitize_single_line(
                text, self.scrubber, max_len=max_len, secret_values=effective, pre_augmented=True
            )

        scrubbed_boundaries = tuple(
            WireBoundary(
                group=wb.group,
                system=_clean(wb.system, max_len=128) if wb.system else "",
                boundary=BoundaryFact(
                    kind=wb.boundary.kind,
                    name=_clean(wb.boundary.name, max_len=128) or "boundary",
                    peer=_clean(wb.boundary.peer, max_len=128) or "peer",
                    transport=_clean(wb.boundary.transport, max_len=128) if wb.boundary.transport else "",
                    capabilities=tuple(c for c in (_clean(cap, max_len=128) for cap in wb.boundary.capabilities) if c),
                    rules=tuple(VerifiedRule(kind=r.kind, label=_clean(r.label) or "rule") for r in wb.boundary.rules),
                ),
            )
            for wb in self._boundaries
        )

        def _clean_edges(edges: tuple[PackageEdge, ...]) -> tuple[PackageEdge, ...]:
            return tuple(
                PackageEdge(
                    from_pkg=_clean(e.from_pkg, max_len=256) or "pkg",
                    to_pkg=_clean(e.to_pkg, max_len=256) or "pkg",
                )
                for e in edges
            )

        scrubbed_entities = tuple(
            WireEntity(
                group=we.group,
                entity=EntityFact(
                    name=_clean(we.entity.name, max_len=128) or "Entity",
                    namespace=_clean(we.entity.namespace, max_len=128) if we.entity.namespace else "",
                    description=_clean(we.entity.description) if we.entity.description else "",
                    attributes=tuple(
                        EntityAttribute(
                            name=_clean(a.name, max_len=128) or "field",
                            type=_clean(a.type, max_len=128) or "any",
                            nullable=a.nullable,
                            keys=a.keys,
                        )
                        for a in we.entity.attributes
                    ),
                    relationships=tuple(
                        EntityRelationship(
                            from_entity=_clean(r.from_entity, max_len=128) or "Entity",
                            from_field=_clean(r.from_field, max_len=128) if r.from_field else "",
                            label=_clean(r.label, max_len=128) or "references",
                            to=_clean(r.to, max_len=128) or "Entity",
                            target_field=_clean(r.target_field, max_len=128) if r.target_field else "",
                            to_namespace=_clean(r.to_namespace, max_len=128) if r.to_namespace else "",
                            foreign_key=r.foreign_key,
                            many=r.many,
                            optional=r.optional,
                        )
                        for r in we.entity.relationships
                    ),
                    constraints=tuple(
                        EntityConstraintFact(
                            kind=c.kind,
                            label=_clean(c.label) or "constraint",
                            fields=tuple(_clean(f, max_len=128) for f in c.fields if _clean(f, max_len=128)),
                            key=c.key,
                        )
                        for c in we.entity.constraints
                    ),
                ),
            )
            for we in self._entities
        )
        scrubbed_packages = tuple(
            WirePackages(
                group=wp.group,
                packages=PackagesFact(
                    title=_clean(wp.packages.title, max_len=128) or "Package Architecture",
                    packages=tuple(
                        PackageInfo(
                            path=_clean(p.path, max_len=256) or "pkg",
                            layer=p.layer,
                            layer_name=_clean(p.layer_name, max_len=128) if p.layer_name else "",
                            description=_clean(p.description) if p.description else "",
                        )
                        for p in wp.packages.packages
                    ),
                    direct_edges=_clean_edges(wp.packages.direct_edges),
                    reduced_edges=_clean_edges(wp.packages.reduced_edges),
                    policies=tuple(c for c in (_clean(p) for p in wp.packages.policies) if c),
                    allowed_edges=_clean_edges(wp.packages.allowed_edges),
                    external_deps=_clean_edges(wp.packages.external_deps),
                    layer_exceptions=_clean_edges(wp.packages.layer_exceptions),
                    ignored_packages=tuple(
                        c for c in (_clean(p, max_len=256) for p in wp.packages.ignored_packages) if c
                    ),
                    skipped_dirs=tuple(c for c in (_clean(p, max_len=256) for p in wp.packages.skipped_dirs) if c),
                    nested_modules=tuple(c for c in (_clean(p, max_len=256) for p in wp.packages.nested_modules) if c),
                ),
            )
            for wp in self._packages
        )
        scrubbed_states: list[WireState] = []
        for obs in self._states:
            ws: WireState = obs.freeze()
            scrubbed_states.append(
                WireState(
                    group=ws.group,
                    declared_states=tuple(_clean(s, max_len=128) for s in ws.declared_states if _clean(s, max_len=128)),
                    state=StateFact(
                        name=_clean(ws.state.name, max_len=128) or "State",
                        namespace=ws.state.namespace,
                        transitions=tuple(
                            StateTransition(
                                from_state="[*]"
                                if tr.from_state == "[*]"
                                else (_clean(tr.from_state, max_len=128) or "state"),
                                trigger=_clean(tr.trigger) or "transition",
                                to_state="[*]"
                                if tr.to_state == "[*]"
                                else (_clean(tr.to_state, max_len=128) or "state"),
                                rejected=tr.rejected,
                                terminal=tr.terminal,
                            )
                            for tr in ws.state.transitions
                        ),
                    ),
                )
            )
        scrubbed_sequences: list[WireSequence] = []
        for seq in self._sequences:
            wseq: WireSequence = seq.freeze()
            scrubbed_sequences.append(
                WireSequence(
                    group=wseq.group,
                    sequence=SequenceFact(
                        title=_clean(wseq.sequence.title) or "Sequence",
                        omitted_messages=wseq.sequence.omitted_messages,
                        messages=tuple(
                            SequenceMessage(
                                from_actor=_clean(m.from_actor, max_len=128) or "caller",
                                kind=m.kind,
                                label=_clean(m.label) or "message",
                                to_actor=_clean(m.to_actor, max_len=128) or "target",
                                status=m.status,
                            )
                            for m in wseq.sequence.messages
                        ),
                    ),
                )
            )
        sem = EventSemantics(
            boundaries=scrubbed_boundaries,
            entities=scrubbed_entities,
            packages=scrubbed_packages,
            sequences=tuple(scrubbed_sequences),
            states=tuple(scrubbed_states),
        )
        return None if sem.is_empty else sem

    def add_subtest_outcome(self, status: ClaimStatus, raw_reason: str | None) -> None:
        """Buffer a mid-call pytest 9 subtest outcome for deferred scrubbing at call end."""
        self.subtest_outcomes.append((status, raw_reason))

    def add_record_text(self, value: object) -> None:
        """Record a positional note eagerly with unconditional secret harvesting and deferred scrubbing."""
        if isinstance(value, str):
            if self.secrets_only or self.records_truncated:
                return
            if len(self._pending_records) >= MAX_RECORDS_PER_CASE:
                self._pending_records.append(("text_str", None, TRUNCATION_MARKER))
                self.records_truncated = True
                return
            raw_bounded = value[:MAX_RAW_CAPTURE_LEN]
            if raw_bounded.strip():
                self._pending_records.append(("text_str", None, raw_bounded))
            return
        if self.secrets_only or self.records_truncated:
            self._harvest_only(value)
            return
        if len(self._pending_records) >= MAX_RECORDS_PER_CASE:
            self._harvest_only(value)
            self._pending_records.append(("text_str", None, TRUNCATION_MARKER))
            self.records_truncated = True
            return
        norm_secrets: set[str] = set()
        norm = normalize_record_value(value, self.scrubber, secret_sink=norm_secrets, max_len=MAX_RAW_CAPTURE_LEN)
        self._remember_secrets(norm_secrets)
        if isinstance(norm, str):
            if norm:
                self._pending_records.append(("text_str", None, norm[:MAX_RAW_CAPTURE_LEN]))
            return
        self._pending_records.append(("text_json", None, norm))

    def add_record_kw(self, key: str, value: object) -> None:
        """Record a keyword fact eagerly with unconditional secret harvesting and sensitive-key masking."""
        if self.secrets_only or self.records_truncated:
            self._harvest_only(value, key=key)
            return
        if len(self._pending_records) >= MAX_RECORDS_PER_CASE:
            self._harvest_only(value, key=key)
            self._pending_records.append(("text_str", None, TRUNCATION_MARKER))
            self.records_truncated = True
            return
        clean_key = sanitize_single_line(key, self.scrubber, max_len=MAX_RAW_CAPTURE_LEN)
        if not clean_key:
            self._harvest_only(value, key=key)
            return
        force_mask = should_mask_entry(key, value)
        norm_secrets: set[str] = set()
        norm = normalize_record_value(
            value, self.scrubber, force_mask=force_mask, secret_sink=norm_secrets, max_len=MAX_RAW_CAPTURE_LEN
        )
        self._remember_secrets(norm_secrets)
        self._pending_records.append(("kw", clean_key, norm))

    @contextmanager
    def enter_step(self, title: str) -> Generator[None]:
        """Track a nested execution step bounded by `MAX_STEPS_PER_CASE` and `MAX_STEP_DEPTH`."""
        if self.secrets_only:
            yield
            return
        stack = _STEP_STACK.get()
        if stack and stack[-1].owner is not self:
            stack = ()
        if self.step_count >= MAX_STEPS_PER_CASE:
            self.steps_truncated = True
            yield
            return
        if len(stack) >= MAX_STEP_DEPTH:
            yield
            return

        node = _MutableStep(raw_title=title[:MAX_RAW_CAPTURE_LEN], owner=self)
        self.step_count += 1
        if stack:
            stack[-1].children.append(node)
        else:
            self.top_steps.append(node)

        token = _STEP_STACK.set((*stack, node))
        try:
            yield
        except pytest.skip.Exception:
            node.status = "skipped"
            raise
        except BaseException:
            node.status = "failed"
            raise
        finally:
            _STEP_STACK.reset(token)

    def freeze_steps(self) -> tuple[StepRecord, ...]:
        """Freeze steps with final transient secret scrubbing before truncation."""
        if self.secrets_only:
            return ()
        effective_secrets = augment_secrets_with_scrubber(self.secret_values, self.scrubber)
        frozen = [rec for node in self.top_steps if (rec := node.freeze(effective_secrets, self.scrubber)) is not None]
        if self.steps_truncated:
            frozen.append(StepRecord(title=TRUNCATION_MARKER, status="passed"))
        return tuple(frozen)

    def freeze_records(self) -> tuple[RecordEntry, ...]:
        """Freeze records while scrubbing transient secrets across notes, structured values, and top-level keys."""
        if self.secrets_only:
            return ()
        effective_secrets = augment_secrets_with_scrubber(self.secret_values, self.scrubber)
        frozen: list[RecordEntry] = []
        for kind, raw_key, raw_val in self._pending_records:
            if kind == "text_str":
                clean = sanitize_single_line(
                    str(raw_val), self.scrubber, secret_values=effective_secrets, pre_augmented=True
                )
                if clean:
                    frozen.append(RecordEntry(text=clean))
            elif kind == "text_json":
                scrubbed = scrub_json_value(
                    raw_val, effective_secrets, self.scrubber, max_len=MAX_RAW_CAPTURE_LEN, pre_augmented=True
                )
                encoded = json.dumps(scrubbed, sort_keys=True, allow_nan=False, ensure_ascii=False)
                clean = sanitize_single_line(
                    encoded, self.scrubber, secret_values=effective_secrets, pre_augmented=True
                )
                if clean:
                    frozen.append(RecordEntry(text=clean))
            elif raw_key is not None:
                clean_key = sanitize_single_line(
                    raw_key, self.scrubber, max_len=128, secret_values=effective_secrets, pre_augmented=True
                )
                if not clean_key:
                    continue
                scrubbed_val = scrub_json_value(raw_val, effective_secrets, self.scrubber, pre_augmented=True)
                frozen.append(RecordEntry(key=clean_key, value=scrubbed_val))
        return tuple(frozen)
