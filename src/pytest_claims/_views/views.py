"""Grounded C4 boundaries, live state machine observers, and runtime sequence recorders."""

from __future__ import annotations

import enum
import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, Self

from pytest_claims._model.diagram_models import (
    MAX_BOUNDARY_CAPABILITIES,
    MAX_DECLARED_STATES,
    MAX_MESSAGES_PER_SEQUENCE,
    MAX_TRANSITIONS_PER_CASE,
    BoundaryFact,
    BoundaryKind,
    SequenceFact,
    SequenceMessage,
    StateFact,
    StateTransition,
    WireBoundary,
    WireSequence,
    WireState,
    sanitize_diagram_group,
)
from pytest_claims._views.api import _get_active_collector, step
from pytest_claims._views.rules import ExcSpec, Rule, run_verified_rules, validate_exc_spec

INBOUND: BoundaryKind = "inbound"
OUTBOUND: BoundaryKind = "outbound"
STORE: BoundaryKind = "store"


@dataclass(frozen=True, slots=True)
class Boundary:
    """Reusable C4 System Context boundary descriptor proved via `verify()` or `discover()`."""

    name: str
    kind: BoundaryKind
    peer: str
    transport: str = ""
    system: str = ""
    group: str = ""

    def verify(self, *rule_items: Rule) -> None:
        """Prove this boundary by executing one or more `Rule` checks."""
        self._run("Boundary.verify", None, rule_items)

    def discover(self, discover: Callable[[], Sequence[str]], *rule_items: Rule) -> None:
        """Enumerate live capabilities via `discover()`, run `Rule` checks, and record a boundary fact."""
        if not callable(discover):
            raise TypeError("Boundary.discover: discover callback is required")
        self._run("Boundary.discover", discover, rule_items)

    def _discover_caps(
        self, caller: str, name: str, discover: Callable[[], Sequence[str]], collector: Any
    ) -> tuple[str, ...]:
        with step(f"discover: {name}"):
            raw_caps = discover()
            if not raw_caps:
                raise AssertionError(f"{caller}({name!r}): discover returned zero capabilities")
            cap_set: set[str] = set()
            for item in raw_caps:
                if collector is not None:
                    collector.harvest_value(item)
                if clean := str(item).strip():
                    cap_set.add(clean)
            if not cap_set:
                raise AssertionError(f"{caller}({name!r}): discover returned only blank capabilities")
            if len(cap_set) > MAX_BOUNDARY_CAPABILITIES:
                raise AssertionError(
                    f"{caller}({name!r}): discover returned {len(cap_set)} capabilities, "
                    f"exceeding limit {MAX_BOUNDARY_CAPABILITIES}"
                )
            return tuple(sorted(cap_set))

    def _run(
        self,
        caller: str,
        discover: Callable[[], Sequence[str]] | None,
        rule_items: Sequence[Rule],
    ) -> None:
        collector = _get_active_collector()
        default_slug = collector.module_slug if collector is not None else "default"
        clean_group = sanitize_diagram_group(self.group, default_slug)
        if self.kind not in (INBOUND, OUTBOUND, STORE):
            raise ValueError(f"{caller}: invalid kind {self.kind!r}; expected INBOUND, OUTBOUND, or STORE")
        name = self.name.strip()
        peer = self.peer.strip()
        if not name or not peer:
            raise ValueError(f"{caller}: name and peer are required")
        if not rule_items:
            raise ValueError(f"{caller}({name!r}): at least one Rule is required (empty boundaries are forbidden)")
        if collector is not None:
            for text in (self.system, name, peer, self.transport):
                if text:
                    collector.harvest_value(text)

        with step(f"boundary: {name}"):
            capabilities = self._discover_caps(caller, name, discover, collector) if discover is not None else ()
            verified_rules = run_verified_rules(caller, rule_items)

        if collector is not None:
            collector.add_boundary(
                WireBoundary(
                    boundary=BoundaryFact(
                        kind=self.kind,
                        name=name,
                        peer=peer,
                        transport=self.transport.strip(),
                        capabilities=capabilities,
                        rules=verified_rules,
                    ),
                    group=clean_group,
                    system=self.system.strip(),
                )
            )


@dataclass(frozen=True, slots=True)
class System:
    """Groups related inbound, outbound, and store boundaries under a shared C4 System Context."""

    name: str
    group: str = ""

    def inbound(self, name: str, peer: str, transport: str = "") -> Boundary:
        """Return a reusable `INBOUND` boundary descriptor belonging to this system."""
        return Boundary(name=name, kind=INBOUND, peer=peer, transport=transport, system=self.name, group=self.group)

    def outbound(self, name: str, peer: str, transport: str = "") -> Boundary:
        """Return a reusable `OUTBOUND` boundary descriptor belonging to this system."""
        return Boundary(name=name, kind=OUTBOUND, peer=peer, transport=transport, system=self.name, group=self.group)

    def store(self, name: str, peer: str, transport: str = "") -> Boundary:
        """Return a reusable `STORE` boundary descriptor belonging to this system."""
        return Boundary(name=name, kind=STORE, peer=peer, transport=transport, system=self.name, group=self.group)


def _format_state_label(value: object) -> str:
    if isinstance(value, enum.Enum):
        return str(value.value).strip()
    return str(value).strip()


@dataclass(frozen=True, slots=True)
class StateMachine[S]:
    """Reusable state diagram descriptor for a typed state `S`."""

    name: str = ""
    group: str = ""
    states: tuple[S, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.states, tuple):
            object.__setattr__(self, "states", tuple(self.states))

    def _resolve_name_and_ns(self) -> tuple[str, str]:
        sm_name = self.name.strip()
        sm_namespace = ""
        if not sm_name and self.states:
            first_type = type(self.states[0])
            if issubclass(first_type, enum.Enum) or first_type.__module__ != "builtins":
                sm_name = first_type.__name__
                sm_namespace = "" if first_type.__module__ == "builtins" else first_type.__module__
        if not sm_name:
            raise ValueError("StateMachine.observe: StateMachine.name is required for builtin state types")
        return sm_name, sm_namespace

    def observe(self, observer: Callable[[], S]) -> StateObserver[S]:
        """Bind a live state observer and return a `StateObserver` for verified state diagrams."""
        if not callable(observer):
            raise TypeError("StateMachine.observe: observer callback is required")
        collector = _get_active_collector()
        clean_group = sanitize_diagram_group(self.group, collector.module_slug if collector is not None else "default")
        sm_name, sm_namespace = self._resolve_name_and_ns()
        if len(self.states) > MAX_DECLARED_STATES:
            raise ValueError(
                f"StateMachine.observe({sm_name}): declared states count {len(self.states)} "
                f"exceeds limit {MAX_DECLARED_STATES}"
            )
        declared_labels: list[str] = []
        seen_labels: set[str] = set()
        declared_set: set[S] = set()
        for st in self.states:
            if collector is not None:
                collector.harvest_value(st)
            label = _format_state_label(st)
            if not label:
                raise ValueError(f"StateMachine.observe({sm_name}): declared state must not be empty")
            if label in seen_labels:
                raise ValueError(f"StateMachine.observe({sm_name}): duplicate declared state {label!r}")
            seen_labels.add(label)
            declared_set.add(st)
            declared_labels.append(label)

        handle = StateObserver(
            group=clean_group,
            name=sm_name,
            namespace=sm_namespace,
            observer=observer,
            declared_set=declared_set,
            declared_labels=tuple(declared_labels),
        )
        if collector is not None:
            collector.register_state(handle)
        return handle


class StateObserver[S]:
    """Verifies live state transitions, terminal exits, and rejected guards for a typed state `S`."""

    def __init__(  # noqa: PLR0913 # internal state observer constructor
        self,
        *,
        group: str,
        name: str,
        namespace: str,
        observer: Callable[[], S],
        declared_set: set[S],
        declared_labels: tuple[str, ...],
    ) -> None:
        self.group = group
        self.name = name
        self.namespace = namespace
        self._observer = observer
        self._declared_set = declared_set
        self.declared_labels = declared_labels
        self._transitions: list[StateTransition] = []

    def __enter__(self) -> StateObserver[S]:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        del exc, tb
        if exc_type is None and not self._transitions:
            raise AssertionError(f"StateMachine({self.name!r}) recorded zero transitions")

    def _check_declared(self, caller: str, st: S) -> None:
        if self._declared_set and st not in self._declared_set:
            raise ValueError(f"{caller}: state {_format_state_label(st)!r} is not in StateMachine.states")

    def _append(self, tr: StateTransition) -> None:
        if len(self._transitions) >= MAX_TRANSITIONS_PER_CASE:
            raise ValueError(f"StateObserver({self.name}): exceeded limit of {MAX_TRANSITIONS_PER_CASE} transitions")
        self._transitions.append(tr)

    def start(self, trigger: str, want_to: S, fn: Callable[[], object]) -> None:
        """Execute `fn()`, assert `observer() == want_to`, and record `[*] --> want_to : trigger`."""
        if not callable(fn):
            raise TypeError("StateObserver.start: callback fn is required")
        to_label = _format_state_label(want_to)
        if not trigger.strip() or not to_label:
            raise ValueError("StateObserver.start: trigger and non-empty target state are required")
        self._check_declared("StateObserver.start", want_to)
        with step(f"state start to `{to_label}` ({trigger.strip()})"):
            fn()
            got = self._observer()
            if got != want_to:
                raise AssertionError(f"state after start {trigger!r} = {_format_state_label(got)!r}, want {to_label!r}")
        self._append(StateTransition(from_state="[*]", trigger=trigger.strip(), to_state=to_label))

    def transition(self, want_from: S, trigger: str, want_to: S, fn: Callable[[], object]) -> None:
        """Assert `observer() == want_from`, run `fn()`, and assert `observer() == want_to`."""
        if not callable(fn):
            raise TypeError("StateObserver.transition: callback fn is required")
        from_label = _format_state_label(want_from)
        to_label = _format_state_label(want_to)
        if not from_label or not trigger.strip() or not to_label:
            raise ValueError("StateObserver.transition: non-empty from, trigger, and to are required")
        self._check_declared("StateObserver.transition", want_from)
        self._check_declared("StateObserver.transition", want_to)
        with step(f"state `{from_label}` to `{to_label}` ({trigger.strip()})"):
            before = self._observer()
            if before != want_from:
                raise AssertionError(f"state before {trigger!r} = {_format_state_label(before)!r}, want {from_label!r}")
            fn()
            after = self._observer()
            if after != want_to:
                raise AssertionError(f"state after {trigger!r} = {_format_state_label(after)!r}, want {to_label!r}")
        self._append(StateTransition(from_state=from_label, trigger=trigger.strip(), to_state=to_label))

    def end(self, want_from: S, trigger: str, fn: Callable[[], object] | None = None) -> None:
        """Assert `observer() == want_from`, run optional `fn()`, and record terminal `want_from --> [*]`."""
        from_label = _format_state_label(want_from)
        if not from_label or not trigger.strip():
            raise ValueError("StateObserver.end: non-empty state and trigger are required")
        self._check_declared("StateObserver.end", want_from)
        with step(f"state end `{from_label}` ({trigger.strip()})"):
            before = self._observer()
            if before != want_from:
                raise AssertionError(
                    f"state before end {trigger!r} = {_format_state_label(before)!r}, want {from_label!r}"
                )
            if fn is not None:
                fn()
        self._append(StateTransition(from_state=from_label, trigger=trigger.strip(), to_state="[*]", terminal=True))

    def _run_rejected_fn(
        self,
        state_label: str,
        trigger: str,
        fn: Callable[[], object],
        raises: ExcSpec | None,
        match: str | None,
    ) -> None:
        if raises is None:
            fn()
            return
        collector = _get_active_collector()
        try:
            fn()
        except raises as exc:
            if collector is not None:
                collector.harvest_value(exc)
            if match is not None and re.search(match, str(exc)) is None:
                raise AssertionError(
                    f"rejected transition {trigger!r} raised {exc!r} which did not match {match!r}"
                ) from exc
        else:
            raise AssertionError(
                f"rejected transition {trigger!r} in {state_label!r} expected {raises!r}, got no exception"
            )

    def reject(
        self,
        want_state: S,
        trigger: str,
        fn: Callable[[], object],
        *,
        raises: ExcSpec | None = None,
        match: str | None = None,
    ) -> None:
        """Assert `observer() == want_state`, run `fn()` (requiring `raises` if set), and assert state unchanged."""
        if not callable(fn):
            raise TypeError("StateObserver.reject: callback fn is required")
        state_label = _format_state_label(want_state)
        if not state_label or not trigger.strip():
            raise ValueError("StateObserver.reject: non-empty state and trigger are required")
        if match is not None and raises is None:
            raise ValueError("StateObserver.reject: match requires raises to be specified")
        if raises is not None:
            validate_exc_spec("StateObserver.reject", raises)
        self._check_declared("StateObserver.reject", want_state)
        with step(f"state reject {trigger.strip()} in `{state_label}`"):
            before = self._observer()
            if before != want_state:
                raise AssertionError(
                    f"state before rejected {trigger!r} = {_format_state_label(before)!r}, want {state_label!r}"
                )
            self._run_rejected_fn(state_label, trigger, fn, raises, match)
            after = self._observer()
            if after != want_state:
                raise AssertionError(
                    f"state after rejected {trigger!r} changed to {_format_state_label(after)!r}, "
                    f"want unchanged {state_label!r}"
                )
        self._append(
            StateTransition(from_state=state_label, trigger=trigger.strip(), to_state=state_label, rejected=True)
        )

    def freeze(self) -> WireState:
        """Return a wire snapshot, failing closed if zero transitions were recorded."""
        if not self._transitions:
            raise AssertionError(f"StateMachine({self.name!r}) recorded zero transitions")
        return WireState(
            state=StateFact(
                name=self.name,
                namespace=self.namespace,
                transitions=tuple(self._transitions),
            ),
            group=self.group,
            declared_states=self.declared_labels,
        )


class CallDone(Protocol):
    """Idempotent completion callback returned by `SequenceRecorder.call()`."""

    def __call__(self, outcome: str = "", error: BaseException | None = None) -> None:
        """Record the return message for the paired outgoing call."""
        ...


class SequenceRecorder:
    """Thread-safe, single-branch runtime sequence recorder for Mermaid `sequenceDiagram` views."""

    def __init__(self, *, group: str, title: str, collector: Any = None) -> None:
        self.group = group
        self.title = title
        self._collector = collector
        self._lock = threading.Lock()
        self._messages: list[SequenceMessage] = []
        self._reserved = 0
        self._omitted = 0
        self._stopped = False

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        del exc, tb
        if exc_type is None:
            with self._lock:
                has_msgs = bool(self._messages)
            if not has_msgs:
                raise AssertionError(f"Sequence({self.title!r}) recorded zero messages")

    def stop(self) -> None:
        """Freeze the sequence so subsequent `call()` invocations become no-ops without incrementing omitted."""
        with self._lock:
            self._stopped = True

    def redact(self, *values: object) -> None:
        """Register sensitive values observed by protocol adapters so they scrub across the active claim."""
        if self._collector is not None and values:
            self._collector.redact_values(*values)

    def harvest(self, *values: object) -> None:
        """Selectively harvest sensitive URLs, headers, or `MaskedValue` items using the core redactor."""
        if self._collector is not None:
            for val in values:
                self._collector.harvest_value(val)

    def _begin_call(self, clean_from: str, clean_to: str, clean_msg: str) -> tuple[int, bool]:
        with self._lock:
            if self._stopped:
                return -1, False
            if self._reserved + 2 > MAX_MESSAGES_PER_SEQUENCE:
                self._omitted += 2
                return -1, False
            call_idx = len(self._messages)
            self._messages.append(
                SequenceMessage(from_actor=clean_from, kind="call", label=clean_msg, to_actor=clean_to)
            )
            self._reserved += 2
            return call_idx, True

    def _finish_call(
        self, call_idx: int, clean_from: str, clean_to: str, outcome: str, error: BaseException | None
    ) -> None:
        label = outcome.strip()
        status = "failed" if error is not None else ""
        if error is not None and not label:
            label = str(error).strip() or "failed"
        elif error is None and not label:
            label = "ok"
        with self._lock:
            if status and 0 <= call_idx < len(self._messages):
                prev = self._messages[call_idx]
                self._messages[call_idx] = SequenceMessage(
                    from_actor=prev.from_actor, kind=prev.kind, label=prev.label, to_actor=prev.to_actor, status=status
                )
            self._messages.append(
                SequenceMessage(from_actor=clean_to, kind="return", label=label, to_actor=clean_from, status=status)
            )

    def call(
        self,
        caller: str,
        target: str,
        message: str,
    ) -> CallDone:
        """Record an outgoing call (`caller ->>+ target : message`) and return an idempotent completion callback."""
        clean_from = caller.strip()
        clean_to = target.strip()
        clean_msg = message.strip()
        if not clean_from or not clean_to or not clean_msg:
            raise ValueError("SequenceRecorder.call: caller, target, and message are required")
        if self._collector is not None:
            for item in (clean_from, clean_to, clean_msg):
                self._collector.harvest_value(item)

        call_idx, recorded = self._begin_call(clean_from, clean_to, clean_msg)
        done_lock = threading.Lock()
        finished = False

        def _done(outcome: str = "", error: BaseException | None = None) -> None:
            nonlocal finished
            with done_lock:
                if finished:
                    return
                finished = True
            if self._collector is not None:
                if error is not None:
                    self._collector.harvest_value(error)
                if outcome:
                    self._collector.harvest_value(outcome)
            if recorded:
                self._finish_call(call_idx, clean_from, clean_to, outcome, error)

        return _done

    def freeze(self) -> WireSequence:
        """Return a wire snapshot, failing closed if zero messages were recorded."""
        with self._lock:
            msgs = tuple(self._messages)
            omitted = self._omitted
        if not msgs:
            raise AssertionError(f"Sequence({self.title!r}) recorded zero messages")
        return WireSequence(
            group=self.group,
            sequence=SequenceFact(title=self.title, messages=msgs, omitted_messages=omitted),
        )


def sequence(title: str, *, group: str = "") -> SequenceRecorder:
    """Create a single-branch runtime sequence recorder bound to the active claim and diagram group."""
    clean_title = title.strip()
    if not clean_title:
        raise ValueError("sequence: title is required")
    collector = _get_active_collector()
    default_slug = collector.module_slug if collector is not None else "default"
    clean_group = sanitize_diagram_group(group, default_slug)
    if collector is not None:
        collector.harvest_value(clean_title)
    rec = SequenceRecorder(group=clean_group, title=clean_title, collector=collector)
    if collector is not None:
        collector.register_sequence(rec)
    return rec


__all__ = [
    "INBOUND",
    "OUTBOUND",
    "STORE",
    "Boundary",
    "CallDone",
    "SequenceRecorder",
    "StateMachine",
    "StateObserver",
    "System",
    "sequence",
]
