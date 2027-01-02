"""Composable, execution-grounded `accept` and `reject` rules for `pytest-claims`."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from pytest_claims._model.diagram_models import MAX_RULES_PER_ITEM, RuleKind, VerifiedRule
from pytest_claims._views.api import ActiveCollector, _get_active_collector, step

type ExcSpec = type[BaseException] | tuple[type[BaseException], ...]


@dataclass(frozen=True, slots=True)
class Rule:
    """One pure, execution-grounded behavioral proof constructed via `accept()` or `reject()`."""

    kind: RuleKind
    label: str
    fn: Callable[[], object]
    raises: ExcSpec | None = None
    match: str | None = None


def accept(label: str, fn: Callable[[], object]) -> Rule:
    """Construct a positive behavioral proof that passes when `fn()` completes without raising."""
    if not isinstance(label, str) or not label.strip():
        raise ValueError("accept: Rule label must be a non-empty string")
    if not callable(fn):
        raise TypeError("accept: Rule callback fn must be callable")
    return Rule(kind="accept", label=label.strip(), fn=fn)


def validate_exc_spec(caller: str, raises: ExcSpec) -> None:
    """Validate that `raises` is an exception class or non-empty tuple of exception classes."""
    types = raises if isinstance(raises, tuple) else (raises,)
    if not types or any(not (isinstance(t, type) and issubclass(t, BaseException)) for t in types):
        raise ValueError(f"{caller}: raises must be an exception class or non-empty tuple of exception classes")


def reject(
    label: str,
    fn: Callable[[], object],
    *,
    raises: ExcSpec | None = None,
    match: str | None = None,
) -> Rule:
    """Construct a negative behavioral proof via assertions in `fn()` or an expected `raises` exception."""
    if not isinstance(label, str) or not label.strip():
        raise ValueError("reject: Rule label must be a non-empty string")
    if not callable(fn):
        raise TypeError("reject: Rule callback fn must be callable")
    if match is not None and raises is None:
        raise ValueError("reject: match requires raises to be specified")
    if raises is not None:
        validate_exc_spec("reject", raises)
    return Rule(kind="reject", label=label.strip(), fn=fn, raises=raises, match=match)


def validate_rule(caller: str, rule: object) -> Rule:
    """Validate that `rule` is a properly constructed `Rule` instance."""
    if not isinstance(rule, Rule):
        raise TypeError(f"{caller}: expected a Rule constructed with accept() or reject()")
    if rule.kind not in ("accept", "reject") or not rule.label.strip():
        raise ValueError(f"{caller}: invalid Rule kind or blank label")
    if not callable(rule.fn):
        raise TypeError(f"{caller}: Rule callback fn is required")
    if rule.kind == "accept" and (rule.raises is not None or rule.match is not None):
        raise ValueError(f"{caller}: accept Rule cannot specify raises or match")
    if rule.match is not None and rule.raises is None:
        raise ValueError(f"{caller}: match requires raises to be specified")
    if rule.raises is not None:
        validate_exc_spec(caller, rule.raises)
    return rule


def _run_reject_with_raises(caller: str, clean_rule: Rule, raises: ExcSpec, collector: ActiveCollector | None) -> None:
    try:
        clean_rule.fn()
    except raises as exc:
        if collector is not None:
            collector.harvest_value(exc)
        if clean_rule.match is not None and re.search(clean_rule.match, str(exc)) is None:
            msg = f"{caller}: reject {clean_rule.label!r} raised {exc!r} which did not match {clean_rule.match!r}"
            raise AssertionError(msg) from exc
    except BaseException as exc:
        if collector is not None:
            collector.harvest_value(exc)
        raise
    else:
        msg = f"{caller}: reject {clean_rule.label!r} expected {raises!r}, but no exception was raised"
        raise AssertionError(msg)


def run_single_rule(caller: str, rule: Rule) -> VerifiedRule:
    """Execute one `Rule` inside a visible `step(...)` block and return its `VerifiedRule`."""
    clean_rule = validate_rule(caller, rule)
    collector = _get_active_collector()
    if collector is not None:
        collector.harvest_value(clean_rule.label)

    with step(f"{clean_rule.kind}: {clean_rule.label}"):
        if clean_rule.kind == "accept" or clean_rule.raises is None:
            try:
                clean_rule.fn()
            except BaseException as exc:
                if collector is not None:
                    collector.harvest_value(exc)
                raise
        else:
            _run_reject_with_raises(caller, clean_rule, clean_rule.raises, collector)

    return VerifiedRule(kind=clean_rule.kind, label=clean_rule.label)


def run_verified_rules(caller: str, items: Sequence[Rule]) -> tuple[VerifiedRule, ...]:
    """Execute one or more `Rule` checks and return their verified rule records."""
    if not items:
        raise ValueError(f"{caller}: at least one Rule is required")
    if len(items) > MAX_RULES_PER_ITEM:
        raise ValueError(f"{caller}: rules count {len(items)} exceeds limit {MAX_RULES_PER_ITEM}")
    return tuple(run_single_rule(caller, item) for item in items)


def rules(*items: Rule) -> tuple[VerifiedRule, ...]:
    """Execute one or more composable `accept()` / `reject()` rules as visible claim steps."""
    return run_verified_rules("rules", items)


__all__ = [
    "ExcSpec",
    "Rule",
    "accept",
    "reject",
    "rules",
    "run_single_rule",
    "run_verified_rules",
    "validate_exc_spec",
    "validate_rule",
]
