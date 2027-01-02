"""CLI target coverage and partial-run detection helpers for `ClaimsReporter`."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

NARROWING_OPTION_NAMES: tuple[str, ...] = (
    "keyword",
    "lf",
    "failedfirst",
    "newfirst",
    "stepwise",
    "deselect",
    "ignore_glob",
    "collectonly",
    "setuponly",
    "setupplan",
)
PREVIEW_ABORT_EXIT_CODES: tuple[pytest.ExitCode, ...] = (
    pytest.ExitCode.INTERRUPTED,
    pytest.ExitCode.INTERNAL_ERROR,
    pytest.ExitCode.USAGE_ERROR,
)
ABORT_EXIT_CODES: tuple[pytest.ExitCode, ...] = (
    *PREVIEW_ABORT_EXIT_CODES,
    pytest.ExitCode.NO_TESTS_COLLECTED,
)

__all__ = [
    "ABORT_EXIT_CODES",
    "NARROWING_OPTION_NAMES",
    "PREVIEW_ABORT_EXIT_CODES",
    "RunProgress",
    "collect_report_under_claims_root",
    "detect_partial_run",
    "ignore_overlaps_claims_root",
    "is_target_covering_claims_root",
    "resolve_basetemp",
]


@dataclass(frozen=True, slots=True)
class RunProgress:
    """Snapshot of collection and execution counters used to detect partial runs."""

    initial_claim_count: int
    collected_count: int
    completed_count: int
    deselected_claim_count: int
    collection_errors: int
    collection_skipped: int
    internal_error: bool
    worker_crashed: bool


def resolve_basetemp(config: pytest.Config) -> Path | None:
    """Return the resolved pytest basetemp directory when configured or materialized."""
    raw_basetemp = getattr(getattr(config, "option", None), "basetemp", None)
    if raw_basetemp:
        candidate = Path(str(raw_basetemp))
        if not candidate.is_absolute():
            inv_dir = getattr(getattr(config, "invocation_params", None), "dir", None)
            base = Path(inv_dir) if inv_dir is not None else Path(config.rootpath)
            candidate = (base / candidate).resolve()
        return candidate
    factory_base = getattr(getattr(config, "_tmp_path_factory", None), "_basetemp", None)
    return Path(factory_base) if factory_base else None


def is_target_covering_claims_root(config: pytest.Config, claims_root: Path) -> bool:
    """Return True when CLI targets (or `testpaths`) cover all of `claims_root`."""
    raw_args = list(config.args)
    if not raw_args:
        return True
    base_dir = (
        Path(config.rootpath).resolve()
        if getattr(config, "args_source", None) == pytest.Config.ArgsSource.TESTPATHS
        else Path(config.invocation_params.dir).resolve()
    )
    covers_root = False
    for raw in raw_args:
        if "::" in raw:
            return False
        candidate = (base_dir / raw).resolve()
        if candidate == claims_root or claims_root.is_relative_to(candidate):
            covers_root = True
        elif candidate.is_relative_to(claims_root):
            return False
    return covers_root


def ignore_overlaps_claims_root(config: pytest.Config, claims_root: Path) -> bool:
    """Return True when any `--ignore` option overlaps `claims_root`."""
    ignores = getattr(config.option, "ignore", None)
    if not ignores:
        return False
    inv_dir = Path(config.invocation_params.dir).resolve()
    for raw in ignores:
        candidate = (inv_dir / str(raw)).resolve()
        if candidate == claims_root or candidate.is_relative_to(claims_root) or claims_root.is_relative_to(candidate):
            return True
    return False


def collect_report_under_claims_root(report: pytest.CollectReport, rootpath: Path, claims_root: Path) -> bool:
    """Return True when a collection report refers to a path inside `claims_root`."""
    candidates: list[str] = []
    if raw_fspath := getattr(report, "fspath", None):
        candidates.append(str(raw_fspath))
    if node_head := report.nodeid.split("::", 1)[0]:
        candidates.append(node_head)
    for raw in candidates:
        try:
            path = Path(raw)
            resolved = (path if path.is_absolute() else rootpath / path).resolve()
            if resolved == claims_root or resolved.is_relative_to(claims_root) or claims_root.is_relative_to(resolved):
                return True
        except OSError:
            pass
    return False


def _error_or_collection_reason(
    session: pytest.Session,
    exitstatus: int | pytest.ExitCode,
    progress: RunProgress,
) -> str | None:
    if exitstatus in ABORT_EXIT_CODES:
        return f"session exited with status {exitstatus}"
    if (
        session.shouldstop
        or session.shouldfail
        or progress.internal_error
        or progress.worker_crashed
        or progress.collection_errors > 0
    ):
        return "run was interrupted, errored, or stopped early"
    if progress.collection_skipped > 0:
        return f"{progress.collection_skipped} claim module(s) were skipped during collection"
    if progress.deselected_claim_count > 0:
        return f"{progress.deselected_claim_count} claim test(s) were deselected"
    return None


def detect_partial_run(
    config: pytest.Config,
    claims_root: Path,
    session: pytest.Session,
    exitstatus: int | pytest.ExitCode,
    progress: RunProgress,
) -> str | None:
    """Return a human-readable reason when a run did not cover all claims, or `None`."""
    if reason := _error_or_collection_reason(session, exitstatus, progress):
        return reason
    for opt_name in NARROWING_OPTION_NAMES:
        if getattr(config.option, opt_name, None):
            return f"narrowing option '{opt_name}' is active"
    if ignore_overlaps_claims_root(config, claims_root):
        return "narrowing option 'ignore' overlaps --claims-root"
    if not is_target_covering_claims_root(config, claims_root):
        return "CLI targets are narrower than --claims-root"
    expected = max(progress.collected_count, progress.initial_claim_count)
    if progress.completed_count < expected:
        return f"only {progress.completed_count} of {expected} collected claim tests executed"
    return None
