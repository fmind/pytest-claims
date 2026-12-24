"""Session reporter orchestrating worker collection, xdist aggregation, and report writes."""

from __future__ import annotations

from collections.abc import Callable, Generator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest

from pytest_claims.aggregate import NodeExecution, build_reports
from pytest_claims.api import bind_collector, reset_collector
from pytest_claims.models import (
    STATUS_SEVERITY,
    ClaimStatus,
    IndexReport,
    ModuleReport,
    OutputFormat,
    RecordEntry,
    StepRecord,
    worst_status,
)
from pytest_claims.render import (
    render_index_json,
    render_index_markdown,
    render_module_json,
    render_module_markdown,
)
from pytest_claims.sanitize import sanitize_single_line, scrub_json_value
from pytest_claims.storage import (
    INDEX_JSON_REL,
    INDEX_MD_REL,
    JSON_SUBDIR,
    check_claims_dir,
    has_context_file,
    write_claims_dir,
)
from pytest_claims.text import PathScrubber
from pytest_claims.worker import (
    CallCollector,
    ClaimMarkData,
    CollectionState,
    ParsedClaimMeta,
    PhaseContext,
    build_claim_meta,
    classify_phase,
    classify_subtest_raw,
    extract_cached_tmp_path,
)

_USER_PROP_KEY = "pytest_claims"
_CLAIM_META_KEY: pytest.StashKey[ParsedClaimMeta] = pytest.StashKey()
_COLLECTOR_KEY: pytest.StashKey[CallCollector] = pytest.StashKey()
_META_SENT_KEY: pytest.StashKey[bool] = pytest.StashKey()
_NARROWING_OPTION_NAMES = (
    "keyword",
    "lf",
    "failedfirst",
    "newfirst",
    "stepwise",
    "deselect",
    "ignore_glob",
    "collectonly",
)
_ABORT_EXIT_CODES = (
    pytest.ExitCode.INTERRUPTED,
    pytest.ExitCode.INTERNAL_ERROR,
    pytest.ExitCode.USAGE_ERROR,
    pytest.ExitCode.NO_TESTS_COLLECTED,
)


@dataclass(frozen=True, slots=True)
class ReporterConfig:
    """Configuration options passed from `plugin.py` into `ClaimsReporter`."""

    check_only: bool
    preview_only: bool
    draft: bool
    claims_root: Path
    claims_dir: Path
    formats: tuple[OutputFormat, ...]
    in_call_key: pytest.StashKey[bool] | None = None
    parsed_mark_key: pytest.StashKey[Any] | None = None
    parse_claim_mark: Callable[[pytest.Item], ClaimMarkData] | None = None


def _is_target_covering_claims_root(config: pytest.Config, claims_root: Path) -> bool:
    raw_args = list(config.args)
    if not raw_args:
        return True
    args_source = getattr(config, "args_source", None)
    base_dir = (
        Path(config.rootpath).resolve()
        if args_source == pytest.Config.ArgsSource.TESTPATHS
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


def _ignore_overlaps_claims_root(config: pytest.Config, claims_root: Path) -> bool:
    ignores = getattr(config.option, "ignore", None)
    if not ignores:
        return False
    inv_dir = Path(config.invocation_params.dir).resolve()
    for raw in ignores:
        candidate = (inv_dir / str(raw)).resolve()
        if candidate == claims_root or candidate.is_relative_to(claims_root) or claims_root.is_relative_to(candidate):
            return True
    return False


def _collect_report_under_claims_root(report: pytest.CollectReport, rootpath: Path, claims_root: Path) -> bool:
    raw_fspath = getattr(report, "fspath", None)
    if raw_fspath:
        try:
            candidate = Path(str(raw_fspath))
            if not candidate.is_absolute():
                candidate = rootpath / candidate
            resolved = candidate.resolve()
            if resolved == claims_root or resolved.is_relative_to(claims_root):
                return True
        except OSError:
            pass
    node_head = report.nodeid.split("::", 1)[0]
    if node_head:
        try:
            resolved = (rootpath / node_head).resolve()
            if resolved == claims_root or resolved.is_relative_to(claims_root):
                return True
        except OSError:
            pass
    return False


def _extract_payload(report: pytest.TestReport) -> dict[str, object] | None:
    payload: dict[str, object] | None = None
    for key, value in report.user_properties:
        if key == _USER_PROP_KEY and isinstance(value, Mapping):
            payload = {str(k): v for k, v in value.items()}
    return payload


class ClaimsReporter:
    """Session reporter registered only when `--claims`, `--claims-check`, or `--claims-preview` is active."""

    def __init__(self, config: pytest.Config, options: ReporterConfig) -> None:
        """Initialize the session reporter with validated paths and mode options."""
        self.config = config
        self.raw_rootpath = Path(config.rootpath)
        self.rootpath = self.raw_rootpath.resolve()
        self.check_only = options.check_only
        self.preview_only = options.preview_only
        self.draft = options.draft
        self.claims_root = options.claims_root
        self.claims_dir = options.claims_dir
        self.formats = options.formats
        self.include_source_lines = bool(config.getini("claims_source_lines"))
        self._in_call_key: pytest.StashKey[bool] = options.in_call_key or pytest.StashKey()
        self._parsed_mark_key: pytest.StashKey[Any] | None = options.parsed_mark_key
        self._parse_claim_mark = options.parse_claim_mark

        self._scrubber: PathScrubber | None = None
        self._initial_claim_count = 0
        self._collected_claim_nodeids: set[str] = set()
        self._executions: dict[str, NodeExecution] = {}
        self._deselected_claim_count = 0
        self._collection_errors = 0
        self._collection_skipped = 0
        self._internal_error = False
        self._worker_crashed = False
        self._summary_lines: list[str] = []
        self._summary_diff: str = ""
        self._summary_preview: list[tuple[str, str]] = []

    def _get_scrubber(self, *, test_tmp: Path | None = None) -> PathScrubber:
        if test_tmp is not None:
            raw_basetemp = getattr(self.config.option, "basetemp", None)
            basetemp = Path(str(raw_basetemp)) if raw_basetemp else None
            return PathScrubber(
                rootpath=self.rootpath,
                raw_rootpath=self.raw_rootpath,
                basetemp=basetemp,
                test_tmp=test_tmp,
            )
        if self._scrubber is None:
            raw_basetemp = getattr(self.config.option, "basetemp", None)
            basetemp = Path(str(raw_basetemp)) if raw_basetemp else None
            self._scrubber = PathScrubber(
                rootpath=self.rootpath,
                raw_rootpath=self.raw_rootpath,
                basetemp=basetemp,
            )
        return self._scrubber

    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        """Validate and attach claim metadata to every collected item under `claims_root`."""
        del session, config
        state = CollectionState(
            rootpath=self.rootpath,
            claims_root=self.claims_root,
            include_source_lines=self.include_source_lines,
            scrubber=self._get_scrubber(),
        )
        for item in items:
            if not item.path.resolve().is_relative_to(self.claims_root):
                continue
            parsed: ClaimMarkData | None = (
                item.stash.get(self._parsed_mark_key, None) if self._parsed_mark_key is not None else None
            )
            if parsed is None:
                if self._parse_claim_mark is None:
                    raise pytest.UsageError(f"Missing parsed @claim metadata for {item.nodeid}")
                parsed = self._parse_claim_mark(item)
            meta = build_claim_meta(item, parsed, state)
            item.stash[_CLAIM_META_KEY] = meta
            self._initial_claim_count += 1

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        """Snapshot final collected claim node IDs after deselection hooks run."""
        for item in session.items:
            if _CLAIM_META_KEY in item.stash:
                self._collected_claim_nodeids.add(item.nodeid)

    def pytest_deselected(self, items: Sequence[pytest.Item]) -> None:
        """Count deselected claim tests so partial runs never overwrite reports."""
        for item in items:
            if _CLAIM_META_KEY in item.stash or item.path.resolve().is_relative_to(self.claims_root):
                self._deselected_claim_count += 1

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        """Track collection errors and skipped claim modules."""
        if report.failed:
            self._collection_errors += 1
        elif report.skipped and _collect_report_under_claims_root(report, self.rootpath, self.claims_root):
            self._collection_skipped += 1

    def pytest_internalerror(self, excrepr: object, excinfo: object) -> None:
        """Record pytest internal errors to abort report writing."""
        del excrepr, excinfo
        self._internal_error = True

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node: Any, error: object | None) -> None:
        """Aggregate worker collection counts and detect xdist worker crashes."""
        if error is not None:
            self._worker_crashed = True
        workeroutput = getattr(node, "workeroutput", None)
        if not isinstance(workeroutput, Mapping):
            return
        raw_collected = workeroutput.get("pytest_claims_collected")
        if isinstance(raw_collected, list):
            self._collected_claim_nodeids.update(str(nid) for nid in raw_collected)
        raw_initial = workeroutput.get("pytest_claims_initial_count")
        if isinstance(raw_initial, int):
            self._initial_claim_count = max(self._initial_claim_count, raw_initial)
        raw_deselected = workeroutput.get("pytest_claims_deselected")
        if isinstance(raw_deselected, int):
            self._deselected_claim_count = max(self._deselected_claim_count, raw_deselected)
        raw_skipped = workeroutput.get("pytest_claims_collection_skipped")
        if isinstance(raw_skipped, int):
            self._collection_skipped = max(self._collection_skipped, raw_skipped)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Generator[None, Any]:
        """Bind and reset the per-test `CallCollector` around non-Hypothesis claim calls."""
        meta = item.stash.get(_CLAIM_META_KEY, None)
        if meta is None or meta.is_hypothesis:
            yield
            return
        test_tmp = extract_cached_tmp_path(item)
        collector = CallCollector(self._get_scrubber(test_tmp=test_tmp), initial_secrets=set(meta.param_secrets))
        item.stash[_COLLECTOR_KEY] = collector
        tokens = bind_collector(collector)
        try:
            yield
        finally:
            reset_collector(tokens)

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo[Any]) -> Generator[None, Any]:
        """Attach eagerly scrubbed claim payloads to `TestReport.user_properties`."""
        outcome = yield
        meta = item.stash.get(_CLAIM_META_KEY, None)
        if meta is None:
            return

        report = cast(pytest.TestReport, outcome.get_result())
        if getattr(report, "outcome", None) == "rerun":
            return
        if call.when == "setup":
            item.stash[_META_SENT_KEY] = False

        collector = item.stash.get(_COLLECTOR_KEY, None)
        if call.when == "call" and item.stash.get(self._in_call_key, False):
            if collector is not None:
                sub_status, sub_raw_reason = classify_subtest_raw(report, call)
                collector.add_subtest_outcome(sub_status, sub_raw_reason)
            return

        secrets = set(meta.param_secrets)
        if collector is not None:
            secrets.update(collector.secret_values)
        scrubber = collector.scrubber if collector is not None else self._get_scrubber()
        subtest_outcomes = collector.subtest_outcomes if (call.when == "call" and collector is not None) else ()
        phase_status, phase_reason = classify_phase(
            report,
            call,
            PhaseContext(meta=meta, scrubber=scrubber, secrets=secrets, subtest_outcomes=subtest_outcomes),
        )
        steps = collector.freeze_steps() if (call.when == "call" and collector is not None) else ()
        records = collector.freeze_records() if (call.when == "call" and collector is not None) else ()

        if call.when == "teardown" and _COLLECTOR_KEY in item.stash:
            del item.stash[_COLLECTOR_KEY]

        payload: dict[str, object] = {
            "reason": phase_reason,
            "records": [entry.to_dict() for entry in records],
            "status": phase_status,
            "steps": [step.to_dict() for step in steps],
            "when": call.when,
        }
        # Defer attaching meta until `call` (or `setup` if setup failed/skipped, with `teardown` fallback) so runtime
        # secrets recorded during the test scrub `meta.params` before leaving the worker.
        should_send_meta = call.when == "call" or (
            not item.stash.get(_META_SENT_KEY, False) and (call.when != "setup" or not report.passed)
        )
        if should_send_meta:
            scrubbed_params = tuple(
                (
                    sanitize_single_line(k, scrubber, max_len=128, secret_values=secrets),
                    scrub_json_value(v, secrets, scrubber),
                )
                for k, v in meta.params
            )
            payload["meta"] = meta.to_wire_dict(scrubbed_params=scrubbed_params)
            item.stash[_META_SENT_KEY] = True
        report.user_properties.append((_USER_PROP_KEY, payload))

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        """Collect sanitized claim payloads on the controller, discarding `rerun` attempts."""
        if hasattr(self.config, "workerinput") or getattr(report, "outcome", None) == "rerun":
            return
        payload = _extract_payload(report)
        if payload is None:
            return

        when = str(payload.get("when", ""))
        if when == "setup":
            node_exec = NodeExecution()
            self._executions[report.nodeid] = node_exec
        else:
            node_exec = self._executions.setdefault(report.nodeid, NodeExecution())

        raw_meta = payload.get("meta")
        if isinstance(raw_meta, dict):
            node_exec.meta = raw_meta

        phase_status = cast(ClaimStatus, payload["status"])
        node_exec.statuses.append(phase_status)

        if when == "call":
            raw_steps = payload.get("steps")
            if isinstance(raw_steps, list):
                node_exec.steps = tuple(StepRecord.from_dict(s) for s in raw_steps if isinstance(s, Mapping))
            raw_records = payload.get("records")
            if isinstance(raw_records, list):
                node_exec.records = tuple(RecordEntry.from_dict(r) for r in raw_records if isinstance(r, Mapping))

        phase_reason = payload.get("reason")
        if isinstance(phase_reason, str) and phase_reason:
            sev = STATUS_SEVERITY[phase_status]
            if node_exec.reason is None or sev > node_exec.reason_severity:
                node_exec.reason = phase_reason
                node_exec.reason_severity = sev

    def _error_or_collection_reason(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> str | None:
        if exitstatus in _ABORT_EXIT_CODES:
            return f"session exited with status {exitstatus}"
        if (
            session.shouldstop
            or session.shouldfail
            or self._internal_error
            or self._worker_crashed
            or self._collection_errors > 0
        ):
            return "run was interrupted, errored, or stopped early"
        if self._collection_skipped > 0:
            return f"{self._collection_skipped} claim module(s) were skipped during collection"
        if self._deselected_claim_count > 0:
            return f"{self._deselected_claim_count} claim test(s) were deselected"
        return None

    def _partial_run_reason(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> str | None:
        if reason := self._error_or_collection_reason(session, exitstatus):
            return reason
        for opt_name in _NARROWING_OPTION_NAMES:
            if getattr(self.config.option, opt_name, None):
                return f"narrowing option '{opt_name}' is active"
        if _ignore_overlaps_claims_root(self.config, self.claims_root):
            return "narrowing option 'ignore' overlaps --claims-root"
        if not _is_target_covering_claims_root(self.config, self.claims_root):
            return "CLI targets are narrower than --claims-root"
        expected = max(len(self._collected_claim_nodeids), self._initial_claim_count)
        completed = sum(1 for ex in self._executions.values() if ex.meta is not None)
        if completed < expected:
            return f"only {completed} of {expected} collected claim tests executed"
        return None

    def _note(self, message: str) -> None:
        self._summary_lines.append(message)

    def _fail_session(self, session: pytest.Session, message: str) -> None:
        self._note(message)
        if session.exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED

    def _format_rel_claims_dir(self) -> str:
        try:
            return self.claims_dir.relative_to(self.rootpath).as_posix()
        except ValueError:
            return self.claims_dir.as_posix()

    def _build_output_files(self, modules: Sequence[ModuleReport], index: IndexReport) -> dict[str, str]:
        files: dict[str, str] = {}
        if "markdown" in self.formats:
            files[INDEX_MD_REL] = render_index_markdown(index, has_context=has_context_file(self.claims_dir))
            for mod in modules:
                files[f"{mod.slug}.md"] = render_module_markdown(
                    mod, rootpath=self.rootpath, claims_dir=self.claims_dir
                )
        if "json" in self.formats:
            files[INDEX_JSON_REL] = render_index_json(index)
            for mod in modules:
                files[f"{JSON_SUBDIR}/{mod.slug}.json"] = render_module_json(mod)
        return files

    def _emit_preview(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> None:
        if (
            exitstatus in _ABORT_EXIT_CODES[:3]
            or self._internal_error
            or self._worker_crashed
            or self._collection_errors > 0
        ):
            self._note("skipped preview due to collection or session error.")
            return
        try:
            modules, index = build_reports(self._executions, formats=self.formats)
        except ValueError as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return
        if not modules:
            self._note("preview: no claim tests executed (no files written).")
            return
        counts = index.counts
        self._note(
            f"preview {len(modules)} module(s) ({counts.total} claim(s): "
            f"{counts.implemented} implemented, {counts.todo} todo, "
            f"{counts.skipped} skipped, {counts.broken} broken; no files written)"
        )
        if len(modules) > 1:
            self._summary_preview.append(
                (INDEX_MD_REL, render_index_markdown(index, has_context=has_context_file(self.claims_dir)))
            )
        for mod in modules:
            rendered = render_module_markdown(mod, rootpath=self.rootpath, claims_dir=self.claims_dir)
            self._summary_preview.append((f"{mod.slug}.md", rendered))

    def _emit_reports(self, session: pytest.Session) -> None:
        if not self.claims_root.is_dir():
            self._fail_session(
                session,
                f"claims root directory does not exist ({self.claims_root}); refusing to overwrite claims/.",
            )
            return

        try:
            modules, index = build_reports(self._executions, formats=self.formats)
        except ValueError as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return

        if not self.draft and index.counts.total == 0:
            self._fail_session(
                session,
                "zero claims executed under --claims-root; refusing to overwrite existing claims/ "
                "(pass --claims-draft for empty suites).",
            )
            return

        files = self._build_output_files(modules, index)
        has_json = "json" in self.formats
        rel_dir = self._format_rel_claims_dir()
        counts = index.counts
        try:
            if self.check_only:
                diffs, unified = check_claims_dir(self.claims_dir, self.rootpath, files, has_json=has_json)
                if diffs:
                    self._summary_diff = unified
                    self._fail_session(
                        session,
                        f"claims reports are out of date ({', '.join(diffs)}); regenerate with --claims.",
                    )
                    return
                self._note(
                    f"verified {len(modules)} module(s) ({counts.total} claim(s): "
                    f"{counts.implemented} implemented, {counts.todo} todo, "
                    f"{counts.skipped} skipped, {counts.broken} broken) in {rel_dir}/"
                )
            else:
                write_claims_dir(self.claims_dir, self.rootpath, files, has_json=has_json)
                self._note(
                    f"wrote {len(modules)} module(s) ({counts.total} claim(s): "
                    f"{counts.implemented} implemented, {counts.todo} todo, "
                    f"{counts.skipped} skipped, {counts.broken} broken) to {rel_dir}/"
                )
        except (OSError, RuntimeError, ValueError) as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return

        if not self.draft and counts.implemented == 0 and counts.broken == 0:
            self._fail_session(
                session,
                "zero implemented claims executed; add implemented claims or pass --claims-draft for all-todo suites.",
            )

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> None:
        """Emit worker counts on xdist nodes, or write/check/preview reports on the controller."""
        if hasattr(self.config, "workerinput"):
            workeroutput = getattr(self.config, "workeroutput", None)
            if isinstance(workeroutput, dict):
                workeroutput["pytest_claims_collected"] = sorted(self._collected_claim_nodeids)
                workeroutput["pytest_claims_initial_count"] = self._initial_claim_count
                workeroutput["pytest_claims_deselected"] = self._deselected_claim_count
                workeroutput["pytest_claims_collection_skipped"] = self._collection_skipped
            return

        has_broken = any(worst_status(ex.statuses) == "broken" for ex in self._executions.values() if ex.statuses)
        if has_broken and session.exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED

        if self.preview_only:
            self._emit_preview(session, exitstatus)
            return

        partial_reason = self._partial_run_reason(session, exitstatus)
        if partial_reason is not None:
            if self.check_only:
                self._fail_session(session, f"cannot verify reports on a partial run ({partial_reason}).")
            else:
                self._note(f"skipped writing reports ({partial_reason}).")
            return

        self._emit_reports(session)

    def pytest_terminal_summary(
        self,
        terminalreporter: Any,
        exitstatus: pytest.ExitCode,
        config: pytest.Config,
    ) -> None:
        """Write compact report, diff, or preview summaries to pytest's terminal output."""
        del exitstatus
        if hasattr(config, "workerinput"):
            return
        if not self._summary_lines and not self._summary_diff and not self._summary_preview:
            return
        if hasattr(terminalreporter, "write_sep"):
            terminalreporter.write_sep("-", "pytest-claims")
        for line in self._summary_lines:
            terminalreporter.write_line(f"pytest-claims: {line}")
        if self._summary_diff:
            for diff_line in self._summary_diff.splitlines():
                terminalreporter.write_line(diff_line)
        for label, rendered in self._summary_preview:
            terminalreporter.write_line(f"--- preview: {label} ---")
            for preview_line in rendered.rstrip("\n").splitlines():
                terminalreporter.write_line(preview_line)
