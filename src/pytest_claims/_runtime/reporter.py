"""Session reporter orchestrating worker collection, xdist aggregation, and report writes."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

import pytest

from pytest_claims._model.diagram_models import DiagramsReport
from pytest_claims._model.models import (
    STATUS_SEVERITY,
    IndexReport,
    ModuleReport,
    StatusCounts,
    worst_status,
)
from pytest_claims._model.wire import PhasePayload
from pytest_claims._render.diagrams_render import (
    compute_claim_diagrams,
    render_diagram_group_markdown,
    render_diagrams_json,
)
from pytest_claims._render.markdown import compute_module_claim_anchors
from pytest_claims._render.render import (
    render_index_json,
    render_index_markdown,
    render_module_json,
    render_module_markdown,
    render_requirements_markdown,
)
from pytest_claims._render.requirements import RequirementGraph, validate_requirements
from pytest_claims._runtime.aggregate import NodeExecution, build_all_reports
from pytest_claims._runtime.collector import CallCollector
from pytest_claims._runtime.markers import PARSED_MARK_KEY, ClaimsRootMatcher, parse_claim_mark
from pytest_claims._runtime.targets import (
    PREVIEW_ABORT_EXIT_CODES,
    RunProgress,
    collect_report_under_claims_root,
    detect_partial_run,
    resolve_basetemp,
)
from pytest_claims._runtime.worker import (
    CollectionState,
    ParsedClaimMeta,
    build_claim_meta,
    build_phase_payload,
    classify_subtest_raw,
    extract_cached_tmp_path,
)
from pytest_claims._sanitize.text import PathScrubber
from pytest_claims._storage.diff import (
    diff_snapshots,
    format_semantic_diff_json,
    format_semantic_diff_text,
    load_claims_snapshot,
    modules_to_snapshot,
)
from pytest_claims._storage.storage import (
    DIAGRAMS_JSON_REL,
    DIAGRAMS_SUBDIR,
    INDEX_JSON_REL,
    INDEX_MD_REL,
    JSON_SUBDIR,
    REQUIREMENTS_MD_REL,
    check_claims_dir,
    read_context_lead,
    write_claims_dir,
)
from pytest_claims._views.api import bind_collector, reset_collector

_USER_PROP_KEY = "pytest_claims"
_CLAIM_META_KEY: pytest.StashKey[ParsedClaimMeta] = pytest.StashKey()
_COLLECTOR_KEY: pytest.StashKey[CallCollector] = pytest.StashKey()
_META_SENT_KEY: pytest.StashKey[bool] = pytest.StashKey()
_REPORTER_IN_CALL_KEY: pytest.StashKey[bool] = pytest.StashKey()


@dataclass(frozen=True, slots=True)
class ReporterConfig:
    """Configuration options passed from `plugin.py` into `ClaimsReporter`."""

    check_only: bool
    preview_format: Literal["markdown", "json"] | None
    draft: bool
    claims_root: Path
    claims_dir: Path
    markdown: bool
    diff_format: Literal["text", "json"] | None = None


def _format_counts_summary(module_count: int, counts: StatusCounts) -> str:
    return (
        f"{module_count} module(s) ({counts.total} claim(s): "
        f"{counts.implemented} implemented, {counts.todo} todo, "
        f"{counts.skipped} skipped, {counts.broken} broken)"
    )


def _extract_payload(report: pytest.TestReport) -> PhasePayload | None:
    payload: PhasePayload | None = None
    for key, value in report.user_properties:
        if key == _USER_PROP_KEY and isinstance(value, Mapping):
            payload = PhasePayload.from_dict(value)
    return payload


class ClaimsReporter:
    """Session reporter registered only when a claims output or preview flag is active."""

    def __init__(
        self,
        config: pytest.Config,
        options: ReporterConfig,
        *,
        root_matcher: ClaimsRootMatcher | None = None,
    ) -> None:
        """Initialize the session reporter with validated paths and mode options."""
        self.config = config
        self.raw_rootpath = Path(config.rootpath)
        self.rootpath = self.raw_rootpath.resolve()
        self.check_only = options.check_only
        self.preview_format = options.preview_format
        self.diff_format = options.diff_format
        self.draft = options.draft
        self.claims_root = options.claims_root
        self.claims_dir = options.claims_dir
        self.markdown = options.markdown
        self._root_matcher = root_matcher or ClaimsRootMatcher(config, claims_root=options.claims_root)
        self.include_source_lines = bool(config.getini("claims_source_lines"))
        self._basetemp = resolve_basetemp(config)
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
        if self._basetemp is None and (materialized := resolve_basetemp(self.config)) is not None:
            self._basetemp = materialized
            self._scrubber = None
        if test_tmp is not None:
            return PathScrubber(
                rootpath=self.rootpath,
                raw_rootpath=self.raw_rootpath,
                basetemp=self._basetemp,
                test_tmp=test_tmp,
            )
        if self._scrubber is None:
            self._scrubber = PathScrubber(
                rootpath=self.rootpath,
                raw_rootpath=self.raw_rootpath,
                basetemp=self._basetemp,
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
            if not self._root_matcher.contains(item.path):
                continue
            parsed = item.stash.get(PARSED_MARK_KEY, None) or parse_claim_mark(item)
            item.stash[_CLAIM_META_KEY] = build_claim_meta(item, parsed, state)
            self._initial_claim_count += 1

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        """Snapshot final collected claim node IDs after deselection hooks run."""
        for item in session.items:
            if _CLAIM_META_KEY in item.stash:
                self._collected_claim_nodeids.add(item.nodeid)

    def pytest_deselected(self, items: Sequence[pytest.Item]) -> None:
        """Count deselected claim tests so partial runs never overwrite reports."""
        for item in items:
            if _CLAIM_META_KEY in item.stash or self._root_matcher.contains(item.path):
                self._deselected_claim_count += 1

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        """Track collection errors and skipped claim modules."""
        if report.failed:
            self._collection_errors += 1
        elif report.skipped and collect_report_under_claims_root(report, self.rootpath, self.claims_root):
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
        if isinstance(raw_collected := workeroutput.get("pytest_claims_collected"), list):
            self._collected_claim_nodeids.update(str(nid) for nid in raw_collected)
        if isinstance(raw_initial := workeroutput.get("pytest_claims_initial_count"), int):
            self._initial_claim_count = max(self._initial_claim_count, raw_initial)
        if isinstance(raw_deselected := workeroutput.get("pytest_claims_deselected"), int):
            self._deselected_claim_count = max(self._deselected_claim_count, raw_deselected)
        if isinstance(raw_skipped := workeroutput.get("pytest_claims_collection_skipped"), int):
            self._collection_skipped = max(self._collection_skipped, raw_skipped)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Any:
        """Bind a collector for every claim call, keeping Hypothesis in secrets-only mode."""
        meta = item.stash.get(_CLAIM_META_KEY, None)
        if meta is None:
            yield
            return
        collector = CallCollector(
            self._get_scrubber(test_tmp=extract_cached_tmp_path(item)),
            initial_secrets=set(meta.param_secrets),
            secrets_only=meta.is_hypothesis,
            module_slug=meta.wire.slug,
            rootpath=self.rootpath,
        )
        item.stash[_COLLECTOR_KEY] = collector
        item.stash[_REPORTER_IN_CALL_KEY] = True
        tokens = bind_collector(collector)
        try:
            outcome = yield
            if outcome.excinfo is None:
                try:
                    collector.validate_semantics()
                except Exception as exc:  # noqa: BLE001 # fail test cleanly on empty state/sequence
                    outcome.force_exception(exc)
        finally:
            item.stash[_REPORTER_IN_CALL_KEY] = False
            reset_collector(tokens)

    # tryfirst=True ensures post-yield runs after `_pytest.skipping.pytest_runtest_makereport`.
    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_makereport(self, item: pytest.Item, call: pytest.CallInfo[Any]) -> Any:
        """Attach eagerly scrubbed typed claim payloads to `TestReport.user_properties`."""
        outcome = yield
        meta = item.stash.get(_CLAIM_META_KEY, None)
        if meta is None:
            return

        collector = item.stash.get(_COLLECTOR_KEY, None)
        if call.when == "setup":
            item.stash[_META_SENT_KEY] = False
            if _COLLECTOR_KEY in item.stash:
                del item.stash[_COLLECTOR_KEY]
            collector = None
        elif call.when == "teardown" and _COLLECTOR_KEY in item.stash:
            del item.stash[_COLLECTOR_KEY]

        report = cast(pytest.TestReport, outcome.get_result())
        if getattr(report, "outcome", None) == "rerun":
            return

        if call.when == "call" and item.stash.get(_REPORTER_IN_CALL_KEY, False):
            if collector is not None:
                sub_status, sub_raw_reason = classify_subtest_raw(
                    report, call, is_todo=(meta.wire.declared_status == "todo")
                )
                collector.add_subtest_outcome(sub_status, sub_raw_reason)
            return

        # Defer attaching meta until `call` (or failing/skipped `setup`/`teardown`) so runtime
        # secrets scrub `meta.params` before leaving the worker and `--setup-only` cannot fabricate claims.
        include_meta = call.when == "call" or (not item.stash.get(_META_SENT_KEY, False) and not report.passed)
        scrubber = (
            collector.scrubber if collector is not None else self._get_scrubber(test_tmp=extract_cached_tmp_path(item))
        )
        payload = build_phase_payload(report, call, meta, collector, scrubber, include_meta=include_meta)
        if include_meta:
            item.stash[_META_SENT_KEY] = True
        report.user_properties.append((_USER_PROP_KEY, payload.to_dict()))

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        """Collect sanitized claim payloads on the controller, discarding `rerun` attempts."""
        if hasattr(self.config, "workerinput") or getattr(report, "outcome", None) == "rerun":
            return
        payload = _extract_payload(report)
        if payload is None:
            return

        if payload.when == "setup":
            node_exec = NodeExecution()
            self._executions[report.nodeid] = node_exec
        else:
            node_exec = self._executions.setdefault(report.nodeid, NodeExecution())

        if payload.meta is not None:
            node_exec.meta = payload.meta
        node_exec.statuses.append(payload.status)

        if payload.when == "call":
            node_exec.steps = payload.steps
            node_exec.records = payload.records
            node_exec.semantics = payload.semantics

        if payload.reason:
            sev = STATUS_SEVERITY[payload.status]
            if node_exec.reason is None or sev > node_exec.reason_severity:
                node_exec.reason = payload.reason
                node_exec.reason_severity = sev

    def _partial_run_reason(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> str | None:
        progress = RunProgress(
            initial_claim_count=self._initial_claim_count,
            collected_count=len(self._collected_claim_nodeids),
            completed_count=sum(1 for ex in self._executions.values() if ex.meta is not None),
            deselected_claim_count=self._deselected_claim_count,
            collection_errors=self._collection_errors,
            collection_skipped=self._collection_skipped,
            internal_error=self._internal_error,
            worker_crashed=self._worker_crashed,
        )
        return detect_partial_run(self.config, self.claims_root, session, exitstatus, progress)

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

    def _build_output_files(
        self,
        modules: Sequence[ModuleReport],
        index: IndexReport,
        requirements_graph: RequirementGraph,
        diagrams_report: DiagramsReport | None = None,
    ) -> dict[str, str]:
        files: dict[str, str] = {INDEX_JSON_REL: render_index_json(index)}
        for mod in modules:
            files[f"{JSON_SUBDIR}/{mod.slug}.json"] = render_module_json(mod)
        if diagrams_report is not None:
            files[DIAGRAMS_JSON_REL] = render_diagrams_json(diagrams_report)
        if self.markdown:
            anchors_by_module = {mod.slug: compute_module_claim_anchors(mod) for mod in modules}
            claim_diagrams_by_mod = compute_claim_diagrams(diagrams_report)
            has_context, context_lead = read_context_lead(self.claims_dir, rootpath=self.rootpath)
            files[INDEX_MD_REL] = render_index_markdown(
                index,
                anchors_by_module=anchors_by_module,
                context_lead=context_lead if has_context else None,
                requirements_graph=requirements_graph,
                diagrams_report=diagrams_report,
            )
            for mod in modules:
                files[f"{mod.slug}.md"] = render_module_markdown(
                    mod,
                    rootpath=self.rootpath,
                    claims_dir=self.claims_dir,
                    requirements_graph=requirements_graph,
                    anchors_by_module=anchors_by_module,
                    claim_diagrams=claim_diagrams_by_mod.get(mod.slug),
                )
            if index.requirements_markdown is not None:
                files[REQUIREMENTS_MD_REL] = render_requirements_markdown(
                    modules,
                    requirements_graph,
                    anchors_by_module,
                    has_context=has_context,
                )
            if diagrams_report is not None:
                for group in diagrams_report.groups:
                    files[f"{DIAGRAMS_SUBDIR}/{group.slug}.md"] = render_diagram_group_markdown(
                        group,
                        rootpath=self.rootpath,
                        claims_dir=self.claims_dir,
                        anchors_by_module=anchors_by_module,
                        has_context=has_context,
                    )
        return files

    def _append_markdown_preview(
        self,
        modules: Sequence[ModuleReport],
        index: IndexReport,
        graph: RequirementGraph,
        diagrams_report: DiagramsReport | None,
    ) -> None:
        anchors_by_module = {mod.slug: compute_module_claim_anchors(mod) for mod in modules}
        claim_diagrams_by_mod = compute_claim_diagrams(diagrams_report)
        has_context, context_lead = read_context_lead(self.claims_dir, rootpath=self.rootpath)
        if len(modules) > 1:
            self._summary_preview.append(
                (
                    INDEX_MD_REL,
                    render_index_markdown(
                        index,
                        anchors_by_module=anchors_by_module,
                        context_lead=context_lead if has_context else None,
                        requirements_graph=graph,
                        diagrams_report=diagrams_report,
                    ),
                )
            )
        for mod in modules:
            self._summary_preview.append(
                (
                    f"{mod.slug}.md",
                    render_module_markdown(
                        mod,
                        rootpath=self.rootpath,
                        claims_dir=self.claims_dir,
                        requirements_graph=graph,
                        anchors_by_module=anchors_by_module,
                        claim_diagrams=claim_diagrams_by_mod.get(mod.slug),
                    ),
                )
            )
        if len(modules) > 1 and index.requirements_markdown is not None:
            self._summary_preview.append(
                (
                    REQUIREMENTS_MD_REL,
                    render_requirements_markdown(modules, graph, anchors_by_module, has_context=has_context),
                )
            )
        if diagrams_report is not None:
            for group in diagrams_report.groups:
                self._summary_preview.append(
                    (
                        f"{DIAGRAMS_SUBDIR}/{group.slug}.md",
                        render_diagram_group_markdown(
                            group,
                            rootpath=self.rootpath,
                            claims_dir=self.claims_dir,
                            anchors_by_module=anchors_by_module,
                            has_context=has_context,
                        ),
                    )
                )

    def _emit_preview(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> None:
        if (
            exitstatus in PREVIEW_ABORT_EXIT_CODES
            or self._internal_error
            or self._worker_crashed
            or self._collection_errors > 0
        ):
            self._note("skipped preview due to collection or session error.")
            return
        preview_markdown = self.preview_format == "markdown"
        try:
            modules, index, diagrams_report = build_all_reports(
                self._executions,
                markdown=(True if preview_markdown else self.markdown),
                strict_requirements=False,
            )
            graph = validate_requirements(modules, strict=False)
        except ValueError as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return
        if not modules:
            self._note("preview: no claim tests executed (no files written).")
            return
        counts = index.counts
        self._note(f"preview {_format_counts_summary(len(modules), counts)[:-1]}; no files written)")
        if preview_markdown:
            self._append_markdown_preview(modules, index, graph, diagrams_report)
            return
        if len(modules) > 1:
            self._summary_preview.append((INDEX_JSON_REL, render_index_json(index)))
        for mod in modules:
            self._summary_preview.append((f"{JSON_SUBDIR}/{mod.slug}.json", render_module_json(mod)))
        if diagrams_report is not None:
            self._summary_preview.append((DIAGRAMS_JSON_REL, render_diagrams_json(diagrams_report)))

    def _emit_diff(self, session: pytest.Session) -> None:
        if not self.claims_root.is_dir():
            self._fail_session(
                session,
                f"claims root directory does not exist ({self.claims_root}); cannot compute diff.",
            )
            return
        try:
            modules, _, _ = build_all_reports(self._executions, markdown=self.markdown, strict_requirements=True)
            base_snapshot = load_claims_snapshot(self.claims_dir, rootpath=self.rootpath)
        except (OSError, RuntimeError, ValueError) as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return
        semantic_diff = diff_snapshots(base_snapshot, modules_to_snapshot(modules))
        if self.diff_format == "json":
            self._summary_diff = format_semantic_diff_json(semantic_diff).rstrip("\n")
        else:
            self._summary_diff = format_semantic_diff_text(semantic_diff)

    def _emit_reports(self, session: pytest.Session) -> None:
        if not self.claims_root.is_dir():
            self._fail_session(
                session,
                f"claims root directory does not exist ({self.claims_root}); refusing to overwrite claims/.",
            )
            return
        try:
            modules, index, diagrams_report = build_all_reports(
                self._executions, markdown=self.markdown, strict_requirements=True
            )
            graph = validate_requirements(modules, strict=True)
        except ValueError as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return
        counts = index.counts
        if not self.draft and counts.total == 0:
            self._fail_session(
                session,
                "zero claims executed under --claims-root; refusing to overwrite existing claims/ "
                "(pass --claims-draft for empty suites).",
            )
            return
        if not self.draft and counts.implemented == 0 and counts.broken == 0:
            self._fail_session(
                session,
                "zero implemented claims executed; add implemented claims or pass --claims-draft for all-todo suites.",
            )
            return

        files = self._build_output_files(modules, index, graph, diagrams_report)
        rel_dir = self._format_rel_claims_dir()
        try:
            if self.check_only:
                diffs, unified = check_claims_dir(self.claims_dir, self.rootpath, files)
                if diffs:
                    self._summary_diff = unified
                    self._fail_session(
                        session,
                        f"claims reports are out of date ({', '.join(diffs)}); regenerate with --claims.",
                    )
                    return
                self._note(f"verified {_format_counts_summary(len(modules), counts)} in {rel_dir}/")
            else:
                write_claims_dir(self.claims_dir, self.rootpath, files)
                self._note(f"wrote {_format_counts_summary(len(modules), counts)} to {rel_dir}/")
        except (OSError, RuntimeError, ValueError) as exc:
            self._note(f"error: {exc}")
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            return

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int | pytest.ExitCode) -> None:
        """Emit worker counts on xdist nodes, or write/check/preview/diff reports on the controller."""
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
        if self.preview_format is not None:
            self._emit_preview(session, exitstatus)
            return

        partial_reason = self._partial_run_reason(session, exitstatus)
        if partial_reason is not None:
            if self.check_only:
                self._fail_session(session, f"cannot verify reports on a partial run ({partial_reason}).")
            elif self.diff_format is not None:
                self._fail_session(session, f"cannot diff reports on a partial run ({partial_reason}).")
            else:
                self._note(f"skipped writing reports ({partial_reason}).")
            return
        if self.diff_format is not None:
            self._emit_diff(session)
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
