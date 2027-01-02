"""End-to-end pytester tests for async runners, Hypothesis, xdist aggregation, caps, and typing."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from tests.helpers import assert_dprint_clean, snapshot_tree, write_file


def test_parametrized_tables_secrets_callspec_redaction_and_asyncio_steps(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_runtime.py",
        '''"""Runtime Evidence"""

import asyncio
import math
import pytest
from pytest_claims import claim, masked, record, step


@claim
@pytest.mark.parametrize(
    ("args", "api_key", "score"),
    [
        (("mcp", "--json"), "sk-live-secret-1111", math.nan),
        (("--json", "mcp"), "sk-live-secret-2222", 1.5),
    ],
)
def test_matrix_and_secret_redaction(args: tuple[str, ...], api_key: str, score: float) -> None:
    """Parametrized tuple, float, and sensitive param redaction."""
    record(
        f"Checked token {api_key}",
        custom_field=masked("opaque-secret-9999"),
        nested={"Authorization": "Bearer leak-8888", "meta": {"role": "admin"}},
        input_tokens=400,
    )
    assert len(args) == 2
    assert isinstance(score, float)


@claim
def test_asyncio_run_steps(tmp_path) -> None:
    """Steps inside asyncio.run() and TaskGroup survive context copies."""

    async def worker(label: str) -> None:
        with step(f"Worker {label} touches {tmp_path}/data.txt"):
            record(f"Finished {label}", path=tmp_path / "out.json")

    async def main() -> None:
        with step("Outer async phase"):
            async with asyncio.TaskGroup() as tg:
                tg.create_task(worker("A"))
                tg.create_task(worker("B"))

    asyncio.run(main())
''',
    )

    junit_path = pytester.path / "junit.xml"
    result = pytester.runpytest("tests/claims", "--claims", f"--junitxml={junit_path}")
    result.assert_outcomes(passed=3)

    runtime_md = (pytester.path / "claims" / "runtime.md").read_text(encoding="utf-8")
    runtime_json_text = (pytester.path / "claims" / "json" / "runtime.json").read_text(encoding="utf-8")
    junit_raw = junit_path.read_text(encoding="utf-8")
    claims_props = re.findall(r'name="pytest_claims" value="([^"]*)"', junit_raw)
    assert claims_props
    claims_props_text = "\n".join(claims_props)

    for leaked in (
        "sk-live-secret-1111",
        "sk-live-secret-2222",
        "opaque-secret-9999",
        "Bearer leak-8888",
        "pytest-of-",
    ):
        assert leaked not in runtime_md
        assert leaked not in runtime_json_text
        assert leaked not in claims_props_text

    assert "\\<tmp\\>/" in runtime_md
    assert "data.txt" in runtime_md
    assert "Steps:\n\n- [x] Outer async phase" in runtime_md
    assert "  - [x] Worker A touches \\<tmp\\>/" in runtime_md
    assert '["mcp", "--json"]' in runtime_md
    runtime_json = json.loads(runtime_json_text)
    async_steps = runtime_json["claims"][0]["cases"][0]["steps"]
    assert async_steps[0]["title"] == "Outer async phase"
    assert any(child["title"].startswith("Worker A touches <tmp>/") for child in async_steps[0]["children"])
    assert runtime_json["claims"][1]["cases"][0]["params"]["api_key"] == "***"
    recs = {r["key"]: r["value"] for r in runtime_json["claims"][1]["cases"][0]["records"] if "key" in r}
    assert recs["input_tokens"] == 400
    assert recs["nested"] == {"Authorization": "***", "meta": {"role": "admin"}}


def test_shared_asyncio_runner_fixture_captures_steps_and_records(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_shared_runner.py",
        '''"""Shared Async Runner"""

import asyncio
import pytest
from pytest_claims import claim, record, step


@pytest.fixture(scope="module")
def shared_runner():
    with asyncio.Runner() as runner:
        yield runner


@claim(id="ASYNC-01")
def test_shared_loop_step_capture(shared_runner: asyncio.Runner) -> None:
    """Steps and records capture inside a pre-created module-scoped asyncio.Runner."""

    async def inner() -> None:
        with step("Run on shared module event loop"):
            record("Captured inside shared runner", ok=True)

    shared_runner.run(inner())
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=1)
    data = json.loads((pytester.path / "claims" / "json" / "shared-runner.json").read_text(encoding="utf-8"))
    case = data["claims"][0]["cases"][0]
    assert case["steps"] == [{"status": "passed", "title": "Run on shared module event loop"}]
    assert case["records"] == [{"text": "Captured inside shared runner"}, {"key": "ok", "value": True}]


def test_hypothesis_contract_only_no_step_spam_or_fixture_repr(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_props.py",
        '''"""Property Contracts"""

from hypothesis import given, settings, strategies as st
from pytest_claims import claim, record, step


@claim
@settings(deadline=None)
@given(x=st.integers(min_value=0, max_value=10))
def test_non_negative_square(x: int) -> None:
    """Squaring non-negative integers never goes negative."""
    with step(f"Iteration {x}"):
        record(iteration=x)
    assert x * x >= 0
''',
    )

    result = pytester.runpytest_subprocess("tests/claims", "--claims")
    result.assert_outcomes(passed=1)
    props_json = json.loads((pytester.path / "claims" / "json" / "props.json").read_text(encoding="utf-8"))
    case = props_json["claims"][0]["cases"][0]
    assert case["status"] == "implemented"
    assert case["steps"] == []
    assert case["records"] == []


def test_hypothesis_failing_with_fixture_omits_falsifying_example_repr(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_hyp_fail.py",
        '''"""Failing Property"""

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st
from pytest_claims import claim


class OpaqueFixture:
    pass


@pytest.fixture
def opaque() -> OpaqueFixture:
    return OpaqueFixture()


@claim
@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=5, deadline=None)
@given(x=st.integers(min_value=1, max_value=10))
def test_always_fails(opaque: OpaqueFixture, x: int) -> None:
    """Property failure records scrubbed exception without fixture repr."""
    assert opaque is not None
    assert x < 0, "positive integer violated bound"
''',
    )
    res = pytester.runpytest_subprocess("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    md = (pytester.path / "claims" / "hyp-fail.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "hyp-fail.json").read_text(encoding="utf-8")
    for text in (md, js):
        assert "Falsifying example" not in text
        assert "OpaqueFixture" not in text
        assert "0x" not in text
        assert "positive integer violated bound" in text


def test_hypothesis_with_failing_subtest_reports_broken_and_scrubs_tmp(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_hyp_sub.py",
        '''"""Hypothesis Subtest"""

from pathlib import Path
from hypothesis import HealthCheck, given, settings, strategies as st
from pytest_claims import claim, record, step


@claim(id="HYP-SUB")
@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=1, deadline=None)
@given(x=st.just(1))
def test_hyp_subtest_fails(subtests, tmp_path: Path, x: int) -> None:
    """Hypothesis claim with failing subtest is marked broken and scrubs tmp_path."""
    with step("Ignored inside Hypothesis"):
        record(ignored=x)
    with subtests.test("check"):
        assert False, f"boom at {tmp_path}/data.txt"
''',
    )
    res = pytester.runpytest_subprocess("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    data = json.loads((pytester.path / "claims" / "json" / "hyp-sub.json").read_text(encoding="utf-8"))
    case = data["claims"][0]["cases"][0]
    assert case["status"] == "broken"
    assert case["steps"] == []
    assert case["records"] == []
    assert case["reason"] == "boom at <tmp>/data.txt"


def test_xdist_sequential_parity_numeric_subclasses_and_lone_surrogates(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_parallel.py",
        '''"""Parallel Claims"""

import os
import pytest
from pytest_claims import claim, record, step


class UserId(int):
    pass


class Score(float):
    pass


@claim
@pytest.mark.parametrize("uid", [UserId(1), UserId(2), UserId(3), UserId(4)])
def test_worker_case(uid: UserId) -> None:
    """Runs across xdist workers with numeric subclasses and lone surrogates."""
    surrogate = b"\\xff".decode("utf-8", errors="surrogateescape")
    with step(f"Process user_{uid} {surrogate}"):
        record(processed=uid, score=Score(1.5), note=f"ok{surrogate}")
    assert uid in {1, 2, 3, 4}


@claim(status="todo", reason="Scheduled next sprint", tags=("parallel",))
def test_worker_todo() -> None:
    """Planned item across xdist workers."""
    raise NotImplementedError
''',
    )

    seq = pytester.runpytest("tests/claims", "--claims", "--randomly-seed=11")
    seq.assert_outcomes(passed=4, xfailed=1)
    snap_seq = snapshot_tree(pytester.path / "claims")

    par = pytester.runpytest("tests/claims", "--claims", "-n", "2", "--randomly-seed=22")
    par.assert_outcomes(passed=4, xfailed=1)
    snap_par = snapshot_tree(pytester.path / "claims")

    assert snap_seq == snap_par
    data = json.loads(snap_par["json/parallel.json"])
    assert data["counts"] == {"broken": 0, "implemented": 1, "skipped": 0, "todo": 1, "total": 2}
    assert len(data["claims"][0]["cases"]) == 4

    # Verify --claims-check also succeeds under xdist.
    chk = pytester.runpytest("tests/claims", "--claims-check", "-n", "2")
    chk.assert_outcomes(passed=4, xfailed=1)


def test_xdist_loadgroup_basetemp_scrub_and_deselected_guard(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_groups.py",
        '''"""Grouped Workers"""

from pathlib import Path
import pytest
from pytest_claims import claim, record, step


@claim(id="GRP-01")
@pytest.mark.xdist_group("g1")
def test_group_alpha(tmp_path: Path) -> None:
    """Grouped worker claim scrubs xdist basetemp cleanly."""
    with step(f"Write under {tmp_path}/alpha.txt"):
        record(artifact=tmp_path / "alpha.txt")


@claim(id="GRP-02")
@pytest.mark.xdist_group("g2")
def test_group_beta() -> None:
    """Second grouped worker claim."""
    record(ok=True)
''',
    )
    res = pytester.runpytest("tests/claims", "--claims", "-n", "2", "--dist=loadgroup")
    res.assert_outcomes(passed=2)
    md = (pytester.path / "claims" / "groups.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "groups.json").read_text(encoding="utf-8")
    assert "GRP-01" in md
    assert "GRP-02" in md
    assert "pytest-of-" not in md
    assert "pytest-of-" not in js
    assert "popen-gw" not in md
    assert "popen-gw" not in js

    before = snapshot_tree(pytester.path / "claims")
    filtered = pytester.runpytest("tests/claims", "--claims", "-n", "2", "-k", "alpha")
    filtered.assert_outcomes(passed=1)
    assert "skipped writing reports" in filtered.stdout.str()
    assert snapshot_tree(pytester.path / "claims") == before


def test_xdist_testnodedown_uses_max_for_deselected_and_collection_skipped(tmp_path: Path) -> None:
    from pytest_claims._runtime.reporter import ClaimsReporter, ReporterConfig

    config = SimpleNamespace(rootpath=tmp_path, getini=lambda _name: False)
    reporter = ClaimsReporter(
        cast(Any, config),
        ReporterConfig(
            check_only=False,
            preview_format=None,
            draft=False,
            claims_root=tmp_path / "tests" / "claims",
            claims_dir=tmp_path / "claims",
            markdown=True,
        ),
    )
    for initial, deselected, skipped in ((3, 2, 1), (1, 0, 0), (2, 1, 0)):
        node = SimpleNamespace(
            workeroutput={
                "pytest_claims_collected": ["tests/claims/test_a.py::test_one"],
                "pytest_claims_initial_count": initial,
                "pytest_claims_deselected": deselected,
                "pytest_claims_collection_skipped": skipped,
            }
        )
        reporter.pytest_testnodedown(node, error=None)
    assert reporter._initial_claim_count == 3
    assert reporter._deselected_claim_count == 2
    assert reporter._collection_skipped == 1


def test_step_failed_skipped_caps_and_dprint_parity_on_rich_markdown(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_rich.py",
        '''"""Rich Markdown

Exercises fenced code blocks, tables, failed and skipped steps, caps, and tags.
"""

import pytest
from pytest_claims import claim, record, step


@claim(id="RICH-FAIL", tags=("rich", "steps"))
def test_failed_and_skipped_steps() -> None:
    """Captures failed and skipped steps cleanly.

    Uses `dict[str, int]` and a fenced snippet:

    ```python
    data: dict[str, int] = {"ok": 1}
    ```
    """
    with step("Prepare user_id_1 with `--json` and opt-in #L"):
        record("Prepared `user_id_1` with opt-in #L", count=1)
    with step("Failing check"):
        assert False, "expected user_id_1 == 2"


@claim(id="RICH-SKIP", tags=("rich",))
def test_skipped_step() -> None:
    """Captures skipped step status."""
    with step("Check optional runtime"):
        pytest.skip("optional runtime absent")


@claim(id="RICH-CAPS", tags=("rich", "caps"))
@pytest.mark.parametrize("mode", ["fast", "safe"])
def test_step_and_record_caps(mode: str) -> None:
    """Enforces deterministic caps on steps, nesting depth, and records."""
    def _nest(depth: int) -> None:
        if depth == 0:
            return
        with step(f"Nest {depth}"):
            _nest(depth - 1)

    _nest(10)
    for i in range(105):
        with step(f"Step {i}"):
            pass
    for j in range(55):
        record(f"Rec {j}")
    assert mode in {"fast", "safe"}
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED

    rich_md = (pytester.path / "claims" / "rich.md").read_text(encoding="utf-8")
    rich_json = json.loads((pytester.path / "claims" / "json" / "rich.json").read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in rich_json["claims"]}

    assert "- [x] Prepare user_id_1 with `--json` and opt-in #L" in rich_md
    assert "- Prepared `user_id_1` with opt-in #L" in rich_md
    assert "- [ ] Failing check [failed]" in rich_md
    assert "Error: expected user_id_1 == 2" in rich_md
    assert "- [ ] Check optional runtime [skipped]" in rich_md
    assert "... \\[truncated\\]" in rich_md
    assert by_id["RICH-CAPS"]["cases"][0]["steps"][-1]["title"] == "... [truncated]"
    assert by_id["RICH-CAPS"]["cases"][0]["records"][-1]["text"] == "... [truncated]"
    # 1 nested root (holding 7 child steps within MAX_STEP_DEPTH=8) + 92 flat steps + 1 truncation marker = 94.
    assert len(by_id["RICH-CAPS"]["cases"][0]["steps"]) == 94
    assert len(by_id["RICH-CAPS"]["cases"][0]["records"]) == 51
    nest_node = by_id["RICH-CAPS"]["cases"][0]["steps"][0]
    nest_depth = 1
    while nest_node.get("children"):
        nest_node = nest_node["children"][0]
        nest_depth += 1
    assert nest_depth == 8

    assert_dprint_clean(pytester.path)


@pytest.mark.parametrize("checker", ["ty", "mypy", "basedpyright"])
def test_strict_ty_check_on_annotated_consumer_module(tmp_path: Path, checker: str) -> None:
    sample = tmp_path / "test_consumer.py"
    sample.write_text(
        '''"""Consumer

Strict typing proof for the minimal 4-helper API.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from pytest_claims import (
    KEY_PK,
    CallDone,
    Entity,
    MaskedValue,
    StateMachine,
    System,
    accept,
    claim,
    key,
    masked,
    record,
    reject,
    sequence,
    step,
)
from pytest_claims.httpseq import wrap_asgi, wrap_wsgi
from pytest_claims.packages import EdgeRule, Layer, PackageSpec, analyze_packages


@dataclass
class _TypedItem:
    id: str


def _wrap_secret(raw: str) -> MaskedValue:
    return masked(raw)


@claim
def test_views_typed() -> None:
    """Grounded views and adapters type-check strictly."""
    System(name="Demo").inbound("HTTP", peer="Client").verify(accept("ok", lambda: None))
    Entity(model=_TypedItem, fields=("id",)).verify(key(KEY_PK, reject("dup", lambda: None), "id"))
    sm: StateMachine[str] = StateMachine(name="Flow", states=("a", "b"))
    with sm.observe(lambda: "a") as obs:
        obs.start("init", "a", lambda: None)
    with sequence("Flow") as seq:
        done: CallDone = seq.call("A", "B", "ping")
        done()
        done("pong")
        _ = wrap_wsgi(seq, "A", "B", lambda _e, _sr: [b"ok"])

        async def _asgi_app(
            scope: dict[str, object],
            receive: Callable[[], Awaitable[dict[str, object]]],
            send: Callable[[dict[str, object]], Awaitable[None]],
        ) -> None:
            del scope, receive, send

        _ = wrap_asgi(seq, "A", "B", _asgi_app)
    _ = (PackageSpec(layers=(Layer(0, ("demo",)),), forbid_imports=(EdgeRule("a", "b"),)), analyze_packages)


@claim
def test_bare_sync() -> None:
    """Bare sync claim."""
    roles: set[str] = {"admin", "editor"}
    record("Bare", nested={"a": [1, 2]}, roles=roles)


@claim
async def test_bare_async() -> None:
    """Bare async claim."""
    assert True


class TestConsumer:
    """Typed API

    Class docstring.
    """

    @claim()
    def test_empty_parens(self) -> None:
        """Empty parens claim."""
        assert True

    @claim("Sync claim", id="CONS-01", tags=("typed",))
    def test_sync(self) -> None:
        with step("Do work"):
            record("Done", secret=_wrap_secret("top-secret-1234"), count=1)

    @claim("List tags claim", id="CONS-02", tags=["typed", "list"], status=None)
    def test_list_tags(self) -> None:
        assert True

    @claim("Planned async claim", status="todo", reason="Pending")
    async def test_async(self) -> None:
        raise NotImplementedError
''',
        encoding="utf-8",
    )
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        """[tool.ty.rules]
blanket-ignore-comment = "error"
dynamic-function-decorator-return = "error"
missing-type-argument = "error"
""",
        encoding="utf-8",
    )
    if checker == "ty":
        ty_bin = shutil.which("ty", path=str(Path(sys.executable).parent)) or shutil.which("ty")
        assert ty_bin is not None
        base_cmd = [ty_bin, "check", "--project", str(tmp_path)]
    elif checker == "mypy":
        base_cmd = [
            sys.executable,
            "-m",
            "mypy",
            "--strict",
            "--no-error-summary",
            "--cache-dir",
            str(tmp_path / ".mypy"),
        ]
    else:
        base_cmd = [sys.executable, "-m", "basedpyright", "--level", "error", "--pythonpath", sys.executable]

    proc = subprocess.run(
        [*base_cmd, str(sample)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"{checker} failed on valid consumer:\n{proc.stdout}{proc.stderr}"

    bad_combined = tmp_path / "test_bad_combined.py"
    bad_combined.write_text(
        '''"""Bad Consumer Types"""

from pytest_claims import claim, record


class CustomObj:
    pass


@claim("Bad record")
def test_bad_record() -> None:
    """Should reject arbitrary record() object."""
    record(obj=CustomObj())


@claim("Bad tags", tags="cli")
def test_bad_tags() -> None:
    """Should reject bare str tags."""
    assert True
''',
        encoding="utf-8",
    )
    bad_proc = subprocess.run(
        [*base_cmd, str(bad_combined)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    output = bad_proc.stdout + bad_proc.stderr
    assert bad_proc.returncode != 0, f"{checker} failed to reject invalid consumer calls"
    assert re.search(r"test_bad_combined\.py:13\b", output), (
        f"{checker} missed invalid record(obj=CustomObj()) on line 13:\n{output}"
    )
    assert re.search(r"test_bad_combined\.py:16\b", output), (
        f"{checker} missed invalid tags='cli' on line 16:\n{output}"
    )


def test_hypothesis_secret_redaction_and_bounded_collector(pytester: pytest.Pytester, tmp_path: Path) -> None:
    from pytest_claims._runtime.collector import MAX_SECRETS_PER_CASE, CallCollector
    from pytest_claims._sanitize.text import PathScrubber

    write_file(
        pytester.path,
        "tests/claims/test_hyp_secret.py",
        '''"""Hypothesis Secret Redaction"""

from hypothesis import given, settings, strategies as st
from pytest_claims import claim, masked, record, step


@claim(id="HYP-SEC")
@settings(max_examples=5, deadline=None)
@given(x=st.text(min_size=1, max_size=8))
def test_hypothesis_masks_secret_in_error(x: str) -> None:
    """Hypothesis claims still redact masked() and sensitive-key secrets."""
    secret = "sk_live_hyp_secret_9876543210"
    with step(f"Try {secret}"):
        record(api_key=masked(secret))
    assert x == secret
''',
    )
    junit = pytester.path / "hyp-sec.xml"
    res = pytester.runpytest_subprocess("tests/claims", "--claims", f"--junitxml={junit}")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    md = (pytester.path / "claims" / "hyp-secret.md").read_text(encoding="utf-8")
    js_text = (pytester.path / "claims" / "json" / "hyp-secret.json").read_text(encoding="utf-8")
    props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))
    for surface in (md, js_text, props):
        assert "sk_live_hyp_secret_9876543210" not in surface
    data = json.loads(js_text)
    case = data["claims"][0]["cases"][0]
    assert case["status"] == "broken"
    assert case["steps"] == []
    assert case["records"] == []
    assert "***" in case["reason"]

    # Bounded LRU keeps static secrets and most-recent dynamic secrets (e.g. shrunk failing example).
    collector = CallCollector(
        PathScrubber(rootpath=tmp_path),
        initial_secrets={"static-param-secret-0000"},
        secrets_only=True,
    )
    for idx in range(MAX_SECRETS_PER_CASE + 50):
        collector.add_record_kw("api_key", f"dyn-secret-{idx:05d}")
    retained = collector.secret_values
    assert "static-param-secret-0000" in retained
    assert f"dyn-secret-{MAX_SECRETS_PER_CASE + 49:05d}" in retained
    assert "dyn-secret-00000" not in retained
    assert len(retained) == MAX_SECRETS_PER_CASE + 1
    assert collector.freeze_steps() == ()
    assert collector.freeze_records() == ()

    # Normal claims (secrets_only=False) cap dynamic secret growth without evicting earlier secrets.
    normal_collector = CallCollector(PathScrubber(rootpath=tmp_path), secrets_only=False)
    first_val = "deferred-first-value-9999"
    normal_collector.add_record_kw("note", f"saw {first_val}")
    normal_collector.add_record_kw("api_key", first_val)
    for idx in range(MAX_SECRETS_PER_CASE + 50):
        normal_collector.add_record_kw("api_key", f"later-dyn-{idx:05d}")
    assert len(normal_collector.secret_values) == MAX_SECRETS_PER_CASE
    assert first_val in normal_collector.secret_values
    frozen_map = {entry.key: entry.value for entry in normal_collector.freeze_records() if entry.key is not None}
    assert first_val not in str(frozen_map)
    assert frozen_map["note"] == "saw ***"

    # Fixed-cap normal collector retains full/longest secrets first when a single batch exceeds MAX_SECRETS_PER_CASE.
    batch_collector = CallCollector(PathScrubber(rootpath=tmp_path), secrets_only=False)
    lines = [f"k{i:03d}='v{i}'\"\u00e9" for i in range(180)]
    full_blob = "\n".join(lines)
    long_token = "tok_longest_secret_in_batch_" + "X" * 80
    batch_collector.add_record_kw("note", f"leaked {long_token}")
    batch_collector.add_record_kw("credentials", {"blob": full_blob, "jwt": long_token})
    assert len(batch_collector.secret_values) == MAX_SECRETS_PER_CASE
    assert full_blob in batch_collector.secret_values
    assert long_token in batch_collector.secret_values
    batch_map = {entry.key: entry.value for entry in batch_collector.freeze_records() if entry.key is not None}
    assert batch_map["note"] == "leaked ***"


def test_plain_pytest_validates_record_types_eagerly(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_eager.py",
        '''"""Eager Record Types"""

from pytest_claims import claim, record


class OpaqueObj:
    pass


@claim(id="EAGER-1")
def test_bad_record_without_claims_flag() -> None:
    """Rejects arbitrary objects passed to record() even on plain pytest."""
    record(obj=OpaqueObj())
''',
    )
    res = pytester.runpytest("tests/claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    assert "JSON-safe scalars" in res.stdout.str()


def test_transitive_tmp_path_wrapper_fixture_is_deterministic(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_wrap_tmp.py",
        '''"""Transitive Tmp Path"""

from pathlib import Path
import pytest
from pytest_claims import claim, record, step


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    return tmp_path


@claim(id="WRAP-TMP")
@pytest.mark.parametrize("variant", ["alpha", "beta"])
def test_very_long_parametrized_claim_name_using_wrapper_fixture(workspace: Path, variant: str) -> None:
    """Wrapper tmp_path fixtures scrub deterministically across seeds and xdist."""
    out = workspace / "out.txt"
    with step(f"Write {out}"):
        record(variant=variant, path=out)
    assert out.name == "out.txt"
''',
    )
    seq_a = pytester.runpytest("tests/claims", "--claims", "--randomly-seed=11")
    seq_a.assert_outcomes(passed=2)
    snap_a = snapshot_tree(pytester.path / "claims")

    seq_b = pytester.runpytest("tests/claims", "--claims", "--randomly-seed=22")
    seq_b.assert_outcomes(passed=2)
    snap_b = snapshot_tree(pytester.path / "claims")

    par = pytester.runpytest("tests/claims", "--claims", "-n", "2", "--randomly-seed=33")
    par.assert_outcomes(passed=2)
    snap_par = snapshot_tree(pytester.path / "claims")

    assert snap_a == snap_b
    assert snap_a == snap_par
    data = json.loads(snap_a["json/wrap-tmp.json"])
    for case in data["claims"][0]["cases"]:
        assert case["steps"][0]["title"] == "Write <tmp>/out.txt"
        rec_map = {entry["key"]: entry["value"] for entry in case["records"] if "key" in entry}
        assert rec_map["path"] == "<tmp>/out.txt"
