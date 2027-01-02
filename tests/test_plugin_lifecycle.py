"""End-to-end pytester tests for claim lifecycle, marks, subtests, and CLI guards."""

from __future__ import annotations

import json
import re

import pytest

from tests.helpers import write_file


def test_always_on_behavior_and_outside_claims_root_guard(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
strict = true
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_basic.py",
        """from pytest_claims import claim, record, step


@claim
def test_bare_active() -> None:
    \"\"\"Bare active claim.\"\"\"
    assert True


@claim("Active claim")
def test_active() -> None:
    with step("noop step"):
        record("noop note", count=1)
    assert True


@claim("Planned claim", status="todo", reason="not built yet")
def test_planned() -> None:
    raise NotImplementedError


@claim("Skipped claim", status="skipped", reason="platform unsupported")
def test_skip_me() -> None:
    raise AssertionError("should not run")
""",
    )

    result = pytester.runpytest("tests/claims")
    result.assert_outcomes(passed=2, xfailed=1, skipped=1)
    assert not (pytester.path / "claims").exists()

    # Using @claim outside claims_root fails fast with UsageError even without --claims.
    write_file(
        pytester.path,
        "tests/test_misplaced.py",
        """from pytest_claims import claim


@claim("Misplaced")
def test_outside_root() -> None:
    assert True
""",
    )
    misplaced = pytester.runpytest()
    assert misplaced.ret == pytest.ExitCode.USAGE_ERROR
    assert "outside claims root" in misplaced.stderr.str()


def test_cli_modifier_flags_require_claims_or_claims_check(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_one.py",
        '''"""One"""

from pytest_claims import claim


@claim
def test_ok() -> None:
    """Ok."""
    assert True
''',
    )
    for bad_flag in ("--claims-dir=out", "--claims-root=tests/claims"):
        res = pytester.runpytest("tests/claims", bad_flag)
        assert res.ret == pytest.ExitCode.USAGE_ERROR
        assert (
            "requires --claims, --claims-check, --claims-diff, --claims-diff-json, --claims-preview, "
            "or --claims-preview-json" in res.stderr.str()
        )
    res_draft = pytester.runpytest("tests/claims", "--claims-draft")
    assert res_draft.ret == pytest.ExitCode.USAGE_ERROR
    assert "requires --claims or --claims-check" in res_draft.stderr.str()


def test_missing_claim_decorator_missing_docstrings_and_empty_sanitized_headings_fail(
    pytester: pytest.Pytester,
) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_unmarked.py",
        '''"""Unmarked"""

def test_missing_decorator() -> None:
    """Has docstring but no @claim."""
    assert True
''',
    )
    res_plain_unmarked = pytester.runpytest("tests/claims")
    assert res_plain_unmarked.ret == pytest.ExitCode.USAGE_ERROR
    assert "must be decorated with @claim" in res_plain_unmarked.stderr.str()
    res_unmarked = pytester.runpytest("tests/claims", "--claims")
    assert res_unmarked.ret == pytest.ExitCode.USAGE_ERROR
    assert "must be decorated with @claim" in res_unmarked.stderr.str()
    (pytester.path / "tests" / "claims" / "test_unmarked.py").unlink()

    write_file(
        pytester.path,
        "tests/claims/test_nodoc.py",
        """from pytest_claims import claim


@claim
def test_no_docstring() -> None:
    assert True
""",
    )
    result = pytester.runpytest("tests/claims", "--claims")
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    assert "must define a module docstring" in result.stderr.str()
    (pytester.path / "tests" / "claims" / "test_nodoc.py").unlink()

    # Post-sanitization empty heading must fail closed rather than emitting `# ` or `## `.
    write_file(
        pytester.path,
        "tests/claims/test_empty_heading.py",
        '''"""Valid Module"""

from pytest_claims import claim


@claim("<!-- hidden only -->", tags=("\u200b", "valid"))
def test_comment_heading() -> None:
    assert True
''',
    )
    empty_res = pytester.runpytest("tests/claims", "--claims")
    assert empty_res.ret == pytest.ExitCode.USAGE_ERROR
    assert "empty after sanitization" in empty_res.stderr.str()

    # Invisible-only tags are filtered out cleanly when heading is valid.
    write_file(
        pytester.path,
        "tests/claims/test_empty_heading.py",
        '''"""Valid Module"""

from pytest_claims import claim


@claim("Valid Heading", tags=("\u200b", "valid"))
def test_filtered_tags() -> None:
    assert True
''',
    )
    tag_res = pytester.runpytest("tests/claims", "--claims")
    tag_res.assert_outcomes(passed=1)
    data = json.loads((pytester.path / "claims" / "json" / "empty-heading.json").read_text(encoding="utf-8"))
    assert data["claims"][0]["tags"] == ["valid"]


def test_lifecycle_transitions_todo_xpass_runxfail_teardown_and_draft(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_draft.py",
        '''"""Draft Specs"""

from pytest_claims import claim


@claim(status="todo", reason="Pending implementation")
def test_pending_feature() -> None:
    """Pending feature contract."""
    raise NotImplementedError
''',
    )
    res_no_draft = pytester.runpytest("tests/claims", "--claims")
    assert res_no_draft.ret == pytest.ExitCode.TESTS_FAILED
    assert "zero implemented claims" in res_no_draft.stdout.str()
    assert "wrote " not in res_no_draft.stdout.str()
    assert not (pytester.path / "claims").exists()

    res_check_no_draft = pytester.runpytest("tests/claims", "--claims-check")
    assert res_check_no_draft.ret == pytest.ExitCode.TESTS_FAILED
    assert "zero implemented claims" in res_check_no_draft.stdout.str()
    assert "verified " not in res_check_no_draft.stdout.str()

    res_draft = pytester.runpytest("tests/claims", "--claims", "--claims-draft")
    assert res_draft.ret == pytest.ExitCode.OK
    draft_json = json.loads((pytester.path / "claims" / "json" / "draft.json").read_text(encoding="utf-8"))
    assert draft_json["claims"][0]["status"] == "todo"

    write_file(
        pytester.path,
        "tests/claims/test_draft.py",
        '''"""Lifecycle Edge Cases"""

import pytest
from pytest_claims import claim


@claim(status="todo", reason="Should flip to broken when passing")
def test_stale_todo() -> None:
    """Stale todo passes unexpectedly."""
    assert True


@pytest.fixture
def failing_teardown():
    yield
    raise RuntimeError("cleanup invariant violated")


@claim
def test_teardown_broken(failing_teardown) -> None:
    """Call passes but teardown fails."""
    assert True
''',
    )
    res_xpass = pytester.runpytest("tests/claims", "--claims", "--runxfail")
    assert res_xpass.ret == pytest.ExitCode.TESTS_FAILED
    lifecycle_json = json.loads((pytester.path / "claims" / "json" / "draft.json").read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in lifecycle_json["claims"]}
    assert by_id["DRAFT-STALE-TODO"]["status"] == "broken"
    assert by_id["DRAFT-TEARDOWN-BROKEN"]["status"] == "broken"


def test_pytest9_subtests_implemented_todo_and_deferred_secret_scrubbing(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_subtests_todo.py",
        '''"""Subtests Todo"""

from pytest_claims import claim


@claim(id="SUB-TODO", status="todo", reason="Waiting on subtest fix")
def test_todo_with_failing_subtest(subtests) -> None:
    """Failing subtest keeps todo claim green."""
    with subtests.test(msg="not ready"):
        raise NotImplementedError("pending backend")
''',
    )
    # Plain pytest (always-on) and --claims --claims-draft both treat failing subtest on todo as expected failure.
    plain_todo = pytester.runpytest("tests/claims")
    assert plain_todo.ret == pytest.ExitCode.OK

    claims_todo = pytester.runpytest("tests/claims", "--claims", "--claims-draft")
    assert claims_todo.ret == pytest.ExitCode.OK
    todo_json = json.loads((pytester.path / "claims" / "json" / "subtests-todo.json").read_text(encoding="utf-8"))
    assert todo_json["claims"][0]["status"] == "todo"
    assert todo_json["claims"][0]["cases"][0]["reason"] == "Waiting on subtest fix"

    # Full subtest matrix: passing subtest, failing subtest with secret recorded AFTER failure, passing stale todo.
    write_file(
        pytester.path,
        "tests/claims/test_subtests_todo.py",
        '''"""Subtests Matrix"""

from pytest_claims import claim, record, step


@claim(id="SUB-PASS")
def test_subtests_all_pass(subtests) -> None:
    """All passing subtests produce implemented."""
    with subtests.test(msg="a"):
        assert True
    with subtests.test(msg="b"):
        assert True


@claim(id="SUB-SECRET")
def test_subtest_failure_scrubbed_by_later_secret(subtests) -> None:
    """Secrets recorded after a failing subtest still scrub the subtest error."""
    secret = "synth-subtest-secret-9999"
    with subtests.test(msg="fail-first"):
        assert secret == "expected"
    with step("Record secret after subtest"):
        record(api_key=secret)


@claim(id="SUB-STALE", status="todo", reason="All subtests now pass")
def test_todo_all_subtests_pass(subtests) -> None:
    """Todo claim where every subtest passes fails loudly as broken."""
    with subtests.test(msg="done"):
        assert True
''',
    )
    junit = pytester.path / "subtests.xml"
    res = pytester.runpytest("tests/claims", "--claims", f"--junitxml={junit}")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    md = (pytester.path / "claims" / "subtests-todo.md").read_text(encoding="utf-8")
    js_text = (pytester.path / "claims" / "json" / "subtests-todo.json").read_text(encoding="utf-8")
    junit_props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))

    assert "synth-subtest-secret-9999" not in md
    assert "synth-subtest-secret-9999" not in js_text
    assert "synth-subtest-secret-9999" not in junit_props

    by_id = {c["id"]: c for c in json.loads(js_text)["claims"]}
    assert by_id["SUB-PASS"]["status"] == "implemented"
    assert by_id["SUB-SECRET"]["status"] == "broken"
    assert "***" in by_id["SUB-SECRET"]["cases"][0]["reason"]
    assert by_id["SUB-STALE"]["status"] == "broken"


def test_per_case_param_claim_override_and_conflict_rejection(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_param_marks.py",
        '''"""Param Marks"""

import pytest
from pytest_claims import claim


@claim(id="AUTH-FLOW", tags=("auth",))
@pytest.mark.parametrize(
    "mode",
    [
        "basic",
        pytest.param("oauth", marks=claim(status="todo", reason="OAuth pending", tags=("oauth",))),
    ],
)
def test_auth_modes(mode: str) -> None:
    """Supports basic auth now and tracks OAuth as planned todo."""
    if mode == "oauth":
        raise NotImplementedError
    assert mode == "basic"
@claim(id="AUTH-SKIP", status="skipped", reason="GPU unavailable")
@pytest.mark.parametrize("tier", [pytest.param("small", marks=claim(tags=("gpu",)))])
def test_param_tags_preserve_base_status(tier: str) -> None:
    """Per-case tags override must not clobber base status='skipped'."""
    raise AssertionError(f"should stay skipped: {tier}")
''',
    )
    res = pytester.runpytest("tests/claims", "--claims", "--claims-draft")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()
    res.assert_outcomes(passed=1, xfailed=1, skipped=1)
    data = json.loads((pytester.path / "claims" / "json" / "param-marks.json").read_text(encoding="utf-8"))
    index_data = json.loads((pytester.path / "claims" / "json" / "index.json").read_text(encoding="utf-8"))

    by_id = {c["id"]: c for c in data["claims"]}
    claim_obj = by_id["AUTH-FLOW"]
    assert claim_obj["id"] == "AUTH-FLOW"
    assert claim_obj["declared_status"] == "implemented"
    assert claim_obj["status"] == "todo"
    assert claim_obj["tags"] == ["auth", "oauth"]
    by_mode = {c["params"]["mode"]: c for c in claim_obj["cases"]}
    assert by_mode["basic"]["status"] == "implemented"
    assert by_mode["oauth"]["status"] == "todo"
    assert by_mode["oauth"]["reason"] == "OAuth pending"
    assert by_id["AUTH-SKIP"]["status"] == "skipped"
    assert by_id["AUTH-SKIP"]["tags"] == ["gpu"]
    assert index_data["open_items"][0]["id"] == "AUTH-FLOW"
    assert index_data["open_items"][0]["reason"] == "OAuth pending"

    # Setting title or id on a per-case param mark alongside @claim must fail with UsageError.
    write_file(
        pytester.path,
        "tests/claims/test_param_marks.py",
        '''"""Param Marks"""

import pytest
from pytest_claims import claim


@claim(id="AUTH-FLOW")
@pytest.mark.parametrize("mode", [pytest.param("oauth", marks=claim(id="OTHER"))])
def test_bad_param_override(mode: str) -> None:
    """Disallowed per-param id override."""
    assert mode
''',
    )
    bad = pytester.runpytest("tests/claims", "--claims")
    assert bad.ret == pytest.ExitCode.USAGE_ERROR
    assert "may only override status, reason, or tags" in bad.stderr.str()


def test_unrelated_markers_outside_claims_and_class_method_ids_do_not_collide(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
markers = ["feature: custom unit marker", "story: custom story marker", "claim: custom unit marker"]
""",
    )
    write_file(
        pytester.path,
        "tests/test_unit_markers.py",
        """import pytest


@pytest.mark.feature
@pytest.mark.feature("a", "b")
@pytest.mark.story
@pytest.mark.claim
def test_unrelated_unit() -> None:
    assert True
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_auth.py",
        '''"""Auth"""

from pytest_claims import claim


class TestLogin:
    """Login flow."""

    @claim
    def test_expired_token(self) -> None:
        """Login rejects expired tokens."""
        assert True


class TestRefresh:
    """Refresh flow."""

    @claim
    def test_expired_token(self) -> None:
        """Refresh rejects expired tokens."""
        assert True
''',
    )

    plain = pytester.runpytest()
    plain.assert_outcomes(passed=3)

    res = pytester.runpytest("--claims")
    res.assert_outcomes(passed=3)
    auth_json = json.loads((pytester.path / "claims" / "json" / "auth.json").read_text(encoding="utf-8"))
    ids = sorted(c["id"] for c in auth_json["claims"])
    assert ids == ["AUTH-LOGIN-EXPIRED-TOKEN", "AUTH-REFRESH-EXPIRED-TOKEN"]


def test_conflicting_lifecycle_marks_fail_at_collection(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_conflict_mark.py",
        '''"""Conflict"""

import pytest
from pytest_claims import claim


@pytest.mark.skip(reason="native skip")
@claim("Conflicting", status="todo")
def test_conflict() -> None:
    """Conflicting lifecycle marks."""
''',
    )
    res_mark = pytester.runpytest("tests/claims")
    assert res_mark.ret == pytest.ExitCode.USAGE_ERROR
    assert "conflicts with explicit pytest.mark.skip" in res_mark.stderr.str()


def test_isolated_stale_todo_runxfail_and_three_phase_xfail_setup_teardown(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_iso.py",
        '''"""Isolated Todo"""

from pytest_claims import claim


@claim(status="todo", reason="Not yet implemented")
def test_stale_only() -> None:
    """Stale todo passes under --runxfail."""
    assert True
''',
    )
    iso = pytester.runpytest("tests/claims", "--claims", "--runxfail")
    assert iso.ret == pytest.ExitCode.TESTS_FAILED
    iso_json = json.loads((pytester.path / "claims" / "json" / "iso.json").read_text(encoding="utf-8"))
    assert iso_json["claims"][0]["status"] == "broken"
    assert "remove status='todo'" in iso_json["claims"][0]["cases"][0]["reason"]

    write_file(
        pytester.path,
        "tests/claims/test_iso.py",
        '''"""Lifecycle Matrix"""

import pytest
from pytest_claims import claim


@claim(status="skipped", reason="platform disabled")
def test_declared_skipped() -> None:
    """Declared skipped claim."""
    raise AssertionError("must not execute")


@claim
def test_runtime_skip() -> None:
    """Runtime pytest.skip drops redundant Skipped prefix."""
    pytest.skip("optional backend missing")


@claim
@pytest.mark.xfail(reason="known upstream bug")
def test_native_xfail() -> None:
    """Native expected failure maps to skipped."""
    assert False


@claim
@pytest.mark.xfail(reason="non-strict xpass")
def test_nonstrict_xpass() -> None:
    """Non-strict xpass maps to implemented."""
    assert True


@pytest.fixture
def bad_setup():
    raise RuntimeError("fixture setup exploded")


@claim(status="todo", reason="stub")
def test_todo_setup_crash(bad_setup) -> None:
    """Setup crash on todo claim must report broken, not skipped."""
    raise NotImplementedError


@pytest.fixture
def bad_teardown():
    yield
    raise RuntimeError("secondary teardown error")


@claim(status="todo", reason="stub")
def test_todo_teardown_crash(bad_teardown) -> None:
    """Teardown crash on todo claim must report broken."""
    raise NotImplementedError


@claim
def test_call_error_beats_teardown_error(bad_teardown) -> None:
    """Root-cause call error must not be overwritten by cascading teardown error."""
    raise AssertionError("root cause call failure")
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    data = json.loads((pytester.path / "claims" / "json" / "iso.json").read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in data["claims"]}
    assert by_id["ISO-DECLARED-SKIPPED"]["status"] == "skipped"
    assert by_id["ISO-RUNTIME-SKIP"]["status"] == "skipped"
    assert by_id["ISO-RUNTIME-SKIP"]["cases"][0]["reason"] == "optional backend missing"
    assert by_id["ISO-NATIVE-XFAIL"]["status"] == "skipped"
    assert by_id["ISO-NATIVE-XFAIL"]["cases"][0]["reason"] == "xfail: known upstream bug"
    assert by_id["ISO-NONSTRICT-XPASS"]["status"] == "implemented"
    assert by_id["ISO-TODO-SETUP-CRASH"]["status"] == "broken"
    assert by_id["ISO-TODO-TEARDOWN-CRASH"]["status"] == "broken"
    assert by_id["ISO-CALL-ERROR-BEATS-TEARDOWN-ERROR"]["status"] == "broken"
    assert "root cause call failure" in by_id["ISO-CALL-ERROR-BEATS-TEARDOWN-ERROR"]["cases"][0]["reason"]


def test_isolated_todo_setup_and_teardown_crashes_fail_session_exit(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_todo_crash.py",
        '''"""Todo Crash Exit"""

import pytest
from pytest_claims import claim


@pytest.fixture
def crash_setup():
    raise RuntimeError("boom setup")


@claim(status="todo", reason="stub")
def test_todo_setup_boom(crash_setup) -> None:
    """Todo setup boom."""
    raise NotImplementedError
''',
    )
    res_setup = pytester.runpytest("tests/claims", "--claims")
    assert res_setup.ret == pytest.ExitCode.TESTS_FAILED
    data_setup = json.loads((pytester.path / "claims" / "json" / "todo-crash.json").read_text(encoding="utf-8"))
    assert data_setup["claims"][0]["status"] == "broken"

    write_file(
        pytester.path,
        "tests/claims/test_todo_crash.py",
        '''"""Todo Crash Exit"""

import pytest
from pytest_claims import claim


@pytest.fixture
def crash_teardown():
    yield
    raise RuntimeError("boom teardown")


@claim(status="todo", reason="stub")
def test_todo_teardown_boom(crash_teardown) -> None:
    """Todo teardown boom."""
    raise NotImplementedError
''',
    )
    res_teardown = pytester.runpytest("tests/claims", "--claims")
    assert res_teardown.ret == pytest.ExitCode.TESTS_FAILED
    data_td = json.loads((pytester.path / "claims" / "json" / "todo-crash.json").read_text(encoding="utf-8"))
    assert data_td["claims"][0]["status"] == "broken"


def test_todo_claim_with_mixed_passing_and_failing_subtests_stays_green_and_todo(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_mixed_subtests.py",
        '''"""Mixed Subtests"""

from pytest_claims import claim


@claim(id="SUB-MIXED", status="todo", reason="Second subtest still pending")
def test_mixed_todo_subtests(subtests) -> None:
    """Todo claim with one passing and one failing subtest stays green and todo."""
    with subtests.test("ready"):
        assert True
    with subtests.test("pending"):
        raise NotImplementedError("pending backend")
''',
    )

    plain = pytester.runpytest("tests/claims")
    assert plain.ret == pytest.ExitCode.OK, plain.stdout.str() + plain.stderr.str()

    gen = pytester.runpytest("tests/claims", "--claims", "--claims-draft")
    assert gen.ret == pytest.ExitCode.OK, gen.stdout.str() + gen.stderr.str()
    data = json.loads((pytester.path / "claims" / "json" / "mixed-subtests.json").read_text(encoding="utf-8"))
    assert data["claims"][0]["status"] == "todo"
    assert data["claims"][0]["cases"][0]["reason"] == "Second subtest still pending"

    chk = pytester.runpytest("tests/claims", "--claims-check", "--claims-draft")
    assert chk.ret == pytest.ExitCode.OK, chk.stdout.str() + chk.stderr.str()


def test_setup_and_subtest_xfail_reasons_do_not_stutter_xfailed_prefix(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_xfail_reasons.py",
        '''"""XFail Reasons"""

import pytest
from pytest_claims import claim


@claim(id="XF-SETUP")
@pytest.mark.xfail(run=False, reason="upstream bug")
def test_setup_xfail() -> None:
    """Setup xfail reason drops redundant XFailed prefix."""
    assert False


@claim(id="XF-SUBTEST")
def test_subtest_xfail(subtests) -> None:
    """Subtest xfail reason drops redundant XFailed prefix."""
    with subtests.test("known"):
        pytest.xfail("subtest upstream")
''',
    )
    res = pytester.runpytest("tests/claims", "--claims", "--claims-draft")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()
    data = json.loads((pytester.path / "claims" / "json" / "xfail-reasons.json").read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in data["claims"]}
    assert by_id["XF-SETUP"]["cases"][0]["reason"] == "xfail: [NOTRUN] upstream bug"
    assert by_id["XF-SUBTEST"]["cases"][0]["reason"] == "xfail: subtest upstream"


def test_todo_subtest_rerun_clears_stale_failure_stash(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/conftest.py",
        """from _pytest.runner import CallInfo


def pytest_runtest_protocol(item, nextitem):
    item.ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    s1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_setup(item=item), when="setup")
    assert s1.excinfo is None
    item.ihook.pytest_runtest_makereport(item=item, call=s1)
    c1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_call(item=item), when="call")
    assert c1.excinfo is not None
    c2 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_call(item=item), when="call")
    assert c2.excinfo is None, f"Stale subtest failure leaked into rerun: {c2.excinfo.value}"
    t1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_teardown(item=item, nextitem=nextitem), when="teardown")
    assert t1.excinfo is None
    item.ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_rerun_subtest.py",
        '''"""Rerun Todo Subtest"""

from pytest_claims import claim

_ATTEMPTS = 0


@claim(id="SUB-RERUN", status="todo", reason="flaky subtest")
def test_rerun_todo_subtest(subtests) -> None:
    """Passing rerun clears stale subtest failure from attempt 1."""
    global _ATTEMPTS
    _ATTEMPTS += 1
    with subtests.test("check"):
        assert _ATTEMPTS >= 2
''',
    )
    res = pytester.runpytest("tests/claims")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()


def test_rerun_with_claims_discards_failed_attempt_and_keeps_passed_attempt(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/conftest.py",
        """from _pytest.runner import CallInfo


def pytest_runtest_protocol(item, nextitem):
    item.ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    s1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_setup(item=item), when="setup")
    rep_s1 = item.ihook.pytest_runtest_makereport(item=item, call=s1)
    rep_s1.outcome = "rerun"
    item.ihook.pytest_runtest_logreport(report=rep_s1)
    c1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_call(item=item), when="call")
    rep_c1 = item.ihook.pytest_runtest_makereport(item=item, call=c1)
    assert rep_c1.failed
    rep_c1.outcome = "rerun"
    item.ihook.pytest_runtest_logreport(report=rep_c1)

    s2 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_setup(item=item), when="setup")
    rep_s2 = item.ihook.pytest_runtest_makereport(item=item, call=s2)
    item.ihook.pytest_runtest_logreport(report=rep_s2)
    c2 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_call(item=item), when="call")
    rep_c2 = item.ihook.pytest_runtest_makereport(item=item, call=c2)
    assert rep_c2.passed
    item.ihook.pytest_runtest_logreport(report=rep_c2)
    t2 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_teardown(item=item, nextitem=nextitem), when="teardown")
    rep_t2 = item.ihook.pytest_runtest_makereport(item=item, call=t2)
    item.ihook.pytest_runtest_logreport(report=rep_t2)
    item.ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_retry_claim.py",
        '''"""Retry Claim"""

import pytest
from pytest_claims import claim, record, step

_ATTEMPTS = 0


@claim(id="RETRY-01")
@pytest.mark.parametrize("echo", ["retry-secret-9999"])
def test_passes_on_retry(echo: str) -> None:
    """Fails on attempt 1 and passes on attempt 2 with secret redaction."""
    global _ATTEMPTS
    _ATTEMPTS += 1
    if _ATTEMPTS == 1:
        with step("Attempt 1 failed"):
            record(attempt=1)
        raise AssertionError("transient boom")
    with step("Attempt 2 succeeded"):
        record(attempt=2, token="retry-secret-9999")
    assert echo
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()
    data = json.loads((pytester.path / "claims" / "json" / "retry-claim.json").read_text(encoding="utf-8"))
    raw_json = (pytester.path / "claims" / "json" / "retry-claim.json").read_text(encoding="utf-8")
    assert "retry-secret-9999" not in raw_json
    claim_obj = data["claims"][0]
    assert claim_obj["status"] == "implemented"
    case = claim_obj["cases"][0]
    assert case["reason"] is None
    assert case["steps"] == [{"status": "passed", "title": "Attempt 2 succeeded"}]
    rec_map = {r["key"]: r["value"] for r in case["records"] if "key" in r}
    assert rec_map["attempt"] == 2
    assert rec_map["token"] == "***"  # noqa: S105 # redaction placeholder assertion, not a password


def test_reporter_logreport_ignores_rerun_outcome(tmp_path) -> None:
    from types import SimpleNamespace
    from typing import Any, cast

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
    rerun_report = SimpleNamespace(
        nodeid="tests/claims/test_a.py::test_x",
        outcome="rerun",
        user_properties=[("pytest_claims", {"status": "broken", "when": "call", "reason": "flake"})],
    )
    reporter.pytest_runtest_logreport(cast(Any, rerun_report))
    assert reporter._executions == {}


def test_call_only_retry_keeps_claim_in_reports(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/conftest.py",
        """from _pytest.runner import CallInfo


def pytest_runtest_protocol(item, nextitem):
    item.ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    s1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_setup(item=item), when="setup")
    item.ihook.pytest_runtest_logreport(report=item.ihook.pytest_runtest_makereport(item=item, call=s1))
    if item.name == "test_flaky":
        c1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_call(item=item), when="call")
        rep_c1 = item.ihook.pytest_runtest_makereport(item=item, call=c1)
        rep_c1.outcome = "rerun"
        item.ihook.pytest_runtest_logreport(report=rep_c1)
    c2 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_call(item=item), when="call")
    item.ihook.pytest_runtest_logreport(report=item.ihook.pytest_runtest_makereport(item=item, call=c2))
    t1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_teardown(item=item, nextitem=nextitem), when="teardown")
    item.ihook.pytest_runtest_logreport(report=item.ihook.pytest_runtest_makereport(item=item, call=t1))
    item.ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_call_retry.py",
        '''"""Call Retry"""

from pytest_claims import claim

_CALLS = 0


@claim(id="CRETRY-1")
def test_flaky() -> None:
    """Call-only rerun retains claim metadata."""
    global _CALLS
    _CALLS += 1
    assert _CALLS >= 2


@claim(id="CRETRY-2")
def test_steady() -> None:
    """Companion steady claim stays implemented."""
    assert True
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()
    data = json.loads((pytester.path / "claims" / "json" / "call-retry.json").read_text(encoding="utf-8"))
    assert [c["id"] for c in data["claims"]] == ["CRETRY-1", "CRETRY-2"]
    assert all(c["status"] == "implemented" for c in data["claims"])


def test_rerun_setup_failure_does_not_leak_attempt1_collector_secrets(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/conftest.py",
        """from _pytest.runner import CallInfo


def pytest_runtest_protocol(item, nextitem):
    item.ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    s1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_setup(item=item), when="setup")
    rep_s1 = item.ihook.pytest_runtest_makereport(item=item, call=s1)
    rep_s1.outcome = "rerun"
    item.ihook.pytest_runtest_logreport(report=rep_s1)
    c1 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_call(item=item), when="call")
    rep_c1 = item.ihook.pytest_runtest_makereport(item=item, call=c1)
    rep_c1.outcome = "rerun"
    item.ihook.pytest_runtest_logreport(report=rep_c1)

    # Attempt 2 fails in setup without running attempt 1 teardown.
    s2 = CallInfo.from_call(
        lambda: (_ for _ in ()).throw(RuntimeError("boom attempt1-word-9999")),
        when="setup",
    )
    rep_s2 = item.ihook.pytest_runtest_makereport(item=item, call=s2)
    assert rep_s2.failed
    item.ihook.pytest_runtest_logreport(report=rep_s2)
    t2 = CallInfo.from_call(lambda: item.ihook.pytest_runtest_teardown(item=item, nextitem=nextitem), when="teardown")
    rep_t2 = item.ihook.pytest_runtest_makereport(item=item, call=t2)
    item.ihook.pytest_runtest_logreport(report=rep_t2)
    item.ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_setup_retry.py",
        '''"""Setup Retry"""

import pytest
from pytest_claims import claim, record

@pytest.fixture
def flaky_setup() -> None:
    return None


@claim(id="SRETRY-1")
def test_setup_fails_on_retry(flaky_setup: None) -> None:
    """Attempt 1 secret does not scrub attempt 2 setup error."""
    record(token="attempt1-word-9999")
    assert False
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    data = json.loads((pytester.path / "claims" / "json" / "setup-retry.json").read_text(encoding="utf-8"))
    reason = data["claims"][0]["cases"][0]["reason"]
    assert reason == "RuntimeError: boom attempt1-word-9999"


def test_real_pytest_rerunfailures_integration(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_real_retry.py",
        '''"""Real Retry"""

from pathlib import Path

import pytest
from pytest_claims import claim, record, step


@claim(id="REAL-RETRY-01")
@pytest.mark.parametrize("echo", ["real-retry-secret-9999"])
def test_passes_on_real_rerun(echo: str) -> None:
    """Fails on attempt 1 and passes on attempt 2 under pytest-rerunfailures."""
    counter = Path(__file__).resolve().parents[2] / "attempt.txt"
    attempt = int(counter.read_text(encoding="utf-8")) + 1 if counter.exists() else 1
    counter.write_text(str(attempt), encoding="utf-8")
    if attempt == 1:
        with step("Attempt 1 failed"):
            record(attempt=1)
        raise AssertionError("transient failure attempt 1")
    with step("Attempt 2 succeeded"):
        record(attempt=2, token="real-retry-secret-9999")
    assert echo
''',
    )
    junit = pytester.path / "real-retry.xml"
    res = pytester.runpytest("tests/claims", "--claims", "--reruns", "1", f"--junitxml={junit}")
    out = res.stdout.str()
    assert res.ret == pytest.ExitCode.OK, out + res.stderr.str()
    assert "1 rerun" in out, out

    md = (pytester.path / "claims" / "real-retry.md").read_text(encoding="utf-8")
    raw_json = (pytester.path / "claims" / "json" / "real-retry.json").read_text(encoding="utf-8")
    junit_props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))
    assert junit_props
    assert "'when':" in junit_props
    for leaked in ("real-retry-secret-9999", "Attempt 1 failed", "transient failure attempt 1"):
        assert leaked not in md
        assert leaked not in raw_json
        assert leaked not in junit_props

    data = json.loads(raw_json)
    claim_obj = data["claims"][0]
    assert claim_obj["id"] == "REAL-RETRY-01"
    assert claim_obj["status"] == "implemented"
    case = claim_obj["cases"][0]
    assert case["reason"] is None
    assert case["steps"] == [{"status": "passed", "title": "Attempt 2 succeeded"}]
    rec_map = {r["key"]: r["value"] for r in case["records"] if "key" in r}
    assert rec_map["attempt"] == 2
    assert rec_map["token"] == "***"  # noqa: S105 # redaction placeholder assertion, not a password


def test_xfail_mark_with_failing_subtest_matches_plain_pytest(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_xfail_sub.py",
        '''"""XFail Subtests"""

import pytest
from pytest_claims import claim


@claim(id="XF-SUB")
@pytest.mark.xfail(reason="known subtest bug")
def test_xfail_subtest(subtests) -> None:
    """Native xfail claim with failing subtest records skipped with xfail reason."""
    with subtests.test("check"):
        assert False, "expected upstream failure"
''',
    )
    plain = pytester.runpytest("tests/claims")
    assert plain.ret == pytest.ExitCode.OK, plain.stdout.str() + plain.stderr.str()

    res = pytester.runpytest("tests/claims", "--claims", "--claims-draft")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()
    data = json.loads((pytester.path / "claims" / "json" / "xfail-sub.json").read_text(encoding="utf-8"))
    claim_obj = data["claims"][0]
    assert claim_obj["status"] == "skipped"
    assert claim_obj["cases"][0]["reason"] == "xfail: known subtest bug"
