"""Lifecycle

Spec-first lifecycle transitions, always-on guards, and built-in subtests integration.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from pytest_claims import claim, record, step

if TYPE_CHECKING:
    from tests.claims.conftest import CopyFixture, RunPytest, WriteProject


@claim(id="LIFE-TODO", tags=("lifecycle",), requires=("LIFE-STATES",))
def test_todo_lifecycle(copy_fixture: CopyFixture, run_pytest: RunPytest) -> None:
    """Planned `todo` claims stay green while unimplemented and fail once assertions pass.

    This forces teams and coding agents to remove `status='todo'` as soon as a capability is implemented,
    even when pytest runs with `--runxfail`.
    """
    todo_project = copy_fixture("lifecycle_todo")
    xpass_project = copy_fixture("lifecycle_xpass")

    with step("Confirm failing todo spec succeeds in draft mode and records status as todo"):
        draft_run = run_pytest(todo_project, "tests/claims", "--claims", "--claims-draft")
        assert draft_run.returncode == 0, draft_run.stdout + draft_run.stderr
        data = json.loads((todo_project / "claims" / "json" / "plan.json").read_text(encoding="utf-8"))
        assert data["claims"][0]["status"] == "todo"

    with step("Confirm passing todo spec fails loudly as broken even under --runxfail"):
        xpass_run = run_pytest(xpass_project, "tests/claims", "--claims", "--runxfail")
        assert xpass_run.returncode != 0
        data_after = json.loads((xpass_project / "claims" / "json" / "plan.json").read_text(encoding="utf-8"))
        assert data_after["claims"][0]["status"] == "broken"

    record(initial_status="todo", stale_todo_status="broken")


@claim(id="LIFE-STATES", tags=("lifecycle",))
def test_skipped_broken_teardown_and_per_case_todo(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """Skipped claims, assertion failures, teardown crashes, and per-parameter todo overrides fold deterministically."""
    project = write_project(
        "states",
        {
            "tests/claims/test_states.py": (
                '"""States"""\n\n'
                "import pytest\n"
                "from pytest_claims import claim\n\n"
                '@claim(id="ST-SKIP", status="skipped", reason="platform unsupported")\n'
                "def test_skipped() -> None:\n"
                '    """Declared skipped claim."""\n'
                "    raise AssertionError\n\n"
                '@claim(id="ST-FAIL")\n'
                "def test_assertion_failure() -> None:\n"
                '    """Active claim failing with an assertion."""\n'
                '    assert 1 == 2, "assertion mismatch"\n\n'
                "@pytest.fixture\n"
                "def broken_teardown():\n"
                "    yield\n"
                '    raise RuntimeError("teardown failed")\n\n'
                '@claim(id="ST-TD")\n'
                "def test_teardown_downgrade(broken_teardown) -> None:\n"
                '    """Passing call downgraded by teardown crash."""\n'
                "    assert True\n\n"
                '@claim(id="ST-PARAM")\n'
                '@pytest.mark.parametrize("mode", ["ready", pytest.param("next", marks=claim(status="todo", reason="wip"))])\n'
                "def test_param_override(mode: str) -> None:\n"
                '    """Parametrized claim with one planned todo case."""\n'
                '    if mode == "next":\n'
                "        raise NotImplementedError\n"
                '    assert mode == "ready"\n'
            ),
        },
    )

    with step("Run mixed lifecycle suite and verify folded statuses and index open_items"):
        proc = run_pytest(project, "tests/claims", "--claims")
        assert proc.returncode != 0
        data = json.loads((project / "claims" / "json" / "states.json").read_text(encoding="utf-8"))
        index_data = json.loads((project / "claims" / "json" / "index.json").read_text(encoding="utf-8"))
        by_id = {c["id"]: c for c in data["claims"]}
        assert by_id["ST-SKIP"]["status"] == "skipped"
        assert by_id["ST-FAIL"]["status"] == "broken"
        assert "assertion mismatch" in by_id["ST-FAIL"]["cases"][0]["reason"]
        assert by_id["ST-TD"]["status"] == "broken"
        assert by_id["ST-PARAM"]["status"] == "todo"
        open_ids = [item["id"] for item in index_data["open_items"]]
        assert open_ids == ["ST-FAIL", "ST-TD", "ST-PARAM", "ST-SKIP"]

    record(verified_states=["skipped", "broken", "todo"])


@claim(id="LIFE-ALWAYSON", tags=("lifecycle", "cli"))
def test_always_on_guards_without_claims_flag(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """Plain `pytest` enforces lifecycle marks and rejects misplaced or undecorated claims and standalone modifier flags."""
    project = write_project(
        "always_on",
        {
            "pyproject.toml": "[tool.pytest]\nstrict = true\n",
            "tests/claims/test_ok.py": (
                '"""Always On"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(status="todo", reason="planned")\ndef test_plan() -> None:\n    """Planned."""\n    raise NotImplementedError\n'
            ),
        },
    )

    with step("Verify plain pytest keeps strict markers green without writing reports"):
        plain = run_pytest(project)
        assert plain.returncode == 0, plain.stdout + plain.stderr
        assert not (project / "claims").exists()

    with step("Verify modifier flags, undecorated claims, and @claim outside claims_root all fail fast"):
        bad_flag = run_pytest(project, "--claims-draft")
        assert bad_flag.returncode == 4
        undecorated_file = project / "tests" / "claims" / "test_unmarked.py"
        undecorated_file.write_text(
            '"""Unmarked"""\n\ndef test_missing() -> None:\n    assert True\n', encoding="utf-8"
        )
        undecorated = run_pytest(project)
        assert undecorated.returncode == 4
        assert "must be decorated with @claim" in undecorated.stderr
        undecorated_file.unlink()

        (project / "tests" / "test_outside.py").write_text(
            'from pytest_claims import claim\n\n@claim("Outside")\ndef test_bad() -> None:\n    assert True\n',
            encoding="utf-8",
        )
        misplaced = run_pytest(project)
        assert misplaced.returncode == 4
        assert "outside claims root" in misplaced.stderr

    record(strict_markers=True, undecorated_rejected=True, misplaced_rejected=True)


@claim(id="LIFE-SUBTESTS", tags=("lifecycle", "subtests"))
def test_builtin_subtests_lifecycle(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """Built-in subtests mark failing subtests broken on active claims and green todo on planned claims."""
    green_project = write_project(
        "subtests_green",
        {
            "tests/claims/test_sub.py": (
                '"""Subtests"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="SUB-OK")\ndef test_sub_pass(subtests) -> None:\n    """Passing subtests."""\n'
                '    with subtests.test("a"):\n        assert True\n\n'
                '@claim(id="SUB-PLAN", status="todo", reason="waiting on subtest")\n'
                'def test_sub_todo(subtests) -> None:\n    """Todo subtest stays green while failing."""\n'
                '    with subtests.test("wip"):\n        raise NotImplementedError\n'
            ),
        },
    )
    failing_project = write_project(
        "subtests_fail",
        {
            "tests/claims/test_sub_fail.py": (
                '"""Subtests Failure"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="SUB-FAIL")\ndef test_sub_broken(subtests) -> None:\n'
                '    """Failing subtest marks active claim broken."""\n'
                '    with subtests.test("ok"):\n        assert True\n'
                '    with subtests.test("boom"):\n        assert False, "subtest assertion failed"\n'
            ),
        },
    )

    with step("Run passing and planned subtests claims and confirm clean green exit"):
        proc = run_pytest(green_project, "tests/claims", "--claims")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        data = json.loads((green_project / "claims" / "json" / "sub.json").read_text(encoding="utf-8"))
        by_id = {c["id"]: c for c in data["claims"]}
        assert by_id["SUB-OK"]["status"] == "implemented"
        assert by_id["SUB-PLAN"]["status"] == "todo"

    with step("Run an active claim with a failing subtest and verify non-zero exit and broken status"):
        fail_proc = run_pytest(failing_project, "tests/claims", "--claims")
        assert fail_proc.returncode != 0
        fail_data = json.loads((failing_project / "claims" / "json" / "sub-fail.json").read_text(encoding="utf-8"))
        assert fail_data["claims"][0]["status"] == "broken"
        assert "subtest assertion failed" in fail_data["claims"][0]["cases"][0]["reason"]

    record(subtests_implemented="implemented", subtests_todo="todo", subtests_failed="broken")
