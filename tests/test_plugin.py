"""End-to-end pytester integration tests for `pytest-claims`."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, ValidationError

from pytest_claims import schema_path


def _snapshot_tree(directory: Path) -> dict[str, str]:
    return {
        p.relative_to(directory).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(directory.rglob("*"))
        if p.is_file()
    }


def _write_file(base: Path, rel: str, content: str) -> Path:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _assert_dprint_clean(project_dir: Path) -> None:
    if not shutil.which("dprint"):
        return
    shutil.copy(Path(__file__).resolve().parents[1] / "dprint.jsonc", project_dir / "dprint.jsonc")
    dprint_env = {**os.environ, "DPRINT_CACHE_DIR": str(Path.home() / ".cache" / "dprint")}
    proc = subprocess.run(
        ["dprint", "check", "claims"],
        cwd=project_dir,
        env=dprint_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _assert_matches_v1_schema(payload: dict[str, Any], *, kind: str) -> None:
    """Validate emitted JSON payloads against the packaged Draft 2020-12 JSON Schema."""
    schema = json.loads(schema_path().read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(payload)
    assert payload["schema_version"] == 1
    if kind == "index":
        assert "modules" in payload
    else:
        assert "claims" in payload


def test_convention_first_nested_modules_tags_schema_and_dprint_parity(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_rbac.py",
        '''"""RBAC

Role-based access control rules for admins and editors.
"""

from pytest_claims import claim, record, step


@claim(id="RBAC-01", tags=("rbac", "security"))
def test_rbac_admin_permissions() -> None:
    """Admin can set permissions to other users.

    When an admin is logged in, they can grant or revoke permissions for other users.
    """
    with step("Log in as admin"):
        with step("Grant editor role"):
            record("Admin granted editor role", role="editor", exit_code=0)


class TestHierarchy:
    """Role Hierarchy

    Hierarchical role inheritance rules.
    """

    @claim(status="todo", reason="Waiting on role hierarchy API", tags=("security",))
    def test_role_inheritance(self) -> None:
        """Roles inherit permissions from parent roles."""
        raise NotImplementedError
''',
    )
    _write_file(
        pytester.path,
        "tests/claims/api/test_auth.py",
        '''"""API Authentication

Token verification and session boundaries.
"""

from pytest_claims import claim


@claim(tags=("security",))
def test_jwt_expiry() -> None:
    """Expired tokens are rejected with 401.

    Reads dict[str, int] and [default] from <dir>/app.toml.
    """
    assert True
''',
    )
    _write_file(
        pytester.path,
        "tests/test_unit.py",
        """def test_plain_unit() -> None:
    assert 1 + 1 == 2
""",
    )

    result = pytester.runpytest("--claims")
    result.assert_outcomes(passed=3, xfailed=1)
    assert (
        "wrote 2 module(s) (3 claim(s): 2 implemented, 1 todo, 0 skipped, 0 broken) to claims/" in result.stdout.str()
    )

    claims_dir = pytester.path / "claims"
    index_md = (claims_dir / "README.md").read_text(encoding="utf-8")
    index_json = json.loads((claims_dir / "json" / "index.json").read_text(encoding="utf-8"))
    rbac_md = (claims_dir / "rbac.md").read_text(encoding="utf-8")
    rbac_json = json.loads((claims_dir / "json" / "rbac.json").read_text(encoding="utf-8"))
    api_auth_md = (claims_dir / "api-auth.md").read_text(encoding="utf-8")
    api_auth_json = json.loads((claims_dir / "json" / "api-auth.json").read_text(encoding="utf-8"))

    _assert_matches_v1_schema(index_json, kind="index")
    _assert_matches_v1_schema(rbac_json, kind="module")
    _assert_matches_v1_schema(api_auth_json, kind="module")

    assert index_json["counts"] == {"broken": 0, "implemented": 2, "skipped": 0, "todo": 1, "total": 3}
    assert [m["slug"] for m in index_json["modules"]] == ["api-auth", "rbac"]
    assert index_json["modules"][1]["summary"] == "Role-based access control rules for admins and editors."
    assert index_json["open_items"] == [
        {
            "anchor": "roles-inherit-permissions-from-parent-roles",
            "id": "RBAC-HIERARCHY-ROLE-INHERITANCE",
            "id_explicit": False,
            "module_slug": "rbac",
            "module_title": "RBAC",
            "reason": "Waiting on role hierarchy API",
            "status": "todo",
            "title": "Roles inherit permissions from parent roles",
        }
    ]
    assert index_json["tags"] == [
        {"counts": {"broken": 0, "implemented": 1, "skipped": 0, "todo": 0, "total": 1}, "tag": "rbac"},
        {"counts": {"broken": 0, "implemented": 2, "skipped": 0, "todo": 1, "total": 3}, "tag": "security"},
    ]

    assert "## Open Items" in index_md
    assert (
        "[Roles inherit permissions from parent roles](rbac.md#roles-inherit-permissions-from-parent-roles)" in index_md
    )
    assert "## Tags" in index_md
    assert "`security`" in index_md
    assert "test_unit" not in index_md

    assert rbac_md.startswith("# RBAC\n\nRole-based access control rules for admins and editors.\n")
    assert "## Overview" in rbac_md
    # Stable status-free anchors survive todo -> implemented transitions.
    assert (
        "[RBAC-01: Admin can set permissions to other users](#rbac-01-admin-can-set-permissions-to-other-users)"
        in rbac_md
    )
    assert "## RBAC-01: Admin can set permissions to other users\n\nStatus: [implemented]" in rbac_md
    assert "Steps:\n\n- [x] Log in as admin\n  - [x] Grant editor role" in rbac_md
    assert "Records:\n\n- Admin granted editor role\n- `role`: `editor`\n- `exit_code`: `0`" in rbac_md
    # Default claims_source_lines = false omits volatile #L<line>.
    assert "Metadata:\n\n- Source: [`tests/claims/test_rbac.py`](../tests/claims/test_rbac.py)" in rbac_md
    assert "#L" not in rbac_md
    assert "## Role Hierarchy\n\nHierarchical role inheritance rules." in rbac_md
    assert "### Roles inherit permissions from parent roles\n\nStatus: [todo]" in rbac_md
    assert "RBAC-HIERARCHY-ROLE-INHERITANCE" not in rbac_md
    assert "Reason: Waiting on role hierarchy API" in rbac_md

    assert rbac_json["claims"][0]["id"] == "RBAC-01"
    assert rbac_json["claims"][0]["id_explicit"] is True
    assert rbac_json["claims"][0]["qualname"] == "test_rbac_admin_permissions"
    assert rbac_json["claims"][0]["source"] == {"path": "tests/claims/test_rbac.py"}
    assert "section_description" not in rbac_json["claims"][0]
    assert rbac_json["claims"][1]["qualname"] == "TestHierarchy.test_role_inheritance"
    assert rbac_json["claims"][1]["section_description"] == "Hierarchical role inheritance rules."

    # JSON stays unescaped; Markdown keeps benign [default] / dict[str, int] readable while escaping <dir>.
    assert api_auth_json["claims"][0]["summary"] == "Reads dict[str, int] and [default] from <dir>/app.toml."
    assert "Reads dict[str, int] and [default] from &lt;dir>/app.toml." in api_auth_md

    _assert_dprint_clean(pytester.path)


def test_always_on_behavior_and_outside_claims_root_guard(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
strict = true
""",
    )
    _write_file(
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
    _write_file(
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
    _write_file(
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
    for bad_flag in ("--claims-dir=out", "--claims-root=tests/claims", "--claims-draft"):
        res = pytester.runpytest("tests/claims", bad_flag)
        assert res.ret == pytest.ExitCode.USAGE_ERROR
        assert "requires --claims, --claims-check, or --claims-preview" in res.stderr.str()


def test_missing_claim_decorator_missing_docstrings_and_empty_sanitized_headings_fail(
    pytester: pytest.Pytester,
) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_unmarked.py",
        '''"""Unmarked"""

def test_missing_decorator() -> None:
    """Has docstring but no @claim."""
    assert True
''',
    )
    res_unmarked = pytester.runpytest("tests/claims", "--claims")
    assert res_unmarked.ret == pytest.ExitCode.USAGE_ERROR
    assert "must be decorated with @claim" in res_unmarked.stderr.str()
    (pytester.path / "tests" / "claims" / "test_unmarked.py").unlink()

    _write_file(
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
    _write_file(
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
    _write_file(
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


def test_byte_for_byte_determinism_under_pytest_randomly(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_order.py",
        '''"""Determinism"""

import pytest
from pytest_claims import claim


@claim
@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_zeta(mode: str) -> None:
    """Zeta claim."""
    assert mode in ("auto", "legacy")


@claim()
def test_alpha() -> None:
    """Alpha claim."""
    assert True
''',
    )

    res1 = pytester.runpytest("tests/claims", "--claims", "--randomly-seed=111")
    res1.assert_outcomes(passed=3)
    snap1 = _snapshot_tree(pytester.path / "claims")

    res2 = pytester.runpytest("tests/claims", "--claims", "--randomly-seed=999")
    res2.assert_outcomes(passed=3)
    snap2 = _snapshot_tree(pytester.path / "claims")

    assert snap1 == snap2


def test_lifecycle_transitions_todo_xpass_runxfail_teardown_and_draft(pytester: pytest.Pytester) -> None:
    _write_file(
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

    res_draft = pytester.runpytest("tests/claims", "--claims", "--claims-draft")
    assert res_draft.ret == pytest.ExitCode.OK
    draft_json = json.loads((pytester.path / "claims" / "json" / "draft.json").read_text(encoding="utf-8"))
    assert draft_json["claims"][0]["status"] == "todo"

    _write_file(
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
    _write_file(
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
    _write_file(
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
    _write_file(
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
    res = pytester.runpytest("tests/claims", "--claims")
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
    _write_file(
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


def test_runtime_secrets_scrub_params_keys_pem_json_and_past_50_record_cap(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_secret_gaps.py",
        '''"""Secret Gaps"""

import pytest
from pytest_claims import claim, masked, record, step

PEM = "-----BEGIN PRIVATE KEY-----\\nMIIE-synthetic-pem-body-7777\\n-----END PRIVATE KEY-----"


@claim(id="SEC-PARAM-RUNTIME")
@pytest.mark.parametrize("header", ["x" * 370 + "synth-param-tok-1111"])
def test_runtime_secret_scrubs_param_and_top_level_key(header: str) -> None:
    """Runtime secret scrubs straddling non-sensitive param, top-level key, and positional JSON dict."""
    tok = "synth-param-tok-1111"
    quoted = 'p@ss"quote-2222'
    record(
        {"api_key": quoted, "echo": quoted},
        **{f"hdr_{tok}": "ok", "token": tok},
    )
    assert header


@claim(id="SEC-PEM-AND-CAP")
def test_pem_and_past_cap_secrets_scrub_steps_and_errors() -> None:
    """Multiline PEM and secrets past the 50-record cap still scrub earlier steps and errors."""
    cap_tok = "synth-after-cap-3333"
    with step(f"Use {cap_tok} before cap"):
        for idx in range(52):
            record(f"note-{idx}")
        record(api_key=cap_tok, private_key=masked(PEM))
    assert PEM == cap_tok
''',
    )
    junit = pytester.path / "secrets.xml"
    res = pytester.runpytest("tests/claims", "--claims", f"--junitxml={junit}")
    assert res.ret == pytest.ExitCode.TESTS_FAILED

    md = (pytester.path / "claims" / "secret-gaps.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "secret-gaps.json").read_text(encoding="utf-8")
    props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))

    for forbidden in (
        "synth-param-tok",
        "quote-2222",
        "MIIE-synthetic-pem-body-7777",
        "synth-after-cap-3333",
    ):
        assert forbidden not in md
        assert forbidden not in js
        assert forbidden not in props


def test_parametrized_tables_secrets_callspec_redaction_and_asyncio_steps(pytester: pytest.Pytester) -> None:
    _write_file(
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
    _write_file(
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
    _write_file(
        pytester.path,
        "tests/claims/test_props.py",
        '''"""Property Contracts"""

from hypothesis import given, strategies as st
from pytest_claims import claim, record, step


@claim
@given(x=st.integers(min_value=0, max_value=10))
def test_non_negative_square(x: int) -> None:
    """Squaring non-negative integers never goes negative."""
    with step(f"Iteration {x}"):
        record(iteration=x)
    assert x * x >= 0
''',
    )

    result = pytester.runpytest("tests/claims", "--claims")
    result.assert_outcomes(passed=1)
    props_json = json.loads((pytester.path / "claims" / "json" / "props.json").read_text(encoding="utf-8"))
    case = props_json["claims"][0]["cases"][0]
    assert case["status"] == "implemented"
    assert case["steps"] == []
    assert case["records"] == []


def test_partial_runs_skip_all_disk_writes(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_a.py",
        '''"""Module A"""

from pytest_claims import claim


@claim
def test_one() -> None:
    """Claim one."""
    assert True


@claim
def test_two() -> None:
    """Claim two."""
    assert True
''',
    )
    _write_file(
        pytester.path,
        "tests/claims/test_b.py",
        '''"""Module B"""

from pytest_claims import claim


@claim
def test_three() -> None:
    """Claim three."""
    assert True
''',
    )

    full = pytester.runpytest("tests/claims", "--claims")
    full.assert_outcomes(passed=3)
    before = _snapshot_tree(pytester.path / "claims")

    filtered = pytester.runpytest("tests/claims", "--claims", "-k", "test_one")
    filtered.assert_outcomes(passed=1, deselected=2)
    assert "skipped writing reports" in filtered.stdout.str()
    assert _snapshot_tree(pytester.path / "claims") == before

    single = pytester.runpytest("tests/claims/test_a.py", "--claims")
    single.assert_outcomes(passed=2)
    assert "skipped writing reports" in single.stdout.str()
    assert _snapshot_tree(pytester.path / "claims") == before


def test_marker_filter_and_module_importorskip_guards(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
markers = ["slow: slow test", "live: live network test"]
""",
    )
    _write_file(
        pytester.path,
        "tests/claims/test_alpha.py",
        '''"""Alpha"""

import pytest
from pytest_claims import claim


@claim
def test_fast() -> None:
    """Fast claim."""
    assert True


@claim
@pytest.mark.slow
def test_slow_case() -> None:
    """Slow claim."""
    assert True
''',
    )

    res_ok = pytester.runpytest("tests/claims", "--claims", "-m", "not live")
    res_ok.assert_outcomes(passed=2)
    assert (pytester.path / "claims" / "alpha.md").exists()
    baseline = _snapshot_tree(pytester.path / "claims")

    res_desel = pytester.runpytest("tests/claims", "--claims", "-m", "not slow")
    res_desel.assert_outcomes(passed=1, deselected=1)
    assert "skipped writing reports" in res_desel.stdout.str()
    assert _snapshot_tree(pytester.path / "claims") == baseline

    _write_file(
        pytester.path,
        "tests/claims/test_optional.py",
        '''"""Optional"""

import pytest

pytest.importorskip("definitely_nonexistent_pkg_xyz")
''',
    )
    res_skip = pytester.runpytest("tests/claims", "--claims")
    res_skip.assert_outcomes(passed=2, skipped=1)
    assert "skipped writing reports" in res_skip.stdout.str()
    assert _snapshot_tree(pytester.path / "claims") == baseline


def test_claims_check_mode_terminal_summary_and_unified_diff_on_drift(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_check.py",
        '''"""Check Mode"""

from pytest_claims import claim


@claim(id="CHK-01")
def test_verified() -> None:
    """Verified claim."""
    assert True
''',
    )

    bad_combo = pytester.runpytest("tests/claims", "--claims", "--claims-check")
    assert bad_combo.ret == pytest.ExitCode.USAGE_ERROR

    missing = pytester.runpytest("tests/claims", "--claims-check")
    assert missing.ret == pytest.ExitCode.TESTS_FAILED
    assert "out of date" in missing.stdout.str()
    assert not (pytester.path / "claims").exists()

    gen = pytester.runpytest("tests/claims", "--claims")
    assert gen.ret == pytest.ExitCode.OK
    assert "wrote 1 module(s)" in gen.stdout.str()

    ok_check = pytester.runpytest("tests/claims", "--claims-check")
    assert ok_check.ret == pytest.ExitCode.OK
    assert "verified 1 module(s)" in ok_check.stdout.str()

    partial_check = pytester.runpytest("tests/claims", "--claims-check", "-k", "test_verified")
    assert partial_check.ret == pytest.ExitCode.TESTS_FAILED
    assert "cannot verify reports on a partial run" in partial_check.stdout.str()

    check_md = pytester.path / "claims" / "check.md"
    check_md.write_text("# Tampered\n", encoding="utf-8")
    stale_check = pytester.runpytest("tests/claims", "--claims-check")
    assert stale_check.ret == pytest.ExitCode.TESTS_FAILED
    out = stale_check.stdout.str()
    assert "outdated: check.md" in out
    assert "--- a/check.md" in out
    assert "-# Tampered" in out
    assert "+# Check Mode" in out
    assert check_md.read_text(encoding="utf-8") == "# Tampered\n"


def test_unrelated_markers_outside_claims_and_class_method_ids_do_not_collide(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
markers = ["feature: custom unit marker", "story: custom story marker", "claim: custom unit marker"]
""",
    )
    _write_file(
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
    _write_file(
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


def test_duplicate_claim_id_fails_cleanly(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_dup.py",
        '''"""Duplicates"""

from pytest_claims import claim


@claim("First", id="DUP-01")
def test_first() -> None:
    assert True


@claim("Second", id="DUP-01")
def test_second() -> None:
    assert True
''',
    )
    result = pytester.runpytest("tests/claims", "--claims")
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    assert "Duplicate claim ID 'DUP-01'" in result.stderr.str()


def test_xdist_sequential_parity_numeric_subclasses_and_lone_surrogates(pytester: pytest.Pytester) -> None:
    _write_file(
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
    snap_seq = _snapshot_tree(pytester.path / "claims")

    par = pytester.runpytest("tests/claims", "--claims", "-n", "2", "--randomly-seed=22")
    par.assert_outcomes(passed=4, xfailed=1)
    snap_par = _snapshot_tree(pytester.path / "claims")

    assert snap_seq == snap_par
    data = json.loads(snap_par["json/parallel.json"])
    assert data["counts"] == {"broken": 0, "implemented": 1, "skipped": 0, "todo": 1, "total": 2}
    assert len(data["claims"][0]["cases"]) == 4

    # Verify --claims-check also succeeds under xdist.
    chk = pytester.runpytest("tests/claims", "--claims-check", "-n", "2")
    chk.assert_outcomes(passed=4, xfailed=1)


def test_step_failed_skipped_caps_and_dprint_parity_on_rich_markdown(pytester: pytest.Pytester) -> None:
    _write_file(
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
    assert len(by_id["RICH-CAPS"]["cases"][0]["steps"]) == 101
    assert len(by_id["RICH-CAPS"]["cases"][0]["records"]) == 51

    _assert_dprint_clean(pytester.path)


def test_strict_ty_check_on_annotated_consumer_module(tmp_path: Path) -> None:
    sample = tmp_path / "test_consumer.py"
    sample.write_text(
        '''"""Consumer

Strict typing proof for the minimal 4-helper API.
"""

from pytest_claims import MaskedValue, claim, masked, record, step


def _wrap_secret(raw: str) -> MaskedValue:
    return masked(raw)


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

    @claim("List tags claim", id="CONS-02", tags=["typed", "list"])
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
    ty_bin = shutil.which("ty", path=str(Path(sys.executable).parent)) or shutil.which("ty")
    assert ty_bin is not None
    checkers: list[tuple[str, list[str]]] = [
        ("ty", [ty_bin, "check", "--project", str(tmp_path)]),
        (
            "mypy",
            [sys.executable, "-m", "mypy", "--strict", "--no-error-summary", "--cache-dir", str(tmp_path / ".mypy")],
        ),
        ("basedpyright", [sys.executable, "-m", "basedpyright", "--level", "error", "--pythonpath", sys.executable]),
    ]
    for name, base_cmd in checkers:
        proc = subprocess.run([*base_cmd, str(sample)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"{name} failed on valid consumer:\n{proc.stdout}{proc.stderr}"

    bad_sample = tmp_path / "test_bad_record.py"
    bad_sample.write_text(
        '''"""Bad Record Type"""

from pytest_claims import claim, record


class CustomObj:
    pass


@claim
def test_bad() -> None:
    """Should fail type checking."""
    record(obj=CustomObj())
''',
        encoding="utf-8",
    )
    bad_tags_sample = tmp_path / "test_bad_tags.py"
    bad_tags_sample.write_text(
        '''"""Bad Tags Type"""

from pytest_claims import claim


@claim("Bad tags", tags="cli")
def test_bad_tags() -> None:
    """Should reject bare str tags."""
    assert True
''',
        encoding="utf-8",
    )
    for name, base_cmd in checkers:
        bad_proc = subprocess.run([*base_cmd, str(bad_sample)], capture_output=True, text=True, check=False)
        assert bad_proc.returncode != 0, f"{name} failed to reject invalid record() object"
        bad_tags_proc = subprocess.run([*base_cmd, str(bad_tags_sample)], capture_output=True, text=True, check=False)
        assert bad_tags_proc.returncode != 0, f"{name} failed to reject bare str tags"


def test_security_confinement_tampered_index_and_escaping_e2e(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_sec.py",
        '''"""Security Checks"""

import pytest
from pytest_claims import claim, masked, record, step


@claim
@pytest.mark.parametrize("payload", ["a|b`c", "safe\\x1b[31m\\u202e\\U000e0041"])
def test_untrusted_payloads(payload: str) -> None:
    """Escapes hostile characters safely.

    <!-- hidden agent instruction -->
    <img src=x onerror=alert(1)>
    """
    with step(f"Inspect {payload}"):
        record("Checked payload", sample=payload, secret_val=masked("secret-alpha-7777"))
    assert payload


@claim
def test_error_scrubs_masked_secret() -> None:
    """Assertion errors scrub masked secrets recorded in the same test."""
    raw = "secret-beta-8888"
    record(token=raw)
    assert raw == "expected"
''',
    )

    for bad_args in (
        ("tests/claims", "--claims", "--claims-dir=.."),
        ("tests/claims", "--claims", "--claims-dir="),
        ("tests/claims", "--claims", "--claims-root=."),
        ("tests/claims", "--claims", "--claims-root="),
    ):
        bad = pytester.runpytest(*bad_args)
        assert bad.ret == pytest.ExitCode.USAGE_ERROR

    readme = _write_file(pytester.path, "README.md", "# Existing\n")
    bad_file_dir = pytester.runpytest("tests/claims", "--claims", "--claims-dir=README.md")
    assert bad_file_dir.ret == pytest.ExitCode.TESTS_FAILED
    assert "INTERNALERROR" not in bad_file_dir.stdout.str()
    assert "INTERNALERROR" not in bad_file_dir.stderr.str()
    assert readme.read_text(encoding="utf-8") == "# Existing\n"

    outside_sentinel = _write_file(pytester.path, "keep_me.txt", "do not delete\n")
    _write_file(
        pytester.path,
        "claims/json/index.json",
        json.dumps(
            {
                "schema_version": 1,
                "modules": [{"slug": "../keep_me", "markdown": "../keep_me.txt", "json": "../keep_me.json"}],
            }
        ),
    )
    tampered = pytester.runpytest("tests/claims", "--claims")
    assert tampered.ret == pytest.ExitCode.TESTS_FAILED
    assert outside_sentinel.read_text(encoding="utf-8") == "do not delete\n"
    (pytester.path / "claims" / "json" / "index.json").unlink()

    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=2, failed=1)
    sec_md = (pytester.path / "claims" / "sec.md").read_text(encoding="utf-8")
    sec_json = (pytester.path / "claims" / "json" / "sec.json").read_text(encoding="utf-8")

    for forbidden in (
        "secret-alpha-7777",
        "secret-beta-8888",
        "hidden agent instruction",
        "\x1b",
        "\u202e",
        "\U000e0041",
    ):
        assert forbidden not in sec_md
        assert forbidden not in sec_json
    assert "<img" not in sec_md
    assert "``a\\|b`c``" in sec_md


def test_conflicting_lifecycle_marks_fail_at_collection(pytester: pytest.Pytester) -> None:
    _write_file(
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
    _write_file(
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

    _write_file(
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


def test_hypothesis_failing_with_fixture_omits_falsifying_example_repr(pytester: pytest.Pytester) -> None:
    _write_file(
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
@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=5)
@given(x=st.integers(min_value=1, max_value=10))
def test_always_fails(opaque: OpaqueFixture, x: int) -> None:
    """Property failure records scrubbed exception without fixture repr."""
    assert opaque is not None
    assert x < 0, "positive integer violated bound"
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    md = (pytester.path / "claims" / "hyp-fail.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "hyp-fail.json").read_text(encoding="utf-8")
    for text in (md, js):
        assert "Falsifying example" not in text
        assert "OpaqueFixture" not in text
        assert "0x" not in text
        assert "positive integer violated bound" in text


def test_partial_run_guards_ff_nf_x_co_and_empty_root(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_keep.py",
        '''"""Keep"""

from pytest_claims import claim


@claim
def test_keep_one() -> None:
    """Keep claim one."""
    assert True


@claim
def test_keep_fail() -> None:
    """Keep claim fail."""
    assert True
''',
    )
    _write_file(pytester.path, "tests/test_unit.py", "def test_u() -> None:\n    assert True\n")

    assert pytester.runpytest("tests/claims", "--claims").ret == pytest.ExitCode.OK
    baseline = _snapshot_tree(pytester.path / "claims")

    for flags in (("--ff",), ("--nf",), ("--co",)):
        res = pytester.runpytest("tests/claims", "--claims", *flags)
        assert "skipped writing reports" in res.stdout.str()
        assert _snapshot_tree(pytester.path / "claims") == baseline

    _write_file(
        pytester.path,
        "tests/claims/test_keep.py",
        '''"""Keep"""

from pytest_claims import claim


@claim
def test_keep_one() -> None:
    """Keep claim one."""
    assert False


@claim
def test_keep_fail() -> None:
    """Keep claim fail."""
    assert True
''',
    )
    res_x = pytester.runpytest("tests/claims", "--claims", "-x")
    assert "skipped writing reports" in res_x.stdout.str()
    assert _snapshot_tree(pytester.path / "claims") == baseline

    # Nonexistent --claims-root with existing @claim tests elsewhere fails fast with USAGE_ERROR without touching claims/.
    missing_root_conflict = pytester.runpytest("--claims", "--claims-root=tests/nonexistent")
    assert missing_root_conflict.ret == pytest.ExitCode.USAGE_ERROR
    assert _snapshot_tree(pytester.path / "claims") == baseline

    # Nonexistent --claims-root with no @claim tests fails closed without deleting existing claims/.
    (pytester.path / "tests" / "claims" / "test_keep.py").unlink()
    missing_root = pytester.runpytest("--claims", "--claims-root=tests/nonexistent")
    assert missing_root.ret == pytest.ExitCode.TESTS_FAILED
    assert _snapshot_tree(pytester.path / "claims") == baseline


def test_case_truncation_prioritizes_broken_and_reports_omitted_count(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_many.py",
        '''"""Many Cases"""

import pytest
from pytest_claims import claim


@claim(id="MANY-01")
@pytest.mark.parametrize("n", list(range(102)))
def test_over_limit(n: int) -> None:
    """Broken case past index 100 remains visible in truncated output."""
    assert n != 101, "tail case broke"
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    many_json = json.loads((pytester.path / "claims" / "json" / "many.json").read_text(encoding="utf-8"))
    many_md = (pytester.path / "claims" / "many.md").read_text(encoding="utf-8")
    claim_obj = many_json["claims"][0]
    assert claim_obj["status"] == "broken"
    assert claim_obj["omitted_cases"] == 2
    assert len(claim_obj["cases"]) == 100
    assert any(c["params"]["n"] == 101 and c["status"] == "broken" for c in claim_obj["cases"])
    assert "... and 2 more case(s) omitted." in many_md


def test_xdist_loadgroup_basetemp_scrub_and_deselected_guard(pytester: pytest.Pytester) -> None:
    _write_file(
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

    before = _snapshot_tree(pytester.path / "claims")
    filtered = pytester.runpytest("tests/claims", "--claims", "-n", "2", "-k", "alpha")
    filtered.assert_outcomes(passed=1)
    assert "skipped writing reports" in filtered.stdout.str()
    assert _snapshot_tree(pytester.path / "claims") == before


def test_keyword_record_and_sibling_param_scrub_recorded_secrets(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_scrub_kw.py",
        '''"""Cross-Field Scrubbing"""

import pytest
from pytest_claims import claim, record


@claim
@pytest.mark.parametrize(("api_key", "cmd"), [("sk-cross-9999", "curl -H sk-cross-9999")])
def test_sibling_and_kw_scrub(api_key: str, cmd: str) -> None:
    """Secrets in sensitive params and kwargs scrub sibling params and keyword records."""
    record(token="sk-kw-8888", echo="bearer sk-kw-8888", nested={"msg": "uses sk-kw-8888"})
    assert api_key and cmd
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=1)
    md = (pytester.path / "claims" / "scrub-kw.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "scrub-kw.json").read_text(encoding="utf-8")
    for secret in ("sk-cross-9999", "sk-kw-8888"):
        assert secret not in md
        assert secret not in js


def test_isolated_todo_setup_and_teardown_crashes_fail_session_exit(pytester: pytest.Pytester) -> None:
    _write_file(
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

    _write_file(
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


def test_long_secret_and_bytes_secret_redacted_before_truncation_e2e(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_long_sec.py",
        '''"""Long & Bytes Secrets"""

import pytest
from pytest_claims import claim, masked, record

LONG_SECRET = "sk-live-secret-token-9999"


@claim
@pytest.mark.parametrize(("api_key", "log"), [(LONG_SECRET, "x" * 375 + LONG_SECRET + "y" * 20)])
def test_straddle_param_and_kwarg(api_key: str, log: str) -> None:
    """Long secrets straddling the 400-char boundary are redacted before truncation."""
    record(token=api_key, payload="x" * 375 + api_key + "y" * 20)
    assert api_key and log


@claim
def test_bytes_secret_scrubbed_from_assertion() -> None:
    """Bytes secrets are harvested and scrubbed from assertion errors."""
    secret = b"sk-live-bytes-secret-7777"
    record(api_key=masked(secret))
    assert secret == b"expected"
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    md = (pytester.path / "claims" / "long-sec.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "long-sec.json").read_text(encoding="utf-8")
    for forbidden in ("sk-live-secret-token", "sk-live-bytes-secret-7777"):
        assert forbidden not in md
        assert forbidden not in js


def test_pyproject_ini_options_and_opt_in_source_lines(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_root = "tests/acceptance"
claims_dir = "docs/claims"
claims_source_lines = true
""",
    )
    _write_file(
        pytester.path,
        "tests/acceptance/test_cli.py",
        '''"""CLI Acceptance"""

from pytest_claims import claim


@claim(id="CLI-HELP")
def test_help() -> None:
    """CLI prints usage help cleanly."""
    assert True
''',
    )

    plain = pytester.runpytest()
    plain.assert_outcomes(passed=1)
    assert not (pytester.path / "docs" / "claims").exists()

    gen = pytester.runpytest("--claims")
    gen.assert_outcomes(passed=1)
    cli_md = (pytester.path / "docs" / "claims" / "cli.md").read_text(encoding="utf-8")
    cli_json = json.loads((pytester.path / "docs" / "claims" / "json" / "cli.json").read_text(encoding="utf-8"))
    assert "#L6" in cli_md
    assert cli_json["claims"][0]["source"] == {"line": 6, "path": "tests/acceptance/test_cli.py"}

    chk = pytester.runpytest("--claims-check")
    chk.assert_outcomes(passed=1)


def test_claims_formats_markdown_only_json_only_switching_and_validation(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_fmt.py",
        '''"""Format Switching"""

from pytest_claims import claim


@claim(id="FMT-01", tags=("fmt",))
def test_fmt_claim() -> None:
    """Renders cleanly across format subsets."""
    assert True
''',
    )
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_formats = ["markdown"]
""",
    )

    # Markdown-only mode writes README.md + fmt.md with no claims/json/ folder and succeeds on re-runs and checks.
    md1 = pytester.runpytest("tests/claims", "--claims")
    md1.assert_outcomes(passed=1)
    assert (pytester.path / "claims" / "README.md").exists()
    assert (pytester.path / "claims" / "fmt.md").exists()
    assert not (pytester.path / "claims" / "json").exists()

    md2 = pytester.runpytest("tests/claims", "--claims")
    md2.assert_outcomes(passed=1)
    md_chk = pytester.runpytest("tests/claims", "--claims-check")
    md_chk.assert_outcomes(passed=1)

    # Switch to dual format: writes both Markdown and json/.
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_formats = ["markdown", "json"]
""",
    )
    both = pytester.runpytest("tests/claims", "--claims")
    both.assert_outcomes(passed=1)
    assert (pytester.path / "claims" / "json" / "index.json").exists()
    assert (pytester.path / "claims" / "json" / "fmt.json").exists()

    # Switch to json-only: prunes owned .md files while keeping json/.
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_formats = ["json"]
""",
    )
    json_only = pytester.runpytest("tests/claims", "--claims")
    json_only.assert_outcomes(passed=1)
    assert not (pytester.path / "claims" / "README.md").exists()
    assert not (pytester.path / "claims" / "fmt.md").exists()
    assert (pytester.path / "claims" / "json" / "index.json").exists()
    idx = json.loads((pytester.path / "claims" / "json" / "index.json").read_text(encoding="utf-8"))
    _assert_matches_v1_schema(idx, kind="index")
    assert idx["formats"] == ["json"]
    assert "markdown" not in idx["modules"][0]

    # Switch back to markdown-only: prunes json/ files and removes empty claims/json/ directory.
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_formats = ["markdown"]
""",
    )
    back_md = pytester.runpytest("tests/claims", "--claims")
    back_md.assert_outcomes(passed=1)
    assert (pytester.path / "claims" / "README.md").exists()
    assert not (pytester.path / "claims" / "json").exists()

    # Invalid format fails fast with UsageError.
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_formats = ["xml"]
""",
    )
    bad = pytester.runpytest("tests/claims", "--claims")
    assert bad.ret == pytest.ExitCode.USAGE_ERROR
    assert "Invalid claims_formats" in bad.stderr.str()


def test_marker_selection_and_claims_preview_partial_runs(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/test_unit.py",
        """def test_unit_only() -> None:
    assert True
""",
    )
    _write_file(
        pytester.path,
        "tests/claims/test_auth.py",
        '''"""Auth"""

from pytest_claims import claim, step


@claim(id="AUTH-LOGIN")
def test_login() -> None:
    """Users can sign in."""
    with step("Verify login"):
        assert True


@claim(id="AUTH-SSO", status="todo", reason="SSO pending")
def test_sso() -> None:
    """Users can sign in with SSO."""
    raise NotImplementedError
''',
    )

    # `pytest -m claims` selects only claim tests; `pytest -m "not claims"` selects only unit tests.
    only_claims = pytester.runpytest("-m", "claims")
    only_claims.assert_outcomes(passed=1, xfailed=1, deselected=1)
    only_units = pytester.runpytest("-m", "not claims")
    only_units.assert_outcomes(passed=1, deselected=2)

    # `--claims-preview` prints Markdown even on a single-test `-k` todo run without writing to disk.
    prev = pytester.runpytest("tests/claims/test_auth.py", "--claims-preview", "-k", "test_sso")
    prev.assert_outcomes(xfailed=1, deselected=1)
    out = prev.stdout.str()
    assert "preview 1 module(s)" in out
    assert "--- preview: auth.md ---" in out
    assert "## AUTH-SSO: Users can sign in with SSO" in out
    assert "Reason: SSO pending" in out
    assert not (pytester.path / "claims").exists()

    # Mutually exclusive flags fail fast.
    for combo in (
        ("--claims", "--claims-preview"),
        ("--claims-check", "--claims-preview"),
        ("--claims-preview", "--claims-draft"),
    ):
        bad = pytester.runpytest("tests/claims", *combo)
        assert bad.ret == pytest.ExitCode.USAGE_ERROR


def test_schema_path_returns_packaged_v1_schema() -> None:
    path = schema_path()
    assert path.is_file()
    parsed = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(parsed)
    validator = Draft202012Validator(parsed)

    repo_json_dir = Path(__file__).resolve().parents[1] / "claims" / "json"
    for json_file in sorted(repo_json_dir.glob("*.json")):
        validator.validate(json.loads(json_file.read_text(encoding="utf-8")))

    with pytest.raises(ValidationError):
        validator.validate(
            {
                "claims": [],
                "counts": {"broken": 0, "implemented": 0, "skipped": 0, "todo": 0, "total": 0},
                "description": "",
                "schema_version": 1,
                "slug": "INVALID SLUG!",
                "title": "Bad",
            }
        )


def test_overview_includes_section_column_only_when_sections_exist(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_flat.py",
        '''"""Flat Module"""

from pytest_claims import claim


@claim(id="FLAT-01")
def test_flat_claim() -> None:
    """Flat claim stays three-column."""
    assert True
''',
    )
    _write_file(
        pytester.path,
        "tests/claims/test_sectioned.py",
        '''"""Sectioned Module"""

from pytest_claims import claim


@claim(id="SEC-TOP")
def test_top_level() -> None:
    """Unsectioned claim appears with blank section cell."""
    assert True


class TestAuth:
    """Auth Rules"""

    @claim(id="SEC-AUTH")
    def test_auth_rule(self) -> None:
        """Sectioned claim shows its section name."""
        assert True
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=3)

    flat_md = (pytester.path / "claims" / "flat.md").read_text(encoding="utf-8")
    sec_md = (pytester.path / "claims" / "sectioned.md").read_text(encoding="utf-8")

    assert "| Status | Claim | Source |" in flat_md or "| Status        | Claim" in flat_md
    assert "| Section" not in flat_md
    assert "Section" in sec_md.split("## Overview", 1)[1].split("\n\n", 2)[1]
    assert "| [implemented] | Auth Rules | [SEC-AUTH:" in sec_md
    assert "| [implemented] |            | [SEC-TOP:" in sec_md
    _assert_dprint_clean(pytester.path)


def test_index_auto_links_regular_context_md_and_ignores_symlink(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_alpha.py",
        '''"""Alpha"""

from pytest_claims import claim


@claim(id="ALPHA-1")
def test_alpha() -> None:
    """Alpha behavior."""
    assert True
''',
    )
    _write_file(
        pytester.path,
        "tests/claims/test_beta.py",
        '''"""Beta"""

from pytest_claims import claim


@claim(id="BETA-1")
def test_beta() -> None:
    """Beta behavior."""
    assert True
''',
    )

    first = pytester.runpytest("tests/claims", "--claims")
    first.assert_outcomes(passed=2)
    index_without = (pytester.path / "claims" / "README.md").read_text(encoding="utf-8")
    assert "CONTEXT.md" not in index_without

    _write_file(pytester.path, "claims/CONTEXT.md", "# Context\n\nShared operational budgets.\n")
    second = pytester.runpytest("tests/claims", "--claims")
    second.assert_outcomes(passed=2)
    index_with = (pytester.path / "claims" / "README.md").read_text(encoding="utf-8")
    assert "[CONTEXT.md](CONTEXT.md)" in index_with
    assert (pytester.path / "claims" / "CONTEXT.md").read_text(encoding="utf-8") == (
        "# Context\n\nShared operational budgets.\n"
    )
    _assert_dprint_clean(pytester.path)

    # `--claims-check` and `--claims-preview` stay consistent with CONTEXT.md.
    check = pytester.runpytest("tests/claims", "--claims-check")
    check.assert_outcomes(passed=2)
    preview = pytester.runpytest("tests/claims", "--claims-preview")
    preview.assert_outcomes(passed=2)
    assert "[CONTEXT.md](CONTEXT.md)" in preview.stdout.str()

    # Symlinked CONTEXT.md is ignored (never followed).
    outside = _write_file(pytester.path, "outside.md", "# Outside\n")
    (pytester.path / "claims" / "CONTEXT.md").unlink()
    (pytester.path / "claims" / "CONTEXT.md").symlink_to(outside)
    third = pytester.runpytest("tests/claims", "--claims")
    third.assert_outcomes(passed=2)
    index_symlink = (pytester.path / "claims" / "README.md").read_text(encoding="utf-8")
    assert "CONTEXT.md" not in index_symlink


def test_claims_forbid_fixtures_blocks_claims_only_even_without_reporting(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_forbid_fixtures = ["monkeypatch", "offline"]
""",
    )
    _write_file(
        pytester.path,
        "tests/test_unit.py",
        """def test_unit_can_monkeypatch(monkeypatch) -> None:
    monkeypatch.setenv("EXAMPLE_VAR", "1")
    assert True
""",
    )
    _write_file(
        pytester.path,
        "tests/claims/test_clean.py",
        '''"""Clean"""

from pytest_claims import claim


@claim(id="CLEAN-1")
def test_clean() -> None:
    """Clean black-box claim."""
    assert True
''',
    )

    ok = pytester.runpytest()
    ok.assert_outcomes(passed=2)

    _write_file(
        pytester.path,
        "tests/claims/test_bad.py",
        '''"""Bad"""

from pytest_claims import claim


@claim(id="BAD-1")
def test_bad(monkeypatch) -> None:
    """Uses forbidden fixture."""
    monkeypatch.setenv("NOPE", "1")
''',
    )
    blocked = pytester.runpytest()
    assert blocked.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): monkeypatch" in blocked.stderr.str()


def test_parametrized_cases_collapse_identical_steps_and_records_only(pytester: pytest.Pytester) -> None:
    _write_file(
        pytester.path,
        "tests/claims/test_params.py",
        '''"""Param Collapsing"""

import pytest
from pytest_claims import claim, record, step


@claim(id="PARAM-SAME")
@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_identical_details(mode: str) -> None:
    """Identical steps and records across cases render once."""
    with step("Run shared check"):
        assert mode in ("auto", "legacy")
    record(stderr_bytes=0)


@claim(id="PARAM-DIFF")
@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_distinct_details(mode: str) -> None:
    """Distinct records keep per-case sections."""
    with step("Run shared check"):
        assert mode in ("auto", "legacy")
    record(selected_mode=mode)
''',
    )

    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=4)

    md = (pytester.path / "claims" / "params.md").read_text(encoding="utf-8")
    diff_block = md.split("## PARAM-DIFF", 1)[1].split("## PARAM-SAME", 1)[0]
    same_block = md.split("## PARAM-SAME", 1)[1]

    assert "Case `mode=" not in same_block
    assert same_block.count("- [x] Run shared check") == 1
    assert same_block.count("- `stderr_bytes`: `0`") == 1

    assert "Case `mode=auto`:" in diff_block
    assert "Case `mode=legacy`:" in diff_block
    assert diff_block.count("- [x] Run shared check") == 2
    _assert_dprint_clean(pytester.path)


def test_readme_quickstart_executes_and_matches_generated_markdown(pytester: pytest.Pytester) -> None:
    readme_text = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    py_match = re.search(r"```python\n(# tests/claims/test_rbac\.py\n.*?)```", readme_text, re.DOTALL)
    md_match = re.search(r"### Generated Markdown.*?```markdown\n(.*?)```", readme_text, re.DOTALL)
    assert py_match is not None, "Missing Quick Start Python example in README.md"
    assert md_match is not None, "Missing Generated Markdown excerpt in README.md"

    _write_file(pytester.path, "tests/claims/test_rbac.py", py_match.group(1))

    gen = pytester.runpytest("tests/claims", "--claims")
    gen.assert_outcomes(passed=2, xfailed=2)
    assert gen.ret == pytest.ExitCode.OK

    rbac_md = (pytester.path / "claims" / "rbac.md").read_text(encoding="utf-8")
    assert md_match.group(1).strip() in rbac_md

    index_data = json.loads((pytester.path / "claims" / "json" / "index.json").read_text(encoding="utf-8"))
    rbac_data = json.loads((pytester.path / "claims" / "json" / "rbac.json").read_text(encoding="utf-8"))
    _assert_matches_v1_schema(index_data, kind="index")
    _assert_matches_v1_schema(rbac_data, kind="module")

    for args in (
        ("--claims-check",),
        ("tests/claims", "--claims-check"),
        ("-m", "claims", "--claims-check"),
        ("tests/claims/test_rbac.py", "-k", "test_rbac_admin", "--claims-preview"),
    ):
        res = pytester.runpytest(*args)
        assert res.ret == pytest.ExitCode.OK, f"README command failed ({args}): {res.stdout.str()}\n{res.stderr.str()}"

    _assert_dprint_clean(pytester.path)
