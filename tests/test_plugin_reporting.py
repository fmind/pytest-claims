"""End-to-end pytester tests for deterministic reporting, schemas, check mode, and formatting."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

from pytest_claims import SCHEMA_VERSION, schema_path
from tests.helpers import assert_dprint_clean, assert_matches_v2_schema, snapshot_tree, write_file


def test_convention_first_nested_modules_tags_schema_and_dprint_parity(pytester: pytest.Pytester) -> None:
    write_file(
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
    write_file(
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
    write_file(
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

    assert_matches_v2_schema(index_json, kind="index")
    assert_matches_v2_schema(rbac_json, kind="module")
    assert_matches_v2_schema(api_auth_json, kind="module")

    assert index_json["counts"] == {"broken": 0, "implemented": 2, "skipped": 0, "todo": 1, "total": 3}
    assert index_json["markdown"] is True
    assert [m["slug"] for m in index_json["modules"]] == ["api-auth", "rbac"]
    assert index_json["modules"][1]["summary"] == "Role-based access control rules for admins and editors."
    assert index_json["open_items"] == [
        {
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

    assert index_md.startswith("# Claims\n")
    assert "## Open Items" in index_md
    assert (
        "[Roles inherit permissions from parent roles](rbac.md#roles-inherit-permissions-from-parent-roles)" in index_md
    )
    assert "## Tags" in index_md
    assert "`security`" in index_md
    assert "test_unit" not in index_md

    assert rbac_md.startswith("# RBAC\n\nRole-based access control rules for admins and editors.\n")
    assert "## Overview" in rbac_md
    # Stable status-free anchors survive todo -> implemented transitions, with split ID and Title columns.
    assert "[RBAC-01](#rbac-01-admin-can-set-permissions-to-other-users)" in rbac_md
    assert "| Admin can set permissions to other users" in rbac_md
    assert "## RBAC-01: Admin can set permissions to other users\n\nWhen an admin is logged in" in rbac_md
    assert "Steps:\n\n- [x] Log in as admin\n  - [x] Grant editor role" in rbac_md
    assert "Records:\n\n- Admin granted editor role\n- `role`: `editor`\n- `exit_code`: `0`" in rbac_md
    # Compact single-line footer omits volatile #L<line> by default.
    assert (
        "Status: [implemented] | Source: [`tests/claims/test_rbac.py`](../tests/claims/test_rbac.py) "
        "| Tags: `rbac` `security`" in rbac_md
    )
    assert "#L" not in rbac_md
    assert "## Role Hierarchy\n\nHierarchical role inheritance rules." in rbac_md
    assert "### Roles inherit permissions from parent roles\n\nReason: Waiting on role hierarchy API" in rbac_md
    assert "RBAC-HIERARCHY-ROLE-INHERITANCE" not in rbac_md
    assert (
        "Status: [todo] | Source: [`tests/claims/test_rbac.py`](../tests/claims/test_rbac.py) | Tags: `security`"
        in rbac_md
    )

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

    assert_dprint_clean(pytester.path)


def test_byte_for_byte_determinism_under_pytest_randomly(pytester: pytest.Pytester) -> None:
    write_file(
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
    snap1 = snapshot_tree(pytester.path / "claims")

    res2 = pytester.runpytest("tests/claims", "--claims", "--randomly-seed=999")
    res2.assert_outcomes(passed=3)
    snap2 = snapshot_tree(pytester.path / "claims")

    assert snap1 == snap2


def test_claims_check_mode_terminal_summary_and_unified_diff_on_drift(pytester: pytest.Pytester) -> None:
    write_file(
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


def test_duplicate_claim_id_fails_cleanly(pytester: pytest.Pytester) -> None:
    write_file(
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


def test_case_truncation_prioritizes_broken_and_reports_omitted_count(pytester: pytest.Pytester) -> None:
    write_file(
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


def test_pyproject_ini_options_and_opt_in_source_lines(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_root = "tests/acceptance"
claims_dir = "docs/claims"
claims_source_lines = true
""",
    )
    write_file(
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


def test_claims_markdown_toggle_and_pruning(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_fmt.py",
        '''"""Format Switching"""

from pytest_claims import claim


@claim(id="FMT-01", tags=("fmt",))
def test_fmt_claim() -> None:
    """Renders cleanly with Markdown enabled or disabled."""
    assert True
''',
    )
    write_file(pytester.path, "pyproject.toml", "[tool.pytest]\nclaims_markdown = true\n")
    both = pytester.runpytest("tests/claims", "--claims")
    both.assert_outcomes(passed=1)
    assert (pytester.path / "claims" / "README.md").exists()
    assert (pytester.path / "claims" / "fmt.md").exists()
    assert (pytester.path / "claims" / "json" / "index.json").exists()
    assert (pytester.path / "claims" / "json" / "fmt.json").exists()

    # Disable Markdown: prunes owned .md files while keeping json/index.json and module JSON.
    write_file(pytester.path, "pyproject.toml", "[tool.pytest]\nclaims_markdown = false\n")
    json_only = pytester.runpytest("tests/claims", "--claims")
    json_only.assert_outcomes(passed=1)
    assert not (pytester.path / "claims" / "README.md").exists()
    assert not (pytester.path / "claims" / "fmt.md").exists()
    idx = json.loads((pytester.path / "claims" / "json" / "index.json").read_text(encoding="utf-8"))
    assert_matches_v2_schema(idx, kind="index")
    assert idx["markdown"] is False
    assert "markdown" not in idx["modules"][0]
    pytester.runpytest("tests/claims", "--claims-check").assert_outcomes(passed=1)

    # Re-enable Markdown: regenerates README.md + fmt.md cleanly without manual cleanup.
    write_file(pytester.path, "pyproject.toml", "[tool.pytest]\nclaims_markdown = true\n")
    back_both = pytester.runpytest("tests/claims", "--claims")
    back_both.assert_outcomes(passed=1)
    assert (pytester.path / "claims" / "README.md").exists()
    assert (pytester.path / "claims" / "fmt.md").exists()
    idx_back = json.loads((pytester.path / "claims" / "json" / "index.json").read_text(encoding="utf-8"))
    assert idx_back["markdown"] is True
    assert idx_back["modules"][0]["markdown"] == "fmt.md"


def test_marker_selection_and_claims_preview_partial_runs(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/test_unit.py",
        """def test_unit_only() -> None:
    assert True
""",
    )
    write_file(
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
        ("--claims", "--claims-preview-json"),
        ("--claims-check", "--claims-preview"),
        ("--claims-check", "--claims-preview-json"),
        ("--claims-preview", "--claims-preview-json"),
        ("--claims-preview", "--claims-draft"),
        ("--claims-preview-json", "--claims-draft"),
    ):
        bad = pytester.runpytest("tests/claims", *combo)
        assert bad.ret == pytest.ExitCode.USAGE_ERROR


def test_schema_path_returns_packaged_v4_schema() -> None:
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
                "schema_version": 4,
                "slug": "INVALID SLUG!",
                "title": "Bad",
            }
        )


def test_overview_includes_section_column_only_when_sections_exist(pytester: pytest.Pytester) -> None:
    write_file(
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
    write_file(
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

    assert "| Status        | ID" in flat_md
    assert "| Section" not in flat_md
    assert "Section" in sec_md.split("## Overview", 1)[1].split("\n\n", 2)[1]
    assert "| [implemented] | Auth Rules | [SEC-AUTH](#" in sec_md
    assert "| [implemented] |            | [SEC-TOP](#" in sec_md
    assert_dprint_clean(pytester.path)


def test_index_auto_links_regular_context_md_and_ignores_symlink(pytester: pytest.Pytester) -> None:
    write_file(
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
    write_file(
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

    write_file(pytester.path, "claims/CONTEXT.md", "# Context\n\nShared operational budgets.\n")
    second = pytester.runpytest("tests/claims", "--claims")
    second.assert_outcomes(passed=2)
    index_with = (pytester.path / "claims" / "README.md").read_text(encoding="utf-8")
    assert "[CONTEXT.md](CONTEXT.md)" in index_with
    assert (pytester.path / "claims" / "CONTEXT.md").read_text(encoding="utf-8") == (
        "# Context\n\nShared operational budgets.\n"
    )
    assert_dprint_clean(pytester.path)

    # `--claims-check` and `--claims-preview` stay consistent with CONTEXT.md.
    check = pytester.runpytest("tests/claims", "--claims-check")
    check.assert_outcomes(passed=2)
    preview = pytester.runpytest("tests/claims", "--claims-preview")
    preview.assert_outcomes(passed=2)
    assert "[CONTEXT.md](CONTEXT.md)" in preview.stdout.str()

    # Symlinked CONTEXT.md is ignored (never followed).
    outside = write_file(pytester.path, "outside.md", "# Outside\n")
    (pytester.path / "claims" / "CONTEXT.md").unlink()
    (pytester.path / "claims" / "CONTEXT.md").symlink_to(outside)
    third = pytester.runpytest("tests/claims", "--claims")
    third.assert_outcomes(passed=2)
    index_symlink = (pytester.path / "claims" / "README.md").read_text(encoding="utf-8")
    assert "CONTEXT.md" not in index_symlink


def test_parametrized_cases_collapse_identical_steps_and_records_only(pytester: pytest.Pytester) -> None:
    write_file(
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
    assert_dprint_clean(pytester.path)


def test_readme_quickstart_executes_and_matches_generated_markdown(pytester: pytest.Pytester) -> None:
    readme_text = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    rbac_match = re.search(r"```python\n(# tests/claims/test_rbac\.py\n.*?)```", readme_text, re.DOTALL)
    assert rbac_match is not None, "Missing Quick Start Python example in README.md"

    write_file(pytester.path, "tests/claims/test_rbac.py", rbac_match.group(1))

    gen = pytester.runpytest("tests/claims", "--claims")
    gen.assert_outcomes(passed=1)
    assert gen.ret == pytest.ExitCode.OK

    rbac_md = (pytester.path / "claims" / "rbac.md").read_text(encoding="utf-8")
    assert "## RBAC-ADMIN: Admin can assign roles to other users" in rbac_md
    assert "Status: [implemented] | Source:" in rbac_md
    assert "- [x] Sign in as admin and grant `editor` role" in rbac_md
    assert "- `session_token`: `***`" in rbac_md
    assert "synth-token-1234" not in rbac_md

    index_data = json.loads((pytester.path / "claims" / "json" / "index.json").read_text(encoding="utf-8"))
    rbac_data = json.loads((pytester.path / "claims" / "json" / "rbac.json").read_text(encoding="utf-8"))
    assert_matches_v2_schema(index_data, kind="index")
    assert_matches_v2_schema(rbac_data, kind="module")

    for args in (
        ("--claims-check",),
        ("tests/claims", "--claims-check"),
        ("-m", "claims", "--claims-check"),
        ("-k", "test_rbac_admin", "--claims-preview"),
        ("-m", "claims"),
        ("-m", "not claims"),
    ):
        res = pytester.runpytest(*args)
        expected = pytest.ExitCode.NO_TESTS_COLLECTED if args == ("-m", "not claims") else pytest.ExitCode.OK
        assert res.ret == expected, f"README command failed ({args}): {res.stdout.str()}\n{res.stderr.str()}"

    assert_dprint_clean(pytester.path)


def test_schema_version_mismatch_fails_closed_on_check_and_write(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_version.py",
        '''"""Version Check"""

from pytest_claims import claim


@claim(id="VER-01")
def test_version_guard() -> None:
    """Valid claim written before schema version mismatch."""
    assert True
''',
    )
    gen = pytester.runpytest("tests/claims", "--claims")
    assert gen.ret == pytest.ExitCode.OK, gen.stdout.str() + gen.stderr.str()

    index_path = pytester.path / "claims" / "json" / "index.json"
    tampered = json.dumps({"schema_version": SCHEMA_VERSION + 1, "modules": []})
    index_path.write_text(tampered, encoding="utf-8")
    before = snapshot_tree(pytester.path / "claims")

    for flag in ("--claims-check", "--claims"):
        res = pytester.runpytest("tests/claims", flag)
        out = res.stdout.str()
        assert res.ret == pytest.ExitCode.TESTS_FAILED, out
        assert "Unsupported schema_version" in out, out
        assert "Remove generated files" in out, out
        assert "outdated: json/index.json" not in out, out
        assert snapshot_tree(pytester.path / "claims") == before


def test_preview_json_bare_positional_and_invalid_format(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_preview_cli.py",
        '''"""Preview CLI"""

from pytest_claims import claim


@claim(id="PREV-1")
def test_preview_item() -> None:
    """Preview item claim."""
    assert True
''',
    )
    bare = pytester.runpytest("--claims-preview", "tests/claims/test_preview_cli.py")
    bare.assert_outcomes(passed=1)
    assert "--- preview: preview-cli.md ---" in bare.stdout.str()
    assert not (pytester.path / "claims").exists()

    as_json = pytester.runpytest("--claims-preview-json", "tests/claims/test_preview_cli.py")
    as_json.assert_outcomes(passed=1)
    assert "--- preview: json/preview-cli.json ---" in as_json.stdout.str()
    assert '"schema_version": 4' in as_json.stdout.str()
    assert not (pytester.path / "claims").exists()

    both = pytester.runpytest("--claims-preview", "--claims-preview-json", "tests/claims/test_preview_cli.py")
    assert both.ret == pytest.ExitCode.USAGE_ERROR
    assert "mutually exclusive" in both.stderr.str()


def test_structured_parametrize_and_case_name_rendering(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_struct_params.py",
        '''"""Structured Params"""

from pathlib import Path
import pytest
from pytest_claims import claim, record


class OpaqueCase:
    def __init__(self, label: str) -> None:
        self.label = label


@claim(id="STRUCT-DICT")
@pytest.mark.parametrize(
    ("payload", "cfg"),
    [
        ({"role": "admin"}, Path("a.toml")),
        ({"role": "guest"}, Path("b.toml")),
    ],
    ids=["admin", "guest"],
)
def test_dict_and_path_params(payload: dict[str, str], cfg: Path) -> None:
    """Preserves dicts, paths, and case name in JSON reports."""
    record(role=payload["role"], cfg=cfg)
    assert payload["role"] in {"admin", "guest"}


@claim(id="STRUCT-OPAQUE")
@pytest.mark.parametrize("obj", [OpaqueCase("first"), OpaqueCase("second")], ids=["first", "second"])
def test_opaque_params_use_case_name(obj: OpaqueCase) -> None:
    """Shows explicit case name column when opaque params are omitted."""
    record(label=obj.label)
    assert obj.label in {"first", "second"}
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=4)
    data = json.loads((pytester.path / "claims" / "json" / "struct-params.json").read_text(encoding="utf-8"))
    assert_matches_v2_schema(data, kind="module")
    by_id = {c["id"]: c for c in data["claims"]}
    dict_cases = by_id["STRUCT-DICT"]["cases"]
    assert [c["case_id"] for c in dict_cases] == ["admin", "guest"]
    assert dict_cases[0]["params"]["payload"] == {"role": "admin"}
    assert dict_cases[0]["params"]["cfg"] == "a.toml"
    opaque_cases = by_id["STRUCT-OPAQUE"]["cases"]
    assert [c["case_id"] for c in opaque_cases] == ["first", "second"]
    md = (pytester.path / "claims" / "struct-params.md").read_text(encoding="utf-8")
    assert "| Case" in md
    assert "`first`" in md
    assert "`second`" in md
    assert_dprint_clean(pytester.path)


def test_heading_underscores_stars_and_tildes_keep_valid_anchors(pytester: pytest.Pytester) -> None:
    import shutil
    import subprocess

    write_file(
        pytester.path,
        "tests/claims/test_anchors.py",
        '''"""Anchor Safety"""

from pytest_claims import claim


@claim("Supports __init__ and _private_ with user_id, *args, and ~tilde~", status="todo", reason="check anchor")
def test_anchor_escaping() -> None:
    """Underscore, star, and tilde headings stay valid."""
    raise NotImplementedError
''',
    )
    res = pytester.runpytest("tests/claims", "--claims", "--claims-draft")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()
    md = (pytester.path / "claims" / "anchors.md").read_text(encoding="utf-8")
    assert r"Supports \_\_init\_\_ and \_private\_ with user_id, \*args, and \~tilde\~" in md
    assert_dprint_clean(pytester.path)
    if lychee := shutil.which("lychee"):
        proc = subprocess.run(
            [lychee, "--offline", "--include-fragments", "--no-progress", "--extensions", "md", "claims"],
            cwd=pytester.path,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


def test_json_only_preview_preserves_open_item_anchors(pytester: pytest.Pytester) -> None:
    write_file(pytester.path, "pyproject.toml", "[tool.pytest]\nclaims_markdown = false\n")
    write_file(
        pytester.path,
        "tests/claims/test_one.py",
        '''"""Module One"""

from pytest_claims import claim


@claim(id="ONE-1")
def test_one() -> None:
    """First active claim."""
    assert True
''',
    )
    write_file(
        pytester.path,
        "tests/claims/test_two.py",
        '''"""Module Two"""

from pytest_claims import claim


@claim(id="TWO-1", status="todo", reason="pending")
def test_two() -> None:
    """Second planned claim."""
    raise NotImplementedError
''',
    )
    res = pytester.runpytest("tests/claims", "--claims-preview")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()
    assert "(two.md#two-1-second-planned-claim)" in res.stdout.str()

    res_json = pytester.runpytest("tests/claims", "--claims-preview-json")
    assert res_json.ret == pytest.ExitCode.OK, res_json.stdout.str() + res_json.stderr.str()
    assert "--- preview: json/index.json ---" in res_json.stdout.str()
    assert '"anchor"' not in res_json.stdout.str()


def test_case_column_shown_on_display_string_collision(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_collide.py",
        '''"""Collision Module"""

import pytest
from pytest_claims import claim


@claim(id="COL-1")
@pytest.mark.parametrize("flag", [True, "true"], ids=["as-bool", "as-str"])
def test_display_collision(flag: object) -> None:
    """Case column disambiguates rows whose formatted values collide."""
    assert flag in (True, "true")
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.OK, res.stdout.str() + res.stderr.str()
    md = (pytester.path / "claims" / "collide.md").read_text(encoding="utf-8")
    header_line = next(line for line in md.splitlines() if line.startswith("| Case"))
    assert [cell.strip() for cell in header_line.strip("|").split("|")] == ["Case", "flag", "Status"]
    assert "| `as-bool` |" in md
    assert "| `as-str`  |" in md
