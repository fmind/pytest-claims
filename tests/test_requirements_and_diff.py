"""Unit and pytester integration tests for `@claim(requires=...)`, Mermaid diagrams, CONTEXT lead, and semantic diffing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from pytest_claims import SemanticDiff, claim, diff_dirs
from pytest_claims._model.models import (
    MAX_REQUIRES_PER_CLAIM,
    ClaimRecord,
    ModuleReport,
    StatusCounts,
    validate_claim_requires,
)
from pytest_claims._render.requirements import (
    MAX_MODULE_ZOOM_NODES,
    MAX_OVERVIEW_MODULES,
    render_module_dependencies_mermaid,
    render_requirements_markdown,
    validate_requirements,
)
from pytest_claims._storage.diff import (
    diff_snapshots,
    format_semantic_diff_json,
    format_semantic_diff_text,
    load_claims_snapshot,
)
from pytest_claims._storage.storage import (
    INDEX_JSON_REL,
    INDEX_MD_REL,
    REQUIREMENTS_MD_REL,
    check_claims_dir,
    extract_context_lead,
    read_context_lead,
    read_owned_files,
    write_claims_dir,
)
from tests.helpers import assert_dprint_clean, assert_matches_v2_schema, write_file


def test_validate_claim_requires_and_api_guard() -> None:
    assert validate_claim_requires(["B-2", "A-1", "A-1"]) == ("A-1", "B-2")
    assert validate_claim_requires(()) == ()

    with pytest.raises(ValueError, match="Invalid claim requires"):
        validate_claim_requires("A-1")
    with pytest.raises(ValueError, match="Invalid claim requires"):
        validate_claim_requires(["bad id with spaces"])
    with pytest.raises(ValueError, match="exceeds maximum"):
        validate_claim_requires([f"ID-{i}" for i in range(MAX_REQUIRES_PER_CLAIM + 1)])

    with pytest.raises(ValueError, match="cannot combine"):
        cast("Any", claim)(lambda: None, requires=("A-1",))


def test_extract_context_lead_strips_html_comments_and_headings(tmp_path: Path) -> None:
    raw = (
        "<!-- multiline\ncomment -->\n"
        "# Claims Context\n\n"
        "<!-- lead comment -->\n"
        "First line of lead\n"
        "continues cleanly.\n\n"
        "Second paragraph ignored.\n"
    )
    assert extract_context_lead(raw) == "First line of lead continues cleanly."
    assert extract_context_lead("# Only Heading\n\n- bullet only\n") == ""
    assert extract_context_lead("   \n\n") == ""

    claims_dir = tmp_path / "claims"
    claims_dir.mkdir()
    (claims_dir / "CONTEXT.md").write_text(raw, encoding="utf-8")
    exists, lead = read_context_lead(claims_dir)
    assert exists is True
    assert lead == "First line of lead continues cleanly."


def test_requirements_dag_validation_and_limits() -> None:
    def _mod(slug: str, title: str, claims: list[ClaimRecord]) -> ModuleReport:
        return ModuleReport(
            slug=slug,
            title=title,
            description="",
            counts=StatusCounts.from_statuses(c.status for c in claims),
            claims=tuple(claims),
        )

    def _claim(cid: str, *, status: str = "implemented", requires: tuple[str, ...] = ()) -> ClaimRecord:
        return ClaimRecord(
            id=cid,
            id_explicit=True,
            title=f"Claim {cid}",
            summary="",
            section=None,
            section_description="",
            declared_status="implemented",
            status=cast("Any", status),
            tags=(),
            source=None,
            qualname=f"test_{cid.lower()}",
            is_parametrized=False,
            cases=(),
            requires=requires,
        )

    with pytest.raises(ValueError, match="cannot require itself"):
        validate_requirements([_mod("a", "A", [_claim("A-1", requires=("A-1",))])])

    with pytest.raises(ValueError, match="unknown claim ID"):
        validate_requirements([_mod("a", "A", [_claim("A-1", requires=("MISSING",))])])

    # Non-strict mode (preview) ignores unknown external IDs cleanly.
    preview_graph = validate_requirements([_mod("a", "A", [_claim("A-1", requires=("MISSING",))])], strict=False)
    assert preview_graph.has_resolved_edges is False

    with pytest.raises(ValueError, match="Requirement cycle detected"):
        validate_requirements([_mod("a", "A", [_claim("A-1", requires=("A-2",)), _claim("A-2", requires=("A-1",))])])

    with pytest.raises(ValueError, match="cannot require todo claim"):
        validate_requirements([_mod("a", "A", [_claim("A-1", requires=("A-2",)), _claim("A-2", status="todo")])])

    # Module zoom limit (> 32 nodes) emits compact omission note instead of huge Mermaid.
    many_claims = [_claim(f"N-{i}") for i in range(MAX_MODULE_ZOOM_NODES)]
    root_claim = _claim("ROOT", requires=tuple(f"N-{i}" for i in range(MAX_MODULE_ZOOM_NODES)))
    big_mod = _mod("big", "Big", [root_claim, *many_claims])
    big_graph = validate_requirements([big_mod])
    zoom = "\n".join(render_module_dependencies_mermaid(big_mod, big_graph))
    assert "Dependency diagram omitted" in zoom

    # Overview limit (> 20 connected modules) emits compact omission note.
    mods = [
        _mod(f"m{i}", f"Mod {i}", [_claim(f"M-{i}", requires=(f"M-{i - 1}",) if i > 0 else ())])
        for i in range(MAX_OVERVIEW_MODULES + 1)
    ]
    overview_graph = validate_requirements(mods)
    req_md = render_requirements_markdown(mods, overview_graph, {}, has_context=True)
    assert "Cross-module diagram omitted" in req_md


def test_requirements_e2e_diagrams_pruning_and_tamper_rejection(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "claims/CONTEXT.md",
        "# Claims Context\n\n<!-- note -->\n\nLead context sentence for README.\n",
    )
    write_file(
        pytester.path,
        "tests/claims/test_base.py",
        '''"""Base

Core guarantees.
"""

from pytest_claims import claim


@claim(id="BASE-1", tags=("core",))
def test_base() -> None:
    """Base capability works."""
    assert True
''',
    )
    write_file(
        pytester.path,
        "tests/claims/test_app.py",
        '''"""App

Application layer building on Base.
"""

from pytest_claims import claim


@claim(id="APP-1", tags=("app",), requires=("BASE-1",))
def test_app() -> None:
    """App capability builds on Base."""
    assert True
''',
    )

    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=2)
    assert res.ret == pytest.ExitCode.OK

    claims_dir = pytester.path / "claims"
    index_md = (claims_dir / "README.md").read_text(encoding="utf-8")
    index_json = json.loads((claims_dir / "json" / "index.json").read_text(encoding="utf-8"))
    app_md = (claims_dir / "app.md").read_text(encoding="utf-8")
    req_md = (claims_dir / "diagrams" / "requirements.md").read_text(encoding="utf-8")

    assert_matches_v2_schema(index_json, kind="index")
    assert index_json["requirements_markdown"] == REQUIREMENTS_MD_REL
    assert "Lead context sentence for README." in index_md
    assert "## Diagrams" in index_md
    assert "[Requirements](diagrams/requirements.md)" in index_md
    assert "## Dependencies" in app_md
    assert 'BASE_1["BASE-1 (Base)"]' in app_md
    assert "Requires: [BASE-1](base.md#" in app_md
    assert "# Requirements" in req_md
    assert 'app -->|"1"| base' in req_md
    assert_dprint_clean(pytester.path)

    # --claims-check passes cleanly.
    chk = pytester.runpytest("tests/claims", "--claims-check")
    chk.assert_outcomes(passed=2)
    assert chk.ret == pytest.ExitCode.OK

    # Tampered requirements_markdown in index.json fails closed.
    tampered = dict(index_json)
    tampered["requirements_markdown"] = "../escape.md"
    (claims_dir / "json" / "index.json").write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="Tampered requirements_markdown"):
        read_owned_files(claims_dir, rootpath=pytester.path)

    # Restore valid index and remove `requires` -> pruning deletes diagrams/requirements.md and empty diagrams/.
    (claims_dir / "json" / "index.json").write_text(json.dumps(index_json), encoding="utf-8")
    write_file(
        pytester.path,
        "tests/claims/test_app.py",
        '''"""App"""

from pytest_claims import claim


@claim(id="APP-1", tags=("app",))
def test_app() -> None:
    """App capability standalone."""
    assert True
''',
    )
    pruned = pytester.runpytest("tests/claims", "--claims")
    pruned.assert_outcomes(passed=2)
    assert pruned.ret == pytest.ExitCode.OK
    assert not (claims_dir / "diagrams" / "requirements.md").exists()
    assert not (claims_dir / "diagrams").exists()

    # Reject reserved `test_diagrams.py` and `test_requirements.py` slugs.
    write_file(
        pytester.path,
        "tests/claims/test_diagrams.py",
        '''"""Diagrams"""

from pytest_claims import claim


@claim
def test_bad_slug() -> None:
    """Bad slug."""
    assert True
''',
    )
    bad = pytester.runpytest("tests/claims", "--claims")
    assert bad.ret == pytest.ExitCode.USAGE_ERROR


def test_semantic_diff_cli_and_public_api(pytester: pytest.Pytester, tmp_path: Path) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_auth.py",
        '''"""Auth"""

from pytest_claims import claim


@claim(id="AUTH-1", tags=("auth",))
def test_login() -> None:
    """Users can sign in."""
    assert True


@claim(id="AUTH-2", status="todo", reason="MFA pending", tags=("auth",))
def test_mfa() -> None:
    """Users can verify MFA."""
    raise AssertionError("not implemented")
''',
    )
    gen = pytester.runpytest("tests/claims", "--claims")
    assert gen.ret == pytest.ExitCode.OK

    # No changes -> clean diff text and JSON.
    no_diff = pytester.runpytest("tests/claims", "--claims-diff")
    assert no_diff.ret == pytest.ExitCode.OK
    assert "No semantic claim changes." in no_diff.stdout.str()

    no_diff_json = pytester.runpytest("tests/claims", "--claims-diff-json")
    assert no_diff_json.ret == pytest.ExitCode.OK
    assert '"has_changes": false' in no_diff_json.stdout.str()

    # Partial run fails closed on --claims-diff.
    partial = pytester.runpytest("tests/claims", "-k", "test_login", "--claims-diff")
    assert partial.ret == pytest.ExitCode.TESTS_FAILED
    assert "cannot diff reports on a partial run" in partial.stdout.str()

    # Mutate specs: promote AUTH-2 to implemented, edit AUTH-1 title, add AUTH-3.
    base_copy = tmp_path / "base_claims"
    for rel in ("json/index.json", "json/auth.json"):
        target = base_copy / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((pytester.path / "claims" / rel).read_bytes())

    write_file(
        pytester.path,
        "tests/claims/test_auth.py",
        '''"""Auth"""

from pytest_claims import claim


@claim(id="AUTH-1", tags=("auth",))
def test_login() -> None:
    """Users sign in with password."""
    assert True


@claim(id="AUTH-2", tags=("auth",))
def test_mfa() -> None:
    """Users can verify MFA."""
    assert True


@claim(id="AUTH-3", tags=("auth",))
def test_logout() -> None:
    """Users can sign out."""
    assert True
''',
    )

    live_diff = pytester.runpytest("tests/claims", "--claims-diff")
    assert live_diff.ret == pytest.ExitCode.OK
    out = live_diff.stdout.str()
    assert "+ [implemented] auth/AUTH-3: Users can sign out" in out
    assert "~ [todo -> implemented] auth/AUTH-2: Users can verify MFA" in out
    assert "~ [implemented] auth/AUTH-1: Users sign in with password (title)" in out

    # Regenerate and verify offline diff_dirs() matches live diff.
    regen = pytester.runpytest("tests/claims", "--claims")
    assert regen.ret == pytest.ExitCode.OK
    offline = diff_dirs(base_copy, pytester.path / "claims")
    assert isinstance(offline, SemanticDiff)
    assert offline.has_changes is True
    assert [e.id for e in offline.claims_added] == ["AUTH-3"]
    assert [(e.id, e.from_status, e.status) for e in offline.claims_status_changed] == [
        ("AUTH-2", "todo", "implemented")
    ]
    assert [(e.id, e.detail) for e in offline.claims_changed] == [("AUTH-1", "title")]
    assert "AUTH-3" in format_semantic_diff_text(offline)
    assert json.loads(format_semantic_diff_json(offline))["has_changes"] is True

    # Snapshot removal case.
    removed = diff_snapshots(load_claims_snapshot(pytester.path / "claims"), {})
    assert len(removed.claims_removed) == 3
    assert "- [implemented] auth/AUTH-1" in format_semantic_diff_text(removed)


def test_storage_check_and_write_diagrams_subdir(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    claims_dir = root / "claims"
    index_payload = (
        json.dumps(
            {
                "counts": {"broken": 0, "implemented": 1, "skipped": 0, "todo": 0, "total": 1},
                "markdown": True,
                "modules": [
                    {
                        "counts": {"broken": 0, "implemented": 1, "skipped": 0, "todo": 0, "total": 1},
                        "json": "json/a.json",
                        "markdown": "a.md",
                        "slug": "a",
                        "title": "A",
                    }
                ],
                "open_items": [],
                "requirements_markdown": REQUIREMENTS_MD_REL,
                "schema_version": 4,
                "tags": [],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    files = {
        INDEX_JSON_REL: index_payload,
        INDEX_MD_REL: "# Claims\n",
        "a.md": "# A\n",
        "json/a.json": '{"slug": "a"}\n',
        REQUIREMENTS_MD_REL: "# Requirements\n",
    }
    write_claims_dir(claims_dir, root, files)
    diffs, _ = check_claims_dir(claims_dir, root, files)
    assert diffs == []


def test_preview_markdown_when_claims_markdown_false_and_diff_dup_slug(
    pytester: pytest.Pytester, tmp_path: Path
) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        "[tool.pytest]\nclaims_markdown = false\n",
    )
    write_file(
        pytester.path,
        "tests/claims/test_core.py",
        '"""Core"""\nfrom pytest_claims import claim\n\n@claim(id="CORE-1")\ndef test_core() -> None:\n    """Core."""\n    assert True\n',
    )
    write_file(
        pytester.path,
        "tests/claims/test_app.py",
        '"""App"""\nfrom pytest_claims import claim\n\n@claim(id="APP-1", requires=("CORE-1",))\ndef test_app() -> None:\n    """App."""\n    assert True\n',
    )
    preview = pytester.runpytest("tests/claims", "--claims-preview")
    assert preview.ret == pytest.ExitCode.OK
    out = preview.stdout.str()
    assert "diagrams/requirements.md" in out
    assert "[Requirements](diagrams/requirements.md)" in out

    # Duplicate slug in index.json fails closed in load_claims_snapshot()
    dup_dir = tmp_path / "dup_claims"
    (dup_dir / "json").mkdir(parents=True)
    dup_index = {
        "schema_version": 4,
        "modules": [{"slug": "dup"}, {"slug": "dup"}],
    }
    (dup_dir / "json" / "index.json").write_text(json.dumps(dup_index), encoding="utf-8")
    (dup_dir / "json" / "dup.json").write_text(
        json.dumps({"schema_version": 4, "slug": "dup", "claims": []}), encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="Duplicate or case-colliding"):
        load_claims_snapshot(dup_dir)
