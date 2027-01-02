"""Reporting

Deterministic Markdown and JSON claim generation across layouts, seeds, and workers.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from pytest_claims import claim, record, step
from tests.helpers import snapshot_tree

if TYPE_CHECKING:
    from tests.claims.conftest import CopyFixture, RunPytest, WriteProject


@claim(id="RPT-PAIRED", tags=("reporting", "cli"), requires=("LIFE-STATES", "PRIV-REDACT"))
def test_paired_markdown_and_json_generation(copy_fixture: CopyFixture, run_pytest: RunPytest) -> None:
    """Generating claims produces Markdown in `claims/` and JSON in `claims/json/` while excluding plain unit tests.

    Each module under `tests/claims/` emits `<slug>.md` and `json/<slug>.json` alongside root `README.md` and
    `json/index.json`, and `--claims-check` detects drift without mutating disk.
    """
    project = copy_fixture("paired")

    with step("Generate claims reports for a project containing both claim and unit tests"):
        proc = run_pytest(project, "--claims")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "wrote 1 module(s)" in proc.stdout

    claims_dir = project / "claims"
    index_md = (claims_dir / "README.md").read_text(encoding="utf-8")
    index_data = json.loads((claims_dir / "json" / "index.json").read_text(encoding="utf-8"))
    rbac_md = (claims_dir / "rbac.md").read_text(encoding="utf-8")
    rbac_data = json.loads((claims_dir / "json" / "rbac.json").read_text(encoding="utf-8"))

    assert index_data["schema_version"] == 4
    assert index_data["markdown"] is True
    assert [m["slug"] for m in index_data["modules"]] == ["rbac"]
    assert index_data["modules"][0]["json"] == "json/rbac.json"
    assert index_data["modules"][0]["markdown"] == "rbac.md"
    assert index_data["tags"] == [
        {"counts": {"broken": 0, "implemented": 1, "skipped": 0, "todo": 0, "total": 1}, "tag": "rbac"}
    ]
    assert index_md.startswith("# Claims\n")
    assert "## Tags" in index_md
    assert rbac_md.startswith("# RBAC\n")
    assert "## RBAC-ADMIN: Admin can assign roles to other users\n\nAdmins grant editor privileges" in rbac_md
    assert "Steps:\n\n- [x] Grant editor role" in rbac_md
    assert "Records:\n\n- Assigned role cleanly\n- `role`: `editor`\n- `exit_code`: `0`" in rbac_md
    assert (
        "Status: [implemented] | Source: [`tests/claims/test_rbac.py`](../tests/claims/test_rbac.py) | Tags: `rbac`"
        in rbac_md
    )
    assert rbac_data["claims"][0]["id"] == "RBAC-ADMIN"
    assert rbac_data["claims"][0]["qualname"] == "test_admin_permissions"

    with step("Verify read-only --claims-check passes when synced and fails with a diff when drifted"):
        ok_check = run_pytest(project, "--claims-check")
        assert ok_check.returncode == 0, ok_check.stdout + ok_check.stderr
        assert "verified 1 module(s)" in ok_check.stdout

        rbac_path = claims_dir / "rbac.md"
        rbac_path.write_text("# Drifted\n", encoding="utf-8")
        drift_check = run_pytest(project, "--claims-check")
        assert drift_check.returncode != 0
        assert "outdated: rbac.md" in drift_check.stdout
        assert "-# Drifted" in drift_check.stdout
        assert rbac_path.read_text(encoding="utf-8") == "# Drifted\n"

    record("Verified paired Markdown, JSON, and read-only drift detection", schema_version=index_data["schema_version"])


@claim(id="RPT-CONFIG", tags=("reporting", "config"), requires=("RPT-PAIRED",))
def test_pyproject_configuration_and_source_lines(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """Custom `claims_root`, `claims_dir`, and opt-in `claims_source_lines` configure layouts in `pyproject.toml`.

    Ini options never activate report writing on plain `pytest` runs.
    """
    project = write_project(
        "configured",
        {
            "pyproject.toml": (
                '[tool.pytest]\nclaims_root = "tests/specs"\nclaims_dir = "docs/claims"\nclaims_source_lines = true\n'
            ),
            "tests/specs/test_cli.py": (
                '"""CLI\n\nCommand-line contracts.\n"""\n\n'
                "from pytest_claims import claim\n\n"
                '@claim(id="CLI-HELP")\n'
                "def test_help() -> None:\n"
                '    """CLI prints usage help."""\n'
                "    assert True\n"
            ),
        },
    )

    with step("Confirm plain pytest respects configured claims_root without writing to disk"):
        plain = run_pytest(project)
        assert plain.returncode == 0, plain.stdout + plain.stderr
        assert not (project / "docs" / "claims").exists()

    with step("Generate reports into configured directory with opt-in #L source lines"):
        gen = run_pytest(project, "--claims")
        assert gen.returncode == 0, gen.stdout + gen.stderr
        cli_md = (project / "docs" / "claims" / "cli.md").read_text(encoding="utf-8")
        cli_json = json.loads((project / "docs" / "claims" / "json" / "cli.json").read_text(encoding="utf-8"))
        assert "#L" in cli_md
        assert isinstance(cli_json["claims"][0]["source"]["line"], int)

    record(claims_root="tests/specs", claims_dir="docs/claims", source_lines=True)


@claim(id="RPT-PREVIEW", tags=("reporting", "cli"), requires=("RPT-PAIRED",))
def test_marker_selection_preview_and_markdown_toggle(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """`pytest -m claims`, `--claims-preview`, `--claims-preview-json`, and `claims_markdown` streamline local and CI workflows."""
    project = write_project(
        "preview_and_formats",
        {
            "pyproject.toml": "[tool.pytest]\nclaims_markdown = false\n",
            "tests/test_unit.py": "def test_plain() -> None:\n    assert True\n",
            "tests/claims/test_demo.py": (
                '"""Demo"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="DEMO-01")\ndef test_demo() -> None:\n    """Demo claim."""\n    assert True\n'
            ),
        },
    )

    with step("Select only claims via pytest -m claims and preview Markdown or JSON without writing files"):
        selected = run_pytest(project, "-m", "claims", "--claims-preview")
        assert selected.returncode == 0, selected.stdout + selected.stderr
        assert "1 passed, 1 deselected" in selected.stdout
        assert "--- preview: demo.md ---" in selected.stdout
        assert "## DEMO-01: Demo claim" in selected.stdout
        assert not (project / "claims").exists()

        json_preview = run_pytest(project, "-m", "claims", "--claims-preview-json")
        assert json_preview.returncode == 0, json_preview.stdout + json_preview.stderr
        assert "--- preview: json/demo.json ---" in json_preview.stdout
        assert '"schema_version": 4' in json_preview.stdout
        assert not (project / "claims").exists()

    with step("Emit JSON-only output when claims_markdown is false while preserving ownership manifest"):
        json_only = run_pytest(project, "--claims")
        assert json_only.returncode == 0, json_only.stdout + json_only.stderr
        assert not (project / "claims" / "README.md").exists()
        assert not (project / "claims" / "demo.md").exists()
        assert (project / "claims" / "json" / "index.json").exists()
        assert (project / "claims" / "json" / "demo.json").exists()

    record(marker="claims", preview_writes=0, preview_formats=["markdown", "json"], markdown=False)


@claim(id="RPT-PRUNE", tags=("reporting", "storage"), requires=("RPT-PAIRED", "SEC-CONFINE"))
def test_stale_module_pruning_preserves_unowned_files(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """Regenerating reports prunes removed modules while leaving hand-written files untouched."""
    project = write_project(
        "pruning",
        {
            "tests/claims/test_keep.py": (
                '"""Keep"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="KEEP-01")\ndef test_keep() -> None:\n    """Kept claim."""\n    assert True\n'
            ),
            "tests/claims/test_drop.py": (
                '"""Drop"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="DROP-01")\ndef test_drop() -> None:\n    """Removed claim."""\n    assert True\n'
            ),
            "claims/NOTES.md": "# Hand-written notes\n",
        },
    )

    with step("Generate reports for both modules alongside a hand-written file"):
        first = run_pytest(project, "tests/claims", "--claims")
        assert first.returncode == 0, first.stdout + first.stderr
        assert (project / "claims" / "drop.md").exists()

    with step("Delete one test module and verify stale reports are pruned while NOTES.md stays intact"):
        (project / "tests" / "claims" / "test_drop.py").unlink()
        second = run_pytest(project, "tests/claims", "--claims")
        assert second.returncode == 0, second.stdout + second.stderr
        assert not (project / "claims" / "drop.md").exists()
        assert not (project / "claims" / "json" / "drop.json").exists()
        assert (project / "claims" / "keep.md").exists()
        assert (project / "claims" / "json" / "keep.json").exists()
        assert (project / "claims" / "NOTES.md").read_text(encoding="utf-8") == "# Hand-written notes\n"

    record(pruned="drop", preserved="NOTES.md")


class TestDeterminism:
    """Determinism & Parallel Runs

    Verify byte-identical output across execution orders and xdist workers.
    """

    @claim(id="RPT-DETERM", tags=("reporting", "determinism"), requires=("RPT-PAIRED",))
    def test_deterministic_outputs(self, copy_fixture: CopyFixture, run_pytest: RunPytest) -> None:
        """Generated Markdown and JSON files are byte-identical across random seeds and sequential vs parallel xdist runs."""
        project = copy_fixture("determinism")

        with step("Generate reports sequentially under two random seeds"):
            seq_a = run_pytest(project, "tests/claims", "--claims", "--randomly-seed=10")
            assert seq_a.returncode == 0, seq_a.stdout + seq_a.stderr
            snap_seq_a = snapshot_tree(project / "claims")

            seq_b = run_pytest(project, "tests/claims", "--claims", "--randomly-seed=20")
            assert seq_b.returncode == 0, seq_b.stdout + seq_b.stderr
            snap_seq_b = snapshot_tree(project / "claims")
            assert snap_seq_a == snap_seq_b

        with step("Generate reports with 2 xdist workers and verify byte-for-byte parity with sequential output"):
            par = run_pytest(project, "tests/claims", "--claims", "-n", "2", "--randomly-seed=30")
            assert par.returncode == 0, par.stdout + par.stderr
            snap_par = snapshot_tree(project / "claims")
            assert snap_par == snap_seq_a

        record(seeds_compared=3, workers_compared=[0, 2])


@claim(id="RPT-REQUIRES", tags=("reporting", "diagrams"), requires=("LIFE-STATES", "RPT-PAIRED"))
def test_requires_dag_and_requirements_diagrams(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """`@claim(requires=...)` validates acyclic prerequisites and emits `diagrams/requirements.md` and module zoom diagrams."""
    project = write_project(
        "requires_dag",
        {
            "tests/claims/test_core.py": (
                '"""Core"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="CORE-1")\ndef test_core() -> None:\n    """Core contract."""\n    assert True\n'
            ),
            "tests/claims/test_api.py": (
                '"""API"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="API-1", requires=("CORE-1",))\ndef test_api() -> None:\n'
                '    """API builds on Core."""\n    assert True\n'
            ),
        },
    )

    with step("Generate claims and verify requirements.md and per-module Dependencies diagram"):
        gen = run_pytest(project, "tests/claims", "--claims")
        assert gen.returncode == 0, gen.stdout + gen.stderr
        req_md = (project / "claims" / "diagrams" / "requirements.md").read_text(encoding="utf-8")
        api_md = (project / "claims" / "api.md").read_text(encoding="utf-8")
        assert 'api -->|"1"| core' in req_md
        assert "## Dependencies" in api_md

    record(diagrams=["diagrams/requirements.md", "api.md#dependencies"])


@claim(id="RPT-DIFF", tags=("reporting", "cli"), requires=("RPT-PAIRED",))
def test_semantic_diff_reports_intent_deltas_offline(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """`--claims-diff` and `--claims-diff-json` report added, removed, and status-changed claims without writing."""
    project = write_project(
        "semantic_diff",
        {
            "tests/claims/test_feat.py": (
                '"""Feature"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="FEAT-1")\ndef test_one() -> None:\n    """First capability."""\n    assert True\n\n'
                '@claim(id="FEAT-2")\ndef test_two() -> None:\n    """Second capability."""\n    assert True\n'
            ),
        },
    )

    with step("Generate baseline claims and confirm clean --claims-diff"):
        gen = run_pytest(project, "tests/claims", "--claims")
        assert gen.returncode == 0, gen.stdout + gen.stderr
        before = snapshot_tree(project / "claims")
        clean = run_pytest(project, "tests/claims", "--claims-diff")
        assert clean.returncode == 0, clean.stdout + clean.stderr
        assert "No semantic claim changes." in clean.stdout

    with step("Verify added, removed, and status-changed claims across text and JSON diffs without modifying disk"):
        (project / "tests" / "claims" / "test_feat.py").write_text(
            '"""Feature"""\n\nfrom pytest_claims import claim\n\n'
            '@claim(id="FEAT-1", status="todo", reason="Reopened")\ndef test_one() -> None:\n'
            '    """First capability."""\n    raise AssertionError("reopened")\n\n'
            '@claim(id="FEAT-3")\ndef test_three() -> None:\n    """Third capability."""\n    assert True\n',
            encoding="utf-8",
        )
        delta_txt = run_pytest(project, "tests/claims", "--claims-diff")
        assert delta_txt.returncode == 0, delta_txt.stdout + delta_txt.stderr
        assert "+ [implemented] feat/FEAT-3: Third capability" in delta_txt.stdout
        assert "- [implemented] feat/FEAT-2: Second capability" in delta_txt.stdout
        assert "~ [implemented -> todo] feat/FEAT-1: First capability" in delta_txt.stdout

        delta_json = run_pytest(project, "tests/claims", "--claims-diff-json")
        assert delta_json.returncode == 0, delta_json.stdout + delta_json.stderr
        json_start = delta_json.stdout.index("{")
        payload = json.loads(delta_json.stdout[json_start : delta_json.stdout.rindex("}") + 1])
        assert [c["id"] for c in payload["claims_added"]] == ["FEAT-3"]
        assert [c["id"] for c in payload["claims_removed"]] == ["FEAT-2"]
        assert [(c["id"], c["from_status"], c["status"]) for c in payload["claims_status_changed"]] == [
            ("FEAT-1", "implemented", "todo")
        ]
        assert snapshot_tree(project / "claims") == before

    record(diff_modes=["text", "json"])
