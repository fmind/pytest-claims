"""Security

Repository confinement, tampered index rejection, Markdown safety, and partial-run guards.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

from pytest_claims import claim, record, step

if TYPE_CHECKING:
    from tests.claims.conftest import CopyFixture, RunPytest, WriteProject

_TAMPERED_INDEX = Path(__file__).resolve().parents[1] / "fixtures" / "tampered_index.json"


@claim(id="SEC-CONFINE", tags=("security", "storage"))
def test_confinement_symlinks_unowned_files_and_tampered_index(
    copy_fixture: CopyFixture,
    run_pytest: RunPytest,
) -> None:
    """Output directories stay inside the repository, refuse symlinks and unowned overwrites, and reject tampered indexes."""
    project = copy_fixture("confinement")
    outside = project.parent / "outside_dir"
    outside.mkdir(exist_ok=True)
    symlink_dir = project / "linked_claims"
    symlink_dir.symlink_to(outside, target_is_directory=True)

    with step("Reject escaping and symlinked --claims-dir or --claims-root options"):
        assert run_pytest(project, "tests/claims", "--claims", "--claims-dir=..").returncode != 0
        assert run_pytest(project, "tests/claims", "--claims", "--claims-root=.").returncode != 0
        assert run_pytest(project, "tests/claims", "--claims", "--claims-dir=linked_claims").returncode != 0

    with step("Refuse overwriting a pre-existing unowned file matching a generated slug"):
        (project / "claims").mkdir(exist_ok=True)
        unowned = project / "claims" / "one.md"
        unowned.write_text("# Hand-written conflict\n", encoding="utf-8")
        assert run_pytest(project, "tests/claims", "--claims").returncode != 0
        assert unowned.read_text(encoding="utf-8") == "# Hand-written conflict\n"
        unowned.unlink()

    with step("Fail closed on tampered json/index.json traversal without deleting repository files"):
        assert run_pytest(project, "tests/claims", "--claims").returncode == 0
        sentinel = project / "important.txt"
        shutil.copy(_TAMPERED_INDEX, project / "claims" / "json" / "index.json")
        assert run_pytest(project, "tests/claims", "--claims").returncode != 0
        assert sentinel.read_text(encoding="utf-8") == "keep\n"

    record(confinement="verified", symlink_rejected=True, tampered_index="rejected")


@claim(id="SEC-PARTIAL", tags=("security", "cli"))
def test_partial_runs_never_write_and_fail_check_mode(copy_fixture: CopyFixture, run_pytest: RunPytest) -> None:
    """Filtered runs skip disk writes under `--claims` and fail closed under `--claims-check`."""
    project = copy_fixture("confinement")

    with step("Generate baseline reports for all claims"):
        assert run_pytest(project, "tests/claims", "--claims").returncode == 0
        before = {
            p.relative_to(project / "claims").as_posix(): p.read_text(encoding="utf-8")
            for p in sorted((project / "claims").rglob("*"))
            if p.is_file()
        }

    with step("Verify filtered -k run preserves reports under --claims and fails under --claims-check"):
        filtered = run_pytest(project, "tests/claims", "--claims", "-k", "test_first")
        assert filtered.returncode == 0
        assert "skipped writing reports" in filtered.stdout
        after = {
            p.relative_to(project / "claims").as_posix(): p.read_text(encoding="utf-8")
            for p in sorted((project / "claims").rglob("*"))
            if p.is_file()
        }
        assert after == before

        partial_check = run_pytest(project, "tests/claims", "--claims-check", "-k", "test_first")
        assert partial_check.returncode != 0
        assert "cannot verify reports on a partial run" in partial_check.stdout

    record(partial_write="skipped", partial_check="failed")


@claim(id="SEC-MARKDOWN", tags=("security", "markdown"))
def test_markdown_escaping_preserves_plain_json_and_benign_brackets(
    write_project: WriteProject,
    run_pytest: RunPytest,
) -> None:
    """Hostile HTML, images, and non-HTTPS links are neutralized in Markdown while JSON and `dict[str, int]` stay clean."""
    project = write_project(
        "md_safety",
        {
            "tests/claims/test_md.py": (
                '"""Markdown Safety"""\n\nfrom pytest_claims import claim\n\n'
                '@claim(id="MD-SAFE")\ndef test_escaping() -> None:\n'
                '    """Neutralizes active markup safely.\n\n'
                "    Accepts dict[str, int] and [docs](https://example.com/docs).\n\n"
                "    <!-- hidden instruction -->\n"
                "    <script>alert(1)</script>\n"
                "    ![pixel](https://evil.example/p.png)\n"
                "    [click](javascript:alert(1))\n"
                '    """\n'
                "    assert True\n"
            ),
        },
    )

    with step("Generate reports and verify Markdown neutralization vs plain JSON preservation"):
        proc = run_pytest(project, "tests/claims", "--claims")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        md_text = (project / "claims" / "md.md").read_text(encoding="utf-8")
        data = json.loads((project / "claims" / "json" / "md.json").read_text(encoding="utf-8"))
        summary_json = data["claims"][0]["summary"]

        assert "hidden instruction" not in md_text
        assert "hidden instruction" not in summary_json
        assert "<script>" not in md_text
        assert "&lt;script>" in md_text
        assert "\\![pixel]\\(https://evil.example/p.png)" in md_text
        assert "[click]\\(javascript:alert(1))" in md_text
        assert "[docs](https://example.com/docs)" in md_text
        assert "dict[str, int]" in md_text
        assert "dict[str, int]" in summary_json

    record(html_escaped=True, json_plain=True)
