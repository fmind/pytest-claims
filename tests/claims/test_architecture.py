"""Architecture

Verified layered package architecture and system boundaries of `pytest-claims`.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from pytest_claims import System, accept, claim, record, reject
from pytest_claims.packages import EdgeRule, Layer, PackageSpec, check_packages

if TYPE_CHECKING:
    from tests.claims.conftest import RunPytest, WriteProject

_REPO_ROOT = Path(__file__).resolve().parents[2]


@claim(id="ARCH-LAYERS", tags=("architecture", "diagrams"))
def test_package_layer_architecture() -> None:
    """`pytest-claims` enforces a strict 5-layer acyclic package hierarchy with scoped `pytest` imports.

    Internal modules live under private subpackages collapsed into package nodes, optional stdlib adapters
    (`pytest_claims.packages` and `pytest_claims.httpseq`) stay decoupled from the root package, and core
    model, sanitization, storage, and rendering layers remain pure stdlib.
    """
    result = check_packages(
        PackageSpec(
            root_dir=_REPO_ROOT,
            package_root="src",
            group="architecture",
            title="pytest-claims Package Layers",
            collapse_subtrees=True,
            layers=(
                Layer(4, ("pytest_claims.plugin",), name="Plugin Entrypoint"),
                Layer(
                    3,
                    (
                        "pytest_claims",
                        "pytest_claims.httpseq",
                        "pytest_claims.packages",
                        "pytest_claims._runtime.*",
                    ),
                    name="SDK, Adapters & Runtime",
                ),
                Layer(
                    2,
                    (
                        "pytest_claims._render.*",
                        "pytest_claims._storage.*",
                        "pytest_claims._views.*",
                    ),
                    name="Core Engines",
                ),
                Layer(1, ("pytest_claims._sanitize.*",), name="Sanitization"),
                Layer(0, ("pytest_claims._model.*",), name="Data Model"),
            ),
            allow_external=(
                EdgeRule("pytest_claims.plugin", "pytest"),
                EdgeRule("pytest_claims._runtime.*", "pytest"),
                EdgeRule("pytest_claims._views.api", "pytest"),
            ),
            forbid_imports=(
                EdgeRule("pytest_claims", "pytest_claims.packages"),
                EdgeRule("pytest_claims", "pytest_claims.httpseq"),
            ),
        )
    )
    assert len(result.packages) == 10
    record(
        "Verified strict 5-layer acyclic package hierarchy and adapter decoupling",
        package_count=len(result.packages),
        reduced_edge_count=len(result.reduced_edges),
    )


@claim(id="ARCH-CONTEXT", tags=("architecture", "diagrams"), requires=("ARCH-LAYERS",))
def test_system_context_boundaries(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """`pytest-claims` exposes deterministic pytest CLI and SDK boundaries backed by confined repository storage."""
    project = write_project(
        "arch_context",
        {
            "tests/claims/test_ctx.py": '''"""Context"""

from pytest_claims import claim, step


@claim("Demo behavior", id="CTX-01")
def test_ctx() -> None:
    with step("Verify behavior"):
        assert True
'''
        },
    )

    system = System(name="pytest-claims", group="architecture")

    def _run_write() -> None:
        proc = run_pytest(project, "--claims")
        assert proc.returncode == 0, proc.stdout + proc.stderr

    def _run_check() -> None:
        proc = run_pytest(project, "--claims-check")
        assert proc.returncode == 0, proc.stdout + proc.stderr

    def _reject_conflict() -> None:
        proc = run_pytest(project, "--claims", "--claims-check")
        assert proc.returncode == 4

    system.inbound("pytest CLI", peer="Developer / CI", transport="CLI flags").verify(
        accept("writes deterministic specs with --claims", _run_write),
        accept("verifies committed specs with --claims-check", _run_check),
        reject("rejects mutually exclusive CLI flags", _reject_conflict),
    )

    def _verify_confined_files() -> None:
        assert (project / "claims" / "README.md").is_file()
        assert (project / "claims" / "json" / "index.json").is_file()
        assert (project / "claims" / "ctx.md").is_file()

    system.store("Living Specs", peer="Repository Filesystem", transport="Markdown / JSON").verify(
        accept("writes confined Markdown and JSON reports under claims/", _verify_confined_files),
    )
    record("Verified CLI and confined storage system context boundaries")
