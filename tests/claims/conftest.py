"""Shared black-box fixtures for dogfooded `pytest-claims` acceptance specs."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"

type CopyFixture = Callable[[str], Path]
type WriteProject = Callable[[str, Mapping[str, str]], Path]
type RunPytest = Callable[..., subprocess.CompletedProcess[str]]


@pytest.fixture
def copy_fixture(tmp_path: Path) -> CopyFixture:
    """Copy a sample project from `tests/fixtures/<name>` into an isolated temp directory."""

    def _copy(name: str) -> Path:
        dst = tmp_path / name
        shutil.copytree(FIXTURES_DIR / name, dst, dirs_exist_ok=True)
        return dst

    return _copy


@pytest.fixture
def write_project(tmp_path: Path) -> WriteProject:
    """Create a synthetic project directory inside `tmp_path` from relative file contents."""

    def _write(name: str, files: Mapping[str, str]) -> Path:
        root = tmp_path / name
        root.mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return root

    return _write


@pytest.fixture
def run_pytest() -> RunPytest:
    """Execute `pytest` in a subprocess inside the given project directory."""

    def _run(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "pytest", *args],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=45,
        )

    return _run
