"""Shared black-box fixtures for dogfooded `pytest-claims` acceptance specs."""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"

type CopyFixture = Callable[[str], Path]
type WriteProject = Callable[[str, Mapping[str, str]], Path]
type RunPytest = Callable[..., subprocess.CompletedProcess[str]]

_DISABLED_PLUGINS: tuple[str, ...] = (
    "-p",
    "no:hypothesispytest",
    "-p",
    "no:rerunfailures",
    "-p",
    "no:socket",
    "-p",
    "no:timeout",
)


def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        proc.kill()
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pgid, signal.SIGKILL)


def _subprocess_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTEST_ADDOPTS", None)
    env.pop("PYTEST_CURRENT_TEST", None)
    return env


def _plugin_args(args: tuple[str, ...]) -> list[str]:
    flags = list(_DISABLED_PLUGINS)
    if not any(arg == "-n" or arg.startswith("-n") for arg in args):
        flags.extend(["-p", "no:xdist"])
    if not any(arg.startswith("--randomly") for arg in args):
        flags.extend(["-p", "no:randomly"])
    return flags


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
    """Execute `pytest` in a clean, process-group-isolated subprocess inside `cwd`."""

    def _run(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, "-m", "pytest", *_plugin_args(args), *args]
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=_subprocess_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=(os.name != "nt"),
        )
        try:
            stdout, stderr = proc.communicate(timeout=45)
        except BaseException:
            _terminate_process_group(proc)
            proc.wait(timeout=5)
            raise
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)

    return _run
