"""Shared helpers for `pytester` integration test modules."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from pytest_claims import schema_path


def snapshot_tree(directory: Path) -> dict[str, str]:
    """Return a relative-POSIX-path snapshot of all text files under `directory`."""
    return {
        p.relative_to(directory).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(directory.rglob("*"))
        if p.is_file()
    }


def write_file(base: Path, rel: str, content: str) -> Path:
    """Create parent directories and write UTF-8 text to `base / rel`."""
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def assert_dprint_clean(project_dir: Path) -> None:
    """Verify generated `claims/` output passes `dprint check` when `dprint` is installed."""
    if not shutil.which("dprint"):
        return
    shutil.copy(Path(__file__).resolve().parents[1] / "dprint.jsonc", project_dir / "dprint.jsonc")
    dprint_env = os.environ.copy()
    dprint_env.setdefault("DPRINT_CACHE_DIR", str(Path.home() / ".cache" / "dprint"))
    proc = subprocess.run(
        ["dprint", "check", "--incremental=false", "claims"],
        cwd=project_dir,
        env=dprint_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def assert_matches_v2_schema(payload: dict[str, Any], *, kind: str) -> None:
    """Validate emitted JSON payloads against the packaged Draft 2020-12 JSON Schema v2."""
    schema = json.loads(schema_path().read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(payload)
    assert payload["schema_version"] == 2
    if kind == "index":
        assert "modules" in payload
    else:
        assert "claims" in payload
