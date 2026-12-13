# pytest-claims

[![CI](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml?query=branch%3Amain) [![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776ab)](https://github.com/fmind/pytest-claims/blob/main/pyproject.toml) [![License: MIT](https://img.shields.io/github/license/fmind/pytest-claims)](https://github.com/fmind/pytest-claims/blob/main/LICENSE)

Turn black-box `pytest` acceptance tests in `tests/claims/` into deterministic Markdown (`claims/*.md`) and JSON (`claims/json/*.json`) living documentation.

## Why `pytest-claims`

- **Single source of truth**: Python tests under `tests/claims/` own the specification, with no `.feature` files, no Node or Java runtime, and no timestamps or durations.
- **Pure Python hierarchy**: PEP 257 docstrings structure your specs cleanly (`module` docstring = `# Title`, `class` docstring = `## Section`, `@claim` test docstring = claim heading and summary).
- **Clean human vs machine separation**: writes stakeholder-ready Markdown directly in `claims/` (`claims/README.md` auto-renders on GitHub alongside `claims/<slug>.md`), while keeping machine-readable JSON in `claims/json/` (`claims/json/index.json` and `claims/json/<slug>.json`) backed by [JSON Schema v1](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v1.json).
- **Spec-first lifecycle**: track planned work with `@claim(status="todo")` (strict expected-failure that fails with `XPASS` the instant an implementation starts passing), `@claim(status="skipped")`, per-parameter `pytest.param(..., marks=claim(status="todo"))`, and pytest 9 `subtests`.
- **Fail-closed safety**: eagerly redacts sensitive keys and `masked(...)` values on test workers before `TestReport.user_properties`, scrubs local paths and hostile Unicode, neutralizes active HTML/Markdown injection at render time, confines output paths inside the repo root, and skips all disk writes on partial runs.
- **Strictly typed and fast**: zero runtime dependencies beyond `pytest>=9.0`, native `pytest -m claims` selection, `--claims-preview` for single-file authoring, full `pytest-xdist` controller aggregation, `dprint`-clean formatting, and strict `ty` compatibility with zero ignore overrides.

## Quick Start

Install as a dev dependency:

```bash
uv add --group dev pytest-claims
```

Write claim tests under `tests/claims/` using `@claim` and PEP 257 docstrings:

```python
# tests/claims/test_rbac.py
"""RBAC

Role-based access control rules for admins and editors.
"""

import pytest
from pytest_claims import claim, masked, record, step


@claim(id="RBAC-ADMIN", tags=("rbac", "security"))
def test_rbac_admin_permissions() -> None:
    """Admin can assign roles to other users.

    When an admin is signed in, they can grant or revoke editor permissions.
    """
    with step("Sign in as admin and grant editor role"):
        record(
            "Admin granted editor permissions",
            role="editor",
            session_token=masked("synth-token-1234"),
            exit_code=0,
        )


class TestRoleHierarchy:
    """Role Hierarchy

    Inheritance rules across parent and child roles.
    """

    @claim(id="RBAC-INHERIT", status="todo", reason="Waiting on role hierarchy API", tags=("rbac",))
    def test_role_inheritance() -> None:
        """Roles inherit permissions from parent roles."""
        raise NotImplementedError

    @claim(id="RBAC-FLOW", tags=("rbac",))
    @pytest.mark.parametrize(
        "mode",
        [
            "direct",
            pytest.param("delegated", marks=claim(status="todo", reason="Delegation pending")),
        ],
    )
    def test_role_assignment_modes(mode: str) -> None:
        """Role assignment supports direct grants now and tracks delegation as todo."""
        if mode == "delegated":
            raise NotImplementedError
        assert mode == "direct"
```

Generate `claims/README.md`, `claims/rbac.md`, `claims/json/index.json`, and `claims/json/rbac.json`:

```bash
pytest tests/claims --claims
```

Preview rendered Markdown for a single file or `-k` filter in stdout without writing to disk:

```bash
pytest tests/claims/test_rbac.py -k test_rbac_admin --claims-preview
```

Run only claims (or only non-claim unit tests) with the built-in `claims` marker:

```bash
pytest -m claims
pytest -m "not claims"
```

Verify committed reports stay in sync across the full test suite without writing to disk (recommended in CI; prints a compact unified diff on drift):

```bash
pytest --claims-check
```

## Public API

Import the four authoring helpers plus `schema_path` from `pytest_claims` (alongside `MaskedValue`, `RecordValue`, and `SCHEMA_VERSION` for strict annotations and tooling):

- `@claim` / `@claim(title=None, *, id=None, status="implemented", reason=None, tags=())`: marks a claim test inside `--claims-root` (also registers the `claims` pytest marker for `pytest -m claims`). Placing `@claim` outside `--claims-root` fails collection immediately so claims are never silently dropped.
- `with step("..."):`: records nested execution steps (passed, failed, or skipped) across sync, `asyncio.run()`, and shared `asyncio.Runner` tests. Safe no-op outside `--claims` / `--claims-preview`.
- `record(*args, **kwargs)`: attaches deterministic notes (`*args`) and structured facts (`**kwargs`) to the active case. Rejects arbitrary object `repr()` values to preserve determinism.
- `masked(value)`: explicitly redacts `value` to `***` and scrubs all recorded variants (including multiline, `repr()`, JSON, and path-prefixed forms) from that test's steps, records, parameters, and failure messages.
- `schema_path() -> Path`: returns the path to the packaged Draft 2020-12 JSON Schema (`schemas/v1.json`) for validating `claims/json/*.json` offline in CI or downstream tools.

## Authoring Conventions

- **Use short, mnemonic, stable IDs**: prefer explicit IDs like `RBAC-ADMIN` or `AUTH-EXPIRE` over long auto-derived names so stakeholders, issues, and PRs can cite them reliably across refactors.
- **Test public boundaries only**: exercise CLI commands, HTTP endpoints, or public Python APIs in `tests/claims/`, leaving internal unit matrices in plain `tests/test_*.py`.
- **Lead with `status="todo"`**: commit failing acceptance claims with `status="todo"` and a clear `reason=` before implementing a feature; strict `xfail` ensures CI stays green until the assertions pass, then fails until `status="todo"` is removed.
- **Keep docstrings crisp**: line 1 of a module, class, or test docstring becomes the Markdown heading; the remaining dedented paragraphs become the summary body.
- **Keep reports line-stable**: source links omit volatile `#L<line>` anchors by default so unrelated import or fixture edits do not churn diffs; enable `claims_source_lines = true` only if you want line-pinned GitHub links.

## Configuration and CLI Options

Configure defaults once in `pyproject.toml` using native pytest 9 TOML options:

```toml
[tool.pytest]
claims_root = "tests/acceptance"
claims_dir = "claims"
claims_formats = ["markdown", "json"]
claims_source_lines = false
```

CLI flags override `pyproject.toml` defaults:

- `--claims`: generate deterministic Markdown and JSON claim reports into `--claims-dir`.
- `--claims-check`: verify committed claim reports match current test results without modifying disk.
- `--claims-preview`: print rendered Markdown previews to stdout without modifying disk (works on partial `-k` and single-file runs).
- `--claims-dir=DIR`: output subdirectory inside the repo root (default `claims`; requires `--claims`, `--claims-check`, or `--claims-preview`).
- `--claims-root=DIR`: root test directory scoped as claims (default `tests/claims`; requires `--claims`, `--claims-check`, or `--claims-preview`).
- `--claims-draft`: allow clean full runs with zero `implemented` claims for early all-`todo` repos (requires `--claims` or `--claims-check`).

## JSON Schema

Every JSON file follows [v1.json](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v1.json) (`schema_version: 1`, strict RFC 8259, sorted keys, 2-space indent; accessible at runtime via `pytest_claims.schema_path()`):

- **`claims/json/index.json`**: `schema_version`, `formats`, overall `counts`, `modules` (`slug`, `title`, `summary`, `json`, optional `markdown`, `counts`), `open_items` (`broken` and `todo` entries with stable anchors), and `tags` (cross-module count rollups).
- **`claims/json/<slug>.json`**: `schema_version`, `slug`, `title`, `description`, `counts`, and `claims` (`id`, `id_explicit`, `title`, `summary`, `section`, optional `section_description`, `declared_status`, `status`, `tags`, `qualname`, `source`, optional `omitted_cases`, and `cases[]` holding `params`, `status`, `steps`, `records`, and `reason`).

## Development

```bash
mise run install
mise run test
mise run claims
mise run all
```

---

[Live Claims Example](https://github.com/fmind/pytest-claims/tree/main/claims) | [JSON Schema](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v1.json) | [Changelog](https://github.com/fmind/pytest-claims/blob/main/CHANGELOG.md) | [License](https://github.com/fmind/pytest-claims/blob/main/LICENSE)
