# pytest-claims

Turn black-box `pytest` acceptance tests into deterministic Markdown and JSON living specifications.

[![CI](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml) [![PyPI](https://img.shields.io/pypi/v/pytest-claims?color=174EA6)](https://pypi.org/project/pytest-claims/) [![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Ffmind%2Fpytest-claims%2Fmain%2Fpyproject.toml)](https://pypi.org/project/pytest-claims/) [![License: MIT](https://img.shields.io/badge/license-MIT-174EA6)](https://github.com/fmind/pytest-claims/blob/main/LICENSE)

<a href="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/overview.svg">
  <img
    src="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/overview.svg"
    alt="pytest-claims overview: @claim tests in tests/claims/ run through pytest 9 to emit deterministic, redacted Markdown and JSON living specifications in claims/."
    width="960"
  >
</a>

Acceptance suites often drift from written specs, or rely on heavy HTML report servers with Node or Java runtimes and noisy timestamps. `pytest-claims` keeps specifications in plain Python tests under `tests/claims/` and writes Git-friendly Markdown and JSON directly into `claims/`.

- **Single source of truth**: Author specs as Python tests with PEP 257 docstrings, zero `.feature` files, and zero dependencies beyond `pytest>=9.0`.
- **Spec-first lifecycle**: Track planned work with strict `@claim(status="todo")` expected failures, `@claim(status="skipped")`, per-parameter overrides, and pytest 9 `subtests`.
- **Fail-closed safety**: Auto-redact secrets, local paths, and hostile Unicode on workers, neutralize Markdown/HTML injection, and skip writes on partial runs.
- **Deterministic and strictly typed**: Emit clean, byte-identical Git diffs across `pytest-randomly` and `pytest-xdist`, with full PEP 561 inline types.

See this repository's own generated [claims/README.md](https://github.com/fmind/pytest-claims/blob/main/claims/README.md) and hand-written [claims/CONTEXT.md](https://github.com/fmind/pytest-claims/blob/main/claims/CONTEXT.md) for a live example.

## Quick Start

Requires Python 3.12+ and pytest 9.0+. Install as a development dependency:

```bash
uv add --group dev pytest-claims
# or: pip install pytest-claims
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
    with step("Sign in as admin and grant `editor` role"):
        record(
            "Admin granted `editor` permissions",
            role="editor",
            session_token=masked("synth-token-1234"),
            exit_code=0,
        )


class TestRoleHierarchy:
    """Role Hierarchy

    Inheritance rules across parent and child roles.
    """

    @claim(id="RBAC-INHERIT", status="todo", reason="Waiting on role hierarchy API", tags=("rbac",))
    def test_role_inheritance(self) -> None:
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
    def test_role_assignment_modes(self, mode: str) -> None:
        """Role assignment supports direct grants now and tracks delegation as todo."""
        if mode == "delegated":
            raise NotImplementedError
        assert mode == "direct"
```

Generate `claims/README.md`, `claims/rbac.md`, `claims/json/index.json`, and `claims/json/rbac.json`:

```bash
pytest tests/claims --claims
```

Preview rendered Markdown for one file or `-k` filter without touching disk, select claims via the built-in marker, or verify zero drift in CI:

```bash
pytest tests/claims/test_rbac.py -k test_rbac_admin --claims-preview
pytest -m claims
pytest -m "not claims"
pytest --claims-check
pytest tests/claims --claims-check
pytest -m claims --claims-check
pytest -m "not integration" --claims-check  # skip non-claim integration tests while verifying all claims
```

Both `--claims` and `--claims-check` require every test under `claims_root` to execute: narrowing by file, `-k`, or `--lf` skips disk writes under `--claims` and fails closed under `--claims-check`. Use `--claims-preview` for partial local runs, and run `pytest --claims-check`, `pytest tests/claims --claims-check`, or `pytest -m claims --claims-check` in CI.

### Generated Markdown

Running `--claims` on the example above writes `claims/rbac.md` with a module summary, counts table, `## Overview` table, `## Role Hierarchy` section, and each claim block (shown below for `RBAC-ADMIN`, alongside `claims/README.md` and `claims/json/*.json`):

```markdown
## RBAC-ADMIN: Admin can assign roles to other users

Status: [implemented]

When an admin is signed in, they can grant or revoke editor permissions.

Steps:

- [x] Sign in as admin and grant `editor` role

Records:

- Admin granted `editor` permissions
- `role`: `editor`
- `session_token`: `***`
- `exit_code`: `0`

Metadata:

- Source: [`tests/claims/test_rbac.py`](../tests/claims/test_rbac.py)
- Tags: `rbac` `security`
```

### Global Context (`claims/CONTEXT.md`)

Keep cross-claim mental models (system boundaries, data flow, agreed assumptions, non-goals, and durable decisions) in a hand-written `claims/CONTEXT.md`. When present as a regular file, `claims/README.md` links it automatically and `--claims` pruning never touches it (`context` is a reserved slug alongside `index` and `readme`).

## Public API

Import the authoring helpers and `schema_path` from `pytest_claims` (alongside `MaskedValue`, `RecordValue`, and `SCHEMA_VERSION` for strict annotations and tooling):

- `@claim` / `@claim(title=None, *, id=None, status="implemented", reason=None, tags=())`: Marks a claim test inside `--claims-root` and registers the `claims` marker (`tags` accepts `tuple[str, ...]` or `list[str]`). Placing `@claim` outside `--claims-root` fails collection immediately.
- `with step("..."):`: Records nested execution steps (`passed`, `failed`, or `skipped`) across sync, `asyncio.run()`, and shared `asyncio.Runner` tests. Safe no-op outside `--claims`, `--claims-check`, and `--claims-preview` (and inside Hypothesis `@given`).
- `record(*args, **kwargs)`: Attaches deterministic notes (`*args`) and structured facts (`**kwargs`) to the active case. Rejects arbitrary object `repr()` values to preserve determinism, and safely no-ops outside report modes (and inside `@given`).
- `masked(value)`: Redacts `value` to `***` and scrubs recorded variants (including multiline, `repr()`, JSON, and path-prefixed forms) from that test's steps, records, parameters, and failure messages.
- `schema_path() -> Path`: Returns the path to the packaged Draft 2020-12 JSON Schema (`schemas/v1.json`) for offline validation in CI or downstream tools.

## Configuration and CLI Options

Configure defaults once in `pyproject.toml` using native pytest 9 TOML options:

```toml
[tool.pytest]
claims_root = "tests/claims"
claims_dir = "claims"
claims_formats = ["markdown", "json"]
claims_source_lines = false
claims_forbid_fixtures = []
```

| Option                   | Default                | Behavior                                                                                                                               |
| ------------------------ | ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `claims_root`            | `"tests/claims"`       | Test directory scoped as claims inside the repo root.                                                                                  |
| `claims_dir`             | `"claims"`             | Output directory for generated reports inside the repo root.                                                                           |
| `claims_formats`         | `["markdown", "json"]` | Output formats to emit (`"markdown"` and/or `"json"`); omitting `"json"` disables `index.json` ownership tracking for pruning.         |
| `claims_source_lines`    | `false`                | Include `#L<line>` links in Markdown and `"line"` in JSON (off by default to avoid line-shift diff churn).                             |
| `claims_forbid_fixtures` | `[]`                   | Fixtures rejected at collection inside `claims_root`, even on plain `pytest` (for example `["monkeypatch"]` for black-box discipline). |

CLI flags override `pyproject.toml` defaults:

| Flag                | Behavior                                                                                                |
| ------------------- | ------------------------------------------------------------------------------------------------------- |
| `--claims`          | Generate deterministic Markdown and JSON reports in `--claims-dir` and prune stale files.               |
| `--claims-check`    | Verify committed reports match current test results without writing (prints a diff).                    |
| `--claims-preview`  | Print rendered Markdown previews to stdout without writing (supports partial `-k` runs).                |
| `--claims-dir=DIR`  | Output subdirectory inside the repo root (default `claims`).                                            |
| `--claims-root=DIR` | Test directory scoped as claims (default `tests/claims`).                                               |
| `--claims-draft`    | Allow clean full `--claims` or `--claims-check` runs with zero `implemented` claims (all-`todo` repos). |

**Monorepos and nested configs**: When running pytest with `-c subdir/pyproject.toml`, pytest anchors `rootpath` to `subdir/`. Pass `--rootdir=.` to write root-level `claims/`, or keep `claims/` inside the package directory. On Windows, add `* text=auto eol=lf` in `.gitattributes` so committed LF reports stay clean under `--claims-check`.

## JSON Schema

Every JSON file follows [JSON Schema v1](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v1.json) (`schema_version: 1`, strict RFC 8259, sorted keys, 2-space indent; accessible at runtime via `pytest_claims.schema_path()`):

- **`claims/json/index.json`**: Repo-wide counts, module summaries, cross-module tag rollups, and open `broken`/`todo` items with stable Markdown anchors.
- **`claims/json/<slug>.json`**: Module metadata and counts alongside each claim's status, source location, tags, parameters, recorded steps, and structured facts.

## Best Practices

- **Keep each `@claim` local and falsifiable**: Put one promised behavior or paired refusal per claim, explain its local "why" in the PEP 257 docstring, and pair happy-path rules with negative boundary checks.
- **Freeze claims before autonomous coding**: Commit failing `@claim(status="todo", reason="...")` assertions first, then inspect `git diff -- tests/claims/` per claim after an autonomous run to confirm only `status="todo"` lines were removed and assertions were not weakened.
- **Prevent hardcoding on high-risk claims**: Combine `@claim` with Hypothesis `@given` (`step()` and `record()` are silent no-ops inside `@given` for determinism), differential oracles, or `RuleBasedStateMachine` (calling `record(...)` once outside `@rule`).
- **Enforce black-box boundaries**: Add `claims_forbid_fixtures = ["monkeypatch"]` in `pyproject.toml` so claim tests cannot patch internals even on plain `pytest` runs.
- **Review `claims/` diffs first**: Start PR reviews with `git diff main -- claims/` and `claims/CONTEXT.md` to verify behavioral changes and catch comprehension drift before reading implementation hunks.

## When Not to Use

- Skip `pytest-claims` if you need browser screenshots, video recordings, timing histograms, or multi-run trend dashboards (use Allure or Playwright trace viewer instead).
- Skip `pytest-claims` if your project still requires Python `<3.12` or pytest `<9.0`.

## Development

```bash
mise install && mise run install  # toolchain, locked venv, and git hooks
mise run test                     # offline test suite and claims verification
mise run claims                   # regenerate dogfood claims/
mise run all                      # static checks, tests, claims check, and build
mise run format                   # format Python, JSON, Markdown, TOML, YAML
```

See [AGENTS.md](https://github.com/fmind/pytest-claims/blob/main/AGENTS.md) for invariants and release details.

[Live Claims](https://github.com/fmind/pytest-claims/blob/main/claims/README.md) · [Changelog](https://github.com/fmind/pytest-claims/blob/main/CHANGELOG.md) · [Issues](https://github.com/fmind/pytest-claims/issues) · [Security](https://github.com/fmind/pytest-claims/security/policy) · [MIT License](https://github.com/fmind/pytest-claims/blob/main/LICENSE)
