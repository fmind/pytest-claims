# pytest-claims

Turn black-box `pytest` acceptance tests into deterministic Markdown and JSON living specifications.

[![CI](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml) [![PyPI](https://img.shields.io/pypi/v/pytest-claims?color=174EA6)](https://pypi.org/project/pytest-claims/) [![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Ffmind%2Fpytest-claims%2Fmain%2Fpyproject.toml)](https://pypi.org/project/pytest-claims/) [![License: MIT](https://img.shields.io/badge/license-MIT-174EA6)](https://github.com/fmind/pytest-claims/blob/main/LICENSE)

Acceptance suites often drift from written specs, or rely on heavy HTML report servers with Node or Java runtimes and noisy timestamps. `pytest-claims` keeps behavioral specs in plain Python tests under `tests/claims/` and writes Git-friendly Markdown and JSON directly into `claims/`.

Humans review clear behavior diffs in pull requests, while CI and coding agents get structured JSON and strict pass/fail gates with zero runtime dependencies beyond `pytest>=9.0`.

- **Single source of truth**: Plain Python tests own Markdown and JSON specs.
- **Spec-first lifecycle**: Track planned work with `@claim(status="todo")` until tests pass.
- **Fail-closed safety**: Auto-redact secrets, sanitize Markdown, and block partial writes.

See this repository's generated [claims/README.md](https://github.com/fmind/pytest-claims/blob/main/claims/README.md) and hand-written [claims/CONTEXT.md](https://github.com/fmind/pytest-claims/blob/main/claims/CONTEXT.md) for a live example.

## Quick Start

Requires Python 3.12+ and pytest 9.0+. Install as a development dependency:

```bash
uv add --group dev pytest-claims
# or: pip install pytest-claims
```

Create a test module under `tests/claims/` with a module docstring and a decorated claim test:

```python
# tests/claims/test_rbac.py
"""RBAC

Role-based access control rules for admins and editors.
"""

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
```

Generate the Markdown and JSON reports, verify zero drift in CI, or preview a single claim without touching disk:

```bash
pytest tests/claims --claims                # write and prune reports under claims/
pytest --claims-check                       # fail CI if committed claims/ differ from test results
pytest -k test_rbac_admin --claims-preview  # preview one claim to stdout without writing
```

### Generated Markdown

Running the generator produces an index page, JSON files, and a module report containing each claim:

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

## How It Works

<a href="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/overview.svg">
  <img
    src="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/overview.svg"
    alt="pytest-claims overview: @claim tests in tests/claims/ run through pytest 9 to emit deterministic, redacted Markdown and JSON living specifications in claims/."
    width="960"
  >
</a>

- **Automatic redaction**: Secrets, local paths, and unsafe Unicode are scrubbed on each worker before results are combined. Markdown output is escaped while JSON stays plain.
- **Clean Git diffs**: Timestamps, durations, and arbitrary object representations are omitted so reports stay byte-identical across random test orders and parallel workers.
- **Safe writes**: Reports stay confined inside the repository without following symlinks, and partial or errored test runs never overwrite committed specs.
- **Hand-written context**: Keep system boundaries and agreed assumptions in `claims/CONTEXT.md`. When present, the generated index links it automatically and pruning never removes it.

## Writing Claims

### Docstrings Shape the Report

Every claim module and test class must include a PEP 257 docstring, or test collection fails. The first line becomes the heading and the remaining paragraphs become the description:

- **Module docstring**: Report title and overview summary.
- **Class docstring**: Optional section heading grouping related tests.
- **Test docstring**: Claim title and behavioral explanation.

### Sections, Lifecycle, and Parametrization

Group related checks in a class, mark planned features as todo, and override individual cases in parameterized tests:

```python
# tests/claims/test_roles.py
"""Role Management

Hierarchy and delegation rules across roles.
"""

import pytest
from pytest_claims import claim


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

- **Implemented (default)**: Standard passing test; failures are recorded as broken.
- **Todo**: Runs as a strict expected failure so planned work stays green until the test passes, then fails loudly until you remove the todo status. Pass `--claims-draft` if every claim in a repository is still todo.
- **Skipped**: Marks deferred behavior without running it. Avoid combining todo or skipped claims with native pytest skip or xfail markers.
- **Cases and subtests**: Parameter overrides can set status, reason, or tags (not ID or title), and pytest 9 subtests are supported inside claim tests.

### Guardrails for Teams and Coding Agents

The plugin enforces strict boundaries so humans and autonomous agents cannot drift from the spec:

- **Folder scope**: Keep claim tests inside `tests/claims/` (or your configured claims root). Every test there must carry the claim decorator in report modes, and using the decorator outside that folder always fails collection.
- **Full-suite verification**: Generating or checking reports requires every claim test to execute. Filtered runs skip writes or fail checks, so use `--claims-preview` for focused local runs.
- **Reserved filenames**: Do not name claim files `test_context.py`, `test_index.py`, or `test_readme.py`, since those names are reserved for index and context pages.
- **Deterministic facts**: Pass plain data types (booleans, numbers, strings, paths, enums, or collections of them) to recorded facts. Sensitive keys such as passwords, secrets, and tokens are redacted automatically even without explicit masking.

Because the decorator registers a built-in pytest marker, you can filter claim tests directly:

```bash
pytest -m claims         # run only claim tests
pytest -m "not claims"   # run everything except claim tests
```

## Public API

```python
from pytest_claims import claim, masked, record, schema_path, step


@claim("Optional custom title", id="AUTH-01", status="implemented", tags=("auth",))
def test_example() -> None:
    """Docstring title and details."""
    with step("Run an action"):
        record("Plain note", role="editor", token=masked("synth-secret"))


schema = schema_path()
```

| Helper        | Purpose                                                                                                                               |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `claim`       | Marks a claim test and registers the `claims` pytest marker. Supports explicit or derived IDs, lifecycle statuses, reasons, and tags. |
| `step`        | Records nested execution steps across sync and async tests. Acts as a safe no-op outside report modes and inside Hypothesis tests.    |
| `record`      | Attaches notes and structured key-value facts to a test case. Rejects arbitrary object representations to keep diffs deterministic.   |
| `masked`      | Replaces a sensitive value with `***` and scrubs matching text from steps, records, parameters, and failure messages in that test.    |
| `schema_path` | Returns the path to the packaged Draft 2020-12 JSON Schema for offline validation in CI or downstream tools.                          |

Typing and schema helpers (`MaskedValue`, `RecordValue`, and `SCHEMA_VERSION`) are also exported with full inline type annotations.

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

| Option                   | Default                | Behavior                                                                                                       |
| ------------------------ | ---------------------- | -------------------------------------------------------------------------------------------------------------- |
| `claims_root`            | `"tests/claims"`       | Directory of claim tests inside the repo root.                                                                 |
| `claims_dir`             | `"claims"`             | Output directory for generated reports inside the repo root.                                                   |
| `claims_formats`         | `["markdown", "json"]` | Output formats to emit (markdown, json, or both). Omitting json disables automatic pruning of stale files.     |
| `claims_source_lines`    | `false`                | Include line numbers in source links and JSON (off by default to avoid diff churn).                            |
| `claims_forbid_fixtures` | `[]`                   | Fixtures blocked inside claim tests even on plain pytest runs, such as `monkeypatch` for black-box discipline. |

CLI flags override configuration defaults:

| Flag                | Behavior                                                                               |
| ------------------- | -------------------------------------------------------------------------------------- |
| `--claims`          | Generate Markdown and JSON reports and prune stale files.                              |
| `--claims-check`    | Verify committed reports match test results without writing, printing a diff on drift. |
| `--claims-preview`  | Print rendered Markdown to stdout without writing (supports filtered runs).            |
| `--claims-dir=DIR`  | Override the report output directory inside the repo root.                             |
| `--claims-root=DIR` | Override the claim test directory inside the repo root.                                |
| `--claims-draft`    | Allow full generation or check runs when every claim is still marked todo.             |

**Monorepos and Windows**: When running pytest with `-c subdir/pyproject.toml`, pass `--rootdir=.` if you want root-level reports rather than package-local ones. On Windows, add `* text=auto eol=lf` in `.gitattributes` so committed LF reports stay clean under drift checks.

## JSON Output

Every JSON report validates against [JSON Schema v1](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v1.json) using strict, sorted, 2-space formatting:

- **Index report (`claims/json/index.json`)**: Repo-wide counts, module summaries, tag rollups, and open todo or broken items with Markdown anchors.
- **Module reports (`claims/json/<slug>.json`)**: Module metadata, counts, and each claim's status, source path, tags, parameters, steps, and recorded facts.

## Best Practices

- **Keep claims focused and falsifiable**: Test one promised behavior per claim, explain why it matters in the docstring, and pair happy paths with refusal cases.
- **Freeze specs before autonomous coding**: Commit failing todo claims first (using `--claims-draft` on greenfield repos), then review test diffs after an agent run to confirm assertions were not weakened.
- **Pair high-risk claims with property tests**: Combine claim tests with Hypothesis to prevent hardcoded solutions; steps and records silently no-op inside property loops to keep output deterministic.
- **Enforce black-box boundaries**: Forbid patching fixtures like `monkeypatch` in `pyproject.toml` so acceptance tests always exercise public interfaces.
- **Review report diffs first**: Start pull request reviews with the diff under `claims/` to verify behavior changes before diving into implementation code.

## When Not to Use

- Skip `pytest-claims` if you need browser screenshots, video recordings, timing histograms, or multi-run trend dashboards (use Allure or Playwright trace viewer instead).
- Skip `pytest-claims` if your project still requires Python older than 3.12 or pytest older than 9.0.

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
