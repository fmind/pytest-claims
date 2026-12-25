<p align="center">
  <img
    src="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/banner.svg"
    alt="pytest-claims: Living Markdown and JSON specs from pytest suites"
    width="760"
  >
</p>

# pytest-claims

[![CI](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml) [![PyPI](https://img.shields.io/pypi/v/pytest-claims?color=174EA6)](https://pypi.org/project/pytest-claims/) [![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Ffmind%2Fpytest-claims%2Fmain%2Fpyproject.toml)](https://pypi.org/project/pytest-claims/) [![License: MIT](https://img.shields.io/badge/license-MIT-174EA6)](https://github.com/fmind/pytest-claims/blob/main/LICENSE)

Turn black-box `pytest` acceptance tests into deterministic Markdown and JSON living specifications.

Keep behavioral specs in plain Python tests under `tests/claims/` and commit Git-friendly Markdown and JSON directly into `claims/`.

Zero runtime dependencies beyond `pytest>=9.0`, with no HTML report server, Node, or Java runtime.

```mermaid
mindmap
  root((pytest-claims))
    Specs
      tests/claims
      PEP 257 docstrings
      todo lifecycle
      CONTEXT.md
    API
      claim
      step
      record
      masked
      schema_path
    Outputs
      claims Markdown
      claims JSON
      Draft 2020-12 schema v2
    Safety
      Auto redaction
      Path confinement
      Zero drift checks
```

## Features

- **Single source of truth**: Plain Python tests own deterministic Markdown and JSON specs.
- **Spec-first lifecycle**: Track planned work with `@claim(status="todo")` until tests pass.
- **Clean Git diffs**: Timestamps, durations, and arbitrary object reprs are omitted across random orders and workers.
- **Fail-closed safety**: Auto-redact secrets, sanitize Markdown, confine writes, and block partial overwrites.

See [claims/README.md](https://github.com/fmind/pytest-claims/blob/main/claims/README.md) and [claims/CONTEXT.md](https://github.com/fmind/pytest-claims/blob/main/claims/CONTEXT.md) for a live dogfood example.

## Prerequisites

| Requirement | Version |
| :---------- | :------ |
| Python      | 3.12+   |
| pytest      | 9.0+    |

## Install

```bash
uv add --group dev pytest-claims
# or: pip install pytest-claims
```

## Usage

<img src="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/demo.gif" alt="pytest-claims terminal demo: preview a claim, write Markdown and JSON specs, and verify zero drift." width="760">

### Quick start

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

Generate reports, check zero drift in CI, or preview one claim without writing:

```bash
pytest tests/claims --claims                # Write and prune reports under claims/
pytest --claims-check                       # Fail CI if committed claims/ drift
pytest -k test_rbac_admin --claims-preview  # Preview one claim to stdout
```

### Flow

<a href="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/overview.svg">
  <img
    src="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/overview.svg"
    alt="pytest-claims overview: @claim tests in tests/claims/ run through pytest 9 to emit deterministic, redacted Markdown and JSON living specifications in claims/."
    width="960"
  >
</a>

Every claim module and test class requires a PEP 257 docstring (first line becomes the heading, remaining paragraphs become the description).

- **Implemented (default)**: Passing test where failures are recorded as broken.
- **Todo**: Runs as strict expected failure until implemented, then fails loudly until you remove `status="todo"` (`--claims-draft` allows all-todo repos).
- **Skipped**: Marks deferred behavior without running it (avoid combining with native pytest skip/xfail markers).
- **Guardrails**: Keep claim tests inside `tests/claims/`, avoid reserved names (`test_context.py`, `test_index.py`, `test_readme.py`), and pass plain JSON-safe data to `record`.

Filter directly via the registered `claims` marker:

```bash
pytest -m claims         # Run only claim tests
pytest -m "not claims"   # Run everything except claim tests
```

### API

```python
from pytest_claims import claim, masked, record, schema_path, step


@claim("Optional custom title", id="AUTH-01", status="implemented", tags=("auth",))
def test_example() -> None:
    """Docstring title and details."""
    with step("Run an action"):
        record("Plain note", role="editor", token=masked("synth-secret"))


schema = schema_path()
```

| Helper        | Purpose                                                                                                            |
| :------------ | :----------------------------------------------------------------------------------------------------------------- |
| `claim`       | Marks a claim test and registers the `claims` marker (IDs, status, reason, tags)                                   |
| `step`        | Records nested steps in `call` across sync/async tests (no-op outside report modes, Hypothesis, and fixture setup) |
| `record`      | Attaches notes and deterministic key-value facts (`call`-only; validates JSON-safe types even on plain `pytest`)   |
| `masked`      | Replaces a sensitive value with `***` and scrubs matching text in that test                                        |
| `schema_path` | Returns the path to the packaged Draft 2020-12 JSON Schema                                                         |

Also exported with inline annotations: `MaskedValue`, `RecordValue`, and `SCHEMA_VERSION`.

### Config

```toml
[tool.pytest]
claims_root = "tests/claims"
claims_dir = "claims"
claims_markdown = true
claims_source_lines = false
claims_forbid_fixtures = []
```

| Option                   | Default          | Behavior                                                                                       |
| :----------------------- | :--------------- | :--------------------------------------------------------------------------------------------- |
| `claims_root`            | `"tests/claims"` | Directory of claim tests inside the repo root                                                  |
| `claims_dir`             | `"claims"`       | Output directory for generated reports inside the repo root                                    |
| `claims_markdown`        | `true`           | Emit Markdown specs alongside `json/` (`json/index.json` is always emitted)                    |
| `claims_source_lines`    | `false`          | Include line numbers in links and JSON                                                         |
| `claims_forbid_fixtures` | `[]`             | Blocks static, transitive, autouse, and uncached dynamic fixtures (not cached session lookups) |

| Flag                        | Behavior                                                                       |
| :-------------------------- | :----------------------------------------------------------------------------- |
| `--claims`                  | Generate JSON and optional Markdown reports and prune stale owned files        |
| `--claims-check`            | Verify committed reports match test results without writing                    |
| `--claims-preview[=FORMAT]` | Print rendered `markdown` (default) or `json` preview to stdout without writes |
| `--claims-dir=DIR`          | Override output directory inside the repo root                                 |
| `--claims-root=DIR`         | Override claim test directory inside the repo root                             |
| `--claims-draft`            | Allow full runs when every claim is still marked `todo`                        |

**Monorepos and Windows**: Pass `--rootdir=.` when invoking `-c subdir/pyproject.toml`, and add `* text=auto eol=lf` in `.gitattributes` on Windows.

**v0.2 breaking changes**: Replaced `claims_formats` with `claims_markdown = true` so `json/index.json` always tracks ownership and protects unowned files, bumped JSON reports to Schema v2 (`markdown` bool, optional `case_id` on `case_record`, removed `open_items[].anchor`), simplified `claims_forbid_fixtures` to public pytest APIs (`item.fixturenames` and `pytest_fixture_setup`, which blocks static, transitive, autouse, and uncached dynamic setup rather than already-cached session/module `request.getfixturevalue(...)` lookups), and validated `record()` value types eagerly even without `--claims`.

JSON reports (`claims/json/index.json` and `claims/json/<slug>.json`) validate against [JSON Schema v2](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v2.json).

Skip `pytest-claims` for screenshots, videos, timing histograms, trend dashboards, Python < 3.12, or pytest < 9.0.

## Development

| Task                               | Purpose                                       |
| :--------------------------------- | :-------------------------------------------- |
| `mise install && mise run install` | Install toolchain, locked venv, and Git hooks |
| `mise run format`                  | Format Python, JSON, Markdown, TOML, and YAML |
| `mise run claims`                  | Regenerate dogfood `claims/`                  |
| `mise run test`                    | Run offline tests and verify `claims/` drift  |
| `mise run all`                     | Static checks, tests, claims check, and build |

See [AGENTS.md](https://github.com/fmind/pytest-claims/blob/main/AGENTS.md) for invariants and release details.

## Security

Secrets, local paths, and unsafe Unicode are scrubbed per worker before combining results, and writes stay confined inside the repo root without following symlinks.

Report vulnerabilities via the [security policy](https://github.com/fmind/pytest-claims/security/policy).

## License

[MIT](https://github.com/fmind/pytest-claims/blob/main/LICENSE) © Médéric Hurier (Fmind)
