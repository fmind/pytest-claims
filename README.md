<p align="center">
  <img
    src="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/banner.svg"
    alt="pytest-claims: Living specs and grounded diagrams from pytest tests"
    width="760"
  >
</p>

# pytest-claims

[![CI](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fmind/pytest-claims/actions/workflows/ci.yml) [![PyPI](https://img.shields.io/pypi/v/pytest-claims?color=174EA6)](https://pypi.org/project/pytest-claims/) [![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Ffmind%2Fpytest-claims%2Fmain%2Fpyproject.toml)](https://pypi.org/project/pytest-claims/) [![License: MIT](https://img.shields.io/badge/license-MIT-174EA6)](https://github.com/fmind/pytest-claims/blob/main/LICENSE)

Turn pytest acceptance tests into deterministic living specs and grounded Mermaid diagrams.

## Features

- **Small core**: Write plain pytest specs under `tests/claims/` with PEP 257 docstrings.
- **Grounded views**: Every boundary, layer, entity, state, and sequence runs and passes.
- **Spec-first lifecycle**: Track spec states and fail loudly when a todo starts passing.
- **Traceable requirements**: Check `@claim(requires=...)` links and Mermaid graphs.
- **Safe and zero extra deps**: Scrub secrets per worker and emit byte-identical outputs.

See live [claims/README.md](https://github.com/fmind/pytest-claims/blob/main/claims/README.md), [claims/CONTEXT.md](https://github.com/fmind/pytest-claims/blob/main/claims/CONTEXT.md), [architecture](https://github.com/fmind/pytest-claims/blob/main/claims/diagrams/architecture.md), [requirements](https://github.com/fmind/pytest-claims/blob/main/claims/diagrams/requirements.md), and [views](https://github.com/fmind/pytest-claims/blob/main/claims/diagrams/views.md).

## Install

See [pyproject.toml](https://github.com/fmind/pytest-claims/blob/main/pyproject.toml) for supported Python and pytest versions.

```bash
uv add --group dev pytest-claims
# or: pip install pytest-claims
```

## Usage

<img src="https://raw.githubusercontent.com/fmind/pytest-claims/main/docs/assets/demo.gif" alt="pytest-claims terminal demo: preview a claim, write Markdown and JSON specs, and verify zero drift." width="760">

### 1. Write black-box specs

Write acceptance tests under `tests/claims/` using `@claim` and PEP 257 docstrings:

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

### 2. Generate, diff, preview, and verify

```bash
pytest tests/claims --claims                     # Write and prune reports under claims/
pytest tests/claims --claims --claims-draft      # Allow all-todo suites during early design
pytest --claims-diff                             # Print semantic intent diff against claims/
pytest --claims-diff-json                        # Print semantic intent diff as JSON
pytest --claims-check                            # Fail CI if committed claims/ drift
pytest -k test_rbac_admin --claims-preview       # Preview Markdown to stdout
pytest -k test_rbac_admin --claims-preview-json  # Preview JSON to stdout
pytest -m claims                                 # Run only claim tests
pytest -m "not claims"                           # Run everything except claim tests
```

Set `[tool.pytest]` options and run `pytest --help` for the full flag list.

Generated layout under `claims/` (except hand-written [claims/CONTEXT.md](https://github.com/fmind/pytest-claims/blob/main/claims/CONTEXT.md)):

- `claims/README.md`: Overview of counts, modules, open items, diagrams, and tags.
- `claims/<slug>.md`: Per-module Markdown specs with local dependency zoom diagrams.
- `claims/json/*.json`: Deterministic [JSON Schema v4](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v4.json) reports and diagram data.
- `claims/diagrams/*.md`: Mermaid pages for architecture, views, and requirements.

Use `System`, `Entity`, `StateMachine`, and `sequence` from `pytest_claims` (plus `pytest_claims.packages` and `pytest_claims.httpseq`) for grounded views; run `python -m pydoc pytest_claims` and read [SKILL.md](https://github.com/fmind/pytest-claims/blob/main/skills/pytest-claims/SKILL.md) for patterns.

### Upgrading from v0.3

- **Schema v4**: Remove previously generated files under `claims/` (keep `claims/CONTEXT.md`) and regenerate with `pytest --claims`.
- **Reserved slugs**: Rename any claim modules named `test_diagrams.py` or `test_requirements.py` (`diagrams` and `requirements` are now reserved).
- **Public imports**: Import strictly from `pytest_claims`, `pytest_claims.packages`, and `pytest_claims.httpseq` (internals moved under private `_` subpackages).

## Development

| Task               | Purpose                                                 |
| :----------------- | :------------------------------------------------------ |
| `mise run install` | Sync locked venv and install Git hooks                  |
| `mise run format`  | Format Python sources, docs, and config files           |
| `mise run claims`  | Regenerate dogfood living specs under `claims/`         |
| `mise run test`    | Run offline tests and verify `claims/` drift            |
| `mise run all`     | Static checks, tests, claims check, coverage, and build |
| `mise run secure`  | Run online security, link, and vulnerability audits     |

## AI Agents

- **Skill**: Run `gh skill install fmind/pytest-claims pytest-claims` ([SKILL.md](https://github.com/fmind/pytest-claims/blob/main/skills/pytest-claims/SKILL.md)).
- **API and CLI**: Inspect `python -m pydoc pytest_claims` and `pytest --help`.
- **Specs and rules**: Read [claims/README.md](https://github.com/fmind/pytest-claims/blob/main/claims/README.md), [claims/CONTEXT.md](https://github.com/fmind/pytest-claims/blob/main/claims/CONTEXT.md), and [AGENTS.md](https://github.com/fmind/pytest-claims/blob/main/AGENTS.md).

## Security

Workers scrub secrets, local paths, and unsafe Unicode before results are combined.

Writes stay confined inside the repository root and never follow symlinks.

Report vulnerabilities via the [security policy](https://github.com/fmind/pytest-claims/security/policy).

## License

[MIT](https://github.com/fmind/pytest-claims/blob/main/LICENSE) © Médéric Hurier (Fmind)
