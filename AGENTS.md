# AGENTS.md

Minimal, strictly typed, zero-dependency `pytest` plugin turning `@claim`-decorated tests under `tests/claims/` into deterministic Markdown (`claims/README.md`, `claims/*.md`) and JSON (`claims/json/*.json`) living specifications.

## Principles

### Single source of truth

- Python tests under `tests/claims/` (decorated with `@claim`, registered as the `claims` marker, structured via PEP 257 docstrings) own the specification.
- Keep zero runtime dependencies beyond `pytest>=9.0`, zero timestamps or durations, and zero `snake_case` prose humanization.

### Fail-closed safety

- Reject `@claim` outside `--claims-root` and modifier flags without `--claims`, `--claims-check`, or `--claims-preview`.
- Redact secrets and scrub local paths and hostile Unicode eagerly on workers before `TestReport.user_properties`.
- Keep JSON plain while neutralizing active Markdown/HTML at render time (preserving balanced inline code spans in headings, steps, and notes).
- Confine `--claims-dir` and `--claims-root` inside the repo root, validate `claims/json/index.json` `modules` before pruning or checking, and skip disk writes on partial or errored runs.

### Strict typing and determinism

- Maintain Python `>=3.12` compatibility and `ty` cleanliness with zero overrides and `error-on-warning = true`.
- Preserve status-free stable Markdown anchors, configurable `claims_formats`, opt-in `claims_source_lines`, pytest 9 `subtests`, `pytest-xdist` controller aggregation, and `dprint`-clean byte-identical output under `pytest-randomly`.

## Commands

- **Install**: `mise run install`
- **Unified test suite (read-only)**: `mise run test`
- **Focused test**: `TZ=UTC uv run --locked pytest -q tests/<file>.py`
- **Preview claims to stdout**: `TZ=UTC uv run --locked pytest tests/claims/<file>.py --claims-preview`
- **Regenerate dogfood claims**: `mise run claims`
- **Unified suite + claims drift check**: `mise run check:claims`
- **Format**: `mise run format`
- **Full gate**: `mise run all` (checks, tests, build, wheel smoke; list all via `mise tasks`).
- **Release**: Follow [release](.agents/skills/release/SKILL.md).

## Layout

- **`src/pytest_claims/`**: `models.py`, `sanitize.py`, `api.py`, `render.py`, `storage.py`, `plugin.py`, `schemas/v1.json`, and `py.typed`.
- **`tests/` & `tests/claims/`**: Offline unit + `pytester` integration tests, fixture projects in `tests/fixtures/`, and dogfooded specs rendered into `claims/`.
- **`.agents/skills/`**: Repo release workflow (`release`).
- **Docs and defaults**: [README.md](README.md) and [docs/assets/overview.svg](docs/assets/overview.svg); community and security defaults inherit from `fmind/.github`.
