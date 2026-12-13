# AGENTS.md

Minimal, strictly typed, zero-dependency `pytest` plugin turning `@claim`-decorated tests under `tests/claims/` into deterministic Markdown (`claims/README.md`, `claims/*.md`) and JSON (`claims/json/*.json`) living specifications.

## Principles

- **Single source of truth**: Python tests under `tests/claims/` (every test decorated with `@claim`, registered as the `claims` pytest marker and structured via PEP 257 module/class/test docstrings) own the specification; zero runtime deps beyond `pytest>=9.0`, zero timestamps/durations, and zero `snake_case` prose humanization.
- **Fail-closed safety**: reject `@claim` outside `--claims-root` and modifier flags without `--claims`/`--claims-check`/`--claims-preview`, redact secrets and scrub paths/surrogates eagerly on workers before `TestReport.user_properties`, keep JSON plain while escaping active Markdown/HTML at render time, confine `--claims-dir` and `--claims-root` inside the repo root, validate `claims/json/index.json` `modules` before pruning or checking, and skip all disk writes on partial or errored runs.
- **Strict typing and determinism**: Python `>=3.12` compatibility, `ty` clean with zero overrides, status-free stable Markdown anchors, configurable `claims_formats` and opt-in `claims_source_lines`, pytest 9 `subtests` support, `pytest-xdist` controller aggregation, and `dprint`-clean byte-identical output under `pytest-randomly`.

## Commands

- **Install**: `mise run install`
- **Unified test suite (read-only)**: `mise run test`
- **Focused test**: `TZ=UTC uv run --locked pytest -q tests/<file>.py`
- **Preview claims to stdout**: `TZ=UTC uv run --locked pytest tests/claims/<file>.py --claims-preview`
- **Regenerate dogfood claims**: `mise run claims`
- **Unified suite + claims drift check**: `mise run check:claims`
- **Format**: `mise run format`
- **Full gate**: `mise run all`

## Layout

- **`src/pytest_claims/`**: `models.py`, `sanitize.py`, `api.py`, `render.py`, `storage.py`, `plugin.py`, `schemas/v1.json`, and `py.typed`.
- **`tests/` & `tests/claims/`**: unit + `pytester` integration tests, real fixture projects in `tests/fixtures/`, and dogfooded claim specs rendered into `claims/` (Markdown) and `claims/json/` (JSON).
