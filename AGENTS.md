# AGENTS.md

Minimal, strictly typed `pytest` plugin turning `@claim` tests under `tests/claims/` into deterministic Markdown and JSON living specifications.

Generated reports under `claims/` are committed living specifications verified via `pytest --claims-check`, alongside hand-written global context in [claims/CONTEXT.md](claims/CONTEXT.md).

## Principles

### Single source of truth

- **Tests own the spec**: Python tests under `tests/claims/` own the specification via `@claim` and PEP 257 docstrings.
- **Built-in marker**: Register `@claim` as the `claims` marker so standard `pytest -m` selection works everywhere.
- **Zero extra runtime deps**: Require only `pytest>=9.0` at runtime.
- **Deterministic diffs**: Omit timestamps, durations, and `snake_case` prose humanization so reports stay diff-friendly.
- **Preserve hand-written context**: Keep `context` reserved alongside `index` and `readme`, auto-link regular `claims/CONTEXT.md`, and never prune unowned files.

### Fail-closed safety

- **Strict placement and CLI guards**: Reject `@claim` outside `--claims-root`, reject `claims_forbid_fixtures` (such as `monkeypatch`) under `claims_root` even on plain `pytest` via public pytest APIs (`item.fixturenames` and `pytest_fixture_setup`, excluding already-cached session/module dynamic `getfixturevalue` lookups), and reject modifier flags without `--claims`, `--claims-check`, or `--claims-preview`.
- **Worker-side redaction**: Scrub secrets, local paths, and hostile Unicode eagerly on workers before `TestReport.user_properties`.
- **Safe Markdown, plain JSON**: Keep JSON plain while neutralizing active Markdown and HTML at render time, preserving balanced inline code spans in headings, steps, and notes.
- **Confined, validated storage**: Confine `--claims-dir` and `--claims-root` inside the repository root and validate `claims/json/index.json` `modules` without following symlinks before pruning or checking.
- **No partial writes**: Skip disk writes on partial or errored `--claims` runs, and fail `--claims-check` on partial runs.

### Strict typing and determinism

- **Strict Python 3.12+ typing**: Maintain Python `>=3.12` compatibility and clean `ty` checks with zero inline overrides.
- **Stable public formats**: Preserve status-free stable Markdown anchors, `claims_markdown` toggle with always-emitted `json/index.json`, and opt-in `claims_source_lines`.
- **Parallel and order parity**: Keep pytest 9 `subtests` and `pytest-xdist` controller aggregation deterministic, emitting `dprint`-clean, byte-identical output under `pytest-randomly`.

## Commands

- **Install**: `mise run install`
- **Unified test suite + claims check**: `mise run test`
- **Focused test**: `TZ=UTC uv run --locked pytest -q tests/<file>.py`
- **Preview claims to stdout**: `TZ=UTC uv run --locked pytest tests/claims/<file>.py --claims-preview`
- **Regenerate claims**: `mise run claims`
- **Format**: `mise run format`
- **Full gate**: `mise run all` (runs checks, tests with claims check, and build. CI sets `UV_NO_EDITABLE=1` to test the installed wheel).
- **List tasks**: `mise tasks`
- **Release**: Follow [release](.agents/skills/release/SKILL.md).

## Layout

- **`src/pytest_claims/`**: Public API, models, wire codecs, collector, markers, opt-in fixture guard, worker redaction/sanitizer, Markdown/JSON renderers, target guards, confined `fs` helpers, atomic storage, pytest plugin, and packaged JSON Schema v2.
- **`tests/` & `tests/claims/`**: Offline unit and `pytester` suites, fixture projects in `tests/fixtures/`, and dogfooded `@claim` specs rendered into `claims/`.
- **`.agents/skills/`**: Repo release workflow (`release`).
- **Docs**: [README.md](README.md), [claims/README.md](claims/README.md), [claims/CONTEXT.md](claims/CONTEXT.md), and [docs/assets/overview.svg](docs/assets/overview.svg).
- **Defaults**: Community and security defaults inherit from `fmind/.github`.
