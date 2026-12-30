# AGENTS.md

Minimal, strictly typed `pytest` plugin turning `@claim` tests under `tests/claims/` into deterministic Markdown and JSON living specifications.

Generated reports under `claims/` are committed living specifications verified via `pytest --claims-check`, alongside hand-written global context in [claims/CONTEXT.md](claims/CONTEXT.md).

## Principles

- **Tests own the spec**: Python tests under `tests/claims/` own the specification via `@claim` (registered as the `claims` marker for `pytest -m`) and PEP 257 docstrings.
- **Zero extra runtime deps**: Require only Python `>=3.12` and `pytest>=9.0` at runtime, keeping `ty` checks clean with zero inline overrides.
- **Deterministic diffs**: Omit timestamps, durations, and `snake_case` prose humanization so reports stay diff-friendly.
- **Parallel and order parity**: Keep pytest 9 `subtests` and `pytest-xdist` controller aggregation deterministic, emitting `dprint`-clean, byte-identical output under `pytest-randomly`.
- **Stable public formats**: Preserve status-free Markdown anchors, `claims_markdown` with always-emitted `json/index.json`, and opt-in `claims_source_lines`.
- **Preserve hand-written context**: Keep `context` reserved alongside `index` and `readme`, auto-link regular `claims/CONTEXT.md`, and never prune unowned files.
- **Strict placement and CLI guards**: Reject `@claim` outside `--claims-root`, undecorated tests under `claims_root`, and standalone modifier flags, enforcing `claims_forbid_fixtures` even on plain `pytest`.
- **Worker-side redaction**: Scrub secrets, local paths, and hostile Unicode eagerly on workers before `TestReport.user_properties`.
- **Safe Markdown, plain JSON**: Keep JSON plain while neutralizing active Markdown and HTML at render time, preserving balanced inline code spans in headings, steps, and notes.
- **Confined, validated storage**: Confine `--claims-dir` and `--claims-root` inside the repository root and validate `claims/json/index.json` `modules` without following symlinks before pruning or checking.
- **No partial writes**: Skip disk writes on partial or errored `--claims` runs, and fail `--claims-check` on partial runs.

## Commands

- **Full CI gate**: `mise run all` (runs `check`, `coverage`, and `build`, while CI sets `UV_NO_EDITABLE=1` to test the wheel). List tasks via `mise tasks`.
- **Setup & format**: `mise run install` (sync locked venv and Git hooks) and `mise run format`.
- **Checks & tests**: `mise run check`, `mise run test` (offline suite plus `--claims-check`), and `mise run coverage`.
- **Focused runs**: `TZ=UTC uv run --locked pytest -q tests/<file>.py` or `TZ=UTC uv run --locked pytest tests/claims/<file>.py --claims-preview`.
- **Regenerate claims**: `mise run claims` (updates committed reports under `claims/`).
- **Release**: Qualify and publish releases via [release](.agents/skills/release/SKILL.md).

## Layout

- **`src/pytest_claims/`**: Plugin entry point, public API and guards, worker redaction and sanitization, Markdown and JSON renderers, confined storage, and packaged JSON Schema v2.
- **`tests/` & `tests/claims/`**: Offline unit and `pytester` suites, fixture projects in `tests/fixtures/`, and dogfooded `@claim` specs rendered into `claims/`.
- **`skills/pytest-claims/` & `.agents/skills/`**: Bundled external user skill ([SKILL.md](skills/pytest-claims/SKILL.md)) and repo release workflow ([release](.agents/skills/release/SKILL.md)).
- **Docs & config**: [README.md](README.md), [claims/README.md](claims/README.md), [claims/CONTEXT.md](claims/CONTEXT.md), [docs/assets/overview.svg](docs/assets/overview.svg), `.vale.ini`, and `mise.toml`.
- **Policy defaults**: Community and security policies inherit from `fmind/.github`.

## Gotchas

- **Cached dynamic fixtures**: `claims_forbid_fixtures` uses public pytest hooks only, so it blocks static, transitive, autouse, and uncached dynamic setup rather than already-cached session or module dynamic fixture lookups.
