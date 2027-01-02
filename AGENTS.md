# AGENTS.md

pytest-claims turns pytest black-box acceptance tests into deterministic living specifications, grounded Mermaid diagrams, and JSON reports.

Code holds details and `claims/` holds high-level intent, so read [claims/README.md](claims/README.md) and [claims/CONTEXT.md](claims/CONTEXT.md) before inspecting source code.

## Principles

- **Claims first, edit sources only**: Edit tests under `tests/claims/` or [claims/CONTEXT.md](claims/CONTEXT.md), never generated files under `claims/`, and verify with `mise run test`.
- **Zero extra runtime deps**: Require only Python and pytest at runtime, keep optional stdlib adapters decoupled from the root package, and keep strict typing free of inline overrides.
- **Grounded proof, fail closed**: Compile specs and diagrams strictly from passing implemented claims, enforce placement and fixture guards even on plain pytest runs, and skip writes on partial runs.
- **Safe and deterministic**: Scrub secrets, local paths, and hostile Unicode per worker before aggregation, neutralize active Markdown while keeping JSON plain, and emit stable, byte-identical Git diffs.
- **Confined storage, preserve user files**: Confine reads and writes inside the repository without following symlinks, and never overwrite or prune unowned files like [claims/CONTEXT.md](claims/CONTEXT.md).

## Commands

- **Full CI gate**: `mise run all` (static checks, coverage tests, and build).
- **Install & format**: `mise run install` and `mise run format`.
- **Test & claims**: `mise run test` (offline suite and claims drift check) and `mise run claims` (regenerate reports).
- **Focused test**: `TZ=UTC uv run --locked pytest -q tests/<file>.py` (add `--claims-preview` on claim tests to inspect Markdown).
- **Pre-release**: Run `mise run all` and `mise run secure` before tagging.

## Layout

- **Living specs**: Committed specs and diagrams in [claims/README.md](claims/README.md) ([architecture](claims/diagrams/architecture.md), [views](claims/diagrams/views.md), [requirements](claims/diagrams/requirements.md)) and [claims/CONTEXT.md](claims/CONTEXT.md).
- **Package**: Public SDK, pytest plugin entry point, optional stdlib adapters, private subpackages, and JSON Schema in `src/pytest_claims/`.
- **Tests & skill**: Offline unit suites in `tests/`, fixture projects in `tests/fixtures/`, dogfood specs in `tests/claims/`, and consumer skill in [SKILL.md](skills/pytest-claims/SKILL.md).
- **Config & docs**: [README.md](README.md), `pyproject.toml`, and `mise.toml` (org defaults inherit from `fmind/.github`).

## Gotchas

- **Cached dynamic fixtures**: Forbidden-fixture checks use public pytest hooks only, so they cannot intercept already-cached session or module dynamic lookups.
