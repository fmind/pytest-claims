# Changelog

All notable changes to this project are documented in this file.

## [0.1.3] - 2026-12-13

### Fixed

- Neutralize GitHub Flavored Markdown table delimiter rows in docstring bodies so unescaped pipes inside inline code spans cannot inject raw HTML.
- Preserve nested record mapping keys until secret scrubbing completes so secrets straddling the 128-character key cap cannot leak partial prefixes, and reject claim source paths containing unsafe Unicode control or formatting characters.
- Clear stale todo subtest failure state between reruns, stop duplicating `XFailed` prefixes in setup and subtest xfail reasons, and fix missing `self` parameters in the `README.md` `Writing Claims` `TestRoleHierarchy` example with live execution parity checks in `tests/test_plugin_reporting.py`.

### Changed

- Extract pytest-free report aggregation into `pytest_claims.aggregate`, move Markdown escaping helpers into `pytest_claims.render`, simplify `storage.py`, and split `tests/test_plugin.py` into focused lifecycle, reporting, runtime, and security suites.
- Streamline `README.md`, document all `[tool.pytest]` configuration options (`claims_root`, `claims_dir`, `claims_formats`, `claims_source_lines`, `claims_forbid_fixtures`), partial-run rules, and `claims/CONTEXT.md` usage, align `AGENTS.md`, and parallelize `mise run claims`.
- Tighten static analysis (`ty` `all = "error"`, Ruff 0.17+ curated defaults, and `@override` on `MaskedValue.__repr__`), enforce `claims_forbid_fixtures = ["monkeypatch"]` on repository claim tests, and run non-editable wheel testing (`UV_NO_EDITABLE=1`) and PR `uv audit --locked` in CI.

## [0.1.2] - 2026-12-13

### Added

- Add `claims_forbid_fixtures` (`pyproject.toml` `[tool.pytest]`) to fail collection with `UsageError` when claim tests under `claims_root` request forbidden fixtures such as `monkeypatch`, even on plain `pytest` runs without `--claims`.
- Reserve the `context` module slug alongside `index` and `readme`, and automatically link a regular non-symlink `claims/CONTEXT.md` from `claims/README.md` when present.
- Include an optional `Section` column in `## Overview` tables whenever a module defines class sections, keeping flat modules at three columns.

### Changed

- Collapse identical `Steps` and `Records` once across parametrized cases (when no cases are omitted) instead of repeating verbatim per-case sections.

## [0.1.1] - 2026-12-13

### Fixed

- Preserve balanced inline code spans and mid-line `#` references (such as `#L` source links) inside `step()` titles and `record()` notes while keeping active Markdown and HTML neutralized.
- Accept both `tuple[str, ...]` and `list[str]` for `@claim(..., tags=...)` in static type annotations, verified across `ty`, `mypy --strict`, and `basedpyright`.
- Publish [docs/assets/overview.svg](docs/assets/overview.svg) referenced by `README.md` and enforce LF checkouts via `.gitattributes` for Windows contributors.

### Changed

- Add macOS and Windows CI gates, Draft 2020-12 `jsonschema` validation tests, `pytest-socket` offline guards, `ty` error-on-warning, and stricter complexity limits (`<= 10`) in `src/`.

## [0.1.0] - 2026-12-13

### Added

- Turn black-box `pytest` acceptance tests under `tests/claims/` into deterministic Markdown (`claims/README.md`, `claims/<slug>.md`) and JSON (`claims/json/index.json`, `claims/json/<slug>.json`) living specifications backed by a packaged Draft 2020-12 JSON Schema (`pytest_claims.schema_path()`).
- Provide a minimal, strictly typed authoring API (`@claim`, `step`, `record`, `masked`, and `schema_path`) with native `pytest -m claims` marker selection and pure PEP 257 module, class, and test docstrings, requiring zero runtime dependencies beyond `pytest>=9.0`.
- Support configurable `claims_formats` (`["markdown", "json"]`), opt-in `claims_source_lines`, status-free stable Markdown anchors, cross-module `tags` and `open_items` rollups, per-parameter `pytest.param(..., marks=claim(status="todo"))` overrides, pytest 9 `subtests`, `--claims-preview` stdout previews, `pytest-xdist` controller aggregation, eager worker-side secret/path/surrogate redaction, and read-only `--claims-check` verification with compact unified diffs in `pytest_terminal_summary`.
