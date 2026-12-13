# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-13

### Added

- Turn black-box `pytest` acceptance tests under `tests/claims/` into deterministic Markdown (`claims/README.md`, `claims/<slug>.md`) and JSON (`claims/json/index.json`, `claims/json/<slug>.json`) living specifications backed by a packaged Draft 2020-12 JSON Schema (`pytest_claims.schema_path()`).
- Provide a minimal, strictly typed authoring API (`@claim`, `step`, `record`, `masked`, and `schema_path`) with native `pytest -m claims` marker selection and pure PEP 257 module, class, and test docstrings, requiring zero runtime dependencies beyond `pytest>=9.0`.
- Support configurable `claims_formats` (`["markdown", "json"]`), opt-in `claims_source_lines`, status-free stable Markdown anchors, cross-module `tags` and `open_items` rollups, per-parameter `pytest.param(..., marks=claim(status="todo"))` overrides, pytest 9 `subtests`, `--claims-preview` stdout previews, `pytest-xdist` controller aggregation, eager worker-side secret/path/surrogate redaction, and read-only `--claims-check` verification with compact unified diffs in `pytest_terminal_summary`.
