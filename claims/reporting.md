# Reporting

Deterministic Markdown and JSON claim generation across layouts, seeds, and workers.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     5 |           5 |    0 |       0 |      0 |

## Overview

| Status        | Section                     | Claim                                                                                                                                                                                                                                                    | Source                                                                |
| ------------- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| [implemented] |                             | [RPT-CONFIG: Custom `claims_root`, `claims_dir`, and opt-in `claims_source_lines` configure layouts in `pyproject.toml`](#rpt-config-custom-claims_root-claims_dir-and-opt-in-claims_source_lines-configure-layouts-in-pyprojecttoml)                    | [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py) |
| [implemented] |                             | [RPT-PAIRED: Generating claims produces Markdown in `claims/` and JSON in `claims/json/` while excluding plain unit tests](#rpt-paired-generating-claims-produces-markdown-in-claims-and-json-in-claimsjson-while-excluding-plain-unit-tests)            | [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py) |
| [implemented] |                             | [RPT-PREVIEW: `pytest -m claims`, `--claims-preview[=json]`, and `claims_markdown` streamline local and CI workflows](#rpt-preview-pytest--m-claims---claims-previewjson-and-claims_markdown-streamline-local-and-ci-workflows)                          | [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py) |
| [implemented] |                             | [RPT-PRUNE: Regenerating reports prunes removed modules while leaving hand-written files untouched](#rpt-prune-regenerating-reports-prunes-removed-modules-while-leaving-hand-written-files-untouched)                                                   | [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py) |
| [implemented] | Determinism & Parallel Runs | [RPT-DETERM: Generated Markdown and JSON files are byte-identical across random seeds and sequential vs parallel xdist runs](#rpt-determ-generated-markdown-and-json-files-are-byte-identical-across-random-seeds-and-sequential-vs-parallel-xdist-runs) | [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py) |

## RPT-CONFIG: Custom `claims_root`, `claims_dir`, and opt-in `claims_source_lines` configure layouts in `pyproject.toml`

Status: [implemented]

Ini options never activate report writing on plain `pytest` runs.

Steps:

- [x] Confirm plain pytest respects configured claims_root without writing to disk
- [x] Generate reports into configured directory with opt-in #L source lines

Records:

- `claims_root`: `tests/specs`
- `claims_dir`: `docs/claims`
- `source_lines`: `true`

Metadata:

- Source: [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py)
- Tags: `config` `reporting`

## RPT-PAIRED: Generating claims produces Markdown in `claims/` and JSON in `claims/json/` while excluding plain unit tests

Status: [implemented]

Each module under `tests/claims/` emits `<slug>.md` and `json/<slug>.json` alongside root `README.md` and `json/index.json`, and `--claims-check` detects drift without mutating disk.

Steps:

- [x] Generate claims reports for a project containing both claim and unit tests
- [x] Verify read-only --claims-check passes when synced and fails with a diff when drifted

Records:

- Verified paired Markdown, JSON, and read-only drift detection
- `schema_version`: `2`

Metadata:

- Source: [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py)
- Tags: `cli` `reporting`

## RPT-PREVIEW: `pytest -m claims`, `--claims-preview[=json]`, and `claims_markdown` streamline local and CI workflows

Status: [implemented]

Steps:

- [x] Select only claims via pytest -m claims and preview Markdown or JSON without writing files
- [x] Emit JSON-only output when claims_markdown is false while preserving ownership manifest

Records:

- `marker`: `claims`
- `preview_writes`: `0`
- `preview_formats`: `["markdown", "json"]`
- `markdown`: `false`

Metadata:

- Source: [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py)
- Tags: `cli` `reporting`

## RPT-PRUNE: Regenerating reports prunes removed modules while leaving hand-written files untouched

Status: [implemented]

Steps:

- [x] Generate reports for both modules alongside a hand-written file
- [x] Delete one test module and verify stale reports are pruned while NOTES.md stays intact

Records:

- `pruned`: `drop`
- `preserved`: `NOTES.md`

Metadata:

- Source: [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py)
- Tags: `reporting` `storage`

## Determinism & Parallel Runs

Verify byte-identical output across execution orders and xdist workers.

### RPT-DETERM: Generated Markdown and JSON files are byte-identical across random seeds and sequential vs parallel xdist runs

Status: [implemented]

Steps:

- [x] Generate reports sequentially under two random seeds
- [x] Generate reports with 2 xdist workers and verify byte-for-byte parity with sequential output

Records:

- `seeds_compared`: `3`
- `workers_compared`: `[0, 2]`

Metadata:

- Source: [`tests/claims/test_reporting.py`](../tests/claims/test_reporting.py)
- Tags: `determinism` `reporting`
