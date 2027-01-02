# Claims Context

pytest-claims turns ordinary pytest black-box acceptance tests into deterministic Markdown specifications, grounded Mermaid diagrams, and JSON reports.

Code holds details and `claims/` holds high-level intent, so start with [claims/README.md](README.md) to browse verified behavior and open work.

## Architectural Rationale

- **Zero extra runtime deps**: Require only Python and pytest at runtime, keeping optional stdlib adapters decoupled from the root package and shipping PEP 561 type metadata.
- **Tests own the spec**: Plain Python tests under `tests/claims/` with PEP 257 docstrings keep specifications coupled to real execution.
- **Worker-side sanitization**: Each worker eagerly masks secrets, scrubs local paths, and strips hostile Unicode before results leave the worker.
- **Confined controller storage**: The controller aggregates worker results, neutralizes active Markdown and HTML at render time while keeping JSON plain, and writes atomically inside the repo root without following symlinks.
- **Grounded execution views**: Composable rules, domain views, and optional stdlib adapters compile Mermaid diagrams strictly from passing implemented claims.
- **Git-first determinism and strict todo promotion**: Omitting volatile metadata keeps diffs clean, and failing unexpectedly passing todo specs stops stale markers from rotting.

## Agreed Assumptions

- **Public pytest hooks only**: Rely strictly on public pytest hooks and the supported Python and pytest baselines in [pyproject.toml](../pyproject.toml).
- **Offline suites**: Claim tests run offline under `TZ=UTC` with scanner-safe synthetic fixtures and emit no timestamps or host paths.
- **Ownership before pruning**: Validating `claims/json/index.json` protects hand-written files like `CONTEXT.md` from pruning on regeneration.

## Runtime & Safety Budgets

| Surface           | Cap                                                                                                                       |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Text lengths      | 400 chars single-line field, 4,000 chars claim summary, 4,096 chars capture                                               |
| Case evidence     | 100 steps (max depth 8), 50 records per case, 100 cases per claim                                                         |
| Records & secrets | 32 items per collection, nesting depth 6, 2,048 nodes, 1,024 secrets per case                                             |
| Requirements      | 32 prerequisites per claim, 20 connected modules in overview graph, 32 nodes in module zoom                               |
| Grounded views    | 16 boundaries/entities, 8 states/sequences, 4 packages per case; 32 rules/item, 64 transitions/case, 40 messages/sequence |
| Storage & tables  | 1 MiB `claims/json/index.json` ceiling, 40 diff lines, 256 KiB padded Markdown table ceiling                              |

## Non-Goals

- No browser screenshots, video capture, timing histograms, or trend dashboards (use Allure or Playwright trace viewer for rich media telemetry).
