# Architecture

See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md).

## Boundaries

```mermaid
flowchart LR
  accTitle: Architecture boundaries
  accDescr: Runtime-verified inbound actors, external services, and data stores grounded in passing claims.
  system["pytest-claims"]
  in_developer_ci(["Developer / CI"])
  in_developer_ci -->|"pytest CLI (CLI flags)"| system
  store_repository_filesystem[("Repository Filesystem")]
  system -->|"Living Specs (Markdown / JSON)"| store_repository_filesystem
```

| Kind      | Name         | Peer                  | Transport         | Proven by                                                                                                                                               |
| --------- | ------------ | --------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `inbound` | pytest CLI   | Developer / CI        | `CLI flags`       | [ARCH-CONTEXT](../architecture.md#arch-context-pytest-claims-exposes-deterministic-pytest-cli-and-sdk-boundaries-backed-by-confined-repository-storage) |
| `store`   | Living Specs | Repository Filesystem | `Markdown / JSON` | [ARCH-CONTEXT](../architecture.md#arch-context-pytest-claims-exposes-deterministic-pytest-cli-and-sdk-boundaries-backed-by-confined-repository-storage) |

### Verified Rules

| Boundary     | Kind     | Rule                                                    |
| ------------ | -------- | ------------------------------------------------------- |
| pytest CLI   | `accept` | verifies committed specs with --claims-check            |
| pytest CLI   | `accept` | writes deterministic specs with --claims                |
| pytest CLI   | `reject` | rejects mutually exclusive CLI flags                    |
| Living Specs | `accept` | writes confined Markdown and JSON reports under claims/ |

## pytest-claims Package Layers

Metadata:

- Packages: 10
- Direct imports: 22 (13 shown after transitive reduction)
- External deps: 3
- Proven by: [ARCH-LAYERS](../architecture.md#arch-layers-pytest-claims-enforces-a-strict-5-layer-acyclic-package-hierarchy-with-scoped-pytest-imports) ([`tests/claims/test_architecture.py`](../../tests/claims/test_architecture.py))
- Verified policies: `forbid pytest_claims -> pytest_claims.httpseq`, `forbid pytest_claims -> pytest_claims.packages`, `scoped external dependencies`, `strict acyclic layers`

```mermaid
flowchart TB
  accTitle: pytest-claims Package Layers
  accDescr: Transitive reduction of the verified acyclic Python package dependency graph.
  pytest_claims_plugin["L4: pytest_claims.plugin"]
  pytest_claims["L3: pytest_claims"]
  pytest_claims_runtime["L3: pytest_claims._runtime"]
  pytest_claims_httpseq["L3: pytest_claims.httpseq"]
  pytest_claims_packages["L3: pytest_claims.packages"]
  pytest_claims_render["L2: pytest_claims._render"]
  pytest_claims_storage["L2: pytest_claims._storage"]
  pytest_claims_views["L2: pytest_claims._views"]
  pytest_claims_sanitize["L1: pytest_claims._sanitize"]
  pytest_claims_model["L0: pytest_claims._model"]
  pytest_claims --> pytest_claims_storage
  pytest_claims --> pytest_claims_views
  pytest_claims_render --> pytest_claims_sanitize
  pytest_claims_runtime --> pytest_claims_render
  pytest_claims_runtime --> pytest_claims_storage
  pytest_claims_runtime --> pytest_claims_views
  pytest_claims_sanitize --> pytest_claims_model
  pytest_claims_storage --> pytest_claims_sanitize
  pytest_claims_views --> pytest_claims_sanitize
  pytest_claims_httpseq --> pytest_claims_views
  pytest_claims_packages --> pytest_claims_storage
  pytest_claims_packages --> pytest_claims_views
  pytest_claims_plugin --> pytest_claims_runtime
```

| Layer                        | Package                   | Description                                                                                                                   |
| ---------------------------- | ------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| L4 (Plugin Entrypoint)       | `pytest_claims.plugin`    | Pytest11 entry point with always-on lifecycle guards and lazy reporting registration.                                         |
| L3 (SDK, Adapters & Runtime) | `pytest_claims`           | Turn pytest black-box acceptance tests into deterministic living specifications, grounded Mermaid diagrams, and JSON reports. |
| L3 (SDK, Adapters & Runtime) | `pytest_claims._runtime`  | Worker collection, fixture guards, xdist aggregation, and session reporting.                                                  |
| L3 (SDK, Adapters & Runtime) | `pytest_claims.httpseq`   | Stdlib-only HTTP adapters (WSGI, ASGI, and urllib) composing on `SequenceRecorder.call()`.                                    |
| L3 (SDK, Adapters & Runtime) | `pytest_claims.packages`  | Stdlib-only Python package dependency DAG, layer, and import policy verification.                                             |
| L2 (Core Engines)            | `pytest_claims._render`   | Deterministic Markdown, Mermaid, requirement, and JSON report renderers.                                                      |
| L2 (Core Engines)            | `pytest_claims._storage`  | Confined filesystem writes, manifest ownership pruning, and semantic diffing.                                                 |
| L2 (Core Engines)            | `pytest_claims._views`    | Public claim decorator, composable rules, ER entities, boundaries, states, and sequences.                                     |
| L1 (Sanitization)            | `pytest_claims._sanitize` | Worker-side secret redaction, path scrubbing, Unicode stripping, and value sanitization.                                      |
| L0 (Data Model)              | `pytest_claims._model`    | Frozen data models, wire envelopes, and semantic diagram merging.                                                             |

### External Dependencies

| Package                  | External Import |
| ------------------------ | --------------- |
| `pytest_claims._runtime` | `pytest`        |
| `pytest_claims._views`   | `pytest`        |
| `pytest_claims.plugin`   | `pytest`        |
