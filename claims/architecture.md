# Architecture

Verified layered package architecture and system boundaries of `pytest-claims`.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     2 |           2 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                    | Title                                                                                                     | Source                                                                      |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| [implemented] | [ARCH-CONTEXT](#arch-context-pytest-claims-exposes-deterministic-pytest-cli-and-sdk-boundaries-backed-by-confined-repository-storage) | `pytest-claims` exposes deterministic pytest CLI and SDK boundaries backed by confined repository storage | [`tests/claims/test_architecture.py`](../tests/claims/test_architecture.py) |
| [implemented] | [ARCH-LAYERS](#arch-layers-pytest-claims-enforces-a-strict-5-layer-acyclic-package-hierarchy-with-scoped-pytest-imports)              | `pytest-claims` enforces a strict 5-layer acyclic package hierarchy with scoped `pytest` imports          | [`tests/claims/test_architecture.py`](../tests/claims/test_architecture.py) |

## Dependencies

```mermaid
flowchart LR
  accTitle: Architecture Dependencies
  accDescr: Local claim dependencies and direct external prerequisites.
  ARCH_CONTEXT["ARCH-CONTEXT"]
  ARCH_LAYERS["ARCH-LAYERS"]
  ARCH_CONTEXT --> ARCH_LAYERS
```

## ARCH-CONTEXT: `pytest-claims` exposes deterministic pytest CLI and SDK boundaries backed by confined repository storage

Steps:

- [x] boundary: pytest CLI
  - [x] accept: writes deterministic specs with --claims
  - [x] accept: verifies committed specs with --claims-check
  - [x] reject: rejects mutually exclusive CLI flags
- [x] boundary: Living Specs
  - [x] accept: writes confined Markdown and JSON reports under claims/

Records:

- Verified CLI and confined storage system context boundaries

Status: [implemented] | Source: [`tests/claims/test_architecture.py`](../tests/claims/test_architecture.py) | Requires: [ARCH-LAYERS](#arch-layers-pytest-claims-enforces-a-strict-5-layer-acyclic-package-hierarchy-with-scoped-pytest-imports) | Diagrams: [Architecture](diagrams/architecture.md) | Tags: `architecture` `diagrams`

## ARCH-LAYERS: `pytest-claims` enforces a strict 5-layer acyclic package hierarchy with scoped `pytest` imports

Internal modules live under private subpackages collapsed into package nodes, optional stdlib adapters (`pytest_claims.packages` and `pytest_claims.httpseq`) stay decoupled from the root package, and core model, sanitization, storage, and rendering layers remain pure stdlib.

Steps:

- [x] packages: pytest-claims Package Layers

Records:

- Verified strict 5-layer acyclic package hierarchy and adapter decoupling
- `package_count`: `10`
- `reduced_edge_count`: `13`

Status: [implemented] | Source: [`tests/claims/test_architecture.py`](../tests/claims/test_architecture.py) | Diagrams: [Architecture](diagrams/architecture.md) | Tags: `architecture` `diagrams`
