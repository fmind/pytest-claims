# Claims

pytest-claims turns ordinary pytest black-box acceptance tests into deterministic Markdown specifications, grounded Mermaid diagrams, and JSON reports.

See [CONTEXT.md](CONTEXT.md) for background context and agreed assumptions.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|    22 |          22 |    0 |       0 |      0 |

## Modules

| Module                          | Summary                                                                                                     | Total | Implemented | Todo | Skipped | Broken |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------- | ----: | ----------: | ---: | ------: | -----: |
| [Architecture](architecture.md) | Verified layered package architecture and system boundaries of `pytest-claims`.                             |     2 |           2 |    0 |       0 |      0 |
| [Lifecycle](lifecycle.md)       | Spec-first lifecycle transitions, always-on guards, and built-in subtests integration.                      |     4 |           4 |    0 |       0 |      0 |
| [Privacy](privacy.md)           | Eager secret redaction, path scrubbing, and hostile Unicode sanitization.                                   |     2 |           2 |    0 |       0 |      0 |
| [Reporting](reporting.md)       | Deterministic Markdown and JSON claim generation across layouts, seeds, and workers.                        |     7 |           7 |    0 |       0 |      0 |
| [Security](security.md)         | Repository confinement, tampered index rejection, Markdown safety, and partial-run guards.                  |     3 |           3 |    0 |       0 |      0 |
| [Views](views.md)               | Grounded execution views for entities, state machines, HTTP sequences, and fail-closed diagram compilation. |     4 |           4 |    0 |       0 |      0 |

## Diagrams

Visual diagrams compiled from verified claims and requirement links.

| Group                                    | Kinds                             | Summary                                                                                                                  | Claims |
| ---------------------------------------- | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | -----: |
| [Architecture](diagrams/architecture.md) | `boundaries`, `packages`          | 10 packages, 22 imports, 3 external deps, 4 policies, 2 boundaries                                                       |      2 |
| [Requirements](diagrams/requirements.md) | `requirements`                    | 22 claims, 6 modules, 14 dependencies                                                                                    |     22 |
| [Views](diagrams/views.md)               | `entities`, `sequences`, `states` | 2 entities, 5 constraints, 1 state diagram (4 transitions, 1 rejected guard, 1 unreached state), 1 sequence (4 messages) |      3 |

## Tags

| Tag            | Total | Implemented | Todo | Skipped | Broken |
| -------------- | ----: | ----------: | ---: | ------: | -----: |
| `architecture` |     2 |           2 |    0 |       0 |      0 |
| `cli`          |     5 |           5 |    0 |       0 |      0 |
| `config`       |     1 |           1 |    0 |       0 |      0 |
| `determinism`  |     1 |           1 |    0 |       0 |      0 |
| `diagrams`     |     7 |           7 |    0 |       0 |      0 |
| `lifecycle`    |     4 |           4 |    0 |       0 |      0 |
| `markdown`     |     1 |           1 |    0 |       0 |      0 |
| `privacy`      |     2 |           2 |    0 |       0 |      0 |
| `reporting`    |     7 |           7 |    0 |       0 |      0 |
| `security`     |     6 |           6 |    0 |       0 |      0 |
| `storage`      |     2 |           2 |    0 |       0 |      0 |
| `subtests`     |     1 |           1 |    0 |       0 |      0 |
| `views`        |     4 |           4 |    0 |       0 |      0 |
