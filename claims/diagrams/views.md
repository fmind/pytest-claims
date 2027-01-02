# Views

See [Claims](../README.md) and [CONTEXT.md](../CONTEXT.md).

## Entities

```mermaid
erDiagram
  accTitle: Views entities
  accDescr: Verified domain entities, proven keys, and relationships grounded in passing claims.
  claimspec }o..|| claimmodule : "belongs_to (slug)"
  claimmodule {
    string slug PK
    string title UK
  }
  claimspec {
    string id PK
    string module_slug FK
    string title
  }
```

| Entity        | Proven by                                                                                                                               |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `ClaimModule` | [VIEW-ENTITIES](../views.md#view-entities-entityverify-reflects-python-type-hints-stamps-verified-pkukfk-keys-and-compiles-er-diagrams) |
| `ClaimSpec`   | [VIEW-ENTITIES](../views.md#view-entities-entityverify-reflects-python-type-hints-stamps-verified-pkukfk-keys-and-compiles-er-diagrams) |

### Verified Constraints

| Entity        | Fields        | Key  | Kind     | Rule                                     |
| ------------- | ------------- | ---- | -------- | ---------------------------------------- |
| `ClaimModule` | `slug`        | `PK` | `reject` | rejects duplicate module slug            |
| `ClaimModule` | `title`       | `UK` | `reject` | rejects blank module title               |
| `ClaimSpec`   | `id`          | `PK` | `reject` | rejects duplicate claim id               |
| `ClaimSpec`   | `module_slug` | `FK` | `reject` | rejects claim referencing unknown module |
| `ClaimSpec`   | `title`       |      | `accept` | accepts non-empty title                  |

## States

### ClaimLifecycle

```mermaid
stateDiagram-v2
  accTitle: ClaimLifecycle states
  accDescr: State transitions verified by observing real states before and after execution.
  [*] --> todo : declare todo
  broken --> [*] : fail CI
  implemented --> broken : regression detected
  todo --> implemented : assertions pass
```

Unreached declared states: `skipped`

| From          | Trigger             | To            | Outcome              | Proven by                                                                                                                                |
| ------------- | ------------------- | ------------- | -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `[*]`         | declare todo        | `todo`        | transition           | [VIEW-STATES](../views.md#view-states-statemachineobserve-verifies-live-transitions-rejected-guards-terminal-exits-and-unreached-states) |
| `broken`      | fail CI             | `[*]`         | terminal             | [VIEW-STATES](../views.md#view-states-statemachineobserve-verifies-live-transitions-rejected-guards-terminal-exits-and-unreached-states) |
| `implemented` | regression detected | `broken`      | transition           | [VIEW-STATES](../views.md#view-states-statemachineobserve-verifies-live-transitions-rejected-guards-terminal-exits-and-unreached-states) |
| `implemented` | revert to todo      | `implemented` | rejected (unchanged) | [VIEW-STATES](../views.md#view-states-statemachineobserve-verifies-live-transitions-rejected-guards-terminal-exits-and-unreached-states) |
| `todo`        | assertions pass     | `implemented` | transition           | [VIEW-STATES](../views.md#view-states-statemachineobserve-verifies-live-transitions-rejected-guards-terminal-exits-and-unreached-states) |

## Sequences

### Report Publish Flow

```mermaid
sequenceDiagram
  accTitle: Report Publish Flow
  accDescr: Single-branch runtime messages captured from real execution in passing claims.
  participant cli as CLI
  participant claimsapi as ClaimsAPI
  cli->>+claimsapi: POST /reports/publish
  claimsapi-->>cli: 201 application/json
  deactivate claimsapi
  cli->>+claimsapi: POST /reports/private
  claimsapi--xcli: 401 text/plain
  deactivate claimsapi
```

Metadata:

- Participants: `CLI`, `ClaimsAPI`
- Messages: 4
- Errors observed: 1
- Proven by: [VIEW-SEQUENCE](../views.md#view-sequence-sequence-and-httpseqwrap_wsgi-record-live-http-flows-while-redacting-sensitive-headers) ([`tests/claims/test_views.py`](../../tests/claims/test_views.py))
