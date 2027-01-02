# Views

Grounded execution views for entities, state machines, HTTP sequences, and fail-closed diagram compilation.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     4 |           4 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                     | Title                                                                                                           | Source                                                        |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| [implemented] | [VIEW-ENTITIES](#view-entities-entityverify-reflects-python-type-hints-stamps-verified-pkukfk-keys-and-compiles-er-diagrams)           | `Entity.verify()` reflects Python type hints, stamps verified PK/UK/FK keys, and compiles ER diagrams           | [`tests/claims/test_views.py`](../tests/claims/test_views.py) |
| [implemented] | [VIEW-GROUNDING](#view-grounding-only-passing-implemented-claims-publish-diagram-facts-into-claimsjsondiagramsjson-and-claimsdiagrams) | Only passing `implemented` claims publish diagram facts into `claims/json/diagrams.json` and `claims/diagrams/` | [`tests/claims/test_views.py`](../tests/claims/test_views.py) |
| [implemented] | [VIEW-SEQUENCE](#view-sequence-sequence-and-httpseqwrap_wsgi-record-live-http-flows-while-redacting-sensitive-headers)                 | `sequence()` and `httpseq.wrap_wsgi()` record live HTTP flows while redacting sensitive headers                 | [`tests/claims/test_views.py`](../tests/claims/test_views.py) |
| [implemented] | [VIEW-STATES](#view-states-statemachineobserve-verifies-live-transitions-rejected-guards-terminal-exits-and-unreached-states)          | `StateMachine.observe()` verifies live transitions, rejected guards, terminal exits, and unreached states       | [`tests/claims/test_views.py`](../tests/claims/test_views.py) |

## VIEW-ENTITIES: `Entity.verify()` reflects Python type hints, stamps verified PK/UK/FK keys, and compiles ER diagrams

Steps:

- [x] entity: ClaimModule
  - [x] reject: rejects duplicate module slug
  - [x] reject: rejects blank module title
- [x] entity: ClaimSpec
  - [x] reject: rejects duplicate claim id
  - [x] accept: accepts non-empty title
  - [x] reject: rejects claim referencing unknown module

Records:

- Verified reflected ER entities and PK/UK/FK constraints

Status: [implemented] | Source: [`tests/claims/test_views.py`](../tests/claims/test_views.py) | Diagrams: [Views](diagrams/views.md) | Tags: `diagrams` `views`

## VIEW-GROUNDING: Only passing `implemented` claims publish diagram facts into `claims/json/diagrams.json` and `claims/diagrams/`

Steps:

- [x] Run --claims with mixed implemented, todo, and skipped claims
- [x] Confirm diagrams.json and claims/diagrams/ contain only the passing implemented group

Records:

- Verified fail-closed exclusion of todo and skipped claims from published diagrams

Status: [implemented] | Source: [`tests/claims/test_views.py`](../tests/claims/test_views.py) | Tags: `diagrams` `security` `views`

## VIEW-SEQUENCE: `sequence()` and `httpseq.wrap_wsgi()` record live HTTP flows while redacting sensitive headers

Records:

- Verified WSGI sequence recording and authorization, query, and cookie redaction

Status: [implemented] | Source: [`tests/claims/test_views.py`](../tests/claims/test_views.py) | Diagrams: [Views](diagrams/views.md) | Tags: `diagrams` `views`

## VIEW-STATES: `StateMachine.observe()` verifies live transitions, rejected guards, terminal exits, and unreached states

Steps:

- [x] state start to `todo` (declare todo)
- [x] state `todo` to `implemented` (assertions pass)
- [x] state reject revert to todo in `implemented`
- [x] state `implemented` to `broken` (regression detected)
- [x] state end `broken` (fail CI)

Records:

- Verified live state machine transitions, rejected guard, and unreached declared state surfacing

Status: [implemented] | Source: [`tests/claims/test_views.py`](../tests/claims/test_views.py) | Diagrams: [Views](diagrams/views.md) | Tags: `diagrams` `views`
