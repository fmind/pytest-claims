# Lifecycle

Spec-first lifecycle transitions, always-on guards, and pytest 9 integration.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     4 |           4 |    0 |       0 |      0 |

## Overview

| Status        | Claim                                                                                                                                                                                                                                                    | Source                                                                |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| [implemented] | [LIFE-ALWAYSON: Plain `pytest` enforces lifecycle marks and rejects misplaced `@claim` tests or standalone modifier flags](#life-alwayson-plain-pytest-enforces-lifecycle-marks-and-rejects-misplaced-claim-tests-or-standalone-modifier-flags)          | [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) |
| [implemented] | [LIFE-STATES: Skipped claims, assertion failures, teardown crashes, and per-parameter todo overrides fold deterministically](#life-states-skipped-claims-assertion-failures-teardown-crashes-and-per-parameter-todo-overrides-fold-deterministically)    | [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) |
| [implemented] | [LIFE-SUBTESTS: Pytest 9 built-in `subtests` marks failing subtests broken on active claims and green todo on planned claims](#life-subtests-pytest-9-built-in-subtests-marks-failing-subtests-broken-on-active-claims-and-green-todo-on-planned-claims) | [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) |
| [implemented] | [LIFE-TODO: Planned `todo` claims stay green while unimplemented and fail once assertions pass](#life-todo-planned-todo-claims-stay-green-while-unimplemented-and-fail-once-assertions-pass)                                                             | [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) |

## LIFE-ALWAYSON: Plain `pytest` enforces lifecycle marks and rejects misplaced `@claim` tests or standalone modifier flags

Status: [implemented]

Steps:

- [x] Verify plain pytest keeps strict markers green without writing reports
- [x] Verify modifier flags without --claims and @claim outside claims_root both fail fast

Records:

- `strict_markers`: `true`
- `misplaced_rejected`: `true`

Metadata:

- Source: [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py)
- Tags: `cli` `lifecycle`

## LIFE-STATES: Skipped claims, assertion failures, teardown crashes, and per-parameter todo overrides fold deterministically

Status: [implemented]

Steps:

- [x] Run mixed lifecycle suite and verify folded statuses and index open_items

Records:

- `verified_states`: `["skipped", "broken", "todo"]`

Metadata:

- Source: [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py)
- Tags: `lifecycle`

## LIFE-SUBTESTS: Pytest 9 built-in `subtests` marks failing subtests broken on active claims and green todo on planned claims

Status: [implemented]

Steps:

- [x] Run passing and planned subtests claims and confirm clean green exit
- [x] Run an active claim with a failing subtest and verify non-zero exit and broken status

Records:

- `subtests_implemented`: `implemented`
- `subtests_todo`: `todo`
- `subtests_failed`: `broken`

Metadata:

- Source: [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py)
- Tags: `lifecycle` `pytest9`

## LIFE-TODO: Planned `todo` claims stay green while unimplemented and fail once assertions pass

Status: [implemented]

This forces teams and coding agents to remove `status='todo'` as soon as a capability is implemented, even when pytest runs with `--runxfail`.

Steps:

- [x] Confirm failing todo spec succeeds in draft mode and records status as todo
- [x] Confirm passing todo spec fails loudly as broken even under --runxfail

Records:

- `initial_status`: `todo`
- `stale_todo_status`: `broken`

Metadata:

- Source: [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py)
- Tags: `lifecycle`
