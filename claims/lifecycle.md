# Lifecycle

Spec-first lifecycle transitions, always-on guards, and pytest 9 integration.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     4 |           4 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                              | Title                                                                                                             | Source                                                                |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| [implemented] | [LIFE-ALWAYSON](#life-alwayson-plain-pytest-enforces-lifecycle-marks-and-rejects-misplaced-or-undecorated-claims-and-standalone-modifier-flags) | Plain `pytest` enforces lifecycle marks and rejects misplaced or undecorated claims and standalone modifier flags | [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) |
| [implemented] | [LIFE-STATES](#life-states-skipped-claims-assertion-failures-teardown-crashes-and-per-parameter-todo-overrides-fold-deterministically)          | Skipped claims, assertion failures, teardown crashes, and per-parameter todo overrides fold deterministically     | [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) |
| [implemented] | [LIFE-SUBTESTS](#life-subtests-pytest-9-built-in-subtests-marks-failing-subtests-broken-on-active-claims-and-green-todo-on-planned-claims)      | Pytest 9 built-in `subtests` marks failing subtests broken on active claims and green todo on planned claims      | [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) |
| [implemented] | [LIFE-TODO](#life-todo-planned-todo-claims-stay-green-while-unimplemented-and-fail-once-assertions-pass)                                        | Planned `todo` claims stay green while unimplemented and fail once assertions pass                                | [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) |

## LIFE-ALWAYSON: Plain `pytest` enforces lifecycle marks and rejects misplaced or undecorated claims and standalone modifier flags

Steps:

- [x] Verify plain pytest keeps strict markers green without writing reports
- [x] Verify modifier flags, undecorated claims, and @claim outside claims_root all fail fast

Records:

- `strict_markers`: `true`
- `undecorated_rejected`: `true`
- `misplaced_rejected`: `true`

Status: [implemented] | Source: [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) | Tags: `cli` `lifecycle`

## LIFE-STATES: Skipped claims, assertion failures, teardown crashes, and per-parameter todo overrides fold deterministically

Steps:

- [x] Run mixed lifecycle suite and verify folded statuses and index open_items

Records:

- `verified_states`: `["skipped", "broken", "todo"]`

Status: [implemented] | Source: [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) | Tags: `lifecycle`

## LIFE-SUBTESTS: Pytest 9 built-in `subtests` marks failing subtests broken on active claims and green todo on planned claims

Steps:

- [x] Run passing and planned subtests claims and confirm clean green exit
- [x] Run an active claim with a failing subtest and verify non-zero exit and broken status

Records:

- `subtests_implemented`: `implemented`
- `subtests_todo`: `todo`
- `subtests_failed`: `broken`

Status: [implemented] | Source: [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) | Tags: `lifecycle` `pytest9`

## LIFE-TODO: Planned `todo` claims stay green while unimplemented and fail once assertions pass

This forces teams and coding agents to remove `status='todo'` as soon as a capability is implemented, even when pytest runs with `--runxfail`.

Steps:

- [x] Confirm failing todo spec succeeds in draft mode and records status as todo
- [x] Confirm passing todo spec fails loudly as broken even under --runxfail

Records:

- `initial_status`: `todo`
- `stale_todo_status`: `broken`

Status: [implemented] | Source: [`tests/claims/test_lifecycle.py`](../tests/claims/test_lifecycle.py) | Tags: `lifecycle`
