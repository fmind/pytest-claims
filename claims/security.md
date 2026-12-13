# Security

Repository confinement, tampered index rejection, Markdown safety, and partial-run guards.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     3 |           3 |    0 |       0 |      0 |

## Overview

| Status        | Claim                                                                                                                                                                                                                                                            | Source                                                              |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| [implemented] | [SEC-CONFINE: Output directories stay inside the repository, refuse symlinks and unowned overwrites, and reject tampered indexes](#sec-confine-output-directories-stay-inside-the-repository-refuse-symlinks-and-unowned-overwrites-and-reject-tampered-indexes) | [`tests/claims/test_security.py`](../tests/claims/test_security.py) |
| [implemented] | [SEC-MARKDOWN: Hostile HTML, images, and non-HTTPS links are neutralized in Markdown while JSON and `dict[str, int]` stay clean](#sec-markdown-hostile-html-images-and-non-https-links-are-neutralized-in-markdown-while-json-and-dictstr-int-stay-clean)        | [`tests/claims/test_security.py`](../tests/claims/test_security.py) |
| [implemented] | [SEC-PARTIAL: Filtered runs skip disk writes under `--claims` and fail closed under `--claims-check`](#sec-partial-filtered-runs-skip-disk-writes-under---claims-and-fail-closed-under---claims-check)                                                           | [`tests/claims/test_security.py`](../tests/claims/test_security.py) |

## SEC-CONFINE: Output directories stay inside the repository, refuse symlinks and unowned overwrites, and reject tampered indexes

Status: [implemented]

Steps:

- [x] Reject escaping and symlinked --claims-dir or --claims-root options
- [x] Refuse overwriting a pre-existing unowned file matching a generated slug
- [x] Fail closed on tampered json/index.json traversal without deleting repository files

Records:

- `confinement`: `verified`
- `symlink_rejected`: `true`
- `tampered_index`: `rejected`

Metadata:

- Source: [`tests/claims/test_security.py`](../tests/claims/test_security.py)
- Tags: `security` `storage`

## SEC-MARKDOWN: Hostile HTML, images, and non-HTTPS links are neutralized in Markdown while JSON and `dict[str, int]` stay clean

Status: [implemented]

Steps:

- [x] Generate reports and verify Markdown neutralization vs plain JSON preservation

Records:

- `html_escaped`: `true`
- `json_plain`: `true`

Metadata:

- Source: [`tests/claims/test_security.py`](../tests/claims/test_security.py)
- Tags: `markdown` `security`

## SEC-PARTIAL: Filtered runs skip disk writes under `--claims` and fail closed under `--claims-check`

Status: [implemented]

Steps:

- [x] Generate baseline reports for all claims
- [x] Verify filtered -k run preserves reports under --claims and fails under --claims-check

Records:

- `partial_write`: `skipped`
- `partial_check`: `failed`

Metadata:

- Source: [`tests/claims/test_security.py`](../tests/claims/test_security.py)
- Tags: `cli` `security`
