# Security

Repository confinement, tampered index rejection, Markdown safety, and partial-run guards.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     3 |           3 |    0 |       0 |      0 |

## Overview

| Status        | ID                                                                                                                                           | Title                                                                                                              | Source                                                              |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------- |
| [implemented] | [SEC-CONFINE](#sec-confine-output-directories-stay-inside-the-repository-refuse-symlinks-and-unowned-overwrites-and-reject-tampered-indexes) | Output directories stay inside the repository, refuse symlinks and unowned overwrites, and reject tampered indexes | [`tests/claims/test_security.py`](../tests/claims/test_security.py) |
| [implemented] | [SEC-MARKDOWN](#sec-markdown-hostile-html-images-and-non-https-links-are-neutralized-in-markdown-while-json-and-dictstr-int-stay-clean)      | Hostile HTML, images, and non-HTTPS links are neutralized in Markdown while JSON and `dict[str, int]` stay clean   | [`tests/claims/test_security.py`](../tests/claims/test_security.py) |
| [implemented] | [SEC-PARTIAL](#sec-partial-filtered-runs-skip-disk-writes-under---claims-and-fail-closed-under---claims-check)                               | Filtered runs skip disk writes under `--claims` and fail closed under `--claims-check`                             | [`tests/claims/test_security.py`](../tests/claims/test_security.py) |

## Dependencies

```mermaid
flowchart LR
  accTitle: Security Dependencies
  accDescr: Local claim dependencies and direct external prerequisites.
  PRIV_REDACT["PRIV-REDACT (Privacy)"]
  SEC_MARKDOWN["SEC-MARKDOWN"]
  SEC_MARKDOWN --> PRIV_REDACT
```

## SEC-CONFINE: Output directories stay inside the repository, refuse symlinks and unowned overwrites, and reject tampered indexes

Steps:

- [x] Reject escaping and symlinked --claims-dir or --claims-root options
- [x] Refuse overwriting a pre-existing unowned file matching a generated slug
- [x] Fail closed on tampered json/index.json traversal without deleting repository files

Records:

- `confinement`: `verified`
- `symlink_rejected`: `true`
- `tampered_index`: `rejected`

Status: [implemented] | Source: [`tests/claims/test_security.py`](../tests/claims/test_security.py) | Tags: `security` `storage`

## SEC-MARKDOWN: Hostile HTML, images, and non-HTTPS links are neutralized in Markdown while JSON and `dict[str, int]` stay clean

Steps:

- [x] Generate reports and verify Markdown neutralization vs plain JSON preservation

Records:

- `html_escaped`: `true`
- `json_plain`: `true`

Status: [implemented] | Source: [`tests/claims/test_security.py`](../tests/claims/test_security.py) | Requires: [PRIV-REDACT](privacy.md#priv-redact-secrets-local-filesystem-paths-html-comments-and-invisible-unicode-never-leak-into-reports-or-user_properties) | Tags: `markdown` `security`

## SEC-PARTIAL: Filtered runs skip disk writes under `--claims` and fail closed under `--claims-check`

Steps:

- [x] Generate baseline reports for all claims
- [x] Verify filtered -k run preserves reports under --claims and fails under --claims-check

Records:

- `partial_write`: `skipped`
- `partial_check`: `failed`

Status: [implemented] | Source: [`tests/claims/test_security.py`](../tests/claims/test_security.py) | Tags: `cli` `security`
