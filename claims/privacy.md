# Privacy

Eager secret redaction, path scrubbing, and hostile Unicode sanitization.

| Total | Implemented | Todo | Skipped | Broken |
| ----: | ----------: | ---: | ------: | -----: |
|     2 |           2 |    0 |       0 |      0 |

## Overview

| Status        | Claim                                                                                                                                                                                                                                                         | Source                                                            |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| [implemented] | [PRIV-REDACT: Secrets, local filesystem paths, HTML comments, and invisible Unicode never leak into reports or `user_properties`](#priv-redact-secrets-local-filesystem-paths-html-comments-and-invisible-unicode-never-leak-into-reports-or-user_properties) | [`tests/claims/test_privacy.py`](../tests/claims/test_privacy.py) |
| [implemented] | [PRIV-TRANSIENT: Runtime secrets scrub multiline assertion errors, sibling params, top-level keys, and values past record caps](#priv-transient-runtime-secrets-scrub-multiline-assertion-errors-sibling-params-top-level-keys-and-values-past-record-caps)   | [`tests/claims/test_privacy.py`](../tests/claims/test_privacy.py) |

## PRIV-REDACT: Secrets, local filesystem paths, HTML comments, and invisible Unicode never leak into reports or `user_properties`

Status: [implemented]

Redaction runs eagerly on test workers while preserving readable placeholders and non-secret AI metrics.

Steps:

- [x] Run a claim suite containing synthetic secrets, local paths, AI metrics, and hostile Unicode
- [x] Verify zero leaks across Markdown, JSON, and worker user_properties
- [x] Verify redacted placeholders, scrubbed paths, steps, and non-secret metrics render properly

Records:

- Verified zero leaks and positive placeholders across Markdown, JSON, and JUnit
- `scrubbed_patterns`: `8`

Metadata:

- Source: [`tests/claims/test_privacy.py`](../tests/claims/test_privacy.py)
- Tags: `privacy` `security`

## PRIV-TRANSIENT: Runtime secrets scrub multiline assertion errors, sibling params, top-level keys, and values past record caps

Status: [implemented]

Steps:

- [x] Run failing claim with runtime PEM, long JWT, and past-cap secrets and verify zero leakage

Records:

- `multiline_pem_scrubbed`: `true`
- `past_cap_harvested`: `true`

Metadata:

- Source: [`tests/claims/test_privacy.py`](../tests/claims/test_privacy.py)
- Tags: `privacy` `security`
