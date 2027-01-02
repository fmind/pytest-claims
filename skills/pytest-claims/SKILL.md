---
name: pytest-claims
description: "Write Python black-box acceptance tests with pytest-claims to produce grounded living specifications, Mermaid diagrams, and semantic intent diffs."
license: MIT
---

# pytest-claims

Turn black-box pytest acceptance tests under `tests/claims/` into deterministic living specifications, grounded Mermaid diagrams, and JSON reports under `claims/`.

Code holds details and `claims/` holds high-level intent, so read `claims/README.md` and `claims/CONTEXT.md` first when orienting in a repository.

## Design & Signal Rules

- **Keep claims high-signal and public**: Write plain 6 to 10 word titles without flags or backticks, keeping acceptance contracts in `tests/claims/` and fast unit tests elsewhere.
- **Lead context with one plain sentence**: Report generation copies the first paragraph of `claims/CONTEXT.md` into `claims/README.md`, keeping rationale and budgets in `claims/CONTEXT.md`.
- **Link real prerequisites**: Declare cross-claim dependencies with `requires` so requirement and module dependency diagrams stay focused.
- **Record deterministic facts and mask secrets**: Attach JSON-safe facts with `record()` and wrap secrets in `masked()`, skipping tautological booleans, timestamps, and arbitrary reprs.
- **Ground diagrams in passing execution**: Verify boundaries, entities, state machines, sequences, and package layers inside passing implemented claims so Mermaid views never drift.

## Workflow

### 1. Install and configure

Add pytest-claims to dev dependencies and optionally forbid white-box fixtures like `monkeypatch` under `tests/claims/`:

```bash
uv add --group dev pytest-claims
```

```toml
[tool.pytest]
claims_forbid_fixtures = ["monkeypatch"]
```

### 2. Author black-box specs

- Put specs in `tests/claims/test_<domain>.py` with PEP 257 docstrings on modules, classes, and `@claim` functions.
- Structure flows with steps, attach JSON-safe facts, mask secrets, and mark open specs todo or skipped with a reason as shown below.
- Run `python -m pydoc pytest_claims` (plus `pytest_claims.packages` and `pytest_claims.httpseq`) for view descriptors and stdlib adapters.

```python
# tests/claims/test_auth.py
"""Auth

Access control rules for workspace admins and editors.
"""

from pytest_claims import claim, masked, record, step


@claim(id="AUTH-ADMIN", tags=("auth", "security"))
def test_admin_assigns_role() -> None:
    """Admin assigns editor roles while viewers are rejected."""
    with step("Grant editor role"):
        record("Assigned role cleanly", role="editor", session_token=masked("synth-token-1234"))


@claim(id="AUTH-AUDIT", status="todo", reason="Audit log lands next milestone", tags=("auth", "security"))
def test_role_change_writes_audit_log() -> None:
    """Role updates emit an immutable audit entry."""
    raise NotImplementedError
```

### 3. Generate, diff, and verify

Never hand-edit generated files under `claims/`: update tests or `claims/CONTEXT.md` and regenerate, and run `pytest --help` for JSON preview, JSON diff, draft, and marker options.

```bash
pytest tests/claims --claims                # Write and prune reports under claims/
pytest tests/claims --claims --claims-draft # Allow all-todo suites before first implementation
pytest -k test_admin --claims-preview       # Preview Markdown without writing
pytest --claims-diff                        # Show semantic intent diff
pytest --claims-check                       # Fail CI if committed claims/ drift
```

## Gotchas

- **Always-on placement guards**: Plain pytest rejects `@claim` outside the claims root and undecorated tests inside it.
- **Acyclic grounded prerequisites**: Unknown IDs, cycles, and implemented claims requiring non-implemented claims fail closed on full runs.
- **Strict todo lifecycle**: Planned specs fail loudly once assertions pass and cannot be combined with native pytest skip or xfail marks.
- **Cached dynamic fixtures**: Forbidden-fixture checks use public pytest hooks only, so they cannot intercept already-cached session or module dynamic lookups.
- **Reserved module slugs**: Never name claim modules after reserved slugs (context, diagrams, index, readme, or requirements).
- **Empty views fail closed**: Every view proof must execute and record at least one verified fact, and non-implemented claims never publish diagram data.
- **Unfiltered full runs**: Filtered or errored runs skip writes under `--claims` and fail closed under `--claims-check` and `--claims-diff`.

## Documentation

- [pytest-claims repository](https://github.com/fmind/pytest-claims)
- [JSON Schema](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v4.json)
