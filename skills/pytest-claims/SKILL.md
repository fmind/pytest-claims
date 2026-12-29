---
name: pytest-claims
description: "Write Python black-box acceptance tests with pytest-claims and generate or verify deterministic Markdown and JSON living specifications."
---

# pytest-claims

Use `pytest-claims` to turn black-box `pytest` acceptance tests under `tests/claims/` into deterministic, redacted living specifications under `claims/`.

Keep fast unit tests plain under `tests/` and reserve `@claim` specs for public behavioral contracts.

## Workflow

### 1. Install and configure

- Add `pytest-claims` to your dev dependency group and optionally block white-box fixtures like `monkeypatch` under `tests/claims/`.

```bash
uv add --group dev pytest-claims
```

```toml
[tool.pytest]
claims_forbid_fixtures = ["monkeypatch"]
```

### 2. Author black-box specs under `tests/claims/`

- Put specs in `tests/claims/test_<domain>.py` with PEP 257 docstrings on every module, test class, and `@claim` function.
- Structure journeys with `with step("..."):`, attach deterministic notes and key-value facts with `record(...)`, and wrap sensitive inputs in `masked(...)`.
- Mark planned behaviors with `@claim(status="todo", reason="...")` until assertions pass.
- Keep cross-claim assumptions, boundaries, and non-goals in hand-written `claims/CONTEXT.md`.

```python
# tests/claims/test_auth.py
"""Auth

Access control rules for workspace admins and editors.
"""

from pytest_claims import claim, masked, record, step


@claim(id="AUTH-ADMIN", status="todo", reason="Role service lands next milestone", tags=("auth", "security"))
def test_admin_assigns_role() -> None:
    """Admin can assign roles to other users."""
    with step("Grant editor role"):
        record("Assigned role cleanly", role="editor", session_token=masked("synth-token-1234"))
```

### 3. Generate, preview, and verify

- Regenerate `claims/` after spec or behavior changes, preview one claim without writing files, and verify zero drift in CI with `--claims-check`.
- Pass `--claims-draft` on `--claims` or `--claims-check` when a suite has zero implemented claims.
- Select claims or unit tests directly with pytest's built-in `-m` flag.

```bash
pytest tests/claims --claims
pytest tests/claims --claims --claims-draft
pytest -k test_admin_assigns_role --claims-preview
pytest -k test_admin_assigns_role --claims-preview-json
pytest --claims-check
pytest -m claims
pytest -m "not claims"
```

## Gotchas

### Test lifecycle and guards

- **Always-on placement guards**: Even plain `pytest` rejects `@claim` tests outside `claims_root` and undecorated `test_*` functions inside `claims_root`.
- **Remove `status="todo"` once tests pass**: Planned specs run as strict expected failures and fail loudly the moment assertions pass.
- **Avoid conflicting lifecycle marks**: Do not combine `@claim(status="todo")` or `@claim(status="skipped")` with native `pytest.mark.skip`, `skipif`, or `xfail`.
- **Cached dynamic fixtures**: `claims_forbid_fixtures` uses public pytest hooks, blocking static, transitive, autouse, and uncached dynamic setup rather than already-cached session or module lookups.

### Files, safety, and determinism

- **Never hand-edit generated reports**: Edit tests under `tests/claims/` or hand-written `claims/CONTEXT.md`, then regenerate with `--claims`.
- **Avoid reserved module slugs**: Do not name claim modules `test_context.py`, `test_index.py`, or `test_readme.py`.
- **Record JSON-safe values only**: Pass scalars, `Path`, sequences, sets, mappings, or `masked(...)` to `record()`, which validates types eagerly even on plain `pytest`.
- **Keep full runs unfiltered**: `--claims` skips disk writes on filtered or errored runs and `--claims-check` fails closed on partial runs.

## Documentation

- [pytest-claims repository](https://github.com/fmind/pytest-claims)
- [JSON Schema v2](https://github.com/fmind/pytest-claims/blob/main/src/pytest_claims/schemas/v2.json)
