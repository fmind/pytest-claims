---
name: release
description: "Release pytest-claims to PyPI and GitHub Releases when the owner authorizes a release or vX.Y.Z tag."
---

# Release

Repo-specific checklist for **explicitly authorized** `fmind/pytest-claims` releases.

The CD workflow owns PyPI Trusted Publishing, PEP 740 provenance, and GitHub Releases.

## Workflow

### 1. Bump version

- Check the current published version on PyPI first.
- Run `uv version` to update `pyproject.toml` and `uv.lock`.
- Note any breaking API, schema, or Python floor changes in `README.md` (publish release notes on GitHub Releases from the annotated tag message rather than a tracked `CHANGELOG.md`).

```bash
uv version X.Y.Z
```

### 2. Qualify and push main

- Run the full offline gate and Python 3.12 compatibility check with zero warnings.
- Commit release metadata only as `chore(release): vX.Y.Z` and push to `main`.
- Wait for all CI jobs on that exact commit to pass before tagging.

```bash
mise run all
( tmp_venv="$(mktemp -d)" && trap 'rm -rf "$tmp_venv"' EXIT && UV_PROJECT_ENVIRONMENT="$tmp_venv" TZ=UTC uv run --locked --python 3.12 pytest -n auto --dist worksteal --claims-check )
```

### 3. Tag to publish

- Create a signed annotated tag pointing at `HEAD` with `-s --cleanup=verbatim` so Markdown `#` headings in the release notes stay intact, then push it without `--force`.
- Watch the CD workflow rerun CI, build in isolation, attest artifacts, and publish.

```bash
git tag -s --cleanup=verbatim -m vX.Y.Z -m "<release notes>" vX.Y.Z "$(git rev-parse HEAD)"
git tag -v vX.Y.Z
git push origin refs/tags/vX.Y.Z
```

### 4. Verify publication

- Confirm the peeled tag matches `HEAD`.
- Confirm the release and PEP 740 provenance appear on PyPI for `pytest-claims`.
- Confirm the immutable GitHub Release and verify its artifact attestations.
- If creating the GitHub Release manually with `--notes-from-tag`, run `gh release create` inside the local repo checkout without `-R` or `GH_REPO`.
- Install the published package in an isolated `uv` environment using `--exclude-newer-package pytest-claims=false` so the 2-day cooldown stays enforced on transitive dependencies.
- On a transient CD failure, rerun only failed jobs (PyPI upload skips existing files).

```bash
release_sha="$(git rev-parse HEAD)"
git ls-remote --exit-code --tags origin "refs/tags/vX.Y.Z" "refs/tags/vX.Y.Z^{}"
tmp="$(mktemp -d)"
gh release download vX.Y.Z -R fmind/pytest-claims -D "$tmp"
for f in "$tmp"/*.whl "$tmp"/*.tar.gz; do
  gh attestation verify "$f" -R fmind/pytest-claims \
    --signer-workflow fmind/pytest-claims/.github/workflows/cd.yml \
    --source-ref refs/tags/vX.Y.Z \
    --source-digest "$release_sha"
done
rm -rf "$tmp"
for fname in "pytest_claims-X.Y.Z-py3-none-any.whl" "pytest_claims-X.Y.Z.tar.gz"; do
  curl -fsS -H "Accept: application/vnd.pypi.integrity.v1+json" \
    "https://pypi.org/integrity/pytest-claims/X.Y.Z/${fname}/provenance" > /dev/null
done
UV_MALWARE_CHECK=1 uv run --isolated --no-project --refresh --exclude-newer-package pytest-claims=false --with "pytest-claims==X.Y.Z" -- pytest --help | grep -q -- --claims-preview
# on transient CD failure:
gh run rerun <run-id> --failed
```
