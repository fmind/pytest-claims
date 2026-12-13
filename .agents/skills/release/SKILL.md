---
name: release
description: "Release pytest-claims to PyPI and GitHub Releases when the owner authorizes a release or vX.Y.Z tag."
---

# Release

Repo-specific checklist for **explicitly authorized** `fmind/pytest-claims` releases.

The CD workflow owns PyPI Trusted Publishing, PEP 740 provenance, and GitHub Releases.

## Workflow

### 1. Bump version and changelog

- Check the current published version on PyPI first (if already published).
- Run `uv version` to update `pyproject.toml` and `uv.lock`.
- Prepend a curated `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md` without running `git-cliff -o`.
- Note any breaking API, schema, or Python floor changes in `README.md`.

```bash
uv version X.Y.Z
```

### 2. Qualify and push main

- Run the full offline gate and Python 3.12 compatibility check with zero warnings.
- Commit release metadata only as `chore(release): vX.Y.Z` and push to `main`.
- Wait for the CI workflow (Linux gate, Python 3.12, macOS) to pass on that exact commit before tagging.

```bash
mise run all
TZ=UTC uv run --locked --python 3.12 pytest --claims-check
```

### 3. Tag to publish

- Create an annotated tag pointing at `HEAD` and push it without `--force`.
- Watch the CD workflow rerun CI, build in isolation, attest artifacts, and publish.

```bash
git tag -m vX.Y.Z vX.Y.Z "$(git rev-parse HEAD)"
git push origin refs/tags/vX.Y.Z
```

### 4. Verify publication

- Confirm the peeled tag matches `HEAD`.
- Confirm the release and PEP 740 provenance appear on PyPI for `pytest-claims`.
- Confirm the GitHub Release and verify its artifact attestations.
- Install the published package in an isolated `uv` environment and verify the plugin registers cleanly.
- On a transient CD failure, rerun only failed jobs (PyPI upload skips existing files).

```bash
tmp="$(mktemp -d)"
gh release download vX.Y.Z -R fmind/pytest-claims -D "$tmp"
for f in "$tmp"/*.whl "$tmp"/*.tar.gz; do
  gh attestation verify "$f" -R fmind/pytest-claims
done
rm -rf "$tmp"
uv run --isolated --no-project --refresh --with "pytest-claims==X.Y.Z" --with pytest -- pytest --help | grep -q -- --claims-preview
# on transient CD failure:
gh run rerun <run-id> --failed
```
