"""Semantic intent diffing between `claims/json/` snapshots and live runs."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pytest_claims._model.models import RESERVED_SLUGS, SCHEMA_VERSION, VALID_SLUG_RE, ModuleReport
from pytest_claims._storage.fs import DirHandle, confine_subdir, open_confined_dir, open_pinned_dir

MAX_SNAPSHOT_JSON_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class ClaimDiffEntry:
    """One added, removed, status-changed, or content-changed claim."""

    id: str
    module_slug: str
    title: str
    status: str = ""
    from_status: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to deterministic JSON representation."""
        payload: dict[str, object] = {
            "id": self.id,
            "module_slug": self.module_slug,
            "title": self.title,
        }
        if self.from_status:
            payload["from_status"] = self.from_status
        if self.status:
            payload["status"] = self.status
        if self.detail:
            payload["detail"] = self.detail
        return payload


@dataclass(frozen=True, slots=True)
class SemanticDiff:
    """High-level intent diff across two `claims/json/` snapshots."""

    claims_added: tuple[ClaimDiffEntry, ...] = ()
    claims_removed: tuple[ClaimDiffEntry, ...] = ()
    claims_status_changed: tuple[ClaimDiffEntry, ...] = ()
    claims_changed: tuple[ClaimDiffEntry, ...] = ()

    @property
    def has_changes(self) -> bool:
        """Return True when any semantic claim delta exists."""
        return bool(self.claims_added or self.claims_removed or self.claims_status_changed or self.claims_changed)

    def to_dict(self) -> dict[str, object]:
        """Serialize to deterministic JSON representation."""
        payload: dict[str, object] = {"has_changes": self.has_changes}
        if self.claims_added:
            payload["claims_added"] = [entry.to_dict() for entry in self.claims_added]
        if self.claims_removed:
            payload["claims_removed"] = [entry.to_dict() for entry in self.claims_removed]
        if self.claims_status_changed:
            payload["claims_status_changed"] = [entry.to_dict() for entry in self.claims_status_changed]
        if self.claims_changed:
            payload["claims_changed"] = [entry.to_dict() for entry in self.claims_changed]
        return payload


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False)


def _describe_claim_changes(base: Mapping[str, object], head: Mapping[str, object]) -> str:
    parts: list[str] = []
    if base.get("title") != head.get("title"):
        parts.append("title")
    if base.get("summary") != head.get("summary"):
        parts.append("summary")
    if base.get("section") != head.get("section"):
        parts.append("section")
    if base.get("tags") != head.get("tags"):
        parts.append("tags")
    if base.get("requires", []) != head.get("requires", []):
        parts.append("requires")
    if _canonical_json(base.get("cases")) != _canonical_json(head.get("cases")) or base.get(
        "omitted_cases"
    ) != head.get("omitted_cases"):
        parts.append("cases")
    return ", ".join(parts)


def _index_snapshot_claims(
    modules: Mapping[str, Mapping[str, object]],
) -> dict[tuple[str, str], Mapping[str, object]]:
    indexed: dict[tuple[str, str], Mapping[str, object]] = {}
    for slug, mod in modules.items():
        raw_claims = mod.get("claims")
        if not isinstance(raw_claims, list):
            continue
        for claim in raw_claims:
            if isinstance(claim, Mapping) and isinstance(claim.get("id"), str):
                indexed[(slug, str(claim["id"]))] = claim
    return indexed


def diff_snapshots(
    base_modules: Mapping[str, Mapping[str, object]],
    head_modules: Mapping[str, Mapping[str, object]],
) -> SemanticDiff:
    """Compute a deterministic semantic intent diff between two module-report snapshots."""
    base_idx = _index_snapshot_claims(base_modules)
    head_idx = _index_snapshot_claims(head_modules)

    added: list[ClaimDiffEntry] = []
    removed: list[ClaimDiffEntry] = []
    status_changed: list[ClaimDiffEntry] = []
    changed: list[ClaimDiffEntry] = []

    for key in sorted(base_idx.keys() | head_idx.keys()):
        slug, claim_id = key
        base_claim = base_idx.get(key)
        head_claim = head_idx.get(key)
        if base_claim is None and head_claim is not None:
            added.append(
                ClaimDiffEntry(
                    id=claim_id,
                    module_slug=slug,
                    title=str(head_claim.get("title", "")),
                    status=str(head_claim.get("status", "")),
                )
            )
        elif head_claim is None and base_claim is not None:
            removed.append(
                ClaimDiffEntry(
                    id=claim_id,
                    module_slug=slug,
                    title=str(base_claim.get("title", "")),
                    status=str(base_claim.get("status", "")),
                )
            )
        elif base_claim is not None and head_claim is not None:
            b_status = str(base_claim.get("status", ""))
            h_status = str(head_claim.get("status", ""))
            detail = _describe_claim_changes(base_claim, head_claim)
            if b_status != h_status:
                status_changed.append(
                    ClaimDiffEntry(
                        id=claim_id,
                        module_slug=slug,
                        title=str(head_claim.get("title", "")),
                        from_status=b_status,
                        status=h_status,
                        detail=detail,
                    )
                )
            elif detail:
                changed.append(
                    ClaimDiffEntry(
                        id=claim_id,
                        module_slug=slug,
                        title=str(head_claim.get("title", "")),
                        status=h_status,
                        detail=detail,
                    )
                )

    return SemanticDiff(
        claims_added=tuple(added),
        claims_removed=tuple(removed),
        claims_status_changed=tuple(status_changed),
        claims_changed=tuple(changed),
    )


def modules_to_snapshot(modules: Sequence[ModuleReport]) -> dict[str, dict[str, object]]:
    """Convert in-memory `ModuleReport` objects into a snapshot mapping keyed by slug."""
    return {mod.slug: mod.to_dict() for mod in modules}


def _parse_json_object(raw: bytes | None, label: str) -> dict[str, object]:
    if raw is None:
        raise RuntimeError(f"Refusing to read oversized {label}")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Corrupt JSON report {label}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Expected JSON object in {label}")  # noqa: TRY004 # untrusted JSON schema validation
    version = parsed.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        raise RuntimeError(f"Unsupported schema_version {version!r} in {label}; expected {SCHEMA_VERSION}")
    return {str(k): v for k, v in parsed.items()}


def _load_modules_from_index(
    json_h: DirHandle,
    claims_path: Path,
    raw_modules: list[object],
) -> dict[str, dict[str, object]]:
    snapshot: dict[str, dict[str, object]] = {}
    seen_folded: set[str] = set()
    for entry in raw_modules:
        if not isinstance(entry, dict):
            raise RuntimeError("Invalid module entry in claims/json/index.json")  # noqa: TRY004 # untrusted JSON schema validation
        slug = entry.get("slug")
        if not isinstance(slug, str) or not VALID_SLUG_RE.fullmatch(slug) or slug in RESERVED_SLUGS:
            raise RuntimeError(f"Invalid module slug in claims/json/index.json: {slug!r}")
        folded = slug.casefold()
        if folded in seen_folded:
            raise RuntimeError(f"Duplicate or case-colliding module slug in claims/json/index.json: {slug!r}")
        seen_folded.add(folded)
        mod_exists, raw_mod = json_h.read_regular_bytes(f"{slug}.json", max_bytes=MAX_SNAPSHOT_JSON_BYTES)
        if not mod_exists:
            raise RuntimeError(f"Missing module JSON report: {claims_path / 'json' / f'{slug}.json'}")
        mod_obj = _parse_json_object(raw_mod, str(claims_path / "json" / f"{slug}.json"))
        if mod_obj.get("slug") != slug:
            raise RuntimeError(f"Mismatched module slug in {slug}.json: {mod_obj.get('slug')!r}")
        snapshot[slug] = mod_obj
    return snapshot


def load_claims_snapshot(claims_dir: Path, *, rootpath: Path | None = None) -> dict[str, dict[str, object]]:
    """Load and validate committed `claims/json/` reports without following symlinks."""
    if rootpath is not None:
        safe_dir = confine_subdir(rootpath, claims_dir, option_name="--claims-dir")
        claims_h = open_confined_dir(rootpath, safe_dir, create=False)
    else:
        claims_h = open_pinned_dir(claims_dir)
    if claims_h is None:
        return {}
    with claims_h:
        json_h = claims_h.open_subdir("json", create=False)
        if json_h is None:
            return {}
        with json_h:
            exists, raw_index = json_h.read_regular_bytes("index.json", max_bytes=MAX_SNAPSHOT_JSON_BYTES)
            if not exists:
                return {}
            index_obj = _parse_json_object(raw_index, str(claims_h.path / "json/index.json"))
            raw_modules = index_obj.get("modules")
            if not isinstance(raw_modules, list):
                raise RuntimeError(f"Missing modules list in {claims_h.path / 'json/index.json'}")  # noqa: TRY004 # untrusted JSON schema validation
            return _load_modules_from_index(json_h, claims_h.path, raw_modules)


def diff_dirs(base_dir: Path, head_dir: Path) -> SemanticDiff:
    """Compute a semantic intent diff between two `claims/` directories offline."""
    return diff_snapshots(load_claims_snapshot(base_dir), load_claims_snapshot(head_dir))


def format_semantic_diff_text(diff: SemanticDiff) -> str:
    """Render a concise human-readable semantic diff summary."""
    if not diff.has_changes:
        return "No semantic claim changes."
    lines: list[str] = []
    if diff.claims_added:
        lines.append("Added:")
        lines.extend(f"  + [{e.status}] {e.module_slug}/{e.id}: {e.title}" for e in diff.claims_added)
    if diff.claims_removed:
        lines.append("Removed:")
        lines.extend(f"  - [{e.status}] {e.module_slug}/{e.id}: {e.title}" for e in diff.claims_removed)
    if diff.claims_status_changed:
        lines.append("Status changed:")
        lines.extend(
            f"  ~ [{e.from_status} -> {e.status}] {e.module_slug}/{e.id}: {e.title}"
            + (f" ({e.detail})" if e.detail else "")
            for e in diff.claims_status_changed
        )
    if diff.claims_changed:
        lines.append("Changed:")
        lines.extend(f"  ~ [{e.status}] {e.module_slug}/{e.id}: {e.title} ({e.detail})" for e in diff.claims_changed)
    return "\n".join(lines)


def format_semantic_diff_json(diff: SemanticDiff) -> str:
    """Render deterministic RFC 8259 JSON for a semantic diff."""
    return json.dumps(diff.to_dict(), indent=2, sort_keys=True, allow_nan=False, ensure_ascii=False) + "\n"


__all__ = [
    "ClaimDiffEntry",
    "SemanticDiff",
    "diff_dirs",
    "diff_snapshots",
    "format_semantic_diff_json",
    "format_semantic_diff_text",
    "load_claims_snapshot",
    "modules_to_snapshot",
]
