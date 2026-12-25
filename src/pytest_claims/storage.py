"""Ownership manifest validation, pruning, drift checking, and atomic report sync."""

from __future__ import annotations

import contextlib
import difflib
import json
import os
import re
import stat
from pathlib import Path

from pytest_claims.fs import (
    DirHandle,
    confine_subdir,
    default_file_mode,
    is_safe_leaf,
    open_confined_dir,
    open_pinned_dir,
)
from pytest_claims.models import RESERVED_SLUGS, SCHEMA_VERSION, VALID_FORMATS, VALID_SLUG_RE

CONTEXT_MD_REL = "CONTEXT.md"
INDEX_MD_REL = "README.md"
INDEX_JSON_REL = "json/index.json"
JSON_SUBDIR = "json"
MAX_DIFF_LINES = 40
MAX_INDEX_JSON_BYTES = 1_048_576
GENERATED_FILE_RE = re.compile(r"\A(?:README\.md|json/index\.json|[a-z0-9-]+\.md|json/[a-z0-9-]+\.json)\Z")

__all__ = [
    "CONTEXT_MD_REL",
    "GENERATED_FILE_RE",
    "INDEX_JSON_REL",
    "INDEX_MD_REL",
    "JSON_SUBDIR",
    "MAX_DIFF_LINES",
    "MAX_INDEX_JSON_BYTES",
    "SchemaVersionMismatchError",
    "check_claims_dir",
    "confine_subdir",
    "format_check_diff",
    "has_context_file",
    "read_owned_files",
    "write_claims_dir",
]


def _split_rel_name(filename: str) -> tuple[bool, str]:
    prefix = f"{JSON_SUBDIR}/"
    if filename.startswith(prefix):
        return True, filename[len(prefix) :]
    return False, filename


def _resolve_parent_and_leaf(
    claims_h: DirHandle,
    json_h: DirHandle | None,
    filename: str,
) -> tuple[DirHandle | None, str]:
    is_json, leaf = _split_rel_name(filename)
    if not is_safe_leaf(leaf):
        return None, leaf
    return (json_h if is_json else claims_h), leaf


def has_context_file(claims_dir: Path, *, rootpath: Path | None = None) -> bool:
    """Return True when `<claims_dir>/CONTEXT.md` exists as a regular non-symlink file."""
    try:
        if rootpath is not None:
            safe_dir = confine_subdir(rootpath, claims_dir, option_name="--claims-dir")
            handle = open_confined_dir(rootpath, safe_dir, create=False)
        else:
            handle = open_pinned_dir(claims_dir)
    except (OSError, RuntimeError, ValueError):
        return False
    if handle is None:
        return False
    with handle:
        return handle.is_regular_file(CONTEXT_MD_REL)


class SchemaVersionMismatchError(RuntimeError):
    """Raised when an existing `claims/json/index.json` carries a valid but unsupported `schema_version`."""


def _validate_generated_filename(name: object, claims_dir: Path, seen_folded: set[str]) -> str:
    if not isinstance(name, str) or not GENERATED_FILE_RE.fullmatch(name):
        raise ValueError(f"Invalid filename entry in claims/json/index.json: {name!r}")
    stem_lower = Path(name).stem.lower()
    if stem_lower in RESERVED_SLUGS and name not in (INDEX_MD_REL, INDEX_JSON_REL):
        raise ValueError(f"Reserved filename entry in claims/json/index.json: {name!r}")
    folded = name.casefold()
    if folded in seen_folded:
        raise ValueError(f"Case-colliding filename entry in claims/json/index.json: {name!r}")
    seen_folded.add(folded)

    claims_resolved = claims_dir.resolve()
    is_json_rel, _ = _split_rel_name(name)
    expected_parent = (claims_resolved / JSON_SUBDIR) if is_json_rel else claims_resolved
    target = Path(os.path.normpath(str(claims_resolved / name)))
    if target.parent != expected_parent or not target.is_relative_to(claims_resolved):
        raise ValueError(f"Escaping filename entry in claims/json/index.json: {name!r}")
    return name


def _parse_owned_formats(raw_formats: object, index_path: Path) -> set[str]:
    if raw_formats is None:
        return set(VALID_FORMATS)
    if not isinstance(raw_formats, list) or not raw_formats:
        raise ValueError(f"Invalid formats list in {index_path}; refusing to overwrite or prune")
    parsed: set[str] = set()
    for fmt in raw_formats:
        if not isinstance(fmt, str) or fmt not in VALID_FORMATS:
            raise ValueError(f"Invalid format entry {fmt!r} in {index_path}")
        parsed.add(fmt)
    return parsed


def _owned_files_from_modules(
    raw_modules: list[object],
    claims_resolved: Path,
    *,
    include_markdown: bool,
) -> set[str]:
    seen_folded: set[str] = set()
    owned: set[str] = {_validate_generated_filename(INDEX_JSON_REL, claims_resolved, seen_folded)}
    if include_markdown:
        owned.add(_validate_generated_filename(INDEX_MD_REL, claims_resolved, seen_folded))

    for entry in raw_modules:
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid module entry in claims/json/index.json: {entry!r}")  # noqa: TRY004 # untrusted JSON schema validation
        raw_slug = entry.get("slug")
        if not isinstance(raw_slug, str) or not VALID_SLUG_RE.fullmatch(raw_slug) or raw_slug in RESERVED_SLUGS:
            raise ValueError(f"Invalid module slug in claims/json/index.json: {raw_slug!r}")
        expected_md = f"{raw_slug}.md"
        expected_json = f"{JSON_SUBDIR}/{raw_slug}.json"
        if "markdown" in entry and entry["markdown"] != expected_md:
            raise ValueError(f"Tampered markdown entry in claims/json/index.json: {entry['markdown']!r}")
        if "json" in entry and entry["json"] != expected_json:
            raise ValueError(f"Tampered json entry in claims/json/index.json: {entry['json']!r}")
        owned.add(_validate_generated_filename(expected_json, claims_resolved, seen_folded))
        if include_markdown:
            owned.add(_validate_generated_filename(expected_md, claims_resolved, seen_folded))
    return owned


def _read_owned_files_pinned(claims_h: DirHandle, json_h: DirHandle | None) -> set[str]:
    if json_h is None:
        return set()
    index_path = claims_h.path / INDEX_JSON_REL
    exists, raw_bytes = json_h.read_regular_bytes("index.json", max_bytes=MAX_INDEX_JSON_BYTES)
    if not exists:
        return set()
    if raw_bytes is None:
        raise RuntimeError(f"Refusing to read oversized {index_path} (> {MAX_INDEX_JSON_BYTES} bytes)")

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Corrupt {index_path}; refusing to overwrite or prune claims directory") from exc

    version = parsed.get("schema_version") if isinstance(parsed, dict) else None
    if type(version) is not int:
        raise RuntimeError(f"Unsupported or missing schema_version in {index_path}; refusing to overwrite or prune")
    if version != SCHEMA_VERSION:
        raise SchemaVersionMismatchError(
            f"Unsupported schema_version {version} in {index_path}; expected {SCHEMA_VERSION}. "
            f"Remove generated files in {claims_h.path} and regenerate with --claims."
        )
    raw_modules = parsed.get("modules")
    if not isinstance(raw_modules, list):
        raise RuntimeError(f"Missing modules list in {index_path}; refusing to overwrite or prune")  # noqa: TRY004 # untrusted JSON schema validation
    formats = _parse_owned_formats(parsed.get("formats"), index_path)
    return _owned_files_from_modules(raw_modules, claims_h.path, include_markdown=("markdown" in formats))


def read_owned_files(claims_dir: Path, *, rootpath: Path | None = None) -> set[str]:
    """Read and validate `claims/json/index.json` without following leaf symlinks (or parent links with `rootpath`)."""
    if rootpath is not None:
        safe_dir = confine_subdir(rootpath, claims_dir, option_name="--claims-dir")
        claims_h = open_confined_dir(rootpath, safe_dir, create=False)
    else:
        claims_h = open_pinned_dir(claims_dir)
    if claims_h is None:
        return set()
    with claims_h:
        json_h = claims_h.open_subdir(JSON_SUBDIR, create=False)
        if json_h is None:
            return set()
        with json_h:
            return _read_owned_files_pinned(claims_h, json_h)


def _preflight_targets(
    claims_h: DirHandle,
    json_h: DirHandle | None,
    expected_bytes_by_name: dict[str, bytes],
    owned_before: set[str],
    *,
    allow_untracked_markdown: bool = False,
) -> None:
    for filename in sorted(expected_bytes_by_name):
        parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, filename)
        if parent_h is None:
            continue
        target = claims_h.path / filename
        try:
            st = parent_h.lstat(leaf)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or target.is_junction() or not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Refusing to overwrite symlink or non-regular file: {target}")
        if filename in owned_before or (allow_untracked_markdown and filename.endswith(".md")):
            continue
        expected = expected_bytes_by_name[filename]
        exists, existing_bytes = parent_h.read_regular_bytes(leaf, max_bytes=max(len(expected), MAX_INDEX_JSON_BYTES))
        if exists and existing_bytes == expected:
            continue
        raise RuntimeError(f"Refusing to overwrite pre-existing unowned file: {target}")


def _prune_stale_files(claims_h: DirHandle, json_h: DirHandle | None, stale_names: set[str]) -> None:
    for stale in sorted(stale_names, key=lambda name: (name == INDEX_JSON_REL, name)):
        parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, stale)
        if parent_h is None:
            continue
        parent_h.unlink_regular(leaf)


def _write_validated_files(
    claims_h: DirHandle,
    json_h: DirHandle | None,
    validated_names: set[str],
    encoded_files: dict[str, bytes],
    *,
    mode: int,
) -> None:
    ordered = [
        *([INDEX_JSON_REL] if INDEX_JSON_REL in validated_names else []),
        *sorted(validated_names - {INDEX_JSON_REL, INDEX_MD_REL}),
        *([INDEX_MD_REL] if INDEX_MD_REL in validated_names else []),
    ]
    for filename in ordered:
        parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, filename)
        if parent_h is None:
            raise RuntimeError(f"Missing target directory handle for {filename}")
        parent_h.atomic_write_bytes(leaf, encoded_files[filename], mode=mode)


def format_check_diff(diffs_by_file: list[tuple[str, str, str]], *, max_lines: int = MAX_DIFF_LINES) -> str:
    """Build a compact unified diff snippet across outdated claim files."""
    out: list[str] = []
    for filename, actual, expected in diffs_by_file:
        chunk = list(
            difflib.unified_diff(
                actual.splitlines(),
                expected.splitlines(),
                fromfile=f"a/{filename}",
                tofile=f"b/{filename}",
                lineterm="",
                n=1,
            )
        )
        for line in chunk:
            if len(out) >= max_lines:
                out.append("... (diff truncated; rerun with --claims to update)")
                return "\n".join(out)
            out.append(line)
    return "\n".join(out)


def _check_single_claim_file(
    parent_h: DirHandle | None,
    leaf: str,
    filename: str,
    expected_str: str,
    expected_bytes: bytes,
) -> tuple[str | None, tuple[str, str, str] | None]:
    if parent_h is None:
        return f"missing: {filename}", None
    exists, raw_bytes = parent_h.read_regular_bytes(leaf, max_bytes=max(len(expected_bytes), MAX_INDEX_JSON_BYTES))
    if not exists:
        return f"missing: {filename}", None
    if raw_bytes is None:
        return f"outdated: {filename}", None
    if raw_bytes == expected_bytes:
        return None, None
    try:
        actual_str = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return f"outdated: {filename}", None
    return f"outdated: {filename}", (filename, actual_str, expected_str)


def check_claims_dir(
    claims_dir: Path,
    rootpath: Path,
    files: dict[str, str],
    *,
    has_json: bool = True,
) -> tuple[list[str], str]:
    """Verify existing claims directory matches rendered files without writing to disk, returning `(diffs, unified_diff)`."""
    safe_dir = confine_subdir(rootpath, claims_dir, option_name="--claims-dir")
    claims_h = open_confined_dir(rootpath, safe_dir, create=False)

    seen_folded: set[str] = set()
    validated_names = {_validate_generated_filename(name, safe_dir, seen_folded) for name in files}

    if claims_h is None:
        return [f"missing: {name}" for name in sorted(validated_names)], ""

    with contextlib.ExitStack() as stack:
        stack.enter_context(claims_h)
        json_sub = claims_h.open_subdir(JSON_SUBDIR, create=False)
        json_h = stack.enter_context(json_sub) if json_sub is not None else None
        owned_before = _read_owned_files_pinned(claims_h, json_h)
        allow_untracked_markdown = (not has_json) and (not owned_before)
        expected_by_name = {name: files[name].encode("utf-8") for name in validated_names}
        _preflight_targets(
            claims_h, json_h, expected_by_name, owned_before, allow_untracked_markdown=allow_untracked_markdown
        )

        diffs: list[str] = []
        diff_pairs: list[tuple[str, str, str]] = []
        for filename in sorted(validated_names):
            parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, filename)
            status_msg, diff_pair = _check_single_claim_file(
                parent_h, leaf, filename, files[filename], expected_by_name[filename]
            )
            if status_msg is not None:
                diffs.append(status_msg)
            if diff_pair is not None:
                diff_pairs.append(diff_pair)

        for stale in sorted(owned_before - validated_names):
            parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, stale)
            if parent_h is not None and parent_h.is_regular_file(leaf):
                diffs.append(f"stale: {stale}")

        return diffs, format_check_diff(diff_pairs) if diff_pairs else ""


def write_claims_dir(
    claims_dir: Path,
    rootpath: Path,
    files: dict[str, str],
    *,
    has_json: bool = True,
) -> None:
    """Atomically write generated claims files in crash-safe order and prune stale owned files."""
    safe_dir = confine_subdir(rootpath, claims_dir, option_name="--claims-dir")
    encoded_files: dict[str, bytes] = {name: content.encode("utf-8") for name, content in files.items()}
    claims_h = open_confined_dir(rootpath, safe_dir, create=True)
    if claims_h is None:
        raise RuntimeError(f"--claims-dir could not be opened after creation: {safe_dir}")
    with claims_h:
        json_h = claims_h.open_subdir(JSON_SUBDIR, create=False)
        try:
            owned_before = _read_owned_files_pinned(claims_h, json_h)
            seen_folded: set[str] = set()
            validated_names = {_validate_generated_filename(name, safe_dir, seen_folded) for name in encoded_files}
            allow_untracked_markdown = (not has_json) and (not owned_before)
            _preflight_targets(
                claims_h, json_h, encoded_files, owned_before, allow_untracked_markdown=allow_untracked_markdown
            )
            file_mode = default_file_mode(claims_h)

            # 1. Prune stale files first while existing json/index.json still records ownership.
            _prune_stale_files(claims_h, json_h, owned_before - validated_names)

            # 2. Write json/index.json first, then remaining module files, and README.md last.
            writes_json = any(name.startswith(f"{JSON_SUBDIR}/") for name in validated_names)
            if writes_json:
                if json_h is None:
                    json_h = claims_h.open_subdir(JSON_SUBDIR, create=True)
                _write_validated_files(claims_h, json_h, validated_names, encoded_files, mode=file_mode)
                if json_h is not None:
                    json_h.fsync()
            else:
                if json_h is not None:
                    json_h.close()
                    json_h = None
                claims_h.rmdir_if_empty(JSON_SUBDIR)
                _write_validated_files(claims_h, None, validated_names, encoded_files, mode=file_mode)
            claims_h.fsync()
        finally:
            if json_h is not None:
                json_h.close()
