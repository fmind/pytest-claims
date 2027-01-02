"""Ownership manifest validation, pruning, drift checking, and atomic report sync."""

from __future__ import annotations

import contextlib
import difflib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from pytest_claims._model.models import RESERVED_SLUGS, SCHEMA_VERSION, VALID_SLUG_RE
from pytest_claims._sanitize.text import MAX_STRING_LEN, strip_unsafe_unicode, truncate_text
from pytest_claims._storage.fs import (
    DirHandle,
    confine_subdir,
    default_file_mode,
    is_safe_leaf,
    open_confined_dir,
    open_pinned_dir,
)

CONTEXT_MD_REL = "CONTEXT.md"
DIAGRAMS_JSON_REL = "json/diagrams.json"
DIAGRAMS_SUBDIR = "diagrams"
INDEX_MD_REL = "README.md"
INDEX_JSON_REL = "json/index.json"
JSON_SUBDIR = "json"
REQUIREMENTS_MD_REL = "diagrams/requirements.md"
MAX_CONTEXT_MD_BYTES = 65_536
MAX_DIFF_LINES = 40
MAX_INDEX_JSON_BYTES = 1_048_576
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
GENERATED_FILE_RE = re.compile(
    r"\A(?:README\.md|json/index\.json|json/diagrams\.json|"
    r"diagrams/[a-z0-9]+(?:-[a-z0-9]+)*\.md|"
    r"[a-z0-9]+(?:-[a-z0-9]+)*\.md|json/[a-z0-9]+(?:-[a-z0-9]+)*\.json)\Z"
)

__all__ = [
    "CONTEXT_MD_REL",
    "DIAGRAMS_JSON_REL",
    "DIAGRAMS_SUBDIR",
    "GENERATED_FILE_RE",
    "INDEX_JSON_REL",
    "INDEX_MD_REL",
    "JSON_SUBDIR",
    "MAX_CONTEXT_MD_BYTES",
    "MAX_DIFF_LINES",
    "MAX_INDEX_JSON_BYTES",
    "REQUIREMENTS_MD_REL",
    "check_claims_dir",
    "extract_context_lead",
    "format_check_diff",
    "has_context_file",
    "read_context_lead",
    "read_owned_files",
    "write_claims_dir",
]


def _split_rel_name(filename: str) -> tuple[str, str]:
    if filename.startswith(f"{JSON_SUBDIR}/"):
        return JSON_SUBDIR, filename[len(JSON_SUBDIR) + 1 :]
    if filename.startswith(f"{DIAGRAMS_SUBDIR}/"):
        return DIAGRAMS_SUBDIR, filename[len(DIAGRAMS_SUBDIR) + 1 :]
    return "", filename


def _resolve_parent_and_leaf(
    claims_h: DirHandle,
    json_h: DirHandle | None,
    diagrams_h: DirHandle | None,
    filename: str,
) -> tuple[DirHandle | None, str]:
    subdir, leaf = _split_rel_name(filename)
    if not is_safe_leaf(leaf):
        return None, leaf
    if subdir == JSON_SUBDIR:
        return json_h, leaf
    if subdir == DIAGRAMS_SUBDIR:
        return diagrams_h, leaf
    return claims_h, leaf


def extract_context_lead(raw_markdown: str) -> str:
    """Extract the first plain paragraph from `claims/CONTEXT.md`, stripping HTML comments and headings."""
    cleaned = _HTML_COMMENT_RE.sub("", raw_markdown)
    paragraph_lines: list[str] = []
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            if paragraph_lines:
                break
            continue
        if not paragraph_lines and line.startswith("#"):
            continue
        if line.startswith(("#", "-", "*", ">", "|", "```")):
            if paragraph_lines:
                break
            return ""
        paragraph_lines.append(line)
    if not paragraph_lines:
        return ""
    joined = " ".join(paragraph_lines)
    safe = strip_unsafe_unicode(joined, multiline=False).strip()
    return truncate_text(safe, MAX_STRING_LEN)


def read_context_lead(claims_dir: Path, *, rootpath: Path | None = None) -> tuple[bool, str]:
    """Return `(exists, lead_paragraph)` for regular non-symlink `<claims_dir>/CONTEXT.md`."""
    try:
        if rootpath is not None:
            safe_dir = confine_subdir(rootpath, claims_dir, option_name="--claims-dir")
            handle = open_confined_dir(rootpath, safe_dir, create=False)
        else:
            handle = open_pinned_dir(claims_dir)
    except (OSError, RuntimeError, ValueError):
        handle = None
    if handle is None:
        return False, ""
    with handle:
        if not handle.is_regular_file(CONTEXT_MD_REL):
            return False, ""
        try:
            exists, raw = handle.read_regular_bytes(CONTEXT_MD_REL, max_bytes=MAX_CONTEXT_MD_BYTES)
        except (OSError, RuntimeError):
            return False, ""
        if not exists:
            return False, ""
        lead = ""
        if raw is not None:
            with contextlib.suppress(UnicodeDecodeError):
                lead = extract_context_lead(raw.decode("utf-8"))
        return True, lead


def has_context_file(claims_dir: Path, *, rootpath: Path | None = None) -> bool:
    """Return True when `<claims_dir>/CONTEXT.md` exists as a regular non-symlink file."""
    exists, _ = read_context_lead(claims_dir, rootpath=rootpath)
    return exists


def _validate_generated_filename(name: object, claims_dir: Path, seen_folded: set[str]) -> str:
    if not isinstance(name, str) or not GENERATED_FILE_RE.fullmatch(name):
        raise ValueError(f"Invalid filename entry in claims/json/index.json: {name!r}")
    stem_lower = Path(name).stem.lower()
    if stem_lower in RESERVED_SLUGS and name not in (
        INDEX_MD_REL,
        INDEX_JSON_REL,
        DIAGRAMS_JSON_REL,
        REQUIREMENTS_MD_REL,
    ):
        raise ValueError(f"Reserved filename entry in claims/json/index.json: {name!r}")
    folded = name.casefold()
    if folded in seen_folded:
        raise ValueError(f"Case-colliding filename entry in claims/json/index.json: {name!r}")
    seen_folded.add(folded)

    claims_resolved = claims_dir.resolve()
    subdir, _ = _split_rel_name(name)
    expected_parent = (claims_resolved / subdir) if subdir else claims_resolved
    target = Path(os.path.normpath(str(claims_resolved / name)))
    if target.parent != expected_parent or not target.is_relative_to(claims_resolved):
        raise ValueError(f"Escaping filename entry in claims/json/index.json: {name!r}")
    return name


def _owned_diagram_entries(
    raw_diagrams: object,
    claims_resolved: Path,
    seen_folded: set[str],
    *,
    include_markdown: bool,
) -> set[str]:
    if not isinstance(raw_diagrams, list):
        raise ValueError(f"Invalid diagrams list in claims/json/index.json: {raw_diagrams!r}")  # noqa: TRY004 # untrusted JSON schema validation
    owned: set[str] = set()
    for diag in raw_diagrams:
        if not isinstance(diag, dict):
            raise ValueError(f"Invalid diagram entry in claims/json/index.json: {diag!r}")  # noqa: TRY004 # untrusted JSON schema validation
        dslug = diag.get("slug")
        if not isinstance(dslug, str) or not VALID_SLUG_RE.fullmatch(dslug) or dslug in RESERVED_SLUGS:
            raise ValueError(f"Invalid diagram slug in claims/json/index.json: {dslug!r}")
        expected_dmd = f"{DIAGRAMS_SUBDIR}/{dslug}.md"
        if "markdown" in diag and diag["markdown"] != expected_dmd:
            raise ValueError(f"Tampered diagram markdown entry in claims/json/index.json: {diag['markdown']!r}")
        if include_markdown:
            owned.add(_validate_generated_filename(expected_dmd, claims_resolved, seen_folded))
    return owned


def _owned_diagram_files(
    parsed: dict[str, object],
    claims_resolved: Path,
    seen_folded: set[str],
    *,
    include_markdown: bool,
) -> set[str]:
    owned: set[str] = set()
    req_md = parsed.get("requirements_markdown")
    if req_md is not None:
        if not include_markdown or req_md != REQUIREMENTS_MD_REL:
            raise ValueError(f"Tampered requirements_markdown entry in claims/json/index.json: {req_md!r}")
        owned.add(_validate_generated_filename(REQUIREMENTS_MD_REL, claims_resolved, seen_folded))
    diag_json = parsed.get("diagrams_json")
    if diag_json is not None:
        if diag_json != DIAGRAMS_JSON_REL:
            raise ValueError(f"Tampered diagrams_json entry in claims/json/index.json: {diag_json!r}")
        owned.add(_validate_generated_filename(DIAGRAMS_JSON_REL, claims_resolved, seen_folded))
    raw_diagrams = parsed.get("diagrams")
    if raw_diagrams is not None:
        owned.update(
            _owned_diagram_entries(raw_diagrams, claims_resolved, seen_folded, include_markdown=include_markdown)
        )
    return owned


def _owned_files_from_modules(
    raw_modules: list[object],
    claims_resolved: Path,
    *,
    include_markdown: bool,
    parsed_index: dict[str, object] | None = None,
) -> set[str]:
    seen_folded: set[str] = set()
    owned: set[str] = {_validate_generated_filename(INDEX_JSON_REL, claims_resolved, seen_folded)}
    if include_markdown:
        owned.add(_validate_generated_filename(INDEX_MD_REL, claims_resolved, seen_folded))
    if parsed_index is not None:
        owned.update(
            _owned_diagram_files(parsed_index, claims_resolved, seen_folded, include_markdown=include_markdown)
        )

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
        raise RuntimeError(
            f"Unsupported schema_version {version} in {index_path}; expected {SCHEMA_VERSION}. "
            f"Remove generated files in {claims_h.path} and regenerate with --claims."
        )
    raw_modules = parsed.get("modules")
    if not isinstance(raw_modules, list):
        raise RuntimeError(f"Missing modules list in {index_path}; refusing to overwrite or prune")  # noqa: TRY004 # untrusted JSON schema validation
    raw_markdown = parsed.get("markdown")
    if not isinstance(raw_markdown, bool):
        raise ValueError(f"Invalid or missing markdown flag in {index_path}; refusing to overwrite or prune")  # noqa: TRY004 # untrusted JSON schema validation
    return _owned_files_from_modules(
        raw_modules,
        claims_h.path,
        include_markdown=raw_markdown,
        parsed_index=parsed,
    )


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
    diagrams_h: DirHandle | None,
    expected_bytes_by_name: dict[str, bytes],
    owned_before: set[str],
) -> None:
    for filename in sorted(expected_bytes_by_name):
        parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, diagrams_h, filename)
        if parent_h is None:
            continue
        target = claims_h.path / filename
        try:
            st = parent_h.lstat(leaf)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or target.is_junction() or not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Refusing to overwrite symlink or non-regular file: {target}")
        if filename in owned_before:
            continue
        expected = expected_bytes_by_name[filename]
        exists, existing_bytes = parent_h.read_regular_bytes(leaf, max_bytes=max(len(expected), MAX_INDEX_JSON_BYTES))
        if exists and existing_bytes == expected:
            continue
        raise RuntimeError(f"Refusing to overwrite pre-existing unowned file: {target}")


def _prune_stale_files(
    claims_h: DirHandle,
    json_h: DirHandle | None,
    diagrams_h: DirHandle | None,
    stale_names: set[str],
) -> None:
    for stale in sorted(stale_names, key=lambda name: (name == INDEX_JSON_REL, name)):
        parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, diagrams_h, stale)
        if parent_h is None:
            continue
        parent_h.unlink_regular(leaf)


@dataclass(frozen=True, slots=True)
class _DirHandles:
    claims: DirHandle
    json: DirHandle | None
    diagrams: DirHandle | None


def _write_validated_files(
    handles: _DirHandles,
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
        parent_h, leaf = _resolve_parent_and_leaf(handles.claims, handles.json, handles.diagrams, filename)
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
        diagrams_sub = claims_h.open_subdir(DIAGRAMS_SUBDIR, create=False)
        diagrams_h = stack.enter_context(diagrams_sub) if diagrams_sub is not None else None
        owned_before = _read_owned_files_pinned(claims_h, json_h)
        expected_by_name = {name: files[name].encode("utf-8") for name in validated_names}
        _preflight_targets(claims_h, json_h, diagrams_h, expected_by_name, owned_before)

        diffs: list[str] = []
        diff_pairs: list[tuple[str, str, str]] = []
        for filename in sorted(validated_names):
            parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, diagrams_h, filename)
            status_msg, diff_pair = _check_single_claim_file(
                parent_h, leaf, filename, files[filename], expected_by_name[filename]
            )
            if status_msg is not None:
                diffs.append(status_msg)
            if diff_pair is not None:
                diff_pairs.append(diff_pair)

        for stale in sorted(owned_before - validated_names):
            parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, diagrams_h, stale)
            if parent_h is not None and parent_h.is_regular_file(leaf):
                diffs.append(f"stale: {stale}")

        return diffs, format_check_diff(diff_pairs) if diff_pairs else ""


def write_claims_dir(
    claims_dir: Path,
    rootpath: Path,
    files: dict[str, str],
) -> None:
    """Atomically write generated claims files in crash-safe order and prune stale owned files."""
    safe_dir = confine_subdir(rootpath, claims_dir, option_name="--claims-dir")
    encoded_files: dict[str, bytes] = {name: content.encode("utf-8") for name, content in files.items()}
    claims_h = open_confined_dir(rootpath, safe_dir, create=True)
    if claims_h is None:
        raise RuntimeError(f"--claims-dir could not be opened after creation: {safe_dir}")
    with contextlib.ExitStack() as stack:
        stack.enter_context(claims_h)
        json_sub = claims_h.open_subdir(JSON_SUBDIR, create=False)
        json_h = stack.enter_context(json_sub) if json_sub is not None else None
        diagrams_sub = claims_h.open_subdir(DIAGRAMS_SUBDIR, create=False)
        diagrams_h = stack.enter_context(diagrams_sub) if diagrams_sub is not None else None

        owned_before = _read_owned_files_pinned(claims_h, json_h)
        seen_folded: set[str] = set()
        validated_names = {_validate_generated_filename(name, safe_dir, seen_folded) for name in encoded_files}
        _preflight_targets(claims_h, json_h, diagrams_h, encoded_files, owned_before)
        file_mode = default_file_mode(claims_h)

        # 1. Prune stale files first while existing json/index.json still records ownership.
        _prune_stale_files(claims_h, json_h, diagrams_h, owned_before - validated_names)

        # 2. Write json/index.json first, then remaining files, and README.md last.
        if json_h is None:
            opened_json = claims_h.open_subdir(JSON_SUBDIR, create=True)
            if opened_json is None:
                raise RuntimeError(f"Could not open {claims_h.path / JSON_SUBDIR} after creation")
            json_h = stack.enter_context(opened_json)
        needs_diagrams = any(name.startswith(f"{DIAGRAMS_SUBDIR}/") for name in validated_names)
        if needs_diagrams and diagrams_h is None:
            opened_diagrams = claims_h.open_subdir(DIAGRAMS_SUBDIR, create=True)
            if opened_diagrams is None:
                raise RuntimeError(f"Could not open {claims_h.path / DIAGRAMS_SUBDIR} after creation")
            diagrams_h = stack.enter_context(opened_diagrams)
        _write_validated_files(
            _DirHandles(claims=claims_h, json=json_h, diagrams=diagrams_h),
            validated_names,
            encoded_files,
            mode=file_mode,
        )
        if diagrams_h is not None:
            diagrams_h.fsync()
        if not needs_diagrams:
            claims_h.rmdir_if_empty(DIAGRAMS_SUBDIR)
        if json_h is not None:
            json_h.fsync()
        claims_h.fsync()
