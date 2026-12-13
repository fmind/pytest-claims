"""Confined filesystem validation, ownership pruning, drift checking, and atomic writes."""

from __future__ import annotations

import contextlib
import difflib
import json
import os
import stat
import tempfile
from pathlib import Path

from pytest_claims.models import SCHEMA_VERSION, SUPPORTED_OWNERSHIP_SCHEMA_VERSIONS, VALID_FORMATS
from pytest_claims.sanitize import (
    GENERATED_FILE_RE,
    MAX_INDEX_JSON_BYTES,
    RESERVED_SLUGS,
    VALID_SLUG_RE,
)

CONTEXT_MD_REL = "CONTEXT.md"
INDEX_MD_REL = "README.md"
INDEX_JSON_REL = "json/index.json"
JSON_SUBDIR = "json"
MAX_DIFF_LINES = 40


def has_context_file(claims_dir: Path) -> bool:
    """Return True when `<claims_dir>/CONTEXT.md` exists as a regular non-symlink file."""
    try:
        dir_st = os.lstat(claims_dir)
    except OSError:
        return False
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        return False
    try:
        st = os.lstat(claims_dir / CONTEXT_MD_REL)
    except OSError:
        return False
    return not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode)


class SchemaVersionMismatchError(RuntimeError):
    """Raised when an existing `claims/json/index.json` carries a valid but unsupported `schema_version`."""


def _reject_symlink_chain(root: Path, rel_parts: tuple[str, ...], *, option_name: str) -> None:
    current = root
    last_idx = len(rel_parts) - 1
    for idx, part in enumerate(rel_parts):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            break
        except NotADirectoryError as exc:
            msg = f"{option_name} traverses non-directory component: {current}"
            raise ValueError(msg) from exc
        if stat.S_ISLNK(st.st_mode):
            msg = f"{option_name} must not traverse symlink component: {current}"
            raise ValueError(msg)
        if idx < last_idx and not stat.S_ISDIR(st.st_mode):
            msg = f"{option_name} traverses non-directory component: {current}"
            raise ValueError(msg)


def _safe_resolved_home() -> Path | None:
    try:
        return Path.home().resolve()
    except RuntimeError:
        return None


def confine_subdir(rootpath: Path, raw: str | Path, *, option_name: str) -> Path:
    """Confine a configured path strictly to a non-symlink subdirectory inside `rootpath`."""
    raw_str = str(raw)
    if not raw_str.strip() or "\x00" in raw_str:
        msg = f"{option_name} must be a non-empty valid path"
        raise ValueError(msg)

    root_resolved = rootpath.resolve()
    root_lexical = Path(os.path.normpath(str(rootpath)))
    raw_path = Path(raw_str)
    if raw_path.is_absolute():
        raw_lexical = Path(os.path.normpath(str(raw_path)))
        if raw_lexical.is_relative_to(root_resolved):
            lexical = raw_lexical
        elif raw_lexical.is_relative_to(root_lexical):
            lexical = root_resolved / raw_lexical.relative_to(root_lexical)
        else:
            lexical = raw_lexical
    else:
        lexical = Path(os.path.normpath(str(root_resolved / raw_path)))

    if not lexical.is_relative_to(root_resolved) or lexical == root_resolved:
        msg = f"{option_name} must be a strict subdirectory inside repo root ({root_resolved}), got {raw_str!r}"
        raise ValueError(msg)

    rel_parts = lexical.relative_to(root_resolved).parts
    _reject_symlink_chain(root_resolved, rel_parts, option_name=option_name)

    resolved = lexical.resolve()
    disallowed = {root_resolved, Path("/")}
    if (home_resolved := _safe_resolved_home()) is not None:
        disallowed.add(home_resolved)
    if not resolved.is_relative_to(root_resolved) or resolved in disallowed:
        msg = f"{option_name} must resolve strictly inside repo root ({root_resolved}), got {raw_str!r}"
        raise ValueError(msg)
    return resolved


def _ensure_regular_subdir_if_exists(parent: Path, subdir_name: str) -> None:
    sub = parent / subdir_name
    try:
        st = os.lstat(sub)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        msg = f"Refusing to traverse symlink or non-directory path: {sub}"
        raise RuntimeError(msg)


def _validate_generated_filename(name: object, claims_dir: Path, seen_folded: set[str]) -> str:
    if not isinstance(name, str) or not GENERATED_FILE_RE.fullmatch(name):
        msg = f"Invalid filename entry in claims/json/index.json: {name!r}"
        raise ValueError(msg)
    stem_lower = Path(name).stem.lower()
    if stem_lower in RESERVED_SLUGS and name not in (INDEX_MD_REL, INDEX_JSON_REL):
        msg = f"Reserved filename entry in claims/json/index.json: {name!r}"
        raise ValueError(msg)
    folded = name.casefold()
    if folded in seen_folded:
        msg = f"Case-colliding filename entry in claims/json/index.json: {name!r}"
        raise ValueError(msg)
    seen_folded.add(folded)

    claims_resolved = claims_dir.resolve()
    is_json_rel = name.startswith(f"{JSON_SUBDIR}/")
    if is_json_rel:
        _ensure_regular_subdir_if_exists(claims_resolved, JSON_SUBDIR)
    expected_parent = (claims_resolved / JSON_SUBDIR) if is_json_rel else claims_resolved
    target = claims_resolved / name
    if target.parent != expected_parent or not target.resolve().is_relative_to(claims_resolved):
        msg = f"Escaping filename entry in claims/json/index.json: {name!r}"
        raise ValueError(msg)
    return name


def _parse_owned_formats(raw_formats: object, index_path: Path) -> set[str]:
    if raw_formats is None:
        return set(VALID_FORMATS)
    if not isinstance(raw_formats, list) or not raw_formats:
        msg = f"Invalid formats list in {index_path}; refusing to overwrite or prune"
        raise ValueError(msg)
    parsed: set[str] = set()
    for fmt in raw_formats:
        if not isinstance(fmt, str) or fmt not in VALID_FORMATS:
            msg = f"Invalid format entry {fmt!r} in {index_path}"
            raise ValueError(msg)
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
            msg = f"Invalid module entry in claims/json/index.json: {entry!r}"
            raise ValueError(msg)  # noqa: TRY004  # untrusted JSON schema validation, not caller type error
        raw_slug = entry.get("slug")
        if not isinstance(raw_slug, str) or not VALID_SLUG_RE.fullmatch(raw_slug) or raw_slug in RESERVED_SLUGS:
            msg = f"Invalid module slug in claims/json/index.json: {raw_slug!r}"
            raise ValueError(msg)
        expected_md = f"{raw_slug}.md"
        expected_json = f"{JSON_SUBDIR}/{raw_slug}.json"
        if "markdown" in entry and entry["markdown"] != expected_md:
            msg = f"Tampered markdown entry in claims/json/index.json: {entry['markdown']!r}"
            raise ValueError(msg)
        if "json" in entry and entry["json"] != expected_json:
            msg = f"Tampered json entry in claims/json/index.json: {entry['json']!r}"
            raise ValueError(msg)
        owned.add(_validate_generated_filename(expected_json, claims_resolved, seen_folded))
        if include_markdown:
            owned.add(_validate_generated_filename(expected_md, claims_resolved, seen_folded))
    return owned


def _read_regular_bytes_nofollow(path: Path, *, max_bytes: int) -> tuple[bool, bytes | None]:
    """Read a regular non-symlink file up to `max_bytes`. Returns `(exists, data_or_none_if_oversized)`."""
    if not hasattr(os, "O_NOFOLLOW"):
        try:
            pre_st = os.lstat(path)
        except FileNotFoundError:
            return False, None
        if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
            msg = f"Refusing to read non-regular or symlinked {path}"
            raise RuntimeError(msg)

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        msg = f"Refusing to read non-regular or symlinked {path}: {exc}"
        raise RuntimeError(msg) from exc

    with os.fdopen(fd, "rb") as handle:
        st = os.fstat(handle.fileno())
        if not stat.S_ISREG(st.st_mode):
            msg = f"Refusing to read non-regular file {path}"
            raise RuntimeError(msg)
        if st.st_size > max_bytes:
            return True, None
        raw_bytes = handle.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        return True, None
    return True, raw_bytes


def read_owned_files(claims_dir: Path, *, allow_supported_versions: bool = True) -> set[str]:
    """Read and strictly validate `claims/json/index.json` to derive owned files without following symlinks."""
    claims_resolved = claims_dir.resolve()
    _ensure_regular_subdir_if_exists(claims_resolved, JSON_SUBDIR)
    index_path = claims_resolved / INDEX_JSON_REL
    exists, raw_bytes = _read_regular_bytes_nofollow(index_path, max_bytes=MAX_INDEX_JSON_BYTES)
    if not exists:
        return set()
    if raw_bytes is None:
        msg = f"Refusing to read oversized {index_path} (> {MAX_INDEX_JSON_BYTES} bytes)"
        raise RuntimeError(msg)

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"Corrupt {index_path}; refusing to overwrite or prune claims directory"
        raise RuntimeError(msg) from exc

    version = parsed.get("schema_version") if isinstance(parsed, dict) else None
    if type(version) is not int:
        msg = f"Unsupported or missing schema_version in {index_path}; refusing to overwrite or prune"
        raise RuntimeError(msg)
    allowed = SUPPORTED_OWNERSHIP_SCHEMA_VERSIONS if allow_supported_versions else frozenset({SCHEMA_VERSION})
    if version not in allowed:
        msg = f"Unsupported schema_version {version} in {index_path}; expected {SCHEMA_VERSION}"
        raise SchemaVersionMismatchError(msg)
    raw_modules = parsed.get("modules")
    if not isinstance(raw_modules, list):
        msg = f"Missing modules list in {index_path}; refusing to overwrite or prune"
        raise RuntimeError(msg)  # noqa: TRY004  # untrusted JSON schema validation, not caller type error
    formats = _parse_owned_formats(parsed.get("formats"), index_path)
    return _owned_files_from_modules(raw_modules, claims_resolved, include_markdown=("markdown" in formats))


def _current_file_mode() -> int:
    """Return standard read/write file permissions respecting the current process umask."""
    if os.name == "nt":
        return 0o644
    umask = os.umask(0o022)
    os.umask(umask)
    return 0o666 & ~umask


def _atomic_write_bytes(target: Path, content: bytes, *, mode: int) -> None:
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".pytest-claims-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _preflight_targets(
    claims_dir: Path,
    expected_bytes_by_name: dict[str, bytes],
    owned_before: set[str],
    *,
    allow_untracked_markdown: bool = False,
) -> None:
    for filename in sorted(expected_bytes_by_name):
        target = claims_dir / filename
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            msg = f"Refusing to overwrite symlink or non-regular file: {target}"
            raise RuntimeError(msg)
        if filename in owned_before or (allow_untracked_markdown and filename.endswith(".md")):
            continue
        expected = expected_bytes_by_name[filename]
        exists, existing_bytes = _read_regular_bytes_nofollow(
            target, max_bytes=max(len(expected), MAX_INDEX_JSON_BYTES)
        )
        if exists and existing_bytes == expected:
            continue
        msg = f"Refusing to overwrite pre-existing unowned file: {target}"
        raise RuntimeError(msg)


def _prune_stale_files(claims_dir: Path, stale_names: set[str]) -> None:
    allowed_parents = {claims_dir, claims_dir / JSON_SUBDIR}
    for stale in sorted(stale_names):
        target = claims_dir / stale
        if target.parent not in allowed_parents:
            continue
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        target.unlink()

    json_dir = claims_dir / JSON_SUBDIR
    try:
        st = os.lstat(json_dir)
    except FileNotFoundError:
        return
    if not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode):
        with contextlib.suppress(OSError):
            json_dir.rmdir()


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
    target: Path,
    filename: str,
    expected_str: str,
    expected_bytes: bytes,
) -> tuple[str | None, tuple[str, str, str] | None]:
    exists, raw_bytes = _read_regular_bytes_nofollow(target, max_bytes=max(len(expected_bytes), MAX_INDEX_JSON_BYTES))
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


def check_claims_dir_with_diff(
    claims_dir: Path,
    rootpath: Path,
    files: dict[str, str],
    *,
    has_json: bool = True,
) -> tuple[list[str], str]:
    """Verify existing claims directory matches rendered files without writing to disk, returning `(diffs, unified_diff)`."""
    safe_dir = confine_subdir(rootpath, claims_dir, option_name="--claims-dir")
    seen_folded: set[str] = set()
    validated_names = {_validate_generated_filename(name, safe_dir, seen_folded) for name in files}

    if not safe_dir.exists():
        return [f"missing: {name}" for name in sorted(validated_names)], ""
    if stat.S_ISLNK(os.lstat(safe_dir).st_mode) or not safe_dir.is_dir():
        msg = f"--claims-dir must be a regular directory, not a symlink: {safe_dir}"
        raise RuntimeError(msg)

    try:
        owned_before = read_owned_files(safe_dir)
    except SchemaVersionMismatchError:
        return [f"outdated: {INDEX_JSON_REL}"], ""
    allow_untracked_markdown = (not has_json) and (not owned_before)
    expected_by_name = {name: files[name].encode("utf-8") for name in validated_names}
    _preflight_targets(safe_dir, expected_by_name, owned_before, allow_untracked_markdown=allow_untracked_markdown)

    diffs: list[str] = []
    diff_pairs: list[tuple[str, str, str]] = []
    for filename in sorted(validated_names):
        status_msg, diff_pair = _check_single_claim_file(
            safe_dir / filename, filename, files[filename], expected_by_name[filename]
        )
        if status_msg is not None:
            diffs.append(status_msg)
        if diff_pair is not None:
            diff_pairs.append(diff_pair)

    diffs.extend(f"stale: {stale}" for stale in sorted(owned_before - validated_names) if (safe_dir / stale).exists())

    return diffs, format_check_diff(diff_pairs) if diff_pairs else ""


def check_claims_dir(
    claims_dir: Path,
    rootpath: Path,
    files: dict[str, str],
    *,
    has_json: bool = True,
) -> list[str]:
    """Verify existing claims directory matches rendered files without writing to disk."""
    diffs, _ = check_claims_dir_with_diff(claims_dir, rootpath, files, has_json=has_json)
    return diffs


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

    try:
        existing_st = os.lstat(safe_dir)
    except FileNotFoundError:
        existing_st = None
    except NotADirectoryError as exc:
        msg = f"--claims-dir traverses a non-directory path component: {safe_dir}"
        raise RuntimeError(msg) from exc
    if existing_st is not None and (stat.S_ISLNK(existing_st.st_mode) or not stat.S_ISDIR(existing_st.st_mode)):
        msg = f"--claims-dir must be a regular directory, not a symlink or file: {safe_dir}"
        raise RuntimeError(msg)
    try:
        safe_dir.mkdir(parents=True, exist_ok=True)
    except (FileExistsError, NotADirectoryError) as exc:
        msg = f"--claims-dir must be a regular directory, not a file: {safe_dir}"
        raise RuntimeError(msg) from exc
    if stat.S_ISLNK(os.lstat(safe_dir).st_mode) or not safe_dir.is_dir():
        msg = f"--claims-dir must be a regular directory, not a symlink: {safe_dir}"
        raise RuntimeError(msg)

    owned_before = read_owned_files(safe_dir)
    seen_folded: set[str] = set()
    validated_names = {_validate_generated_filename(name, safe_dir, seen_folded) for name in encoded_files}
    allow_untracked_markdown = (not has_json) and (not owned_before)
    _preflight_targets(safe_dir, encoded_files, owned_before, allow_untracked_markdown=allow_untracked_markdown)
    file_mode = _current_file_mode()

    # 1. Prune stale files first while existing json/index.json still records ownership.
    _prune_stale_files(safe_dir, owned_before - validated_names)

    # 2. Create json/ subdirectory only when JSON outputs are being written.
    if any(name.startswith(f"{JSON_SUBDIR}/") for name in validated_names):
        json_dir = safe_dir / JSON_SUBDIR
        _ensure_regular_subdir_if_exists(safe_dir, JSON_SUBDIR)
        json_dir.mkdir(exist_ok=True)
        _ensure_regular_subdir_if_exists(safe_dir, JSON_SUBDIR)

    # 3. Write json/index.json first so ownership of all new files is durable before they exist.
    if INDEX_JSON_REL in validated_names:
        _atomic_write_bytes(safe_dir / INDEX_JSON_REL, encoded_files[INDEX_JSON_REL], mode=file_mode)

    # 4. Write remaining module files and README.md last.
    for filename in sorted(validated_names - {INDEX_JSON_REL, INDEX_MD_REL}):
        _atomic_write_bytes(safe_dir / filename, encoded_files[filename], mode=file_mode)
    if INDEX_MD_REL in validated_names:
        _atomic_write_bytes(safe_dir / INDEX_MD_REL, encoded_files[INDEX_MD_REL], mode=file_mode)
