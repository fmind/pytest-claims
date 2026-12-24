"""Confined filesystem validation, ownership pruning, drift checking, and atomic writes."""

from __future__ import annotations

import contextlib
import difflib
import json
import os
import re
import secrets
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Self

from pytest_claims.models import RESERVED_SLUGS, SCHEMA_VERSION, VALID_FORMATS, VALID_SLUG_RE

CONTEXT_MD_REL = "CONTEXT.md"
INDEX_MD_REL = "README.md"
INDEX_JSON_REL = "json/index.json"
JSON_SUBDIR = "json"
MAX_DIFF_LINES = 40
MAX_INDEX_JSON_BYTES = 1_048_576
GENERATED_FILE_RE = re.compile(r"\A(?:README\.md|json/index\.json|[a-z0-9-]+\.md|json/[a-z0-9-]+\.json)\Z")

_SUPPORTS_DIR_FD: bool = (
    os.name != "nt"
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and all(fn in os.supports_dir_fd for fn in (os.open, os.stat, os.unlink, os.mkdir, os.rmdir))
)


def _split_rel_name(filename: str) -> tuple[bool, str]:
    prefix = f"{JSON_SUBDIR}/"
    if filename.startswith(prefix):
        return True, filename[len(prefix) :]
    return False, filename


def _is_safe_leaf(name: str) -> bool:
    return bool(name) and name not in (".", "..") and "/" not in name and "\\" not in name


@dataclass(slots=True)
class _DirHandle:
    """Directory handle pinned via POSIX `dir_fd` when supported, falling back to `Path` ops."""

    path: Path
    fd: int | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        if self.fd is not None:
            fd = self.fd
            self.fd = None
            os.close(fd)

    def lstat(self, name: str) -> os.stat_result:
        if self.fd is not None:
            return os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        return os.lstat(self.path / name)

    def is_regular_file(self, name: str) -> bool:
        if not _is_safe_leaf(name):
            return False
        try:
            st = self.lstat(name)
        except OSError:
            return False
        return not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode)

    def open_subdir(self, name: str, *, create: bool = False) -> _DirHandle | None:
        sub_path = self.path / name
        if self.fd is None:
            return self._open_subdir_path(sub_path, create=create)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            sub_fd = os.open(name, flags, dir_fd=self.fd)
        except FileNotFoundError:
            if not create:
                return None
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, dir_fd=self.fd)
            try:
                sub_fd = os.open(name, flags, dir_fd=self.fd)
            except OSError as exc:
                raise RuntimeError(f"Refusing to traverse symlink or non-directory path: {sub_path}") from exc
        except OSError as exc:
            raise RuntimeError(f"Refusing to traverse symlink or non-directory path: {sub_path}") from exc
        return _DirHandle(path=sub_path, fd=sub_fd)

    def _open_subdir_path(self, sub_path: Path, *, create: bool) -> _DirHandle | None:
        try:
            st = os.lstat(sub_path)
        except FileNotFoundError:
            if not create:
                return None
            sub_path.mkdir(exist_ok=True)
            st = os.lstat(sub_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"Refusing to traverse symlink or non-directory path: {sub_path}")
        return _DirHandle(path=sub_path, fd=None)

    def read_regular_bytes(self, name: str, *, max_bytes: int) -> tuple[bool, bytes | None]:
        """Read a regular non-symlink file up to `max_bytes`. Returns `(exists, data_or_none_if_oversized)`."""
        target = self.path / name
        if self.fd is None and not hasattr(os, "O_NOFOLLOW"):
            try:
                pre_st = os.lstat(target)
            except FileNotFoundError:
                return False, None
            if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
                raise RuntimeError(f"Refusing to read non-regular or symlinked {target}")

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        try:
            raw_fd = os.open(name, flags, dir_fd=self.fd) if self.fd is not None else os.open(target, flags)
        except FileNotFoundError:
            return False, None
        except OSError as exc:
            raise RuntimeError(f"Refusing to read non-regular or symlinked {target}: {exc}") from exc

        with os.fdopen(raw_fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f"Refusing to read non-regular file {target}")
            if st.st_size > max_bytes:
                return True, None
            raw_bytes = handle.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            return True, None
        return True, raw_bytes

    def atomic_write_bytes(self, name: str, content: bytes, *, mode: int) -> None:
        if not _is_safe_leaf(name):
            raise ValueError(f"Unsafe target filename: {name!r}")
        if self.fd is not None:
            self._atomic_write_dir_fd(name, content, mode=mode)
            return
        _atomic_write_bytes_path(self.path / name, content, mode=mode)

    def _atomic_write_dir_fd(self, name: str, content: bytes, *, mode: int) -> None:
        dfd = self.fd
        if dfd is None:
            raise RuntimeError("Pinned directory descriptor is closed")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        for _ in range(8):
            tmp_name = f".pytest-claims-{secrets.token_hex(8)}.tmp"
            try:
                tmp_fd = os.open(tmp_name, flags, 0o600, dir_fd=dfd)
            except FileExistsError:
                continue
            replaced = False
            try:
                with os.fdopen(tmp_fd, "wb") as handle:
                    handle.write(content)
                    handle.flush()
                    if hasattr(os, "fchmod"):
                        os.fchmod(handle.fileno(), mode)
                    os.fsync(handle.fileno())
                os.replace(tmp_name, name, src_dir_fd=dfd, dst_dir_fd=dfd)
                replaced = True
                return
            finally:
                if not replaced:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_name, dir_fd=dfd)
        raise RuntimeError(f"Failed to allocate unique temp file in {self.path}")

    def unlink_regular(self, name: str) -> None:
        if not self.is_regular_file(name):
            return
        if self.fd is not None:
            os.unlink(name, dir_fd=self.fd)
            return
        (self.path / name).unlink()

    def rmdir_if_empty(self, name: str) -> None:
        try:
            st = self.lstat(name)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return
        with contextlib.suppress(OSError):
            if self.fd is not None:
                os.rmdir(name, dir_fd=self.fd)
            else:
                (self.path / name).rmdir()

    def fsync(self) -> None:
        if self.fd is None:
            _fsync_dir(self.path)
            return
        with contextlib.suppress(OSError):
            os.fsync(self.fd)


def _open_pinned_dir(path: Path) -> _DirHandle | None:
    if not _SUPPORTS_DIR_FD:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"--claims-dir must be a regular directory, not a symlink or file: {path}")
        return _DirHandle(path=path, fd=None)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RuntimeError(f"--claims-dir must be a regular directory, not a symlink or file: {path}") from exc
    return _DirHandle(path=path, fd=fd)


def _resolve_parent_and_leaf(
    claims_h: _DirHandle,
    json_h: _DirHandle | None,
    filename: str,
) -> tuple[_DirHandle | None, str]:
    is_json, leaf = _split_rel_name(filename)
    if not _is_safe_leaf(leaf):
        return None, leaf
    return (json_h if is_json else claims_h), leaf


def has_context_file(claims_dir: Path) -> bool:
    """Return True when `<claims_dir>/CONTEXT.md` exists as a regular non-symlink file."""
    try:
        handle = _open_pinned_dir(claims_dir)
    except (OSError, RuntimeError):
        return False
    if handle is None:
        return False
    with handle:
        return handle.is_regular_file(CONTEXT_MD_REL)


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
            raise ValueError(f"{option_name} traverses non-directory component: {current}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{option_name} must not traverse symlink component: {current}")
        if idx < last_idx and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{option_name} traverses non-directory component: {current}")


def _safe_resolved_home() -> Path | None:
    try:
        return Path.home().resolve()
    except RuntimeError:
        return None


def confine_subdir(rootpath: Path, raw: str | Path, *, option_name: str) -> Path:
    """Confine a configured path strictly to a non-symlink subdirectory inside `rootpath`."""
    raw_str = str(raw)
    if not raw_str.strip() or "\x00" in raw_str:
        raise ValueError(f"{option_name} must be a non-empty valid path")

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
        raise ValueError(
            f"{option_name} must be a strict subdirectory inside repo root ({root_resolved}), got {raw_str!r}"
        )

    rel_parts = lexical.relative_to(root_resolved).parts
    _reject_symlink_chain(root_resolved, rel_parts, option_name=option_name)

    resolved = lexical.resolve()
    disallowed = {root_resolved, Path("/")}
    if (home_resolved := _safe_resolved_home()) is not None:
        disallowed.add(home_resolved)
    if not resolved.is_relative_to(root_resolved) or resolved in disallowed:
        raise ValueError(f"{option_name} must resolve strictly inside repo root ({root_resolved}), got {raw_str!r}")
    return resolved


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


def _read_owned_files_pinned(claims_h: _DirHandle, json_h: _DirHandle | None) -> set[str]:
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
            f"Unsupported schema_version {version} in {index_path}; expected {SCHEMA_VERSION}"
        )
    raw_modules = parsed.get("modules")
    if not isinstance(raw_modules, list):
        raise RuntimeError(f"Missing modules list in {index_path}; refusing to overwrite or prune")  # noqa: TRY004 # untrusted JSON schema validation
    formats = _parse_owned_formats(parsed.get("formats"), index_path)
    return _owned_files_from_modules(raw_modules, claims_h.path, include_markdown=("markdown" in formats))


def read_owned_files(claims_dir: Path) -> set[str]:
    """Read and strictly validate `claims/json/index.json` to derive owned files without following symlinks."""
    claims_resolved = claims_dir.resolve()
    claims_h = _open_pinned_dir(claims_resolved)
    if claims_h is None:
        return set()
    with claims_h:
        json_h = claims_h.open_subdir(JSON_SUBDIR, create=False)
        if json_h is None:
            return set()
        with json_h:
            return _read_owned_files_pinned(claims_h, json_h)


def _default_file_mode(dir_handle: _DirHandle) -> int:
    """Return `0o666 & ~umask` without mutating process-global `os.umask`."""
    if os.name == "nt":
        return 0o644
    status_path = Path("/proc/self/status")
    with contextlib.suppress(OSError, ValueError):
        for line in status_path.read_text(encoding="ascii").splitlines():
            if line.startswith("Umask:"):
                return 0o666 & ~int(line.split(":", 1)[1].strip(), 8)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(8):
        probe_name = f".pytest-claims-mode-{secrets.token_hex(8)}"
        probe_path = dir_handle.path / probe_name
        created = False
        try:
            raw_fd = (
                os.open(probe_name, flags, 0o666, dir_fd=dir_handle.fd)
                if dir_handle.fd is not None
                else os.open(probe_path, flags, 0o666)
            )
            created = True
            try:
                return stat.S_IMODE(os.fstat(raw_fd).st_mode)
            finally:
                os.close(raw_fd)
        except FileExistsError:
            continue
        finally:
            if created:
                if dir_handle.fd is not None:
                    with contextlib.suppress(OSError):
                        os.unlink(probe_name, dir_fd=dir_handle.fd)
                else:
                    probe_path.unlink(missing_ok=True)
    return 0o644


def _fsync_dir(directory: Path) -> None:
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        return
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(directory, flags)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_bytes_path(target: Path, content: bytes, *, mode: int) -> None:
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
            if hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        if not hasattr(os, "fchmod"):
            tmp_path.chmod(mode)
        tmp_path.replace(target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _preflight_targets(
    claims_h: _DirHandle,
    json_h: _DirHandle | None,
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
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Refusing to overwrite symlink or non-regular file: {target}")
        if filename in owned_before or (allow_untracked_markdown and filename.endswith(".md")):
            continue
        expected = expected_bytes_by_name[filename]
        exists, existing_bytes = parent_h.read_regular_bytes(leaf, max_bytes=max(len(expected), MAX_INDEX_JSON_BYTES))
        if exists and existing_bytes == expected:
            continue
        raise RuntimeError(f"Refusing to overwrite pre-existing unowned file: {target}")


def _prune_stale_files(claims_h: _DirHandle, json_h: _DirHandle | None, stale_names: set[str]) -> None:
    for stale in sorted(stale_names, key=lambda name: (name == INDEX_JSON_REL, name)):
        parent_h, leaf = _resolve_parent_and_leaf(claims_h, json_h, stale)
        if parent_h is None:
            continue
        parent_h.unlink_regular(leaf)


def _write_validated_files(
    claims_h: _DirHandle,
    json_h: _DirHandle | None,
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
    parent_h: _DirHandle | None,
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
    claims_h = _open_pinned_dir(safe_dir)

    seen_folded: set[str] = set()
    validated_names = {_validate_generated_filename(name, safe_dir, seen_folded) for name in files}

    if claims_h is None:
        return [f"missing: {name}" for name in sorted(validated_names)], ""

    with contextlib.ExitStack() as stack:
        stack.enter_context(claims_h)
        json_sub = claims_h.open_subdir(JSON_SUBDIR, create=False)
        json_h = stack.enter_context(json_sub) if json_sub is not None else None
        try:
            owned_before = _read_owned_files_pinned(claims_h, json_h)
        except SchemaVersionMismatchError:
            return [f"outdated: {INDEX_JSON_REL}"], ""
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


def _ensure_regular_claims_dir(safe_dir: Path) -> _DirHandle:
    existing = _open_pinned_dir(safe_dir)
    if existing is not None:
        return existing
    try:
        safe_dir.mkdir(parents=True, exist_ok=True)
    except (FileExistsError, NotADirectoryError) as exc:
        raise RuntimeError(f"--claims-dir must be a regular directory, not a file: {safe_dir}") from exc
    created = _open_pinned_dir(safe_dir)
    if created is None:
        raise RuntimeError(f"--claims-dir could not be opened after creation: {safe_dir}")
    return created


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
    with _ensure_regular_claims_dir(safe_dir) as claims_h:
        json_h = claims_h.open_subdir(JSON_SUBDIR, create=False)
        try:
            owned_before = _read_owned_files_pinned(claims_h, json_h)
            seen_folded: set[str] = set()
            validated_names = {_validate_generated_filename(name, safe_dir, seen_folded) for name in encoded_files}
            allow_untracked_markdown = (not has_json) and (not owned_before)
            _preflight_targets(
                claims_h, json_h, encoded_files, owned_before, allow_untracked_markdown=allow_untracked_markdown
            )
            file_mode = _default_file_mode(claims_h)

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
