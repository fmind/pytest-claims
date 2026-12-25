"""Confined directory handles, symlink/junction guards, and atomic file writes."""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Self

SUPPORTS_DIR_FD: bool = (
    os.name != "nt"
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and all(fn in os.supports_dir_fd for fn in (os.open, os.stat, os.unlink, os.mkdir, os.rmdir, os.rename))
)


def safe_home() -> Path | None:
    """Return the current user's home directory, or `None` when unavailable."""
    try:
        return Path.home()
    except RuntimeError:
        return None


def is_safe_leaf(name: str) -> bool:
    """Return True when `name` is a single non-dot path component."""
    return bool(name) and name not in (".", "..") and "/" not in name and "\\" not in name


def _is_link_or_junction(path: Path, st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or path.is_junction()


@dataclass(slots=True)
class DirHandle:
    """Directory handle pinned via POSIX `dir_fd` when supported, falling back to `Path` ops."""

    path: Path
    fd: int | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying directory descriptor if open."""
        if self.fd is not None:
            fd = self.fd
            self.fd = None
            os.close(fd)

    def lstat(self, name: str) -> os.stat_result:
        """Stat a direct child without following symlinks."""
        if self.fd is not None:
            return os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        return os.lstat(self.path / name)

    def is_regular_file(self, name: str) -> bool:
        """Return True when direct child `name` is a regular non-symlink, non-junction file."""
        if not is_safe_leaf(name):
            return False
        try:
            st = self.lstat(name)
        except OSError:
            return False
        return not _is_link_or_junction(self.path / name, st) and stat.S_ISREG(st.st_mode)

    def open_subdir(self, name: str, *, create: bool = False) -> DirHandle | None:
        """Open (and optionally create) a direct regular non-symlink/non-junction subdirectory."""
        if not is_safe_leaf(name):
            raise ValueError(f"Unsafe subdirectory component: {name!r}")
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
        return DirHandle(path=sub_path, fd=sub_fd)

    def _open_subdir_path(self, sub_path: Path, *, create: bool) -> DirHandle | None:
        try:
            st = os.lstat(sub_path)
        except FileNotFoundError:
            if not create:
                return None
            try:
                sub_path.mkdir(exist_ok=True)
            except (FileExistsError, NotADirectoryError) as exc:
                raise RuntimeError(f"Refusing to traverse symlink or non-directory path: {sub_path}") from exc
            st = os.lstat(sub_path)
        if _is_link_or_junction(sub_path, st) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"Refusing to traverse symlink or non-directory path: {sub_path}")
        if sub_path.resolve().parent != self.path.resolve():
            raise RuntimeError(f"Refusing to traverse symlink or non-directory path: {sub_path}")
        return DirHandle(path=sub_path, fd=None)

    def _precheck_non_nofollow(self, target: Path) -> tuple[bool, os.stat_result | None]:
        if self.fd is not None or hasattr(os, "O_NOFOLLOW"):
            return True, None
        try:
            pre_st = os.lstat(target)
        except FileNotFoundError:
            return False, None
        if _is_link_or_junction(target, pre_st) or not stat.S_ISREG(pre_st.st_mode):
            raise RuntimeError(f"Refusing to read non-regular or symlinked {target}")
        return True, pre_st

    def read_regular_bytes(self, name: str, *, max_bytes: int) -> tuple[bool, bytes | None]:
        """Read a regular non-symlink file up to `max_bytes`. Returns `(exists, data_or_none_if_oversized)`."""
        if not is_safe_leaf(name):
            raise ValueError(f"Unsafe target filename: {name!r}")
        target = self.path / name
        exists, pre_st = self._precheck_non_nofollow(target)
        if not exists:
            return False, None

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
            if pre_st is not None and pre_st.st_ino != 0 and (st.st_dev, st.st_ino) != (pre_st.st_dev, pre_st.st_ino):
                raise RuntimeError(f"Refusing to read swapped or symlinked {target}")
            if st.st_size > max_bytes:
                return True, None
            raw_bytes = handle.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            return True, None
        return True, raw_bytes

    def atomic_write_bytes(self, name: str, content: bytes, *, mode: int) -> None:
        """Write `content` atomically to direct child `name` using `O_CREAT | O_EXCL | O_NOFOLLOW`."""
        if not is_safe_leaf(name):
            raise ValueError(f"Unsafe target filename: {name!r}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        dfd = self.fd
        for _ in range(8):
            tmp_name = f".pytest-claims-{secrets.token_hex(8)}.tmp"
            tmp_path = self.path / tmp_name
            try:
                tmp_fd = (
                    os.open(tmp_name, flags, 0o600, dir_fd=dfd) if dfd is not None else os.open(tmp_path, flags, 0o600)
                )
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
                if not hasattr(os, "fchmod"):
                    tmp_path.chmod(mode)
                if dfd is not None:
                    os.replace(tmp_name, name, src_dir_fd=dfd, dst_dir_fd=dfd)
                else:
                    tmp_path.replace(self.path / name)
                replaced = True
                return
            finally:
                if not replaced:
                    with contextlib.suppress(OSError):
                        if dfd is not None:
                            os.unlink(tmp_name, dir_fd=dfd)
                        else:
                            tmp_path.unlink(missing_ok=True)
        raise RuntimeError(f"Failed to allocate unique temp file in {self.path}")

    def unlink_regular(self, name: str) -> None:
        """Remove direct child `name` only when it is a regular non-symlink file."""
        if not self.is_regular_file(name):
            return
        if self.fd is not None:
            os.unlink(name, dir_fd=self.fd)
            return
        (self.path / name).unlink()

    def rmdir_if_empty(self, name: str) -> None:
        """Remove direct child directory `name` if it is empty and not a symlink or junction."""
        if not is_safe_leaf(name):
            raise ValueError(f"Unsafe subdirectory component: {name!r}")
        target = self.path / name
        try:
            st = self.lstat(name)
        except FileNotFoundError:
            return
        if _is_link_or_junction(target, st) or not stat.S_ISDIR(st.st_mode):
            return
        with contextlib.suppress(OSError):
            if self.fd is not None:
                os.rmdir(name, dir_fd=self.fd)
            else:
                target.rmdir()

    def fsync(self) -> None:
        """Fsync the directory descriptor when supported on POSIX."""
        if self.fd is None:
            _fsync_dir(self.path)
            return
        with contextlib.suppress(OSError):
            os.fsync(self.fd)


def open_pinned_dir(path: Path) -> DirHandle | None:
    """Open `path` directly without following symlinks or Windows junctions."""
    if not SUPPORTS_DIR_FD:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        if _is_link_or_junction(path, st) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"--claims-dir must be a regular directory, not a symlink or file: {path}")
        return DirHandle(path=path, fd=None)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RuntimeError(f"--claims-dir must be a regular directory, not a symlink or file: {path}") from exc
    return DirHandle(path=path, fd=fd)


def open_confined_dir(rootpath: Path, safe_dir: Path, *, create: bool = False) -> DirHandle | None:
    """Walk and optionally create `safe_dir` component-by-component from `rootpath` without following links."""
    root_resolved = rootpath.resolve()
    rel_parts = safe_dir.relative_to(root_resolved).parts
    if not rel_parts:
        raise ValueError(f"--claims-dir must be a strict subdirectory inside repo root ({root_resolved})")
    current = open_pinned_dir(root_resolved)
    if current is None:
        return None
    last_idx = len(rel_parts) - 1
    for idx, part in enumerate(rel_parts):
        try:
            next_handle = current.open_subdir(part, create=create)
        except RuntimeError as exc:
            current.close()
            if idx == last_idx:
                raise RuntimeError(
                    f"--claims-dir must be a regular directory, not a symlink or file: {safe_dir}"
                ) from exc
            raise
        except BaseException:
            current.close()
            raise
        current.close()
        if next_handle is None:
            return None
        current = next_handle
    return current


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
        if _is_link_or_junction(current, st):
            raise ValueError(f"{option_name} must not traverse symlink component: {current}")
        if idx < last_idx and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{option_name} traverses non-directory component: {current}")


def confine_subdir(rootpath: Path, raw: str | Path, *, option_name: str) -> Path:
    """Confine a configured path strictly to a non-symlink, non-junction subdirectory inside `rootpath`."""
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
    if (home_dir := safe_home()) is not None:
        disallowed.add(home_dir.resolve())
    if not resolved.is_relative_to(root_resolved) or resolved in disallowed:
        raise ValueError(f"{option_name} must resolve strictly inside repo root ({root_resolved}), got {raw_str!r}")
    return resolved


def default_file_mode(dir_handle: DirHandle) -> int:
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
