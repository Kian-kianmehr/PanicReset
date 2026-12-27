"""Small Linux-focused filesystem helpers for private application state.

These helpers defend against accidental symlink traversal and partial writes.
They do not defend against a malicious process running as the same UID or root.
"""

from __future__ import annotations

import errno
import fcntl
import os
import secrets
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
_FILE_FLAGS = getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)


class UnsafePathError(OSError):
    """Raised when a path is not a private, regular application path."""


def _open_directory(path: Path, *, create: bool) -> int:
    """Open a directory by walking from / with O_NOFOLLOW on every component."""
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("private paths must be absolute")

    current_fd = os.open("/", _DIR_FLAGS)
    try:
        components = path.parts[1:]
        if not components:
            return current_fd
        for component in components:
            if component in ("", ".", ".."):
                raise UnsafePathError(errno.EINVAL, "unsafe directory component", str(path))
            try:
                next_fd = os.open(component, _DIR_FLAGS, dir_fd=current_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(component, 0o700, dir_fd=current_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(component, _DIR_FLAGS, dir_fd=current_fd)
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode):
                os.close(next_fd)
                raise UnsafePathError(errno.ENOTDIR, "path component is not a directory", str(path))
            os.close(current_fd)
            current_fd = next_fd

        final_info = os.fstat(current_fd)
        if final_info.st_uid != os.geteuid():
            raise UnsafePathError(errno.EPERM, "application directory is not owned by this user", str(path))
        # The final application-owned directory must not be accessible to others.
        os.fchmod(current_fd, 0o700)
        return current_fd
    except Exception:
        try:
            os.close(current_fd)
        except OSError:
            pass
        raise


def ensure_private_directory(path: Path) -> None:
    """Create and enforce a 0700 application directory without following symlinks."""
    fd = _open_directory(Path(path), create=True)
    os.close(fd)


def _open_parent(path: Path, *, create: bool) -> tuple[int, str]:
    target = Path(path)
    if not target.is_absolute() or target.name in ("", ".", ".."):
        raise ValueError("file path must be absolute and include a filename")
    if "/" in target.name:
        raise ValueError("invalid filename")
    return _open_directory(target.parent, create=create), target.name


def atomic_write(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically replace a regular file and fsync both file and parent directory."""
    if mode & 0o077:
        raise ValueError("private files must not grant group or other permissions")
    directory_fd, name = _open_parent(Path(path), create=True)
    temp_name = f".panicreset-{secrets.token_hex(12)}.tmp"
    try:
        try:
            existing = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise UnsafePathError(errno.ELOOP, "refusing to replace a symbolic link", str(path))
            if (
                not stat.S_ISREG(existing.st_mode)
                or existing.st_uid != os.geteuid()
                or existing.st_nlink != 1
            ):
                raise UnsafePathError(errno.EPERM, "target is not a regular file owned by this user", str(path))

        fd = os.open(
            temp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE_FLAGS,
            mode,
            dir_fd=directory_fd,
        )
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short write")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp_name, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    except Exception:
        try:
            os.unlink(temp_name, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(directory_fd)



def atomic_create(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically create a new private file without replacing an existing path."""
    if mode & 0o077:
        raise ValueError("private files must not grant group or other permissions")
    directory_fd, name = _open_parent(Path(path), create=True)
    temp_name = f".panicreset-{secrets.token_hex(12)}.tmp"
    try:
        fd = os.open(
            temp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE_FLAGS,
            mode,
            dir_fd=directory_fd,
        )
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short write")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        # link() is atomic and fails if the destination already exists.
        os.link(
            temp_name,
            name,
            src_dir_fd=directory_fd,
            dst_dir_fd=directory_fd,
            follow_symlinks=False,
        )
        os.unlink(temp_name, dir_fd=directory_fd)
        os.fsync(directory_fd)
    except Exception:
        try:
            os.unlink(temp_name, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        raise
    finally:
        os.close(directory_fd)

def secure_read(path: Path, *, max_bytes: int = 1_048_576) -> bytes:
    """Read a private regular file without following a final or parent symlink."""
    directory_fd, name = _open_parent(Path(path), create=False)
    try:
        fd = os.open(name, os.O_RDONLY | _FILE_FLAGS, dir_fd=directory_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise UnsafePathError(errno.EPERM, "file is not a private regular file owned by this user", str(path))
            if info.st_mode & 0o077 or not info.st_mode & stat.S_IRUSR:
                raise UnsafePathError(errno.EPERM, "file permissions are not private", str(path))
            if info.st_size > max_bytes:
                raise UnsafePathError(errno.EFBIG, "file exceeds the configured size limit", str(path))
            chunks: list[bytes] = []
            remaining = max_bytes + 1
            while remaining:
                chunk = os.read(fd, min(65_536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            if len(data) > max_bytes:
                raise UnsafePathError(errno.EFBIG, "file exceeds the configured size limit", str(path))
            return data
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)


@contextmanager
def exclusive_lock(path: Path) -> Iterator[None]:
    """Serialize credential changes across processes using an owner-only lock file."""
    directory_fd, name = _open_parent(Path(path), create=True)
    fd = -1
    try:
        fd = os.open(
            name,
            os.O_RDWR | os.O_CREAT | _FILE_FLAGS,
            0o600,
            dir_fd=directory_fd,
        )
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise UnsafePathError(errno.EPERM, "lock path is not a private regular file owned by this user", str(path))
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        if fd >= 0:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        os.close(directory_fd)


def secure_append(path: Path, data: bytes) -> None:
    """Append one preformatted record to a private regular file."""
    directory_fd, name = _open_parent(Path(path), create=True)
    try:
        fd = os.open(
            name,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | _FILE_FLAGS,
            0o600,
            dir_fd=directory_fd,
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise UnsafePathError(errno.EPERM, "log path is not a private regular file owned by this user", str(path))
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short append")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)
