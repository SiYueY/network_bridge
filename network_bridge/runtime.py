"""Small local runtime helpers with no persistent recovery model."""

import fcntl
import os
import stat
import tempfile
from pathlib import Path

from network_bridge.model import ErrorCode, OperationError


def private_directory(path: Path) -> Path:
    """Create or verify one owner-only runtime directory."""

    if not path.is_absolute() or any(
        parent.is_symlink() for parent in (path, *path.parents)
    ):
        raise OperationError(ErrorCode.PATH_UNSAFE, "Unsafe private directory")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise OperationError(ErrorCode.PATH_UNSAFE, "Directory is not private")
    return path


class InstanceLock:
    """Hold one local flock for the lifetime of the application process."""

    def __init__(self, directory: Path) -> None:
        self.directory = private_directory(directory)
        self.fd: int | None = None

    def __enter__(self) -> "InstanceLock":
        fd = os.open(
            self.directory / "instance.lock",
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            0o600,
        )
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise OperationError(ErrorCode.PATH_UNSAFE, "Unsafe instance lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise OperationError(
                    ErrorCode.BUSY, "Another instance owns the lock"
                ) from exc
        except BaseException:
            os.close(fd)
            raise
        self.fd = fd
        return self

    def __exit__(self, *_args: object) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def atomic_private_write(path: Path, data: bytes) -> None:
    """Atomically replace one bounded owner-only runtime file."""

    private_directory(path.parent)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise OperationError(ErrorCode.PATH_UNSAFE, "Unsafe runtime file")
    fd, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)
