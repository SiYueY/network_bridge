"""Private instance lock and atomic risk-record storage."""

import fcntl
import json
import os
import stat
import tempfile
from pathlib import Path

from network_bridge.model import ErrorCode, OperationError


def private_directory(path: Path) -> Path:
    """Create or verify an owner-only directory without following symlinks."""
    if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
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
    """Hold a flock for the lifetime of a single application instance."""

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
    """Persist a bounded private file without following an existing symlink."""
    private_directory(path.parent)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise OperationError(ErrorCode.PATH_UNSAFE, "Unsafe state file")
    fd, temp = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temp).unlink(missing_ok=True)


def _validate_records(pending: list[dict[str, object]]) -> None:
    """Apply the same structural validation on both read and write."""
    seen: set[tuple[str, str]] = set()
    for record in pending:
        if (
            not isinstance(record, dict)
            or set(record)
            != {"unit_id", "kind", "phase", "identity", "target_identity", "cleanup"}
            or record["kind"]
            not in {
                "nat",
                "process",
                "remote_router",
                "temp_dir",
                "socket",
                "managed_stage",
            }
            or record["phase"] not in {"intent", "owned"}
            or record["cleanup"] not in {"pending", "conflict"}
            or not isinstance(record["identity"], dict)
            or not isinstance(record["unit_id"], str)
            or not record["unit_id"]
            or not isinstance(record["target_identity"], str)
            or not record["target_identity"]
        ):
            raise OperationError(ErrorCode.INVALID_CONFIG, "Invalid risk record")
        key = (record["unit_id"], record["kind"])
        if key in seen:
            raise OperationError(ErrorCode.INVALID_CONFIG, "Duplicate risk record")
        seen.add(key)


def write_risk_records(
    path: Path, instance_id: str, boot_id: str, pending: list[dict]
) -> None:
    """Store the concrete owners' evidence; never interpret it as authority to kill."""
    if len(pending) > 256:
        raise OperationError(ErrorCode.RESOURCE_LIMIT, "Too many pending resources")
    _validate_records(pending)
    data = json.dumps(
        {
            "schema_version": 1,
            "instance_id": instance_id,
            "boot_id": boot_id,
            "pending": pending,
        },
        allow_nan=False,
    ).encode()
    if len(data) > 1024 * 1024:
        raise OperationError(ErrorCode.RESOURCE_LIMIT, "Risk record too large")
    atomic_private_write(path, data)


class RiskJournal:
    """Retain only actual risk records; unknown historical ownership is never erased."""

    def __init__(self, directory: Path) -> None:
        from uuid import uuid4

        self.path = private_directory(directory) / "risk.json"
        self.instance_id = uuid4().hex
        self.boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.records: dict[tuple[str, str], dict] = {}
        self.historical = False
        self.faulted = False
        if self.path.exists() or self.path.is_symlink():
            info = self.path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_size > 1024 * 1024
            ):
                raise OperationError(ErrorCode.PATH_UNSAFE, "Unsafe risk journal")
            try:
                data = json.loads(self.path.read_bytes())
                if (
                    set(data) != {"schema_version", "instance_id", "boot_id", "pending"}
                    or type(data["schema_version"]) is not int
                    or data["schema_version"] != 1
                    or not isinstance(data["pending"], list)
                    or len(data["pending"]) > 256
                ):
                    raise ValueError("Invalid journal")
                _validate_records(data["pending"])
                for record in data["pending"]:
                    key = (record["unit_id"], record["kind"])
                    if key in self.records or not isinstance(record["identity"], dict):
                        raise ValueError("Invalid identity")
                    self.records[key] = record
                self.historical = bool(self.records)
            except (ValueError, TypeError, KeyError, OSError, OperationError) as exc:
                raise OperationError(
                    ErrorCode.CLEANUP_PENDING, "Risk journal needs manual verification"
                ) from exc

    def _save(self) -> None:
        try:
            write_risk_records(
                self.path, self.instance_id, self.boot_id, list(self.records.values())
            )
        except Exception:
            # A replacement may already be visible when directory fsync fails.
            # Block new operations until a known-owner write succeeds; do not
            # treat the previous in-memory snapshot as durable evidence.
            self.faulted = True
            raise
        self.faulted = False

    def begin(
        self, unit_id: str, kind: str, identity: dict, target_identity: str
    ) -> None:
        """Record intent before a risky native resource can be created."""
        key = (unit_id, kind)
        if self.historical or self.faulted or key in self.records:
            raise OperationError(
                ErrorCode.CLEANUP_PENDING, "Unresolved historical risk record"
            )
        record = {
            "unit_id": unit_id,
            "kind": kind,
            "phase": "intent",
            "identity": identity,
            "target_identity": target_identity,
            "cleanup": "pending",
        }
        self.records[key] = record
        try:
            self._save()
        except BaseException:
            self.records.pop(key)
            raise

    def owned(self, unit_id: str, kind: str, identity: dict) -> None:
        key = (unit_id, kind)
        if self.historical or key not in self.records:
            raise OperationError(
                ErrorCode.CLEANUP_CONFLICT, "Risk ownership not established"
            )
        previous = self.records[key]
        self.records[key] = {**previous, "phase": "owned", "identity": identity}
        try:
            self._save()
        except BaseException:
            self.records[key] = previous
            raise

    def finish(self, unit_id: str, kind: str) -> None:
        """Remove only this instance's record after verified actual cleanup."""
        if self.historical:
            raise OperationError(
                ErrorCode.CLEANUP_CONFLICT, "Historical record is not owned"
            )
        key = (unit_id, kind)
        record = self.records.pop(key, None)
        if record is not None:
            try:
                self._save()
            except BaseException:
                self.records[key] = record
                raise
