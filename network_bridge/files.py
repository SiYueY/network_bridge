"""Native SFTP entry and verified single-file transfer primitives."""

import asyncio
import hashlib
import logging
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from uuid import uuid4

from network_bridge.model import (
    Cleanup,
    CommitState,
    ErrorCode,
    OperationError,
    OpResult,
    VerificationState,
)
from network_bridge.process import CommandResult, run
from network_bridge.recovery import RiskJournal, private_directory
from network_bridge.ssh import (
    SshPath,
    acquire_management,
    build_argv,
    release_management,
    remove_management_work,
    write_config,
)
from network_bridge.terminal import Terminal

logger = logging.getLogger(__name__)


async def open_native(
    terminal: Terminal, path: SshPath, rate_kbit: int, *, trust: bool = False
) -> int:
    """Native SFTP provides its own browsing, progress and authentication."""
    _rate(rate_kbit)
    return await terminal.run(
        build_argv(path, "sftp", batch=False, trust=trust)
        + ("-l", str(rate_kbit), path.alias)
    )


def _rate(value: int) -> None:
    if type(value) is not int or value <= 0:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid SFTP rate")


def _managed_path(value: str) -> str:
    if (
        not value.startswith("/")
        or len(value.encode()) > 4096
        or any(
            not re.fullmatch(r"[A-Za-z0-9 ._-]+", p) or p in {".", ".."}
            for p in value.split("/")[1:]
        )
    ):
        raise OperationError(ErrorCode.PATH_UNSAFE, "Unsafe managed path")
    return value


def _arg(value: str) -> str:
    return '"' + _managed_path(value) + '"'


def _local_path(path: Path, exists: bool) -> None:
    _managed_path(str(path))
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise OperationError(ErrorCode.PATH_UNSAFE, "Symlink in managed path")
    parent = path.parent.stat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != os.getuid()
        or parent.st_mode & 0o022
    ):
        raise OperationError(ErrorCode.PATH_UNSAFE, "Untrusted local parent directory")
    if exists or path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise OperationError(ErrorCode.PATH_UNSAFE, "Not an owned ordinary file")


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _digest(
    path: Path, expected_size: int, prefix_size: int | None = None
) -> tuple[str, tuple[int, ...]]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size != expected_size:
            raise OperationError(
                ErrorCode.VERIFY_FAILED, "Unexpected file type or size"
            )
        remaining = expected_size if prefix_size is None else prefix_size
        if not 0 <= remaining <= expected_size:
            raise OperationError(ErrorCode.VERIFY_FAILED, "Invalid prefix size")
        digest = hashlib.sha256()
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise OperationError(ErrorCode.VERIFY_FAILED, "Short file observation")
            digest.update(chunk)
            remaining -= len(chunk)
        after = os.fstat(stream.fileno())
    if _identity(before) != _identity(after) or _identity(after) != _identity(
        path.lstat()
    ):
        raise OperationError(ErrorCode.VERIFY_FAILED, "File changed during observation")
    return digest.hexdigest(), _identity(after)


@dataclass(frozen=True)
class TransferSpec:
    """Explicit file, size, rate, space and commit authorization."""

    local_path: Path
    target_path: str
    rate_kbit: int
    expected_size: int
    target_space: int
    stable_trusted: bool
    overwrite: bool = False
    hardlink_confirmed: bool = False
    same_object_confirmed: bool = False
    timeout: float = 120
    resume: bool = False


@dataclass(frozen=True)
class PartialTransfer:
    """One in-memory owned stage; never reconstruct this from a persisted journal."""

    direction: str
    spec: TransferSpec
    target: tuple
    stage_dir: str
    unit_id: str
    source_identity: tuple[int, ...] | None = None
    source_digest: str | None = None
    local_directory: tuple[int, int] | None = None
    previous: tuple[int, ...] | None = None


@dataclass
class ResumeSlot:
    """One in-memory partial; never reconstruct ownership from historical data."""

    partial: PartialTransfer | None = None


def _target(path: SshPath) -> tuple:
    if path.host_key is None or path.host is None or path.address is None:
        raise OperationError(
            ErrorCode.HOST_KEY_UNTRUSTED, "Resume requires a verified target identity"
        )
    return path.host, path.address, path.entry_address, path.host_key


def _partial(
    slot: ResumeSlot | None,
    path: SshPath,
    spec: TransferSpec,
    direction: str,
    unit_id: str,
) -> PartialTransfer | None:
    if slot is None or slot.partial is None:
        return None
    partial = slot.partial
    if not spec.resume or (
        partial.direction,
        partial.spec,
        partial.target,
        partial.unit_id,
    ) != (direction, spec, _target(path), unit_id):
        raise OperationError(
            ErrorCode.IDENTITY_MISMATCH,
            "Partial belongs to another operation or target",
        )
    return partial


def _stage_identity(path: Path) -> tuple[int, int]:
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise OperationError(
            ErrorCode.PATH_UNSAFE, "Partial directory is not private and owned"
        )
    return info.st_dev, info.st_ino


async def _verified_prefix(partial: Path, source: Path, size: int) -> int:
    length = partial.lstat().st_size
    if not 0 <= length <= size:
        raise OperationError(
            ErrorCode.VERIFY_FAILED, "Partial exceeds confirmed source size"
        )
    observed, _ = await asyncio.to_thread(_digest, partial, length)
    expected, _ = await asyncio.to_thread(_digest, source, size, length)
    if observed != expected:
        raise OperationError(ErrorCode.VERIFY_FAILED, "Partial prefix mismatch")
    return length


def validate_transfer(spec: TransferSpec, direction: str) -> None:
    """Validate immutable transfer intent, without local or remote filesystem I/O."""
    if direction not in {"upload", "download"}:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid transfer direction")
    upload = direction == "upload"
    _rate(spec.rate_kbit)
    _managed_path(spec.target_path)
    _managed_path(str(spec.local_path))
    if (
        spec.stable_trusted is not True
        or type(spec.resume) is not bool
        or type(spec.overwrite) is not bool
        or type(spec.hardlink_confirmed) is not bool
        or type(spec.same_object_confirmed) is not bool
        or type(spec.expected_size) is not int
        or spec.expected_size < 0
        or type(spec.target_space) is not int
        or spec.target_space < (spec.expected_size if upload else 0)
        or type(spec.timeout) not in {int, float}
        or not 0 < spec.timeout <= 86400
    ):
        raise OperationError(
            ErrorCode.SPACE_UNVERIFIED, "Stable file or space not confirmed"
        )
    if upload and (spec.overwrite or not spec.hardlink_confirmed):
        raise OperationError(
            ErrorCode.COMMIT_UNSUPPORTED, "Remote no-clobber primitive not confirmed"
        )


def _preflight(spec: TransferSpec, *, upload: bool) -> None:
    validate_transfer(spec, "upload" if upload else "download")
    _local_path(spec.local_path, upload)
    required = spec.expected_size * (1 if upload else 2)
    if shutil.disk_usage(spec.local_path.parent).free < required:
        raise OperationError(ErrorCode.SPACE_UNVERIFIED, "Insufficient local capacity")


async def _batch(
    path: SshPath,
    spec: TransferSpec,
    command: str,
    deadline: float | None = None,
    observe: Path | None = None,
) -> CommandResult:
    if path.control is None:
        raise OperationError(
            ErrorCode.AUTH_FAILED,
            "Managed transfer needs a dedicated authenticated transport",
        )
    loop = asyncio.get_running_loop()
    deadline = loop.time() + spec.timeout if deadline is None else deadline
    if deadline <= loop.time():
        raise OperationError(ErrorCode.TIMEOUT, "Transfer time budget exhausted")
    task = asyncio.create_task(
        run(
            build_argv(path, "sftp")
            + ("-b", "-", "-l", str(spec.rate_kbit), path.alias),
            deadline,
            {**os.environ, "LC_ALL": "C"},
            input_data=(command + "\n").encode(),
        )
    )
    try:
        while observe is not None and not task.done():
            await asyncio.wait((task,), timeout=1)
            if observe.exists():
                info = observe.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_size > spec.expected_size:
                    raise OperationError(
                        ErrorCode.BUDGET_EXCEEDED, "Local stage exceeds expected size"
                    )
                if (
                    shutil.disk_usage(observe.parent).free
                    < spec.expected_size - info.st_size
                ):
                    raise OperationError(
                        ErrorCode.SPACE_UNVERIFIED, "Local stage capacity exhausted"
                    )
        return await asyncio.shield(task)
    finally:
        if not task.done():
            task.cancel()
            outcomes = await asyncio.gather(task, return_exceptions=True)
            if (
                isinstance(outcomes[0], OperationError)
                and outcomes[0].code is ErrorCode.CLEANUP_PENDING
            ):
                raise outcomes[0]


def _check(result: CommandResult) -> None:
    if result.timeout or result.returncode or result.truncated:
        logger.warning(
            "SFTP batch failed exit=%s timeout=%s truncated=%s",
            result.returncode,
            result.timeout,
            result.truncated,
        )
        raise OperationError(
            ErrorCode.TIMEOUT if result.timeout else ErrorCode.NATIVE_EXIT,
            "Native SFTP batch failed",
        )


async def _readback(
    path: SshPath, spec: TransferSpec, source: str, destination: Path, deadline: float
) -> None:
    """Read one native file observation, enforcing the expected local stage budget."""
    _check(
        await _batch(
            path,
            spec,
            "get " + _arg(source) + " " + _arg(str(destination)),
            deadline,
            destination,
        )
    )


async def _finish_remote_stage(
    path: SshPath,
    spec: TransferSpec,
    directory: str,
    journal: RiskJournal | None,
    unit_id: str,
) -> None:
    await _remove_remote_stage(path, spec, directory)
    if journal is not None:
        journal.finish(unit_id, "managed_stage")


async def _remove_remote_stage(
    path: SshPath, spec: TransferSpec, directory: str
) -> None:
    """Remove only the caller's confirmed, pre-existing owned SFTP stage."""
    deadline = asyncio.get_running_loop().time() + 10
    for command in ("rm " + _arg(directory + "/payload"), "rmdir " + _arg(directory)):
        _check(await _batch(path, spec, command, deadline))


def _hardlink_refused(result: CommandResult, stage: str, target: str) -> bool:
    """Distinguish a definite native refusal from an ambiguous lost response."""
    refusal = f'remote link "{stage}" to "{target}": '.encode()
    return (
        not result.timeout
        and not result.truncated
        and result.returncode == 1
        and (
            refusal in result.stderr
            or result.stderr.strip()
            == b"Server does not support hardlink@openssh.com extension"
        )
    )


def _remove_local_stage(directory: Path, identity: tuple[int, int]) -> None:
    """Never remove a directory that no longer has the recorded local identity."""
    if _stage_identity(directory) != identity:
        raise OperationError(ErrorCode.IDENTITY_MISMATCH, "Local stage changed")
    shutil.rmtree(directory)


def _sync_published_file(target: Path) -> None:
    """Persist the published file and its parent; not a second commit."""
    for path, flags in ((target, os.O_RDONLY), (target.parent, os.O_DIRECTORY)):
        fd = os.open(path, flags | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _failure(
    exc: OperationError,
    commit: CommitState,
    verification: VerificationState,
    cleanup: Cleanup,
    retained: tuple[str, ...] = (),
) -> OpResult:
    return OpResult(
        "Failed",
        error_code=exc.code,
        message=str(exc),
        cleanup=cleanup,
        retained_artifacts=retained,
        commit=commit,
        verification=verification,
    )


async def upload(
    path: SshPath,
    spec: TransferSpec,
    *,
    journal: RiskJournal | None = None,
    unit_id: str = "",
    resume_slot: ResumeSlot | None = None,
) -> OpResult:
    """Verify a remote stage, then commit by trusted no-clobber hardlink.

    No automatic retry after the commit request; unknown outcomes retain evidence.
    """
    _preflight(spec, upload=True)
    deadline = asyncio.get_running_loop().time() + spec.timeout
    digest, identity = await asyncio.to_thread(
        _digest, spec.local_path, spec.expected_size
    )
    partial = _partial(resume_slot, path, spec, "upload", unit_id)
    if spec.resume and resume_slot is None:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Resume requires a current Session slot"
        )
    if spec.resume:
        target_identity = _target(path)
    else:
        target_identity = ()
    if partial and (
        partial.source_identity != identity or partial.source_digest != digest
    ):
        raise OperationError(
            ErrorCode.IDENTITY_MISMATCH, "Upload source changed since partial creation"
        )
    stage_dir = (
        partial.stage_dir
        if partial
        else str(PurePosixPath(spec.target_path).parent / (".nb-" + uuid4().hex))
    )
    stage = stage_dir + "/payload"
    commit: CommitState = "not_committed"
    verification: VerificationState = "not_verified"
    owned = partial is not None
    stage_ready = owned
    cleanup = Cleanup.CONFIRMED
    if journal is not None and partial is None:
        if path.host_key is None:
            raise OperationError(
                ErrorCode.HOST_KEY_UNTRUSTED,
                "Managed transfer needs verified target identity",
            )
        journal.begin(
            unit_id,
            "managed_stage",
            {
                "direction": "upload",
                "stage": stage_dir,
                "target": spec.target_path,
                "commit": commit,
            },
            path.host_key,
        )

    def record() -> None:
        if journal is not None:
            journal.owned(
                unit_id,
                "managed_stage",
                {
                    "direction": "upload",
                    "stage": stage_dir,
                    "target": spec.target_path,
                    "commit": commit,
                },
            )

    error = None
    try:
        temp = Path(tempfile.mkdtemp(prefix=".nb-check-", dir=spec.local_path.parent))
    except OSError as exc:
        if journal is not None and partial is None:
            journal.finish(unit_id, "managed_stage")
        raise OperationError(
            ErrorCode.PATH_UNSAFE, "Cannot create upload verification stage"
        ) from exc
    native_pending = False
    local_pending = False
    if partial:
        resume_slot.partial = None
    directory_identity = _stage_identity(temp)
    check = temp / "check"
    try:
        if not partial:
            result = await _batch(path, spec, "mkdir " + _arg(stage_dir), deadline)
            if result.timeout or result.returncode or result.truncated:
                raise OperationError(
                    ErrorCode.CLEANUP_PENDING, "Stage creation not confirmed"
                )
            owned = True
            record()
            _check(await _batch(path, spec, "chmod 700 " + _arg(stage_dir), deadline))
            stage_ready = True
            verb = "put"
            length = 0
        else:
            await _readback(path, spec, stage, check, deadline)
            length = await _verified_prefix(check, spec.local_path, spec.expected_size)
            check.unlink()
            verb = "reput"
        if not partial or length < spec.expected_size:
            _check(
                await _batch(
                    path,
                    spec,
                    verb + " " + _arg(str(spec.local_path)) + " " + _arg(stage),
                    deadline,
                )
            )
        await _readback(path, spec, stage, check, deadline)
        observed, _ = await asyncio.to_thread(_digest, check, spec.expected_size)
        if observed != digest or _identity(spec.local_path.lstat()) != identity:
            verification = "mismatch"
            raise OperationError(
                ErrorCode.VERIFY_FAILED, "Upload content or source changed"
            )
        if asyncio.get_running_loop().time() >= deadline:
            raise OperationError(
                ErrorCode.TIMEOUT, "Transfer verification exceeded its time budget"
            )
        # Stage content is verified, but final-path content is not yet established.
        commit = "unknown"
        verification = "not_verified"
        record()
        result = await _batch(
            path, spec, "ln " + _arg(stage) + " " + _arg(spec.target_path), deadline
        )
        if result.timeout or result.returncode or result.truncated:
            # A definite native hardlink refusal means no commit. Transport loss is ambiguous.
            if _hardlink_refused(result, stage, spec.target_path):
                commit = "not_committed"
                record()
                raise OperationError(
                    ErrorCode.COMMIT_UNSUPPORTED, "Native hardlink refused"
                )
            raise OperationError(
                ErrorCode.COMMIT_UNKNOWN, "Remote commit not confirmed"
            )
        commit = "committed"
        record()
        if spec.same_object_confirmed:
            verification = "verified"
        else:
            verification = "not_verified"
            check.unlink()
            await _readback(path, spec, spec.target_path, check, deadline)
            final, _ = await asyncio.to_thread(_digest, check, spec.expected_size)
            verification = "verified" if final == digest else "mismatch"
            if verification == "mismatch":
                raise OperationError(
                    ErrorCode.VERIFY_FAILED, "Committed content mismatch"
                )
    except OperationError as exc:
        error = exc
        native_pending = exc.code is ErrorCode.CLEANUP_PENDING
        if not owned or native_pending:
            cleanup = Cleanup.PENDING
    except OSError as exc:
        error = OperationError(ErrorCode.PATH_UNSAFE, str(exc))
        if not owned:
            cleanup = Cleanup.PENDING
    except asyncio.CancelledError:
        # Preserve unknown commit; the cleanup below must finish before reporting.
        error = OperationError(ErrorCode.CANCELED, "Upload canceled")
        if not owned:
            cleanup = Cleanup.PENDING
        elif spec.resume and stage_ready and commit == "not_committed":
            resume_slot.partial = PartialTransfer(
                "upload",
                spec,
                target_identity,
                stage_dir,
                unit_id,
                identity,
                digest,
            )
            cleanup = Cleanup.PENDING
    except Exception as exc:
        logger.error("Upload execution failed: %s", type(exc).__name__)
        error = OperationError(ErrorCode.INTERNAL_ERROR, "Unexpected upload failure")
        cleanup = Cleanup.PENDING
        native_pending = True
    finally:
        if owned and commit != "unknown" and cleanup is Cleanup.CONFIRMED:
            try:
                # The file may not exist if an earlier put failed; leave the directory
                # pending rather than ignore an unverified removal.
                withdrawal = asyncio.create_task(
                    _finish_remote_stage(path, spec, stage_dir, journal, unit_id)
                )
                try:
                    await asyncio.shield(withdrawal)
                except asyncio.CancelledError:
                    await asyncio.shield(withdrawal)
            except Exception as exc:
                logger.warning(
                    "Remote stage cleanup unconfirmed: %s", type(exc).__name__
                )
                cleanup = Cleanup.PENDING
        elif owned:
            cleanup = Cleanup.PENDING
        if not native_pending:
            try:
                _remove_local_stage(temp, directory_identity)
            except (OSError, OperationError):
                local_pending = True
    retained = (stage_dir,) if cleanup is Cleanup.PENDING else ()
    if native_pending or local_pending:
        retained += (str(temp),)
        cleanup = Cleanup.PENDING
    if error is not None:
        return _failure(error, commit, verification, cleanup, retained)
    return OpResult(
        "Committed",
        cleanup=cleanup,
        retained_artifacts=retained,
        commit=commit,
        verification=verification,
    )


async def download(
    path: SshPath,
    spec: TransferSpec,
    *,
    journal: RiskJournal | None = None,
    unit_id: str = "",
    resume_slot: ResumeSlot | None = None,
) -> OpResult:
    """Read a stable remote file twice and atomically commit a local verified stage."""
    _preflight(spec, upload=False)
    deadline = asyncio.get_running_loop().time() + spec.timeout
    target = spec.local_path
    previous = _identity(target.lstat()) if target.exists() else None
    partial = _partial(resume_slot, path, spec, "download", unit_id)
    if spec.resume and resume_slot is None:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Resume requires a current Session slot"
        )
    target_identity = _target(path) if spec.resume else ()
    if partial and previous != partial.previous:
        raise OperationError(
            ErrorCode.IDENTITY_MISMATCH, "Local target changed since partial creation"
        )
    if journal is not None and path.host_key is None:
        raise OperationError(
            ErrorCode.HOST_KEY_UNTRUSTED,
            "Managed transfer needs verified target identity",
        )
    commit: CommitState = "not_committed"
    verification: VerificationState = "not_verified"
    if partial:
        temp = Path(partial.stage_dir)
        if _stage_identity(temp) != partial.local_directory:
            raise OperationError(
                ErrorCode.IDENTITY_MISMATCH, "Local partial directory changed"
            )
    else:
        temp = Path(tempfile.mkdtemp(prefix=".nb-download-", dir=target.parent))
    directory_identity = _stage_identity(temp)
    if journal is not None and partial is None:
        recorded = False
        try:
            journal.begin(
                unit_id,
                "managed_stage",
                {
                    "direction": "download",
                    "stage": str(temp),
                    "target": str(target),
                    "commit": commit,
                },
                path.host_key,
            )
            recorded = True
            journal.owned(
                unit_id,
                "managed_stage",
                {
                    "direction": "download",
                    "stage": str(temp),
                    "target": str(target),
                    "commit": commit,
                    "directory": directory_identity,
                },
            )
        except (OperationError, OSError) as exc:
            try:
                _remove_local_stage(temp, directory_identity)
                if recorded:
                    journal.finish(unit_id, "managed_stage")
            except (OperationError, OSError):
                return _failure(
                    OperationError(ErrorCode.CLEANUP_PENDING, str(exc)),
                    commit,
                    verification,
                    Cleanup.PENDING,
                    (str(temp),),
                )
            raise
    if partial:
        resume_slot.partial = None
    native_pending = False
    retained = False
    result = None
    stage, check = temp / "stage", temp / "check"
    try:
        if partial:
            check.unlink(missing_ok=True)
            await _readback(path, spec, spec.target_path, check, deadline)
            length = await _verified_prefix(stage, check, spec.expected_size)
            if length < spec.expected_size:
                _check(
                    await _batch(
                        path,
                        spec,
                        "reget " + _arg(spec.target_path) + " " + _arg(str(stage)),
                        deadline,
                        stage,
                    )
                )
        else:
            for file in (stage, check):
                await _readback(path, spec, spec.target_path, file, deadline)
        a, _ = await asyncio.to_thread(_digest, stage, spec.expected_size)
        b, _ = await asyncio.to_thread(_digest, check, spec.expected_size)
        if a != b:
            verification = "mismatch"
            raise OperationError(ErrorCode.VERIFY_FAILED, "Remote observations differ")
        verification = "verified"
        if asyncio.get_running_loop().time() >= deadline:
            raise OperationError(
                ErrorCode.TIMEOUT, "Transfer verification exceeded its time budget"
            )
        _local_path(target, False)
        if spec.overwrite:
            current = _identity(target.lstat()) if target.exists() else None
            if current != previous:
                raise OperationError(ErrorCode.PATH_UNSAFE, "Local target changed")
        if journal is not None:
            journal.owned(
                unit_id,
                "managed_stage",
                {
                    "direction": "download",
                    "stage": str(temp),
                    "target": str(target),
                    "commit": "unknown",
                    "directory": directory_identity,
                },
            )
        if spec.overwrite:
            os.replace(stage, target)
        else:
            os.link(stage, target, follow_symlinks=False)
        commit = "committed"
        verification = "not_verified"
        if journal is not None:
            journal.owned(
                unit_id,
                "managed_stage",
                {
                    "direction": "download",
                    "stage": str(temp),
                    "target": str(target),
                    "commit": commit,
                    "directory": directory_identity,
                },
            )
        _sync_published_file(target)
        final, _ = await asyncio.to_thread(_digest, target, spec.expected_size)
        verification = "verified" if final == a else "mismatch"
        if verification == "mismatch":
            raise OperationError(ErrorCode.VERIFY_FAILED, "Committed content mismatch")
    except OSError as exc:
        result = _failure(
            OperationError(ErrorCode.PATH_UNSAFE, str(exc)),
            commit,
            verification,
            Cleanup.CONFIRMED,
        )
    except OperationError as exc:
        native_pending = exc.code is ErrorCode.CLEANUP_PENDING
        cleanup = Cleanup.PENDING if native_pending else Cleanup.CONFIRMED
        result = _failure(
            exc,
            commit,
            verification,
            cleanup,
            (str(temp),) if native_pending else (),
        )
    except asyncio.CancelledError:
        if spec.resume and commit == "not_committed" and stage.exists():
            resume_slot.partial = PartialTransfer(
                "download",
                spec,
                target_identity,
                str(temp),
                unit_id,
                local_directory=directory_identity,
                previous=previous,
            )
            retained = True
        result = _failure(
            OperationError(ErrorCode.CANCELED, "Download canceled"),
            commit,
            verification,
            Cleanup.PENDING if retained else Cleanup.CONFIRMED,
            (str(temp),) if retained else (),
        )
    except Exception as exc:
        logger.error("Download execution failed: %s", type(exc).__name__)
        native_pending = True
        result = _failure(
            OperationError(ErrorCode.INTERNAL_ERROR, "Unexpected download failure"),
            commit,
            verification,
            Cleanup.PENDING,
            (str(temp),),
        )
    finally:
        if not native_pending and not retained:
            try:
                _remove_local_stage(temp, directory_identity)
                if journal is not None:
                    journal.finish(unit_id, "managed_stage")
            except Exception as exc:
                logger.warning(
                    "Local stage cleanup unconfirmed: %s", type(exc).__name__
                )
                result = replace(
                    result
                    or OpResult("Committed", commit=commit, verification=verification),
                    cleanup=Cleanup.PENDING,
                    retained_artifacts=(str(temp),),
                )
    return result or OpResult("Committed", commit=commit, verification=verification)


async def discard_partial(
    path: SshPath, slot: ResumeSlot, journal: RiskJournal | None
) -> None:
    """Discard only a current Session's pre-commit owned stage after target verification."""
    partial = slot.partial
    if partial is None:
        return
    if _target(path) != partial.target:
        raise OperationError(
            ErrorCode.IDENTITY_MISMATCH, "Partial target identity changed"
        )
    if partial.direction == "upload":
        await _remove_remote_stage(path, partial.spec, partial.stage_dir)
    else:
        directory = Path(partial.stage_dir)
        _remove_local_stage(directory, partial.local_directory)
    if journal is not None:
        journal.finish(partial.unit_id, "managed_stage")
    slot.partial = None


async def run_managed_transfer(
    path: SshPath,
    spec: TransferSpec,
    direction: str,
    *,
    journal: RiskJournal,
    unit_id: str,
    resume_slot: ResumeSlot | None,
    terminal: Terminal | None,
) -> tuple[OpResult, Cleanup]:
    """Own one dedicated SFTP transport through transfer and verified cleanup.

    Transport cleanup evidence is distinct from a retained partial.
    Session may resume only when that evidence is confirmed.
    """
    if direction not in {"upload", "download"} or path.control is not None:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Managed transfer needs an independent transport"
        )
    private_directory(path.config.parent)
    work = Path(tempfile.mkdtemp(prefix="file-", dir=path.config.parent))
    management = None
    result = None
    cleanup = Cleanup.CONFIRMED
    try:
        management = await acquire_management(
            replace(path, control=work / "ctl"), terminal
        )
        transfer = upload if direction == "upload" else download
        result = await transfer(
            management.path,
            spec,
            journal=journal,
            unit_id=unit_id,
            resume_slot=resume_slot,
        )
    except OperationError as exc:
        if exc.code is ErrorCode.CLEANUP_PENDING and management is None:
            cleanup = Cleanup.PENDING
        raise
    finally:
        if management is not None:
            try:
                closing = asyncio.create_task(release_management(management))
                try:
                    cleanup = (await asyncio.shield(closing)).cleanup
                except asyncio.CancelledError:
                    # A committed result must not disappear because a caller
                    # canceled while its independent transport was retiring.
                    cleanup = (await asyncio.shield(closing)).cleanup
            except Exception as exc:
                logger.error(
                    "Managed SFTP transport cleanup failed: %s", type(exc).__name__
                )
                cleanup = Cleanup.PENDING
        if cleanup is Cleanup.CONFIRMED:
            try:
                work.rmdir()
            except OSError:
                cleanup = Cleanup.PENDING
        if cleanup is not Cleanup.CONFIRMED:
            if result is None:
                raise OperationError(
                    ErrorCode.CLEANUP_PENDING, "Managed transport cleanup unverified"
                )
            result = replace(
                result,
                cleanup=Cleanup.PENDING,
                retained_artifacts=result.retained_artifacts + (str(work),),
            )
    if result is None:
        raise RuntimeError("Managed transfer produced no result")
    return result, cleanup


async def discard_managed_partial(
    path: SshPath,
    bridge: SshPath | None,
    slot: ResumeSlot,
    journal: RiskJournal | None,
) -> tuple[OpResult, Cleanup]:
    """Discard the current verified partial using temporary owned SSH transports.

    The caller validates the selected target and optional Bridge scope. A failed
    transport withdrawal is independent of whether the file stage was removed.
    """
    partial = slot.partial
    if partial is None:
        return OpResult("Stopped"), Cleanup.CONFIRMED
    work = Path(tempfile.mkdtemp(prefix="discard-", dir=path.config.parent))
    entry = management = None
    cleanup = Cleanup.CONFIRMED
    result = OpResult("Stopped")
    try:
        if bridge is not None:
            entry = await acquire_management(replace(bridge, control=work / "entry"))
            path = write_config(
                work / "remote.conf",
                path.alias,
                path.host,
                path.address,
                path.known_hosts,
                entry.path,
            )
        management = await acquire_management(replace(path, control=work / "ctl"))
        await discard_partial(management.path, slot, journal)
    except (OperationError, OSError) as exc:
        if isinstance(exc, OperationError) and exc.code is ErrorCode.CLEANUP_PENDING:
            cleanup = Cleanup.PENDING
        result = _failure(
            OperationError(ErrorCode.CLEANUP_PENDING, "Partial cleanup unconfirmed"),
            "not_committed",
            "not_verified",
            Cleanup.PENDING,
            (partial.stage_dir,),
        )
    except Exception as exc:
        logger.error("Partial withdrawal failed: %s", type(exc).__name__)
        cleanup = Cleanup.PENDING
        result = _failure(
            OperationError(
                ErrorCode.INTERNAL_ERROR, "Unexpected partial withdrawal failure"
            ),
            "not_committed",
            "not_verified",
            Cleanup.PENDING,
            (partial.stage_dir,),
        )
    finally:
        for owner in (management, entry):
            if owner is not None:
                try:
                    if (
                        await release_management(owner)
                    ).cleanup is not Cleanup.CONFIRMED:
                        cleanup = Cleanup.PENDING
                except Exception as exc:
                    logger.error(
                        "Discard transport withdrawal failed: %s", type(exc).__name__
                    )
                    cleanup = Cleanup.PENDING
        if cleanup is Cleanup.CONFIRMED:
            try:
                remove_management_work(work)
            except (OperationError, OSError):
                cleanup = Cleanup.PENDING
    if cleanup is not Cleanup.CONFIRMED:
        result = replace(
            result,
            cleanup=cleanup,
            retained_artifacts=result.retained_artifacts + (str(work),),
        )
    return result, cleanup
