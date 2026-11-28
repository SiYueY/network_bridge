"""Native SFTP entry and verified single-file transfer primitives."""

import asyncio
import hashlib
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from uuid import uuid4

from network_bridge.model import Cleanup, ErrorCode, OperationError, OpResult
from network_bridge.process import CommandResult, run
from network_bridge.recovery import RiskJournal
from network_bridge.ssh import SshPath, build_argv
from network_bridge.terminal import Terminal


async def open_native(terminal: Terminal, path: SshPath, rate_kbit: int) -> int:
    """Native SFTP provides its own browsing, progress and authentication."""
    _rate(rate_kbit)
    return await terminal.run(
        build_argv(path, "sftp", batch=False) + ("-l", str(rate_kbit), path.alias)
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


def _digest(path: Path, expected_size: int) -> tuple[str, tuple[int, ...]]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size != expected_size:
            raise OperationError(
                ErrorCode.VERIFY_FAILED, "Unexpected file type or size"
            )
        digest = hashlib.sha256()
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    if _identity(before) != _identity(after) or _identity(after) != _identity(
        path.lstat()
    ):
        raise OperationError(ErrorCode.VERIFY_FAILED, "File changed during observation")
    return digest.hexdigest(), _identity(after)


@dataclass(frozen=True)
class TransferSpec:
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


def _preflight(spec: TransferSpec, *, upload: bool) -> None:
    _rate(spec.rate_kbit)
    _managed_path(spec.target_path)
    _local_path(spec.local_path, upload)
    if (
        not spec.stable_trusted
        or type(spec.expected_size) is not int
        or spec.expected_size < 0
        or type(spec.target_space) is not int
        or spec.target_space < (spec.expected_size if upload else 0)
        or not 0 < spec.timeout <= 86400
    ):
        raise OperationError(
            ErrorCode.SPACE_UNVERIFIED, "Stable file or space not confirmed"
        )
    required = spec.expected_size * (1 if upload else 2)
    if shutil.disk_usage(spec.local_path.parent).free < required:
        raise OperationError(ErrorCode.SPACE_UNVERIFIED, "Insufficient local capacity")
    if upload and (spec.overwrite or not spec.hardlink_confirmed):
        raise OperationError(
            ErrorCode.COMMIT_UNSUPPORTED, "Remote no-clobber primitive not confirmed"
        )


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
        raise OperationError(
            ErrorCode.TIMEOUT if result.timeout else ErrorCode.NATIVE_EXIT,
            "Native SFTP batch failed",
        )


def _failure(
    exc: OperationError,
    commit: str,
    verification: str,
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
) -> OpResult:
    """Verify a remote stage, then commit by trusted no-clobber hardlink.

    No automatic retry after the commit request; unknown outcomes retain evidence.
    """
    _preflight(spec, upload=True)
    deadline = asyncio.get_running_loop().time() + spec.timeout
    digest, identity = await asyncio.to_thread(
        _digest, spec.local_path, spec.expected_size
    )
    stage_dir = str(PurePosixPath(spec.target_path).parent / (".nb-" + uuid4().hex))
    stage = stage_dir + "/payload"
    commit, verification = "not_committed", "not_verified"
    owned = False
    cleanup = Cleanup.CONFIRMED
    if journal is not None:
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

    def record():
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
    temp = Path(tempfile.mkdtemp(prefix=".nb-check-", dir=spec.local_path.parent))
    native_pending = False
    try:
        check = temp / "check"
        try:
            result = await _batch(path, spec, "mkdir " + _arg(stage_dir), deadline)
            if result.timeout or result.returncode or result.truncated:
                return _failure(
                    OperationError(
                        ErrorCode.CLEANUP_PENDING, "Stage creation not confirmed"
                    ),
                    commit,
                    verification,
                    Cleanup.PENDING,
                    (stage_dir,),
                )
            owned = True
            record()
            _check(await _batch(path, spec, "chmod 700 " + _arg(stage_dir), deadline))
            _check(
                await _batch(
                    path,
                    spec,
                    "put " + _arg(str(spec.local_path)) + " " + _arg(stage),
                    deadline,
                )
            )
            _check(
                await _batch(
                    path,
                    spec,
                    "get " + _arg(stage) + " " + _arg(str(check)),
                    deadline,
                    check,
                )
            )
            observed, _ = await asyncio.to_thread(_digest, check, spec.expected_size)
            if observed != digest or _identity(spec.local_path.lstat()) != identity:
                verification = "mismatch"
                raise OperationError(
                    ErrorCode.VERIFY_FAILED, "Upload content or source changed"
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
                refusal = f'remote link "{stage}" to "{spec.target_path}": '.encode()
                if (
                    not result.timeout
                    and not result.truncated
                    and result.returncode == 1
                    and (
                        refusal in result.stderr
                        or result.stderr.strip()
                        == b"Server does not support hardlink@openssh.com extension"
                    )
                ):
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
                _check(
                    await _batch(
                        path,
                        spec,
                        "get " + _arg(spec.target_path) + " " + _arg(str(check)),
                        deadline,
                        check,
                    )
                )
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
        finally:
            if owned and commit != "unknown" and cleanup is Cleanup.CONFIRMED:
                try:
                    # The file may not exist if an earlier put failed; leave the directory
                    # pending rather than ignore an unverified removal.
                    cleanup_deadline = asyncio.get_running_loop().time() + 10
                    _check(
                        await _batch(path, spec, "rm " + _arg(stage), cleanup_deadline)
                    )
                    _check(
                        await _batch(
                            path, spec, "rmdir " + _arg(stage_dir), cleanup_deadline
                        )
                    )
                    if journal is not None:
                        journal.finish(unit_id, "managed_stage")
                except OperationError:
                    cleanup = Cleanup.PENDING
            elif owned:
                cleanup = Cleanup.PENDING
    finally:
        if not native_pending:
            shutil.rmtree(temp)
    if error is not None:
        retained = (stage_dir,) if cleanup is Cleanup.PENDING else ()
        if native_pending:
            retained += (str(temp),)
        return _failure(error, commit, verification, cleanup, retained)
    return OpResult(
        "Committed",
        cleanup=cleanup,
        retained_artifacts=(stage_dir,) if cleanup is Cleanup.PENDING else (),
        commit=commit,
        verification=verification,
    )


async def download(path: SshPath, spec: TransferSpec) -> OpResult:
    """Read a stable remote file twice and atomically commit a local verified stage."""
    _preflight(spec, upload=False)
    deadline = asyncio.get_running_loop().time() + spec.timeout
    target = spec.local_path
    previous = _identity(target.lstat()) if target.exists() else None
    commit, verification = "not_committed", "not_verified"
    temp = Path(tempfile.mkdtemp(prefix=".nb-download-", dir=target.parent))
    native_pending = False
    try:
        stage, check = temp / "stage", temp / "check"
        try:
            for file in (stage, check):
                _check(
                    await _batch(
                        path,
                        spec,
                        "get " + _arg(spec.target_path) + " " + _arg(str(file)),
                        deadline,
                        file,
                    )
                )
            a, _ = await asyncio.to_thread(_digest, stage, spec.expected_size)
            b, _ = await asyncio.to_thread(_digest, check, spec.expected_size)
            if a != b:
                verification = "mismatch"
                raise OperationError(
                    ErrorCode.VERIFY_FAILED, "Remote observations differ"
                )
            verification = "verified"
            _local_path(target, False)
            if spec.overwrite:
                current = _identity(target.lstat()) if target.exists() else None
                if current != previous:
                    raise OperationError(ErrorCode.PATH_UNSAFE, "Local target changed")
                os.replace(stage, target)
            else:
                os.link(stage, target, follow_symlinks=False)
            commit = "committed"
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            fd = os.open(target.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            final, _ = await asyncio.to_thread(_digest, target, spec.expected_size)
            verification = "verified" if final == a else "mismatch"
            if verification == "mismatch":
                raise OperationError(
                    ErrorCode.VERIFY_FAILED, "Committed content mismatch"
                )
        except OSError as exc:
            return _failure(
                OperationError(ErrorCode.PATH_UNSAFE, str(exc)),
                commit,
                verification,
                Cleanup.CONFIRMED,
            )
        except OperationError as exc:
            native_pending = exc.code is ErrorCode.CLEANUP_PENDING
            cleanup = Cleanup.PENDING if native_pending else Cleanup.CONFIRMED
            return _failure(
                exc,
                commit,
                verification,
                cleanup,
                (str(temp),) if native_pending else (),
            )
        except asyncio.CancelledError:
            return _failure(
                OperationError(ErrorCode.CANCELED, "Download canceled"),
                commit,
                verification,
                Cleanup.CONFIRMED,
            )
    finally:
        if not native_pending:
            shutil.rmtree(temp)
    return OpResult("Committed", commit=commit, verification=verification)
