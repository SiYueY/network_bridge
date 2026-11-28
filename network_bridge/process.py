"""Owned non-interactive subprocesses with bounded output and termination."""

import asyncio
import os
import signal
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from network_bridge.model import Cleanup, ErrorCode, OperationError, OpResult

OUTPUT_LIMIT = 64 * 1024
LINE_LIMIT = 1000


@dataclass
class Child:
    """The creating owner holds the native group and its stream consumers."""

    process: asyncio.subprocess.Process
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    truncated: bool = False
    drains: tuple[asyncio.Task, ...] = ()
    stop_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


async def _drain(
    stream: asyncio.StreamReader,
    tail: bytearray,
    child: Child,
    consumer: Callable[[bytes], None] | None = None,
) -> None:
    while chunk := await stream.read(8192):
        if consumer is not None:
            consumer(chunk)
        tail.extend(chunk)
        if len(tail) > OUTPUT_LIMIT:
            del tail[:-OUTPUT_LIMIT]
            child.truncated = True
        if tail.count(b"\n") > LINE_LIMIT:
            lines = tail.split(b"\n")
            tail[:] = b"\n".join(lines[-(LINE_LIMIT + 1) :])
            child.truncated = True
    if consumer is not None:
        consumer(b"")


def _own(
    process: asyncio.subprocess.Process, consumer: Callable[[bytes], None] | None
) -> Child:
    child = Child(process)
    child.drains = (
        asyncio.create_task(_drain(process.stdout, child.stdout, child, consumer)),
        asyncio.create_task(_drain(process.stderr, child.stderr, child)),
    )
    return child


async def spawn(
    argv: tuple[str, ...],
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    io_mode: str = "pipe",
    *,
    pipe_stdin: bool = False,
    stdout_consumer: Callable[[bytes], None] | None = None,
    parent_death: bool = False,
) -> Child:
    """Launch native argv in its own group; never invoke a shell."""
    if not argv or not Path(argv[0]).is_absolute() or io_mode != "pipe":
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid process command")
    read_fd = None
    if parent_death:
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            os.write(write_fd, b"N")
        finally:
            os.close(write_fd)
        argv = (
            sys.executable,
            "-I",
            str(Path(__file__).with_name("_exec_child.py")),
            str(os.getpid()),
            str(read_fd),
            *argv,
        )
    try:
        launch = asyncio.create_task(
            asyncio.create_subprocess_exec(
                *argv,
                env=env,
                cwd=cwd,
                stdin=asyncio.subprocess.PIPE
                if pipe_stdin
                else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
                pass_fds=() if read_fd is None else (read_fd,),
            )
        )
        try:
            process = await asyncio.shield(launch)
        except asyncio.CancelledError:
            process = await launch
            await terminate(
                _own(process, stdout_consumer), asyncio.get_running_loop().time() + 7
            )
            raise
        return _own(process, stdout_consumer)
    except OSError as exc:
        raise OperationError(
            ErrorCode.START_FAILED, "Native process launch failed"
        ) from exc
    finally:
        if read_fd is not None:
            os.close(read_fd)


def group_exists(group: int) -> bool:
    """Read-only check; existence after exit is not proof of ownership."""
    try:
        os.killpg(group, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


async def terminate(child: Child, deadline: float) -> OpResult:
    """Signal only a live owned leader's group; never kill an unowned residual."""
    async with child.stop_lock:
        process = child.process
        loop = asyncio.get_running_loop()
        if process.stdin is not None:
            process.stdin.close()
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(
                    process.wait(), max(0, min(5, deadline - loop.time() - 2))
                )
            except asyncio.TimeoutError:
                if process.returncode is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        try:
            await asyncio.wait_for(process.wait(), max(0, deadline - loop.time()))
            await asyncio.wait_for(
                asyncio.shield(asyncio.gather(*child.drains)),
                max(0, deadline - loop.time()),
            )
        except (asyncio.TimeoutError, OSError):
            return _pending()
        while group_exists(process.pid) and loop.time() < deadline:
            await asyncio.sleep(0.05)
        if group_exists(process.pid):
            return _pending()
        return OpResult("Stopped")


def _pending() -> OpResult:
    return OpResult(
        "Unknown",
        error_code=ErrorCode.CLEANUP_PENDING,
        message="Owned process group or output pipes not confirmed closed",
        cleanup=Cleanup.PENDING,
    )


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    timeout: bool = False
    truncated: bool = False


async def run(
    argv: tuple[str, ...],
    deadline: float,
    env: dict[str, str] | None = None,
    *,
    input_data: bytes | None = None,
) -> CommandResult:
    """Execute a finite native command; preserve truncation as evidence."""
    child = await spawn(argv, env, pipe_stdin=input_data is not None)
    loop = asyncio.get_running_loop()
    try:
        if input_data is not None:
            child.process.stdin.write(input_data)
            await asyncio.wait_for(
                child.process.stdin.drain(), max(0, deadline - loop.time())
            )
            child.process.stdin.close()
        await asyncio.wait_for(child.process.wait(), max(0, deadline - loop.time()))
        await asyncio.wait_for(
            asyncio.shield(asyncio.gather(*child.drains)),
            max(0, deadline - loop.time()),
        )
        return CommandResult(
            child.process.returncode,
            bytes(child.stdout),
            bytes(child.stderr),
            truncated=child.truncated,
        )
    except asyncio.TimeoutError:
        result = await terminate(child, loop.time() + 7)
        if result.cleanup is not Cleanup.CONFIRMED:
            raise OperationError(ErrorCode.CLEANUP_PENDING, result.message) from None
        return CommandResult(
            child.process.returncode,
            bytes(child.stdout),
            bytes(child.stderr),
            True,
            child.truncated,
        )
    except BaseException:
        result = await terminate(child, loop.time() + 7)
        if result.cleanup is not Cleanup.CONFIRMED:
            raise OperationError(ErrorCode.CLEANUP_PENDING, result.message) from None
        raise
