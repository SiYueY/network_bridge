"""Owned non-interactive subprocesses with bounded output and termination."""

import asyncio
import logging
import os
import signal
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from network_bridge.model import Cleanup, ErrorCode, OperationError, OpResult

logger = logging.getLogger(__name__)

OUTPUT_LIMIT = 64 * 1024
LINE_LIMIT = 1000


@dataclass
class Child:
    """The creating owner holds the native group and its stream consumers."""

    process: asyncio.subprocess.Process
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    truncated: bool = False
    output_failed: bool = False
    drains: tuple[asyncio.Task[None], ...] = ()
    stop_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def is_alive(self) -> bool:
        """A running child with an intact output consumer."""
        return self.process.returncode is None and not self.output_failed


async def _drain(
    stream: asyncio.StreamReader,
    tail: bytearray,
    child: Child,
    consumer: Callable[[bytes], None] | None = None,
) -> None:
    while chunk := await stream.read(8192):
        if consumer is not None:
            try:
                consumer(chunk)
            except Exception as exc:
                # Continue draining so a parser failure cannot block the native child.
                child.output_failed = True
                logger.error("Native output consumer failed: %s", type(exc).__name__)
                consumer = None
        tail.extend(chunk)
        if len(tail) > OUTPUT_LIMIT:
            del tail[:-OUTPUT_LIMIT]
            child.truncated = True
        if tail.count(b"\n") > LINE_LIMIT:
            lines = tail.split(b"\n")
            tail[:] = b"\n".join(lines[-(LINE_LIMIT + 1) :])
            child.truncated = True
    if consumer is not None:
        try:
            consumer(b"")
        except Exception as exc:
            child.output_failed = True
            logger.error("Native output finalization failed: %s", type(exc).__name__)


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
    foreground: Callable[[int], None] | None = None,
) -> Child:
    """Launch native argv in its own group; never invoke a shell."""
    if not argv or not Path(argv[0]).is_absolute() or io_mode != "pipe":
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid process command")
    read_fd = write_fd = None
    if parent_death or foreground is not None:
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        argv = (
            sys.executable,
            "-I",
            str(Path(__file__).with_name("_exec_child.py")),
            str(os.getpid()),
            str(read_fd),
            "tty" if foreground is not None else "session",
            *argv,
        )
        if foreground is None:
            os.write(write_fd, b"N")
    child = None
    group_ready = foreground is None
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
                start_new_session=foreground is None,
                pass_fds=() if read_fd is None else (read_fd,),
            )
        )
        try:
            process = await asyncio.shield(launch)
        except asyncio.CancelledError:
            process = await launch
            child = _own(process, stdout_consumer)
            raise
        child = _own(process, stdout_consumer)
        if foreground is not None:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 3
            while loop.time() < deadline and process.returncode is None:
                try:
                    group_ready = os.getpgid(process.pid) == process.pid
                except ProcessLookupError:
                    break
                if group_ready:
                    foreground(process.pid)
                    os.write(write_fd, b"N")
                    break
                await asyncio.sleep(0.01)
            else:
                raise OperationError(
                    ErrorCode.START_FAILED, "TTY process group not established"
                )
            if not group_ready:
                raise OperationError(
                    ErrorCode.START_FAILED, "TTY child exited during handoff"
                )
        return child
    except BaseException as exc:
        if child is not None:
            if not group_ready and child.process.returncode is None:
                # Before exec gate opens, only the direct wrapper exists.
                try:
                    child.process.terminate()
                except ProcessLookupError:
                    pass
            result = await terminate(child, asyncio.get_running_loop().time() + 7)
            if result.cleanup is not Cleanup.CONFIRMED:
                raise OperationError(ErrorCode.CLEANUP_PENDING, result.message) from exc
        if isinstance(exc, OSError):
            raise OperationError(
                ErrorCode.START_FAILED, "Native process launch failed"
            ) from exc
        raise
    finally:
        for fd in (read_fd, write_fd):
            if fd is not None:
                os.close(fd)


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
            logger.warning(
                "Native process or pipe cleanup unconfirmed pid=%d", process.pid
            )
            return _pending()
        except Exception as exc:
            logger.error(
                "Native drain cleanup failed pid=%d error=%s",
                process.pid,
                type(exc).__name__,
            )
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
            truncated=child.truncated or child.output_failed,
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
            child.truncated or child.output_failed,
        )
    except BaseException:
        result = await terminate(child, loop.time() + 7)
        if result.cleanup is not Cleanup.CONFIRMED:
            raise OperationError(ErrorCode.CLEANUP_PENDING, result.message) from None
        raise
