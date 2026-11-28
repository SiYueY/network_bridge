"""Exclusive native controlling-terminal handoff without a terminal emulator."""

import asyncio
import os
import signal
import termios
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from network_bridge.model import ErrorCode, OperationError


def _foreground(fd: int, group: int) -> None:
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTTOU})
    try:
        os.tcsetpgrp(fd, group)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


async def _reap(pid: int, deadline: float) -> int | None:
    while True:
        found, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
        if found:
            if os.WIFSTOPPED(status):
                return -os.WSTOPSIG(status) - 256
            return os.waitstatus_to_exitcode(status)
        if asyncio.get_running_loop().time() >= deadline:
            return None
        await asyncio.sleep(0.02)


async def _stop(pid: int) -> None:
    # The leader has not been reaped, so its group ID cannot be recycled.
    for sig in (signal.SIGCONT, signal.SIGTERM):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            pass
    loop = asyncio.get_running_loop()
    status = await _reap(pid, loop.time() + 3)
    if status is None or status < -256:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        status = await _reap(pid, loop.time() + 2)
        if status is None or status < -256:
            raise OperationError(ErrorCode.CLEANUP_PENDING, "TTY child not reaped")


class Terminal:
    """One native foreground child; callers suspend their UI outside this object."""

    def __init__(self) -> None:
        self._busy = False

    @contextmanager
    def authentication(self) -> Iterator[Callable[[int], None]]:
        """Hold the real TTY only during explicit native authentication.

        The native owner must be established before leaving this context.
        The returned callback grants its group the foreground before exec.
        """
        if self._busy:
            raise OperationError(ErrorCode.BUSY, "Terminal is already in use")
        self._busy = True
        fd = None
        settings = None
        foreground = os.getpgrp()
        try:
            fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC)
            if os.tcgetpgrp(fd) != foreground or not all(
                os.isatty(i) for i in (0, 1, 2)
            ):
                raise OperationError(
                    ErrorCode.INVALID_SCOPE, "No foreground controlling TTY"
                )
            settings = termios.tcgetattr(fd)
            yield lambda group: _foreground(fd, group)
        except OSError as exc:
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Native authentication TTY unavailable"
            ) from exc
        finally:
            try:
                if fd is not None and settings is not None:
                    _foreground(fd, foreground)
                    termios.tcsetattr(fd, termios.TCSANOW, settings)
            finally:
                if fd is not None:
                    os.close(fd)
                self._busy = False

    async def run(
        self, argv: tuple[str, ...], env: dict[str, str] | None = None
    ) -> int:
        """Inherit native stdio, preserve terminal settings, and reap one child."""
        if self._busy:
            raise OperationError(ErrorCode.BUSY, "Terminal is already in use")
        if not argv or not Path(argv[0]).is_absolute():
            raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid terminal command")
        self._busy = True
        fd = None
        pid = None
        settings = None
        foreground = os.getpgrp()
        try:
            fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC)
            if os.tcgetpgrp(fd) != foreground or not all(
                os.isatty(i) for i in (0, 1, 2)
            ):
                raise OperationError(
                    ErrorCode.INVALID_SCOPE, "No foreground controlling TTY"
                )
            settings = termios.tcgetattr(fd)
            # The child cannot enter the native program until its group owns the TTY.
            # Otherwise it can display a prompt before tcsetpgrp, losing an early Ctrl+C.
            read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
            try:
                actions = [(os.POSIX_SPAWN_DUP2, read_fd, 3)]
                actions.extend(
                    (os.POSIX_SPAWN_CLOSE, fd) for fd in (read_fd, write_fd) if fd != 3
                )
                command = (
                    "/bin/sh",
                    "-c",
                    'IFS= read -r token <&3 && [ "$token" = ready ] || exit 125; exec 3<&-; exec "$@"',
                    "nb-tty",
                    *argv,
                )
                pid = os.posix_spawn(
                    command[0],
                    command,
                    os.environ if env is None else env,
                    file_actions=actions,
                    setpgroup=0,
                    setsigmask=(),
                    setsigdef=(
                        signal.SIGINT,
                        signal.SIGQUIT,
                        signal.SIGPIPE,
                        signal.SIGTSTP,
                        signal.SIGTTIN,
                        signal.SIGTTOU,
                    ),
                )
                _foreground(fd, pid)
                os.write(write_fd, b"ready\n")
            finally:
                os.close(read_fd)
                os.close(write_fd)
            resumed = False
            loop = asyncio.get_running_loop()
            while True:
                status = await _reap(pid, loop.time() + 0.1)
                if status is None:
                    continue
                if status >= -256:
                    pid = None
                    return status
                if status == -256 - signal.SIGTTIN and not resumed:
                    resumed = True
                    os.killpg(pid, signal.SIGCONT)
                    continue
                await _stop(pid)
                pid = None
                return -signal.SIGTSTP
        finally:
            try:
                if pid is not None:
                    await _stop(pid)
            finally:
                try:
                    if fd is not None and settings is not None:
                        _foreground(fd, foreground)
                        termios.tcsetattr(fd, termios.TCSANOW, settings)
                finally:
                    if fd is not None:
                        os.close(fd)
                    self._busy = False
