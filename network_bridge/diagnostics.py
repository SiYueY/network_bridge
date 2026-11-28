"""Private, bounded application logging; never attach a terminal handler."""

import logging
import os
import stat
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import TextIO

from network_bridge.model import ErrorCode, OperationError
from network_bridge.recovery import private_directory

LOG_BYTES = 2 * 1024 * 1024
LOG_BACKUPS = 2


# The enclosing private directory and instance lock protect rotation.
class PrivateRotatingHandler(RotatingFileHandler):
    """Keep rotated logs private and suppress terminal traceback output."""

    failed: bool = False

    def _open(self) -> TextIO:
        fd = os.open(
            self.baseFilename,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        return os.fdopen(fd, "a", encoding="utf-8")

    def handleError(self, record: logging.LogRecord) -> None:
        # A disk failure must not write a traceback over the active TUI.
        self.failed = True


def configure_logging(state: Path, *, debug: bool = False) -> PrivateRotatingHandler:
    """Configure only first-party loggers, inside the held application lock."""
    directory = private_directory(state / "logs")
    path = directory / "network-bridge.log"
    for candidate in (
        path,
        *(path.with_name(f"{path.name}.{i}") for i in range(1, LOG_BACKUPS + 1)),
    ):
        if candidate.exists() or candidate.is_symlink():
            info = candidate.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_nlink != 1
            ):
                raise OperationError(ErrorCode.PATH_UNSAFE, "Unsafe diagnostic log")
    fd = os.open(
        path,
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    os.close(fd)

    handler = PrivateRotatingHandler(
        path, maxBytes=LOG_BYTES, backupCount=LOG_BACKUPS, encoding="utf-8"
    )
    handler.failed = False
    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s.%(msecs)03d %(levelname)-8s %(name)s %(message)s",
            "%Y-%m-%d %H:%M:%S",
        )
    )
    logger = logging.getLogger("network_bridge")
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.propagate = False
    logger.addHandler(handler)
    return handler
