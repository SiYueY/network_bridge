"""Internal Linux exec entry for a child with explicit parent ownership."""

import ctypes
import os
import signal
import sys


def main() -> int:
    if len(sys.argv) < 5:
        return 2
    parent, read_fd = int(sys.argv[1]), int(sys.argv[2])
    mode = sys.argv[3]
    argv = sys.argv[4:]
    if parent != os.getppid() or not os.path.isabs(argv[0]):
        return 2
    # The parent may disappear while waiting for terminal ownership.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
        return 1
    try:
        if mode == "tty":
            os.setpgid(0, 0)
        elif mode != "session":
            return 2
        if os.read(read_fd, 1) != b"N" or os.getppid() != parent:
            return 2
    finally:
        os.close(read_fd)
    os.execve(argv[0], argv, os.environ)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
