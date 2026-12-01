"""Native OpenSSH SFTP entry point."""

from network_bridge.model import ErrorCode, OperationError
from network_bridge.ssh import SshPath, build_argv
from network_bridge.terminal import Terminal


async def open_native(
    terminal: Terminal,
    path: SshPath,
    rate_kbit: int | None = None,
    *,
    trust: bool = False,
) -> int:
    """Hand the controlling terminal to native SFTP.

    SFTP itself owns browsing, files, directories, progress, cancellation and
    reput/reget. Network Bridge does not interpret per-file results or create
    managed transfer state.
    """

    argv = build_argv(path, "sftp", batch=False, trust=trust)
    if rate_kbit is not None:
        if type(rate_kbit) is not int or rate_kbit <= 0:
            raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid SFTP rate")
        argv += ("-l", str(rate_kbit))
    return await terminal.run(argv + (path.alias,))
