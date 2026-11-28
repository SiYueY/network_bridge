"""Native Shell entry points sharing the exclusive controlling terminal."""

import os
import shlex
from pathlib import Path

from network_bridge.model import ErrorCode, OperationError
from network_bridge.ssh import SshPath, build_argv
from network_bridge.terminal import Terminal


def proxy_apt_example(proxy_port: int) -> str:
    """Copy-only native apt command; never invoke sudo or modify global settings."""
    if type(proxy_port) is not int or not 1 <= proxy_port <= 65535:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid proxy port")
    uri = f"http://127.0.0.1:{proxy_port}"
    return shlex.join(
        (
            "sudo",
            "apt-get",
            "-o",
            f"Acquire::http::Proxy={uri}",
            "-o",
            f"Acquire::https::Proxy={uri}",
            "update",
        )
    )


async def open_remote(
    terminal: Terminal,
    path: SshPath,
    proxy_port: int | None = None,
    *,
    trust: bool = False,
) -> int:
    """Use OpenSSH's own TTY and authentication, with an optional fixed proxy URI."""
    argv = build_argv(path, "shell", batch=False, trust=trust) + (path.alias,)
    if proxy_port is not None:
        if trust:
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Trust establishment cannot use proxy shell"
            )
        if type(proxy_port) is not int or not 1 <= proxy_port <= 65535:
            raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid proxy port")
        uri = f"http://127.0.0.1:{proxy_port}"
        command = (
            "/usr/bin/env",
            *(
                f"{key}={uri}"
                for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")
            ),
            "/bin/sh",
            "-i",
        )
        argv += (shlex.join(command),)
    return await terminal.run(argv)


async def open_local(
    terminal: Terminal,
    shell: Path,
    environment: dict[str, str],
    *,
    unset: tuple[str, ...] = (),
) -> int:
    """Run an explicitly selected local shell with child-only environment."""
    if not shell.is_absolute() or not shell.is_file() or not os.access(shell, os.X_OK):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid local shell")
    env = {key: value for key, value in os.environ.items() if key not in unset}
    return await terminal.run((str(shell), "-i"), {**env, **environment})
