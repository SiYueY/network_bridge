"""Pinned native OpenSSH paths; no implicit config or connection fallback."""

import asyncio
import os
import re
import shlex
import signal
import stat
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
from pathlib import Path

from network_bridge.model import Cleanup, ErrorCode, Host, OperationError, OpResult
from network_bridge.process import Child, CommandResult, run, spawn, terminate
from network_bridge.recovery import atomic_private_write, private_directory
from network_bridge.terminal import Terminal

SSH = "/usr/bin/ssh"
SFTP = "/usr/bin/sftp"


@dataclass(frozen=True)
class SshPath:
    config: Path
    alias: str
    control: Path | None = None
    host: Host | None = None
    address: str | None = None
    entry_address: str | None = None
    host_key: str | None = None
    known_hosts: Path | None = None


def _safe_path(path: Path) -> str:
    value = str(path)
    if not path.is_absolute() or not re.fullmatch(r"/[a-zA-Z0-9_./ -]+", value):
        raise OperationError(ErrorCode.PATH_UNSAFE, "Unsupported SSH path")
    return value


def _quote(value: str) -> str:
    # OpenSSH configuration quoting is not shell quoting.
    if not value or any(c in value for c in '\n\r\x00"%\\'):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Unsafe SSH configuration value")
    return '"' + value + '"'


def _validate_alias(alias: str) -> None:
    if not re.fullmatch(r"nb-[a-z0-9-]+", alias):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid internal SSH alias")


def write_config(
    path: Path,
    alias: str,
    host: Host,
    address: str,
    known_hosts: Path,
    jump: SshPath | None = None,
) -> SshPath:
    """Pin the already selected address and the original trust identity."""
    _validate_alias(alias)
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host.host)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", host.user)
        or type(host.port) is not int
        or not 1 <= host.port <= 65535
    ):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid SSH endpoint")
    _safe_path(path)
    _safe_path(known_hosts)
    trust_name = host.host if host.port == 22 else f"[{host.host}]:{host.port}"
    lines = [
        f"Host {alias}",
        f"  HostName {IPv4Address(address)}",
        f"  User {host.user}",
        f"  Port {host.port}",
        f"  HostKeyAlias {_quote(trust_name)}",
        f"  UserKnownHostsFile {_quote(str(known_hosts))}",
        "  StrictHostKeyChecking yes",
        "  UpdateHostKeys no",
        "  ForwardAgent no",
        "  ControlMaster no",
        "  ControlPersist no",
        "  ServerAliveInterval 5",
        "  ServerAliveCountMax 3",
        "  ConnectTimeout 10",
        "  ForwardX11 no",
        "  PermitLocalCommand no",
    ]
    if host.identity_file is not None:
        identity = Path(host.identity_file)
        _safe_path(identity)
        lines += [f"  IdentityFile {_quote(str(identity))}", "  IdentitiesOnly yes"]
    if jump is not None:
        _validate_alias(jump.alias)
        if jump.control is None:
            raise OperationError(ErrorCode.INVALID_SCOPE, "Missing Bridge master")
        tokens = [
            SSH,
            "-F",
            _safe_path(jump.config),
            "-S",
            _safe_path(jump.control),
            "-o",
            "ControlMaster=no",
            "-o",
            "BatchMode=yes",
            "-o",
            "ProxyCommand=/bin/false",
            "-W",
            "%h:%p",
            jump.alias,
        ]
        lines.append("  ProxyCommand " + shlex.join(tokens))
    atomic_private_write(path, ("\n".join(lines) + "\n").encode())
    return SshPath(
        path,
        alias,
        host=host,
        address=str(IPv4Address(address)),
        entry_address=(jump.entry_address or jump.address)
        if jump
        else str(IPv4Address(address)),
        known_hosts=known_hosts,
    )


def build_argv(
    path: SshPath, mode: str = "command", *, trust: bool = False, batch: bool = True
) -> tuple[str, ...]:
    """Build a native prefix; explicit trust mode is interactive and non-forwarding."""
    _validate_alias(path.alias)
    try:
        info = path.config.lstat()
        directory = path.config.parent.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != os.getuid()
            or directory.st_mode & 0o077
            or any(p.is_symlink() for p in path.config.parents)
        ):
            raise OperationError(ErrorCode.PATH_UNSAFE, "Untrusted private SSH config")
    except OSError as exc:
        raise OperationError(ErrorCode.PATH_UNSAFE, "SSH config unavailable") from exc
    if mode not in {"command", "shell", "sftp", "forward", "master"}:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid SSH mode")
    if trust and (batch or mode not in {"shell", "sftp"} or path.control is not None):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid trust interaction")
    argv = [SFTP if mode == "sftp" else SSH, "-F", _safe_path(path.config)]
    argv += ["-o", "BatchMode=yes" if batch else "BatchMode=no"]
    if trust:
        argv += ["-o", "StrictHostKeyChecking=ask"]
    if mode in {"command", "shell", "sftp", "master"}:
        argv += ["-o", "ClearAllForwardings=yes"]
    if path.control is not None and mode not in {"forward", "master"}:
        argv += [
            "-S" if mode != "sftp" else "-o",
            _safe_path(path.control)
            if mode != "sftp"
            else "ControlPath=" + _safe_path(path.control),
            "-o",
            "ProxyCommand=/bin/false",
        ]
    if mode == "shell":
        argv += ["-t"]
    return tuple(argv)


def external_shell_command(path: SshPath, bridge: SshPath | None = None) -> str:
    """Copyable independent SSH command, never the app's private mux connection.

    ProxyJump independently authenticates the numeric Bridge with the user's
    known_hosts; it does not inherit this application's Bridge trust/session.
    """
    host = path.host
    if host is None or path.address is None or path.known_hosts is None:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Missing external SSH target")
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host.host)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", host.user)
        or type(host.port) is not int
        or not 1 <= host.port <= 65535
    ):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid external SSH endpoint")
    # Check the existing trusted private config, but never export it.
    build_argv(path, "shell", batch=False)
    address = str(IPv4Address(path.address))
    entry = str(IPv4Address(path.entry_address or address))
    trust_name = host.host if host.port == 22 else f"[{host.host}]:{host.port}"
    argv = [
        SSH,
        "-F",
        "/dev/null",
        "-t",
        "-p",
        str(host.port),
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        f"HostKeyAlias={trust_name}",
        "-o",
        f"UserKnownHostsFile={_safe_path(path.known_hosts)}",
    ]
    if host.identity_file is not None:
        argv += ["-i", _safe_path(Path(host.identity_file)), "-o", "IdentitiesOnly=yes"]
    if bridge is not None:
        if (
            bridge.host is None
            or bridge.address is None
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", bridge.host.user)
            or type(bridge.host.port) is not int
            or not 1 <= bridge.host.port <= 65535
            or bridge.entry_address != bridge.address
        ):
            raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid external Bridge")
        build_argv(bridge, "shell", batch=False)
        bridge_ip = str(IPv4Address(bridge.address))
        if entry not in {address, bridge_ip}:
            raise OperationError(
                ErrorCode.IDENTITY_MISMATCH, "External Bridge path mismatch"
            )
        argv += ["-J", f"{bridge.host.user}@{bridge_ip}:{bridge.host.port}"]
    elif entry != address:
        raise OperationError(ErrorCode.INVALID_SCOPE, "External Bridge required")
    argv += [f"{host.user}@{address}"]
    return shlex.join(argv)


@dataclass
class ManagementHandle:
    path: SshPath
    child: Child


async def acquire_management(
    path: SshPath, terminal: Terminal | None = None
) -> ManagementHandle:
    """Start a private native Master; use TTY only on explicit interactive request."""
    context = terminal.authentication() if terminal is not None else nullcontext(None)
    with context as foreground:
        return await _acquire_management(path, foreground)


async def _acquire_management(
    path: SshPath, foreground: Callable[[int], None] | None
) -> ManagementHandle:
    if path.control is None:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Missing ControlPath")
    private_directory(path.control.parent)
    if (
        len(str(path.control).encode()) >= 100
        or path.control.exists()
        or path.control.is_symlink()
    ):
        raise OperationError(ErrorCode.NETWORK_CONFLICT, "Unavailable ControlPath")
    child = await spawn(
        build_argv(path, "master", batch=foreground is None)
        + ("-v", "-M", "-N", "-T", "-S", str(path.control), path.alias),
        parent_death=True,
        foreground=foreground,
    )
    loop = asyncio.get_running_loop()
    try:
        end = loop.time() + (120 if foreground is not None else 10)
        while loop.time() < end and child.process.returncode is None:
            if foreground is not None:
                try:
                    state = (
                        Path(f"/proc/{child.process.pid}/stat")
                        .read_text()
                        .rsplit(")", 1)[1]
                        .split()[0]
                    )
                except FileNotFoundError:
                    break
                if state in {"T", "t"}:
                    try:
                        os.killpg(child.process.pid, signal.SIGCONT)
                    except ProcessLookupError:
                        pass
                    raise OperationError(
                        ErrorCode.CANCELED, "Native authentication suspended"
                    )
            if path.control.is_socket():
                result = await run(
                    (
                        SSH,
                        "-F",
                        str(path.config),
                        "-S",
                        str(path.control),
                        "-O",
                        "check",
                        path.alias,
                    ),
                    min(end, loop.time() + 2),
                )
                if (
                    result.returncode == 0
                    and not result.timeout
                    and not result.truncated
                    and f"pid={child.process.pid}".encode() in result.stderr
                ):
                    fingerprint = re.search(
                        rb"Server host key: [^ ]+ (SHA256:[A-Za-z0-9+/=]+)",
                        child.stderr,
                    )
                    if fingerprint is None:
                        raise OperationError(
                            ErrorCode.HOST_KEY_UNTRUSTED,
                            "Actual host key evidence unavailable",
                        )
                    return ManagementHandle(
                        replace(path, host_key=fingerprint[1].decode()), child
                    )
            await asyncio.sleep(0.05)
        raise OperationError(ErrorCode.AUTH_FAILED, "SSH management not established")
    except BaseException:
        result = await terminate(child, loop.time() + 7)
        if result.cleanup is not Cleanup.CONFIRMED:
            raise OperationError(ErrorCode.CLEANUP_PENDING, result.message) from None
        raise


async def release_management(handle: ManagementHandle) -> OpResult:
    """Terminate the actual owned master and verify the control socket is gone."""
    loop = asyncio.get_running_loop()
    # Let OpenSSH close its own channels and reap its ProxyCommand before group
    # termination. Only address a socket verified to belong to this live owner.
    path, child = handle.path, handle.child
    if child.process.returncode is None and path.control.is_socket():
        argv = (
            SSH,
            "-F",
            str(path.config),
            "-S",
            str(path.control),
            "-o",
            "BatchMode=yes",
            "-o",
            "ProxyCommand=/bin/false",
        )
        try:
            checked = await run(argv + ("-O", "check", path.alias), loop.time() + 2)
            expected = f"Master running (pid={child.process.pid})".encode()
            if (
                checked.returncode == 0
                and not checked.timeout
                and not checked.truncated
                and expected in checked.stderr
                and child.process.returncode is None
            ):
                await run(argv + ("-O", "exit", path.alias), loop.time() + 2)
                try:
                    await asyncio.wait_for(child.process.wait(), 2)
                except asyncio.TimeoutError:
                    pass
        except (OSError, OperationError):
            pass
    result = await terminate(child, loop.time() + 7)
    if handle.path.control.exists() or handle.path.control.is_symlink():
        return OpResult(
            "Unknown",
            error_code=ErrorCode.CLEANUP_PENDING,
            message="Control socket remains",
            cleanup=Cleanup.PENDING,
        )
    return result


async def run_checked(
    path: SshPath, argv: tuple[str, ...], deadline: float
) -> CommandResult:
    """Run an internal fixed command using shell-safe argument encoding."""
    if not argv or not argv[0].startswith("/") or any("\x00" in part for part in argv):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid remote command")
    result = await run(build_argv(path) + (path.alias, shlex.join(argv)), deadline)
    if result.timeout or result.truncated or result.returncode:
        raise OperationError(
            ErrorCode.TIMEOUT if result.timeout else ErrorCode.NATIVE_EXIT,
            "Remote command failed",
        )
    return result
