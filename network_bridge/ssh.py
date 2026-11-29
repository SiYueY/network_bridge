"""Pinned native OpenSSH paths; no implicit config or connection fallback."""

import asyncio
import hashlib
import logging
import os
import re
import shlex
import signal
import socket
import stat
import tempfile
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
from pathlib import Path

from network_bridge.model import (
    Cleanup,
    ErrorCode,
    Host,
    OperationError,
    OpResult,
    Profile,
)
from network_bridge.process import Child, CommandResult, run, spawn, terminate
from network_bridge.recovery import atomic_private_write, private_directory
from network_bridge.terminal import Terminal

logger = logging.getLogger(__name__)

SSH = "/usr/bin/ssh"
SFTP = "/usr/bin/sftp"


@dataclass(frozen=True)
class SshPath:
    """Pinned native configuration, target identity and optional owned Bridge entry."""

    config: Path
    alias: str
    control: Path | None = None
    host: Host | None = None
    address: str | None = None
    entry_address: str | None = None
    host_key: str | None = None
    known_hosts: Path | None = None
    jump: "SshPath | None" = None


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


def _render_config(
    path: Path,
    alias: str,
    host: Host,
    address: str,
    known_hosts: Path,
    jump: SshPath | None = None,
) -> bytes:
    """Render only the fixed, explicit OpenSSH configuration grammar."""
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
    return ("\n".join(lines) + "\n").encode()


def write_config(
    path: Path,
    alias: str,
    host: Host,
    address: str,
    known_hosts: Path,
    jump: SshPath | None = None,
) -> SshPath:
    """Pin the actual destination and its original trust identity."""
    atomic_private_write(
        path, _render_config(path, alias, host, address, known_hosts, jump)
    )
    return SshPath(
        path,
        alias,
        host=host,
        address=str(IPv4Address(address)),
        entry_address=(jump.entry_address or jump.address)
        if jump
        else str(IPv4Address(address)),
        known_hosts=known_hosts,
        jump=jump,
    )


def verify_pinned_config(path: SshPath) -> None:
    """Reject a changed native config even when its metadata still matches."""
    if path.host is None or path.address is None or path.known_hosts is None:
        raise OperationError(
            ErrorCode.IDENTITY_MISMATCH, "SSH path metadata incomplete"
        )
    expected = _render_config(
        path.config, path.alias, path.host, path.address, path.known_hosts, path.jump
    )
    try:
        fd = os.open(path.config, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise OperationError(
                    ErrorCode.PATH_UNSAFE, "Unsafe pinned SSH configuration"
                )
            actual = stream.read(len(expected) + 1)
    except OSError as exc:
        raise OperationError(
            ErrorCode.PATH_UNSAFE, "SSH configuration unavailable"
        ) from exc
    if actual != expected:
        raise OperationError(
            ErrorCode.IDENTITY_MISMATCH, "SSH configuration differs from pinned scope"
        )


def ssh_identity_facts(path: SshPath) -> tuple[str, str]:
    """Hash the exact pinned config and trusted known_hosts without following links."""
    if path.known_hosts is None:
        raise OperationError(ErrorCode.HOST_KEY_UNTRUSTED, "SSH trust path unavailable")
    hashes: list[str] = []
    for item, private in ((path.config, True), (path.known_hosts, False)):
        try:
            if any(parent.is_symlink() for parent in item.parents):
                raise OperationError(
                    ErrorCode.PATH_UNSAFE, "Untrusted SSH identity path"
                )
            fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_mode & (0o077 if private else 0o022)
                    or info.st_size > 1024 * 1024
                ):
                    raise OperationError(
                        ErrorCode.PATH_UNSAFE, "Untrusted SSH identity file"
                    )
                data = stream.read(1024 * 1024 + 1)
                if len(data) > 1024 * 1024:
                    raise OperationError(
                        ErrorCode.PATH_UNSAFE, "SSH identity file exceeds limit"
                    )
                hashes.append(hashlib.sha256(data).hexdigest())
        except OSError as exc:
            raise OperationError(
                ErrorCode.HOST_KEY_UNTRUSTED, "SSH identity file unavailable"
            ) from exc
    verify_pinned_config(path)
    return hashes[0], hashes[1]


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
    verify_pinned_config(path)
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
    """The creating owner holds this actual OpenSSH master and its control socket."""

    path: SshPath
    child: Child
    work: Path | None = None
    remote_path: SshPath | None = None
    stopped: bool = False

    def is_alive(self) -> bool:
        return not self.stopped and self.child.is_alive()


class ManagementCleanupError(OperationError):
    """A known master was not withdrawn; the caller must retain this owner."""

    def __init__(self, handle: ManagementHandle) -> None:
        super().__init__(
            ErrorCode.CLEANUP_PENDING, "SSH management withdrawal unconfirmed"
        )
        self.handle = handle


async def acquire_management(
    path: SshPath,
    terminal: Terminal | None = None,
    *,
    remote: SshPath | None = None,
) -> ManagementHandle:
    """Own a new private workspace unless an explicit caller-owned socket was supplied."""
    work = None
    handle = None
    if path.control is None:
        private_directory(path.config.parent)
        work = Path(tempfile.mkdtemp(prefix="m-", dir=path.config.parent))
        path = replace(path, control=work / "ctl")
    elif remote is not None:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Remote config needs an owned workspace"
        )
    try:
        context = (
            terminal.authentication() if terminal is not None else nullcontext(None)
        )
        with context as foreground:
            handle = await _acquire_management(path, foreground)
            handle.work = work
        if remote is not None:
            handle.remote_path = write_config(
                work / "remote.conf",
                remote.alias,
                remote.host,
                remote.address,
                remote.known_hosts,
                handle.path,
            )
        return handle
    except ManagementCleanupError as exc:
        exc.handle.work = work
        raise
    except BaseException as exc:
        if handle is not None:
            if (await release_management(handle)).cleanup is not Cleanup.CONFIRMED:
                raise ManagementCleanupError(handle) from exc
        elif work is not None and not (
            isinstance(exc, OperationError) and exc.code is ErrorCode.CLEANUP_PENDING
        ):
            try:
                remove_management_work(work)
            except (OSError, OperationError) as cleanup:
                raise OperationError(
                    ErrorCode.CLEANUP_PENDING, "SSH workspace withdrawal unconfirmed"
                ) from cleanup
        raise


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
        handle = ManagementHandle(path, child)
        result = await release_management(handle)
        if result.cleanup is not Cleanup.CONFIRMED:
            raise ManagementCleanupError(handle) from None
        raise


def remove_management_work(work: Path) -> None:
    """Remove only the private entry's fixed configuration and empty directory."""
    info = work.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or any(parent.is_symlink() for parent in work.parents)
    ):
        raise OperationError(ErrorCode.PATH_UNSAFE, "Untrusted management directory")
    config = work / "remote.conf"
    if config.exists() or config.is_symlink():
        info = config.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise OperationError(ErrorCode.PATH_UNSAFE, "Unverified owned SSH config")
        config.unlink()
    work.rmdir()


async def release_management(handle: ManagementHandle) -> OpResult:
    """Terminate the actual owned master and verify the control socket is gone."""
    if not handle.stopped:
        result = await _release_master(handle)
        if result.cleanup is not Cleanup.CONFIRMED:
            return result
        handle.stopped = True
    if handle.work is not None:
        try:
            remove_management_work(handle.work)
        except (OSError, OperationError):
            return OpResult(
                "Unknown",
                error_code=ErrorCode.CLEANUP_PENDING,
                cleanup=Cleanup.PENDING,
                retained_artifacts=(str(handle.work),),
            )
        handle.work = None
    return OpResult("Stopped")


async def _release_master(handle: ManagementHandle) -> OpResult:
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
            logger.warning("Graceful SSH close failed; terminating owned transport")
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


async def resolve_address(host: Host) -> str:
    """Resolve an explicit SSH host, refusing an ambiguous IPv4 selection."""
    try:
        return str(IPv4Address(host.host))
    except ValueError:
        try:
            rows = await asyncio.wait_for(
                asyncio.get_running_loop().getaddrinfo(
                    host.host, host.port, family=socket.AF_INET, type=socket.SOCK_STREAM
                ),
                5,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise OperationError(
                ErrorCode.PATH_UNKNOWN, "SSH host resolution failed"
            ) from exc
        addresses = {row[4][0] for row in rows}
        if len(addresses) != 1:
            raise OperationError(
                ErrorCode.PATH_UNKNOWN, "Select a unique SSH IPv4 address"
            ) from None
        return addresses.pop()


async def target_paths(
    profile: Profile,
    target: str,
    runtime: Path,
    known_hosts: Path,
) -> tuple[SshPath, SshPath | None]:
    """Create private pinned paths for one selected target and its optional entry."""
    remote = dict(profile.remotes).get(target)
    if target != "bridge" and (remote is None or remote.ssh is None):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Target has no SSH endpoint")
    if target == "bridge" and profile.bridge is None:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Profile has no Bridge")
    if not known_hosts.exists() and not known_hosts.is_symlink():
        atomic_private_write(known_hosts, b"")

    def create(name: str, host: Host, address: str) -> SshPath:
        token = hashlib.sha256(repr((name, host, address)).encode()).hexdigest()[:16]
        return write_config(
            runtime / f"{token}.conf", "nb-" + token, host, address, known_hosts
        )

    bridge = (
        create("bridge", profile.bridge, await resolve_address(profile.bridge))
        if profile.bridge
        else None
    )
    if target == "bridge":
        return bridge, None
    return create(target, remote.ssh, remote.address), bridge
