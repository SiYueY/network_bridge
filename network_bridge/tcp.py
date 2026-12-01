"""Independent native SSH forwarding transports."""

import asyncio
import logging
import re
from dataclasses import dataclass
from ipaddress import IPv4Address

from network_bridge.model import (
    Cleanup,
    ErrorCode,
    OperationError,
    OpResult,
    StartupCleanupError,
)
from network_bridge.process import Child, CommandResult, run
from network_bridge.ssh import (
    SSH,
    ManagementHandle,
    SshPath,
    acquire_management,
    release_management,
    run_checked,
    verify_pinned_config,
)
from network_bridge.terminal import Terminal

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ForwardSpec:
    """Explicit direction, loopback port and destination authorization."""

    direction: str
    listen_port: int
    destination_host: str
    destination_port: int
    reverse_policy_confirmed: bool = False


@dataclass
class Forward:
    """A dedicated native SSH forwarding owner; stop verifies listener withdrawal."""

    management: ManagementHandle
    spec: ForwardSpec
    cleaned: bool = False
    listener_requested: bool = False
    listener_released: bool = False

    @property
    def child(self) -> Child:
        return self.management.child

    @property
    def master(self) -> SshPath:
        return self.management.path

    def is_alive(self) -> bool:
        return not self.cleaned and self.management.is_alive()

    async def stop(self) -> OpResult:
        """Close the entire transport, not just its listener."""
        if self.cleaned:
            return OpResult("Stopped")
        if (
            self.spec.direction == "reverse"
            and self.listener_requested
            and not self.listener_released
            and self.child.process.returncode is None
        ):
            # Check the remote listener over the authenticated owned channel
            # before closing the complete transport and its active channels.
            try:
                await _forward_control(self.master, self.spec, "cancel")
                self.listener_released = not await _listening(self.master, self.spec)
            except (OSError, OperationError) as exc:
                logger.warning(
                    "Reverse listener withdrawal unverified: %s", type(exc).__name__
                )
        result = await release_management(self.management)
        if result.cleanup is not Cleanup.CONFIRMED:
            return result
        try:
            if self.listener_requested:
                if self.spec.direction == "reverse":
                    if not self.listener_released:
                        return _pending("Remote listener removal not verified")
                elif await _listening(self.master, self.spec):
                    return _pending("Listener still present")
        except (OSError, OperationError):
            return _pending("Listener withdrawal not verified")
        self.cleaned = True
        return result


def _pending(message: str) -> OpResult:
    return OpResult(
        "Unknown",
        error_code=ErrorCode.CLEANUP_PENDING,
        message=message,
        cleanup=Cleanup.PENDING,
    )


def _loopback_listener(output: bytes, port: int, pid: int | None = None) -> bool:
    matches = []
    for line in output.decode("utf-8", "strict").splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[3].endswith(":" + str(port)):
            matches.append(line)
            if fields[3] != f"127.0.0.1:{port}":
                raise OperationError(
                    ErrorCode.NETWORK_CONFLICT, "Non-loopback listener"
                )
    if (
        pid is not None
        and matches
        and not all(str(pid) in re.findall(r"pid=(\d+)", line) for line in matches)
    ):
        raise OperationError(
            ErrorCode.NETWORK_CONFLICT, "Listener not owned by this transport"
        )
    return bool(matches)


async def _listening(path: SshPath, spec: ForwardSpec, pid: int | None = None) -> bool:
    loop = asyncio.get_running_loop()
    if spec.direction == "reverse":
        result = await run_checked(
            path, ("/usr/bin/ss", "-H", "-l", "-t", "-n"), loop.time() + 3
        )
    else:
        result = await run(
            ("/usr/bin/ss", "-H", "-l", "-t", "-n", "-p"), loop.time() + 3
        )
        if result.timeout or result.truncated or result.returncode:
            raise OperationError(
                ErrorCode.PATH_UNKNOWN, "Local listener facts unavailable"
            )
    return _loopback_listener(result.stdout, spec.listen_port, pid)


async def _forward_control(
    master: SshPath, spec: ForwardSpec, action: str
) -> CommandResult:
    verify_pinned_config(master)
    option = "-L" if spec.direction == "local" else "-R"
    mapping = f"127.0.0.1:{spec.listen_port}:{IPv4Address(spec.destination_host)}:{spec.destination_port}"
    return await run(
        (
            SSH,
            "-F",
            str(master.config),
            "-S",
            str(master.control),
            "-o",
            "BatchMode=yes",
            "-o",
            "ProxyCommand=/bin/false",
            "-o",
            "ExitOnForwardFailure=yes",
            "-O",
            action,
            option,
            mapping,
            master.alias,
        ),
        asyncio.get_running_loop().time() + 5,
    )


async def _open_forward(
    path: SshPath,
    spec: ForwardSpec,
    terminal: Terminal | None,
    *,
    trust: bool = False,
) -> Forward:
    """Authenticate one dedicated transport, then request its native forwarding."""
    management = await acquire_management(path, terminal, trust=trust)
    handle = Forward(management, spec)
    try:
        if await _listening(handle.master, spec):
            raise OperationError(
                ErrorCode.PORT_IN_USE, "Forward listener already exists"
            )
        handle.listener_requested = True
        reply = await _forward_control(handle.master, spec, "forward")
        if reply.returncode or reply.timeout or reply.truncated:
            raise OperationError(
                ErrorCode.START_FAILED, "Native forward request failed"
            )
        if not await _listening(
            handle.master,
            spec,
            handle.child.process.pid if spec.direction == "local" else None,
        ):
            raise OperationError(
                ErrorCode.START_FAILED, "Forward listener not verified"
            )
        return handle
    except BaseException:
        try:
            result = await handle.stop()
        except Exception as exc:
            raise StartupCleanupError(handle) from exc
        if result.cleanup is not Cleanup.CONFIRMED:
            raise StartupCleanupError(handle) from None
        raise


def validate_forward(spec: ForwardSpec) -> str:
    """Validate static forwarding intent without querying or creating resources."""
    if (
        spec.direction not in {"local", "reverse"}
        or type(spec.listen_port) is not int
        or not 1 <= spec.listen_port <= 65535
        or type(spec.destination_port) is not int
        or not 1 <= spec.destination_port <= 65535
    ):
        raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid forwarding scope")
    try:
        address = str(IPv4Address(spec.destination_host))
    except ValueError as exc:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Invalid destination IPv4 address"
        ) from exc
    if spec.direction == "reverse" and not spec.reverse_policy_confirmed:
        raise OperationError(
            ErrorCode.POLICY_UNVERIFIED, "Reverse policy is not confirmed"
        )
    return address


async def start_forward(
    path: SshPath,
    spec: ForwardSpec,
    terminal: Terminal | None = None,
    *,
    trust: bool = False,
) -> Forward:
    """Open a dedicated transport for an explicitly authorized forward."""
    validate_forward(spec)
    if path.control is not None:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Forward requires independent transport"
        )
    return await _open_forward(path, spec, terminal, trust=trust)
