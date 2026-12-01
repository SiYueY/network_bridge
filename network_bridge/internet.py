"""Native HTTP/CONNECT proxy plus independent SSH reverse forwarding."""

import asyncio
import logging
import os
import re
import sys
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from ipaddress import IPv4Address
from pathlib import Path

from network_bridge.model import (
    Cleanup,
    ErrorCode,
    OperationError,
    OpResult,
    StartupCleanupError,
)
from network_bridge.process import Child, run, spawn, terminate
from network_bridge.ssh import ManagementCleanupError, SshPath
from network_bridge.tcp import Forward, ForwardSpec, start_forward
from network_bridge.terminal import Terminal

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class InternetSpec:
    """Confirmed proxy and reverse loopback endpoints."""

    mode: str
    local_port: int
    reverse_port: int
    proxy_host: str = "127.0.0.1"
    reverse_policy_confirmed: bool = False
    scope_confirmed: bool = False


@dataclass
class InternetAccess:
    """Own the reverse transport and only an internally created proxy."""

    reverse: Forward | None
    proxy: Child | None

    @property
    def uri(self) -> str | None:
        return (
            f"http://127.0.0.1:{self.reverse.spec.listen_port}"
            if self.reverse
            else None
        )

    def is_alive(self) -> bool:
        return (
            self.reverse is not None
            and self.reverse.is_alive()
            and (self.proxy is None or self.proxy.is_alive())
        )

    async def stop(self) -> OpResult:
        """Stop incoming access first, then only the proxy we created."""
        try:
            reverse = (
                await self.reverse.stop()
                if self.reverse is not None
                else OpResult("Stopped")
            )
        except Exception as exc:
            logger.error(
                "Reverse proxy transport cleanup failed: %s", type(exc).__name__
            )
            reverse = OpResult(
                "Unknown", error_code=ErrorCode.CLEANUP_PENDING, cleanup=Cleanup.PENDING
            )
        if reverse.cleanup is Cleanup.CONFIRMED:
            self.reverse = None
        proxy = OpResult("Stopped")
        if self.proxy is not None:
            proxy = await terminate(self.proxy, asyncio.get_running_loop().time() + 7)
            if proxy.cleanup is Cleanup.CONFIRMED:
                self.proxy = None
        if (
            reverse.cleanup is not Cleanup.CONFIRMED
            or proxy.cleanup is not Cleanup.CONFIRMED
        ):
            return OpResult(
                "Unknown", error_code=ErrorCode.CLEANUP_PENDING, cleanup=Cleanup.PENDING
            )
        return OpResult("Stopped")


async def _local_listener(port: int, group: int | None = None) -> bool:
    result = await run(
        ("/usr/bin/ss", "-H", "-l", "-t", "-n", "-p"),
        asyncio.get_running_loop().time() + 3,
    )
    if result.timeout or result.truncated or result.returncode:
        raise OperationError(ErrorCode.PATH_UNKNOWN, "Proxy listener facts unavailable")
    matches = [
        line
        for line in result.stdout.decode().splitlines()
        if len(line.split()) >= 4 and line.split()[3].endswith(f":{port}")
    ]
    if group is None:
        return bool(matches)
    if not matches or any(line.split()[3] != f"127.0.0.1:{port}" for line in matches):
        return False
    for line in matches:
        pids = re.findall(r"pid=(\d+)", line)
        if not pids:
            return False
        for pid in pids:
            try:
                if os.getpgid(int(pid)) != group:
                    return False
            except ProcessLookupError:
                return False
    return True


def validate_internet(spec: InternetSpec) -> str:
    """Validate explicit loopback proxy and reverse forwarding intent."""
    if (
        not spec.scope_confirmed
        or not spec.reverse_policy_confirmed
        or spec.mode not in {"direct", "proxy"}
        or type(spec.local_port) is not int
        or not 1 <= spec.local_port <= 65535
        or type(spec.reverse_port) is not int
        or not 1 <= spec.reverse_port <= 65535
    ):
        raise OperationError(
            ErrorCode.CONFIRMATION_REQUIRED, "Internet scope not confirmed"
        )
    try:
        address = str(IPv4Address(spec.proxy_host))
    except ValueError as exc:
        raise OperationError(
            ErrorCode.INVALID_SCOPE, "Invalid destination IPv4 address"
        ) from exc
    if spec.mode == "direct" and address != "127.0.0.1":
        raise OperationError(ErrorCode.INVALID_SCOPE, "Owned proxy must bind loopback")
    return address


async def start_internet(
    path: SshPath,
    spec: InternetSpec,
    terminal: Terminal | None = None,
    *,
    trust: bool = False,
) -> InternetAccess:
    """Start one explicitly authorized HTTP endpoint; never manage external proxies."""
    address = validate_internet(spec)
    proxy = None
    loop = asyncio.get_running_loop()
    try:
        if spec.mode == "direct":
            if await _local_listener(spec.local_port):
                raise OperationError(ErrorCode.PORT_IN_USE, "Proxy port already in use")
            try:
                if version("proxy.py") != "2.4.10":
                    raise OperationError(
                        ErrorCode.ARTIFACT_INVALID, "Unexpected proxy.py version"
                    )
            except PackageNotFoundError as exc:
                raise OperationError(
                    ErrorCode.MISSING_DEPENDENCY, "proxy.py unavailable"
                ) from exc
            portable = Path(__file__).resolve().parent / "site-packages/bin/proxy"
            prefix = (
                (str(portable),)
                if portable.is_file()
                else (str(Path(sys.executable).absolute()), "-m", "proxy")
            )
            proxy = await spawn(
                prefix
                + (
                    "--hostname",
                    address,
                    "--port",
                    str(spec.local_port),
                    "--num-workers",
                    "1",
                    "--num-acceptors",
                    "1",
                )
            )
            end = loop.time() + 10
            while loop.time() < end and proxy.process.returncode is None:
                if await _local_listener(spec.local_port, proxy.process.pid):
                    break
                await asyncio.sleep(0.1)
            else:
                raise OperationError(ErrorCode.START_FAILED, "Owned proxy not ready")
        else:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, spec.local_port), 3
                )
                writer.close()
                await writer.wait_closed()
            except (OSError, asyncio.TimeoutError) as exc:
                raise OperationError(
                    ErrorCode.PATH_UNREACHABLE, "External proxy endpoint unavailable"
                ) from exc
        reverse = await start_forward(
            path,
            ForwardSpec("reverse", spec.reverse_port, address, spec.local_port, True),
            terminal,
            trust=trust,
        )
        return InternetAccess(reverse, proxy)
    except BaseException as exc:
        reverse = exc.owner if isinstance(exc, StartupCleanupError) else None
        if isinstance(exc, ManagementCleanupError):
            # Authentication failed before any listener was requested; still
            # retain its concrete master if the composed rollback fails.
            reverse = Forward(
                exc.handle,
                ForwardSpec(
                    "reverse", spec.reverse_port, address, spec.local_port, True
                ),
            )
        if reverse is not None or proxy is not None:
            owner = InternetAccess(reverse, proxy)
            try:
                result = await owner.stop()
            except Exception as cleanup:
                raise StartupCleanupError(owner) from cleanup
            if result.cleanup is not Cleanup.CONFIRMED:
                raise StartupCleanupError(owner) from exc
            if isinstance(exc, (StartupCleanupError, ManagementCleanupError)):
                raise OperationError(
                    ErrorCode.START_FAILED, "Reverse forwarding startup failed"
                ) from exc
        raise
