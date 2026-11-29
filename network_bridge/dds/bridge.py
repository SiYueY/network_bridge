"""Temporary remote DDS Router deployment and heartbeat ownership."""

import asyncio
import hashlib
import json
import logging
import re
import shlex
import tempfile
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from network_bridge.dds.access import (
    DirectAccess,
    bindings_match,
    start_local_config,
    verify_artifact,
)
from network_bridge.dds.configuration import generate_configs
from network_bridge.dds.discovery import Directory, volatile_scope
from network_bridge.model import (
    Cleanup,
    DdsIntent,
    ErrorCode,
    OperationError,
    OpResult,
    StartupCleanupError,
)
from network_bridge.network import (
    InterfaceAddress,
    addresses,
    parse_addresses,
    parse_route,
    route_to,
)
from network_bridge.process import Child, run, spawn, terminate
from network_bridge.recovery import RiskJournal, private_directory
from network_bridge.ssh import SshPath, build_argv, run_checked

logger = logging.getLogger(__name__)


def _path_arg(path: str) -> str:
    if not re.fullmatch(r"/[A-Za-z0-9_./ -]+", path) or any(
        p in {".", ".."} for p in path.split("/")
    ):
        raise OperationError(ErrorCode.PATH_UNSAFE, "Unsafe deployment path")
    return '"' + path + '"'


async def _remote(path: SshPath, *argv: str, timeout: float = 10) -> bytes:
    result = await run_checked(path, argv, asyncio.get_running_loop().time() + timeout)
    return result.stdout


def _interface_facts(
    observed: tuple[InterfaceAddress, ...],
    wanted: set[str],
    side: str,
) -> tuple[str, ...]:
    """Require every selected interface address and return stable comparison facts."""
    if not wanted <= {item.address for item in observed if item.up}:
        raise OperationError(
            ErrorCode.PATH_UNKNOWN, f"{side} DDS interface unavailable"
        )
    return tuple(
        sorted(
            f"{side}:{item.interface}:{item.address}/{item.prefix}"
            for item in observed
            if item.up and item.address in wanted
        )
    )


async def inspect_dds_path(
    policy: DdsIntent,
    preview: bool,
    bridge: SshPath | None = None,
) -> tuple[str, ...]:
    """Use the same actual interface/route evidence before and during access."""
    local_wanted = set() if preview else {"127.0.0.1"}
    if bridge is None:
        local_wanted.add(policy.lan_interface)
        return _interface_facts(await addresses(), local_wanted, "Local")
    remote_wanted = {policy.lan_interface}
    if not preview:
        if policy.local_wan_ip is None or policy.bridge_wan_ip is None:
            raise OperationError(ErrorCode.INVALID_SCOPE, "Missing WAN scope")
        local_wanted.add(policy.local_wan_ip)
        remote_wanted.add(policy.bridge_wan_ip)
    remote = parse_addresses(
        await _remote(bridge, "/usr/sbin/ip", "-j", "-4", "address", "show", timeout=5)
    )
    facts = _interface_facts(remote, remote_wanted, "Bridge")
    if local_wanted:
        facts += _interface_facts(await addresses(), local_wanted, "Local")
    if not preview:
        route = await route_to(policy.bridge_wan_ip)
        reverse = parse_route(
            await _remote(
                bridge,
                "/usr/sbin/ip",
                "-j",
                "-4",
                "route",
                "get",
                policy.local_wan_ip,
                timeout=5,
            ),
            policy.local_wan_ip,
        )
        if (
            route.source != policy.local_wan_ip
            or reverse.source != policy.bridge_wan_ip
        ):
            raise OperationError(
                ErrorCode.PATH_UNKNOWN, "DDS WAN route/interface mismatch"
            )
        for side, observed in (("Local", route), ("Bridge", reverse)):
            facts += (
                f"{side}:route:{observed.destination}:{observed.interface}:{observed.source}:{observed.gateway or ''}",
            )
    return facts


async def inspect_bridge_artifact(path: SshPath, artifact: Path) -> tuple[str, str]:
    """Bind the trusted artifact to the actual Bridge architecture and boot."""
    arch = (await _remote(path, "/usr/bin/uname", "-m", timeout=5)).decode().strip()
    digest = await asyncio.to_thread(verify_artifact, artifact, arch)
    boot = (
        (
            await _remote(
                path, "/usr/bin/cat", "/proc/sys/kernel/random/boot_id", timeout=5
            )
        )
        .decode()
        .strip()
    )
    return digest, boot


async def _deploy(
    path: SshPath, artifact: Path, configuration: str, runtime: Path, work: str
) -> None:
    """Upload only fixed files into a freshly created remote private directory."""
    arch = (await _remote(path, "/usr/bin/uname", "-m")).decode().strip()
    digest = await asyncio.to_thread(verify_artifact, artifact, arch)
    if not re.fullmatch(r"/tmp/nb-[0-9a-f]{32}", work):
        raise OperationError(
            ErrorCode.PATH_UNSAFE, "Invalid private deployment identity"
        )
    try:
        await _remote(path, "/usr/bin/mkdir", "-m", "700", "--", work)
    except (OperationError, asyncio.CancelledError) as exc:
        # A lost response does not prove mkdir failed. The exact intent path
        # is recorded beforehand, but is not authority to delete it.
        raise OperationError(
            ErrorCode.CLEANUP_PENDING, "Remote staging creation unconfirmed: " + work
        ) from exc
    try:
        with tempfile.TemporaryDirectory(prefix="deploy-", dir=runtime) as temp:
            config = Path(temp) / "router.yaml"
            config.write_text(configuration)
            wrapper = Path(__file__).with_name("lease.sh")
            pairs = (
                (artifact, "router.AppImage"),
                (config, "router.yaml"),
                (wrapper, "lease.sh"),
            )
            commands = [
                "put " + _path_arg(str(src)) + " " + _path_arg(work + "/" + dst)
                for src, dst in pairs
            ]
            result = await run(
                build_argv(path, "sftp") + ("-b", "-", path.alias),
                asyncio.get_running_loop().time() + 60,
                input_data=("\n".join(commands) + "\n").encode(),
            )
            if result.timeout or result.returncode or result.truncated:
                raise OperationError(ErrorCode.NATIVE_EXIT, "Router deployment failed")
            await _remote(path, "/usr/bin/chmod", "700", work + "/router.AppImage")
            observed = await _remote(
                path, "/usr/bin/sha256sum", *(work + "/" + name for _, name in pairs)
            )
            expected = [
                digest,
                hashlib.sha256(configuration.encode()).hexdigest(),
                hashlib.sha256(wrapper.read_bytes()).hexdigest(),
            ]
            if [line.split()[0] for line in observed.decode().splitlines()] != expected:
                raise OperationError(
                    ErrorCode.ARTIFACT_INVALID, "Remote deployment digest mismatch"
                )
    except BaseException as exc:
        if isinstance(exc, OperationError) and exc.code is ErrorCode.CLEANUP_PENDING:
            raise OperationError(
                ErrorCode.CLEANUP_PENDING, "Remote staging retained: " + work
            ) from exc
        # The directory is exclusive; remove only the known files, not unknown contents.
        try:
            await _remote(
                path,
                "/usr/bin/rm",
                "-f",
                "--",
                work + "/router.AppImage",
                work + "/router.yaml",
                work + "/lease.sh",
            )
            await _remote(path, "/usr/bin/rmdir", "--", work)
        except OperationError:
            raise OperationError(
                ErrorCode.CLEANUP_PENDING, "Remote staging retained: " + work
            ) from None
        raise


async def _heartbeat(child: Child) -> None:
    while child.process.returncode is None:
        try:
            child.process.stdin.write(b"HEARTBEAT\n")
            await asyncio.wait_for(child.process.stdin.drain(), 3)
        except (OSError, asyncio.TimeoutError):
            return
        await asyncio.sleep(5)


@dataclass
class BridgedAccess:
    """Own a temporary Bridge lease and its optional paired Local Router."""

    remote: Child
    local: DirectAccess | None
    directory: Directory
    path: SshPath
    work: str
    heartbeat: asyncio.Task
    journal: RiskJournal | None = None
    unit_id: str = ""
    cleaned: bool = False

    @property
    def child(self) -> Child:
        return self.remote

    def is_alive(self) -> bool:
        return (
            not self.cleaned
            and not self.heartbeat.done()
            and self.remote.is_alive()
            and (self.local is None or self.local.is_alive())
        )

    async def stop(self) -> OpResult:
        """Stop Local first, then revoke the remote lease and verify its directory."""
        if self.cleaned:
            return OpResult("Stopped")
        pending = False
        if self.local is not None:
            try:
                result = await self.local.stop()
                pending = result.cleanup is not Cleanup.CONFIRMED
                if not pending:
                    self.local = None
            except Exception as exc:
                logger.warning(
                    "Local Router cleanup unconfirmed: %s", type(exc).__name__
                )
                pending = True
        self.heartbeat.cancel()
        await asyncio.gather(self.heartbeat, return_exceptions=True)
        loop = asyncio.get_running_loop()
        try:
            if self.remote.process.returncode is None:
                self.remote.process.stdin.write(b"STOP\n")
                await asyncio.wait_for(self.remote.process.stdin.drain(), 3)
                self.remote.process.stdin.close()
            await asyncio.wait_for(self.remote.process.wait(), 28)
            await asyncio.wait_for(
                asyncio.shield(asyncio.gather(*self.remote.drains)), 2
            )
            if b"NB_CLEANUP confirmed" not in self.remote.stdout:
                pending = True
            await _remote(self.path, "/usr/bin/test", "!", "-e", self.work)
        except (OperationError, OSError, asyncio.TimeoutError):
            logger.warning("Bridge lease cleanup unconfirmed")
            await terminate(self.remote, loop.time() + 7)
            pending = True
        if pending:
            return OpResult(
                "Unknown",
                error_code=ErrorCode.CLEANUP_PENDING,
                message="Remote lease or local cleanup not confirmed",
                cleanup=Cleanup.PENDING,
                retained_artifacts=(self.work,),
            )
        if self.journal is not None:
            self.journal.finish(self.unit_id, "remote_router")
        self.cleaned = True
        return OpResult("Stopped")


def check_reclaim_scope(
    handle: DirectAccess | BridgedAccess, policy: DdsIntent
) -> None:
    """Validate native discovery integrity and the confirmed volatile scope."""
    allowed = frozenset((rule.name, rule.type) for rule in policy.allowlist)
    valid = volatile_scope(handle.directory, allowed, frozenset({"lan", "local"}))
    if isinstance(handle, BridgedAccess) and handle.local is not None:
        valid = valid and volatile_scope(
            handle.local.directory, allowed, frozenset({"local"})
        )
    if not valid:
        raise OperationError(
            ErrorCode.ECHO_INCOMPLETE,
            "Reclaim stopped: observed QoS or discovery integrity violates the stable VOLATILE scope",
        )


async def start_bridged(
    policy: DdsIntent,
    path: SshPath,
    local_artifact: Path,
    bridge_artifact: Path,
    runtime: Path,
    *,
    preview: bool,
    source_isolated: bool,
    budget_confirmed: bool,
    stable_volatile: bool = False,
    journal: RiskJournal | None = None,
    unit_id: str = "",
) -> BridgedAccess:
    """Deploy a temporary Router over an already authenticated Bridge path."""
    if path.control is None or not source_isolated or not budget_confirmed:
        raise OperationError(
            ErrorCode.CONFIRMATION_REQUIRED, "Bridge scope not confirmed"
        )
    configurations = generate_configs(
        "bridged", policy, preview=preview, stable_volatile=stable_volatile
    )
    config = configurations.bridge
    if config is None:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Missing Bridge config")
    await inspect_dds_path(policy, preview, path)
    private_directory(runtime)
    work = "/tmp/nb-" + uuid4().hex
    boot_before = (
        (await _remote(path, "/usr/bin/cat", "/proc/sys/kernel/random/boot_id"))
        .decode()
        .strip()
    )
    deployment = {
        "work": work,
        "boot_id": boot_before,
        "config_sha256": hashlib.sha256(config.encode()).hexdigest(),
    }
    if journal is not None:
        if path.host_key is None:
            raise OperationError(
                ErrorCode.HOST_KEY_UNTRUSTED, "Missing verified Bridge host key"
            )
        journal.begin(
            unit_id,
            "remote_router",
            deployment,
            path.host_key,
        )
    try:
        await _deploy(path, bridge_artifact, config, runtime, work)
    except OperationError as exc:
        if journal is not None and exc.code is not ErrorCode.CLEANUP_PENDING:
            journal.finish(unit_id, "remote_router")
        raise
    if journal is not None:
        try:
            journal.owned(unit_id, "remote_router", deployment)
        except (OSError, OperationError) as exc:
            raise OperationError(
                ErrorCode.CLEANUP_PENDING, "Remote staging retained: " + work
            ) from exc
    directory = Directory(
        work,
        frozenset(
            p["name"] for p in json.loads(config)["participants"] if p["kind"] != "echo"
        ),
    )
    command = shlex.join(("/bin/bash", work + "/lease.sh", work))
    try:
        child = await spawn(
            build_argv(path) + (path.alias, command),
            pipe_stdin=True,
            stdout_consumer=directory.feed,
        )
    except BaseException:
        raise OperationError(
            ErrorCode.CLEANUP_PENDING, "Remote staging retained: " + work
        ) from None
    heartbeat = asyncio.create_task(_heartbeat(child))
    access = BridgedAccess(
        child, None, directory, path, work, heartbeat, journal, unit_id
    )
    loop = asyncio.get_running_loop()
    try:
        end = loop.time() + 15
        while loop.time() < end and child.process.returncode is None:
            owner = re.search(rb"NB_OWNER (\d+) (\d+) ([0-9a-f-]+)", child.stdout)
            if owner and b"DDS Router running." in child.stdout:
                group = int(owner[1])
                # Verify the lease leader is the current remote group, not merely a PID string.
                raw = await _remote(path, "/usr/bin/cat", f"/proc/{group}/stat")
                fields = raw.decode().rsplit(")", 1)[1].split()
                if int(fields[2]) != group or fields[19].encode() != owner[2]:
                    raise OperationError(
                        ErrorCode.IDENTITY_MISMATCH, "Bridge Router owner changed"
                    )
                boot = await _remote(
                    path, "/usr/bin/cat", "/proc/sys/kernel/random/boot_id"
                )
                if boot.strip() != owner[3] or boot.strip().decode() != boot_before:
                    raise OperationError(ErrorCode.IDENTITY_MISMATCH, "Bridge rebooted")
                ps = await _remote(path, "/usr/bin/ps", "-eo", "pid=,pgid=")
                pids = {
                    int(a)
                    for a, b in (line.split() for line in ps.decode().splitlines())
                    if int(b) == group
                }
                sockets = await _remote(
                    path, "/usr/bin/ss", "-H", "-u", "-a", "-n", "-p"
                )
                if bindings_match(sockets, pids, config):
                    if journal is not None:
                        journal.owned(
                            unit_id,
                            "remote_router",
                            {
                                "work": work,
                                "pid": group,
                                "starttime": owner[2].decode(),
                                "boot_id": owner[3].decode(),
                                "config_sha256": hashlib.sha256(
                                    config.encode()
                                ).hexdigest(),
                            },
                        )
                    break
            await asyncio.sleep(0.1)
        else:
            raise OperationError(
                ErrorCode.START_FAILED, "Bridge Router binding not verified"
            )
        if configurations.local is not None:
            access.local = await start_local_config(
                configurations.local,
                local_artifact,
                runtime,
                False,
                journal=journal,
                unit_id=unit_id,
            )
        return access
    except BaseException as exc:
        if isinstance(exc, StartupCleanupError):
            access.local = exc.owner
        try:
            result = await access.stop()
        except Exception as cleanup:
            raise StartupCleanupError(access) from cleanup
        if result.cleanup is not Cleanup.CONFIRMED:
            raise StartupCleanupError(access) from exc
        if isinstance(exc, StartupCleanupError):
            raise OperationError(
                ErrorCode.START_FAILED, "Local Router startup failed"
            ) from exc
        raise
