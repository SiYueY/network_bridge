"""Small operation coordinator; concrete native owners retain their resources."""

import asyncio
import hashlib
import os
import platform
import stat
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from uuid import uuid4

from network_bridge.config import validate
from network_bridge.dds.access import DirectAccess, start_direct, verify_artifact
from network_bridge.dds.bridge import BridgedAccess, start_bridged
from network_bridge.dds.discovery import volatile_scope
from network_bridge.dds.environment import child_environment, write_environment
from network_bridge.files import (
    ResumeSlot,
    TransferSpec,
    discard_partial,
    download,
    open_native,
    upload,
)
from network_bridge.internet import InternetAccess, InternetSpec, start_internet
from network_bridge.model import (
    Cleanup,
    Config,
    DdsIntent,
    ErrorCode,
    OperationError,
    OpResult,
    Profile,
)
from network_bridge.network import addresses, parse_addresses, parse_route, route_to
from network_bridge.recovery import RiskJournal, private_directory
from network_bridge.shell import open_local, open_remote
from network_bridge.ssh import (
    ManagementHandle,
    SshPath,
    acquire_management,
    release_management,
    run_checked,
)
from network_bridge.tcp import Forward, ForwardSpec, start_forward
from network_bridge.terminal import Terminal


@dataclass(frozen=True)
class DdsSpec:
    policy: DdsIntent
    artifact: Path
    runtime: Path
    preview: bool
    source_isolated: bool
    budget_confirmed: bool
    bridge_path: SshPath | None = None
    bridge_artifact: Path | None = None
    stable_volatile: bool = False


@dataclass(frozen=True)
class MappingSpec:
    path: SshPath
    forward: ForwardSpec
    target: str


@dataclass(frozen=True)
class InternetRequest:
    path: SshPath
    internet: InternetSpec
    target: str


@dataclass(frozen=True)
class RemoteShellRequest:
    path: SshPath
    target: str
    internet_unit: str | None = None


@dataclass(frozen=True)
class LocalShellRequest:
    shell: Path
    dds_unit: str | None = None
    runtime_profile: str | None = None


@dataclass(frozen=True)
class NativeFileRequest:
    path: SshPath
    target: str
    rate_kbit: int


@dataclass(frozen=True)
class ManagedFileRequest:
    path: SshPath
    target: str
    direction: str
    transfer: TransferSpec


TaskSpec = (
    RemoteShellRequest | LocalShellRequest | NativeFileRequest | ManagedFileRequest
)
OperationSpec = DdsSpec | MappingSpec | InternetRequest | TaskSpec


@dataclass(frozen=True)
class EffectiveScope:
    spec: OperationSpec
    facts: tuple[str, ...]


@dataclass(frozen=True)
class PreparedOperation:
    request_id: str
    session_id: str
    scope: EffectiveScope


@dataclass(frozen=True)
class Confirmation:
    request_id: str
    session_id: str
    scope: EffectiveScope


@dataclass(frozen=True)
class UnitSnapshot:
    unit_id: str
    kind: str
    state: str
    cleanup: Cleanup
    topics: tuple[tuple[str, str], ...] = ()
    discovery_incomplete: bool | None = None
    endpoint: str | None = None


@dataclass(frozen=True)
class SessionSnapshot:
    session_id: str
    profile: Profile | None
    state: str
    units: tuple[UnitSnapshot, ...]
    pending: tuple[OpResult, ...]
    last_failure: OpResult | None = None


@dataclass
class _Request:
    prepared: PreparedOperation
    expiry: asyncio.TimerHandle
    canceled: asyncio.Event = field(default_factory=asyncio.Event)


@dataclass
class _Unit:
    kind: str
    handle: DirectAccess | BridgedAccess | Forward | InternetAccess
    management: ManagementHandle | None = None
    management_work: Path | None = None
    spec: OperationSpec | None = None
    monitor: asyncio.Task | None = None
    stopping: bool = False
    path_facts: tuple = ()


@dataclass
class _ActiveTask:
    request_id: str
    spec: TaskSpec
    task: asyncio.Task[OpResult]
    completion: asyncio.Future[OpResult]
    cancel_requested: bool = False

    def cancel(self) -> None:
        if not self.cancel_requested and not self.task.done():
            self.cancel_requested = True
            self.task.cancel()


def _failure(
    code: ErrorCode,
    message: str,
    session: str = "",
    request: str = "",
    unit: str | None = None,
    cleanup: Cleanup = Cleanup.CONFIRMED,
) -> OpResult:
    return OpResult("Failed", request, session, unit, code, message, cleanup=cleanup)


class Session:
    """Coordinate confirmation and commit of concrete owners in one event loop."""

    def __init__(self, journal: RiskJournal | None = None) -> None:
        self._journal = journal
        self._id = uuid4().hex
        self._profile: Profile | None = None
        self._lock = asyncio.Lock()
        self._request: _Request | None = None
        self._starting: asyncio.Future[None] | None = None
        self._active_request: _Request | None = None
        self._units: dict[str, _Unit] = {}
        self._pending: list[OpResult] = []
        self._stopping = False
        self._stop_locks: dict[str, asyncio.Lock] = {}
        self._terminal = Terminal()
        self._tasks: dict[str, _ActiveTask] = {}
        self._last_failure: OpResult | None = None
        self._resume = ResumeSlot()
        self._resume_request: ManagedFileRequest | None = None

    async def select(self, profile: Profile) -> OpResult:
        try:
            validated = validate(Config(1, (("selected", profile),))).profiles[0][1]
        except OperationError as exc:
            return _failure(exc.code, str(exc), self._id)
        async with self._lock:
            if self._starting or self._stopping or self._pending:
                return _failure(
                    ErrorCode.BUSY, "Stop or verify existing resources first", self._id
                )
            if self._units or self._tasks:
                # Adding an unrelated Remote does not replace existing live scope.
                old = self._profile
                if (
                    old is None
                    or replace(validated, remotes=old.remotes) != old
                    or any(
                        dict(validated.remotes).get(name) != remote
                        for name, remote in old.remotes
                    )
                ):
                    return _failure(
                        ErrorCode.BUSY, "Active scope cannot be replaced", self._id
                    )
                self._clear_request()
                self._profile = validated
                return OpResult("Selected", session_id=self._id)
            self._clear_request()
            if self._profile != validated:
                self._id = uuid4().hex
                self._profile = validated
            return OpResult("Selected", session_id=self._id)

    def _clear_request(self) -> None:
        if self._request:
            self._request.canceled.set()
            self._request.expiry.cancel()
            self._request = None

    async def _ssh_facts(self, path: SshPath, target: str) -> tuple[str, ...]:
        if self._profile is None:
            raise OperationError(ErrorCode.INVALID_SCOPE, "Select a profile")
        remote = dict(self._profile.remotes).get(target)
        expected = (
            self._profile.bridge
            if target == "bridge"
            else remote.ssh
            if remote
            else None
        )
        if (
            expected is None
            or path.host != expected
            or path.address is None
            or path.entry_address is None
        ):
            raise OperationError(
                ErrorCode.IDENTITY_MISMATCH, "SSH path is not bound to selected target"
            )
        if path.known_hosts is None:
            raise OperationError(
                ErrorCode.HOST_KEY_UNTRUSTED, "SSH trust path unavailable"
            )
        facts = []
        for item, private in ((path.config, True), (path.known_hosts, False)):
            try:
                info = item.lstat()
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_mode & (0o077 if private else 0o022)
                    or any(p.is_symlink() for p in item.parents)
                    or info.st_size > 1024 * 1024
                ):
                    raise OperationError(
                        ErrorCode.PATH_UNSAFE, "Untrusted SSH identity file"
                    )
                facts.append(hashlib.sha256(item.read_bytes()).hexdigest())
            except OSError as exc:
                raise OperationError(
                    ErrorCode.HOST_KEY_UNTRUSTED, "SSH identity file unavailable"
                ) from exc
        route = await route_to(path.entry_address)
        return (
            target,
            path.address,
            path.entry_address,
            *facts,
            route.interface,
            route.source or "",
            route.gateway or "",
        )

    async def _facts(self, spec: OperationSpec) -> tuple[str, ...]:
        if isinstance(spec, DdsSpec):
            if spec.policy.reclaim and not spec.preview and not spec.stable_volatile:
                raise OperationError(
                    ErrorCode.CONFIRMATION_REQUIRED,
                    "Reclaim requires confirmed stable volatile QoS",
                )
            if self._profile is None:
                raise OperationError(ErrorCode.INVALID_SCOPE, "Select a profile")
            digest = await asyncio.to_thread(
                verify_artifact, spec.artifact, platform.machine()
            )
            if self._profile.topology == "bridged":
                if spec.bridge_path is None or spec.bridge_artifact is None:
                    raise OperationError(
                        ErrorCode.INVALID_SCOPE, "Missing authenticated Bridge path"
                    )
                identity = await self._ssh_facts(spec.bridge_path, "bridge")
                loop = asyncio.get_running_loop()
                remote = await run_checked(
                    spec.bridge_path,
                    ("/usr/sbin/ip", "-j", "-4", "address", "show"),
                    loop.time() + 5,
                )
                remote_facts = parse_addresses(remote.stdout)
                wanted = {spec.policy.lan_interface}
                if not spec.preview:
                    wanted.add(spec.policy.bridge_wan_ip)
                if not wanted <= {a.address for a in remote_facts if a.up}:
                    raise OperationError(
                        ErrorCode.PATH_UNKNOWN, "Bridge interface unavailable"
                    )
                remote_arch = await run_checked(
                    spec.bridge_path, ("/usr/bin/uname", "-m"), loop.time() + 5
                )
                remote_digest = await asyncio.to_thread(
                    verify_artifact,
                    spec.bridge_artifact,
                    remote_arch.stdout.decode().strip(),
                )
                boot = await run_checked(
                    spec.bridge_path,
                    ("/usr/bin/cat", "/proc/sys/kernel/random/boot_id"),
                    loop.time() + 5,
                )
                facts = (
                    *identity,
                    digest,
                    remote_digest,
                    boot.stdout.decode().strip(),
                    *sorted(
                        f"{a.interface}:{a.address}/{a.prefix}"
                        for a in remote_facts
                        if a.up and a.address in wanted
                    ),
                )
                if not spec.preview:
                    if (
                        spec.policy.bridge_wan_ip is None
                        or spec.policy.local_wan_ip is None
                    ):
                        raise OperationError(
                            ErrorCode.INVALID_SCOPE, "Missing WAN scope"
                        )
                    route = await route_to(spec.policy.bridge_wan_ip)
                    if route.source != spec.policy.local_wan_ip:
                        raise OperationError(
                            ErrorCode.PATH_UNKNOWN, "WAN route mismatch"
                        )
                    facts += (route.interface, route.source, route.gateway or "")
                if not spec.source_isolated or not spec.budget_confirmed:
                    raise OperationError(
                        ErrorCode.CONFIRMATION_REQUIRED,
                        "Source and budget not confirmed",
                    )
                return facts
            if spec.bridge_path is not None or spec.bridge_artifact is not None:
                raise OperationError(
                    ErrorCode.INVALID_SCOPE, "Direct profile must not use Bridge"
                )
            facts = await addresses()
            wanted = {spec.policy.lan_interface}
            if not spec.preview:
                wanted.add("127.0.0.1")
            selected = tuple(
                sorted(
                    f"{a.interface}:{a.address}/{a.prefix}"
                    for a in facts
                    if a.up and a.address in wanted
                )
            )
            if any(not any(a.up and a.address == ip for a in facts) for ip in wanted):
                raise OperationError(
                    ErrorCode.PATH_UNKNOWN, "DDS interface unavailable"
                )
            if not spec.source_isolated or not spec.budget_confirmed:
                raise OperationError(
                    ErrorCode.CONFIRMATION_REQUIRED, "Source and budget not confirmed"
                )
            return (digest, *selected)
        if isinstance(spec, LocalShellRequest):
            if (
                not spec.shell.is_absolute()
                or not spec.shell.is_file()
                or not os.access(spec.shell, os.X_OK)
            ):
                raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid local shell")
            info = spec.shell.stat()
            facts = (str(spec.shell), str(info.st_dev), str(info.st_ino))
            if spec.dds_unit is not None:
                local, policy = self._local_dds(spec.dds_unit)
                if spec.runtime_profile not in {"humble", "jazzy"}:
                    raise OperationError(
                        ErrorCode.INVALID_SCOPE, "Select a verified ROS runtime profile"
                    )
                facts += (
                    spec.dds_unit,
                    str(local.work),
                    str(policy.loopback_domain),
                    spec.runtime_profile,
                )
            return facts
        if isinstance(
            spec,
            (
                MappingSpec,
                InternetRequest,
                RemoteShellRequest,
                NativeFileRequest,
                ManagedFileRequest,
            ),
        ):
            facts = await self._ssh_facts(spec.path, spec.target)
            if isinstance(spec, RemoteShellRequest) and spec.internet_unit is not None:
                internet = self._units.get(spec.internet_unit)
                if (
                    internet is None
                    or internet.stopping
                    or not isinstance(internet.spec, InternetRequest)
                    or internet.spec.target != spec.target
                    or internet.spec.path != spec.path
                    or not isinstance(internet.handle, InternetAccess)
                    or internet.handle.reverse.child.process.returncode is not None
                ):
                    raise OperationError(
                        ErrorCode.INVALID_SCOPE,
                        "Proxy shell requires a live Internet unit for the same target",
                    )
                facts += (internet.handle.uri,)
            if isinstance(spec, NativeFileRequest) and (
                type(spec.rate_kbit) is not int or spec.rate_kbit <= 0
            ):
                raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid file rate")
            if isinstance(spec, ManagedFileRequest) and spec.direction not in {
                "upload",
                "download",
            }:
                raise OperationError(ErrorCode.INVALID_SCOPE, "Invalid file direction")
            return facts
        raise OperationError(ErrorCode.INVALID_SCOPE, "Unsupported operation")

    def _resuming(self, spec: OperationSpec) -> bool:
        partial = self._resume.partial
        return (
            partial is not None
            and spec == self._resume_request
            and len(self._pending) == 1
            and self._pending[0].unit_id == partial.unit_id
        )

    async def prepare(self, spec: OperationSpec) -> PreparedOperation | OpResult:
        """Read the effective scope without starting any data-plane resource."""
        async with self._lock:
            if (
                self._profile is None
                or self._stopping
                or self._starting
                or self._request
                or (self._pending and not self._resuming(spec))
            ):
                return _failure(
                    ErrorCode.BUSY,
                    "Select a profile and finish the current request",
                    self._id,
                )
            session = self._id
            # Reserve the only mutation while awaiting actual facts.
            request = uuid4().hex
            owner = asyncio.get_running_loop().create_future()
            self._starting = owner
        try:
            facts = await self._facts(spec)
            prepared = PreparedOperation(request, session, EffectiveScope(spec, facts))
            async with self._lock:
                if self._id != session or self._stopping:
                    return _failure(
                        ErrorCode.CANCELED, "Context changed", session, request
                    )
                expiry = asyncio.get_running_loop().call_later(
                    120, self._expire, request
                )
                self._request = _Request(prepared, expiry)
            return prepared
        except OperationError as exc:
            return _failure(exc.code, str(exc), session, request)
        finally:
            async with self._lock:
                if self._starting is owner:
                    self._starting = None
                if not owner.done():
                    owner.set_result(None)

    def _expire(self, request_id: str) -> None:
        if self._request and self._request.prepared.request_id == request_id:
            self._clear_request()

    def _local_dds(self, unit_id: str) -> tuple[DirectAccess, DdsIntent]:
        unit = self._units.get(unit_id)
        if (
            unit is None
            or unit.stopping
            or any(entry.unit_id == unit_id for entry in self._pending)
            or not isinstance(unit.spec, DdsSpec)
            or unit.spec.preview
        ):
            raise OperationError(ErrorCode.INVALID_SCOPE, "DDS Access must be active")
        handle = unit.handle
        local = handle.local if isinstance(handle, BridgedAccess) else handle
        if (
            not isinstance(local, DirectAccess)
            or local.child.process.returncode is not None
        ):
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Local DDS Router is unavailable"
            )
        if (
            isinstance(handle, BridgedAccess)
            and handle.remote.process.returncode is not None
        ):
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Bridge DDS Router is unavailable"
            )
        return local, unit.spec.policy

    def local_environment(self, unit_id: str, runtime_profile: str) -> Path:
        """Explicitly materialize an environment belonging to the live DDS unit."""
        local, policy = self._local_dds(unit_id)
        write_environment(local.work, policy.loopback_domain, runtime_profile)
        return local.work / "env.sh"

    async def _execute_task(self, spec: TaskSpec, unit_id: str) -> OpResult:
        try:
            if isinstance(spec, RemoteShellRequest):
                port = None
                if spec.internet_unit is not None:
                    unit = self._units.get(spec.internet_unit)
                    if (
                        unit is None
                        or unit.stopping
                        or not isinstance(unit.handle, InternetAccess)
                    ):
                        raise OperationError(
                            ErrorCode.INVALID_SCOPE, "Proxy unit no longer available"
                        )
                    port = unit.handle.reverse.spec.listen_port
                status = await open_remote(self._terminal, spec.path, port)
            elif isinstance(spec, LocalShellRequest):
                variables, unset = {}, ()
                if spec.dds_unit is not None:
                    local, policy = self._local_dds(spec.dds_unit)
                    self.local_environment(spec.dds_unit, spec.runtime_profile)
                    variables, unset = child_environment(
                        local.work, policy.loopback_domain, spec.runtime_profile
                    )
                status = await open_local(
                    self._terminal, spec.shell, variables, unset=unset
                )
            elif isinstance(spec, NativeFileRequest):
                status = await open_native(self._terminal, spec.path, spec.rate_kbit)
            else:
                if self._journal is None or spec.path.control is not None:
                    raise OperationError(
                        ErrorCode.INVALID_SCOPE,
                        "Managed task needs its own transport and journal",
                    )
                private_directory(spec.path.config.parent)
                work = Path(
                    tempfile.mkdtemp(prefix="file-", dir=spec.path.config.parent)
                )
                management = None
                result = None
                try:
                    management = await acquire_management(
                        replace(spec.path, control=work / "ctl")
                    )
                    if spec.direction == "upload":
                        result = await upload(
                            management.path,
                            spec.transfer,
                            journal=self._journal,
                            unit_id=unit_id,
                            resume_slot=self._resume if spec.transfer.resume else None,
                        )
                    else:
                        result = await download(
                            management.path,
                            spec.transfer,
                            journal=self._journal,
                            unit_id=unit_id,
                            resume_slot=self._resume if spec.transfer.resume else None,
                        )
                finally:
                    cleanup = Cleanup.CONFIRMED
                    if management is not None:
                        cleanup = (await release_management(management)).cleanup
                    try:
                        work.rmdir()
                    except OSError:
                        cleanup = Cleanup.PENDING
                    if cleanup is not Cleanup.CONFIRMED:
                        if result is None:
                            raise OperationError(
                                ErrorCode.CLEANUP_PENDING,
                                "Managed transport cleanup unverified",
                            )
                        result = replace(result, cleanup=Cleanup.PENDING)
                        # An unverified prior transport prevents any automatic reuse.
                        self._resume_request = None
                    elif spec.transfer.resume:
                        self._resume_request = (
                            spec if self._resume.partial is not None else None
                        )
                return result
            if status == 0:
                return OpResult(
                    "Exited",
                    message="Native exit; user actions are not independently verified",
                )
            return _failure(ErrorCode.NATIVE_EXIT, f"Native exit status {status}")
        except asyncio.CancelledError:
            return _failure(ErrorCode.CANCELED, "Task canceled")
        except OperationError as exc:
            cleanup = (
                Cleanup.PENDING
                if exc.code is ErrorCode.CLEANUP_PENDING
                else Cleanup.CONFIRMED
            )
            return _failure(exc.code, str(exc), cleanup=cleanup)

    async def _run_task(
        self, spec: TaskSpec, request: _Request, unit_id: str
    ) -> OpResult:
        prepared = request.prepared
        async with self._lock:
            if (
                request.canceled.is_set()
                or self._stopping
                or self._id != prepared.session_id
            ):
                return _failure(ErrorCode.CANCELED, "Task canceled")
            tty = not isinstance(spec, ManagedFileRequest)
            files = isinstance(spec, (NativeFileRequest, ManagedFileRequest))
            for active in self._tasks.values():
                if (tty and not isinstance(active.spec, ManagedFileRequest)) or (
                    files
                    and isinstance(active.spec, (NativeFileRequest, ManagedFileRequest))
                ):
                    return _failure(
                        ErrorCode.BUSY, "TTY or file transfer already active"
                    )
            task = asyncio.create_task(self._execute_task(spec, unit_id))
            self._tasks[unit_id] = _ActiveTask(
                prepared.request_id,
                spec,
                task,
                asyncio.get_running_loop().create_future(),
            )
            active = self._tasks[unit_id]
            if self._starting is not None:
                self._starting.set_result(None)
            self._starting = None
            self._active_request = None
        result = None
        try:
            try:
                result = await asyncio.shield(task)
            except asyncio.CancelledError:
                active.cancel()
                try:
                    result = await task
                except asyncio.CancelledError:
                    result = _failure(
                        ErrorCode.CANCELED, "Task canceled before execution"
                    )
            result = replace(
                result,
                request_id=prepared.request_id,
                session_id=prepared.session_id,
                unit_id=unit_id,
            )
            if isinstance(spec, ManagedFileRequest) and spec.transfer.resume:
                # Keep prior Pending evidence if identity validation refused to consume
                # its stage; replace it only when the continuation owns the result.
                if (
                    self._resume.partial is None
                    or result.cleanup is not Cleanup.CONFIRMED
                ):
                    self._pending[:] = [
                        p for p in self._pending if p.unit_id != unit_id
                    ]
            if result.cleanup is not Cleanup.CONFIRMED:
                self._pending.append(result)
            return result
        finally:
            async with self._lock:
                self._tasks.pop(unit_id, None)
                if result is None:
                    result = _failure(
                        ErrorCode.INTERNAL_ERROR,
                        "Task completion unknown",
                        self._id,
                        prepared.request_id,
                        unit_id,
                        Cleanup.PENDING,
                    )
                    self._pending.append(result)
                active.completion.set_result(result)

    async def start(self, request_id: str, confirmation: Confirmation) -> OpResult:
        """Consume exactly one matching confirmation and commit only a live request."""
        async with self._lock:
            request = self._request
            if (
                request is None
                or request.canceled.is_set()
                or self._stopping
                or self._starting
                or confirmation
                != Confirmation(
                    request.prepared.request_id,
                    request.prepared.session_id,
                    request.prepared.scope,
                )
                or request_id != request.prepared.request_id
            ):
                return _failure(
                    ErrorCode.CONFIRMATION_REQUIRED,
                    "Request is stale or unconfirmed",
                    self._id,
                    request_id,
                )
            request.expiry.cancel()
            self._request = None
            owner = asyncio.get_running_loop().create_future()
            self._starting = owner
            self._active_request = request
        prepared = request.prepared
        spec = prepared.scope.spec
        unit_id = self._resume.partial.unit_id if self._resuming(spec) else uuid4().hex
        handle = None
        management = None
        management_work = None
        try:
            if await self._facts(spec) != prepared.scope.facts:
                raise OperationError(
                    ErrorCode.PATH_UNKNOWN, "Effective scope changed; prepare again"
                )
            if request.canceled.is_set() or self._stopping:
                raise OperationError(ErrorCode.CANCELED, "Request canceled")
            if isinstance(
                spec,
                (
                    RemoteShellRequest,
                    LocalShellRequest,
                    NativeFileRequest,
                    ManagedFileRequest,
                ),
            ):
                return await self._run_task(spec, request, unit_id)
            if isinstance(spec, DdsSpec):
                if self._journal is None:
                    raise OperationError(
                        ErrorCode.PATH_UNSAFE, "DDS requires a private risk journal"
                    )
                old = next(
                    (uid for uid, u in self._units.items() if u.kind == "dds"), None
                )
                if old is not None:
                    result = await self.stop(old)
                    if result.cleanup is not Cleanup.CONFIRMED:
                        raise OperationError(
                            ErrorCode.CLEANUP_PENDING, "Previous DDS unit not stopped"
                        )
                if request.canceled.is_set() or self._stopping:
                    raise OperationError(ErrorCode.CANCELED, "Request canceled")
                if spec.bridge_path is not None and spec.bridge_artifact is not None:
                    if spec.bridge_path.control is not None:
                        raise OperationError(
                            ErrorCode.INVALID_SCOPE,
                            "Session must own the Bridge transport",
                        )
                    private_directory(spec.bridge_path.config.parent)
                    management_work = Path(
                        tempfile.mkdtemp(
                            prefix="m-", dir=spec.bridge_path.config.parent
                        )
                    )
                    management = await acquire_management(
                        replace(spec.bridge_path, control=management_work / "ctl")
                    )
                    actual_spec = replace(spec, bridge_path=management.path)
                    if (
                        await self._facts(actual_spec) != prepared.scope.facts
                        or request.canceled.is_set()
                    ):
                        raise OperationError(
                            ErrorCode.CANCELED, "Bridge scope changed or canceled"
                        )
                    handle = await start_bridged(
                        spec.policy,
                        management.path,
                        spec.artifact,
                        spec.bridge_artifact,
                        spec.runtime,
                        preview=spec.preview,
                        source_isolated=spec.source_isolated,
                        budget_confirmed=spec.budget_confirmed,
                        stable_volatile=spec.stable_volatile,
                        journal=self._journal,
                        unit_id=unit_id,
                    )
                else:
                    handle = await start_direct(
                        spec.policy,
                        spec.artifact,
                        spec.runtime,
                        preview=spec.preview,
                        source_isolated=spec.source_isolated,
                        budget_confirmed=spec.budget_confirmed,
                        stable_volatile=spec.stable_volatile,
                        journal=self._journal,
                        unit_id=unit_id,
                    )
                kind = "dds"
            elif isinstance(spec, InternetRequest):
                if any(u.kind == "internet" for u in self._units.values()):
                    raise OperationError(
                        ErrorCode.BUSY, "Stop the previous Internet unit"
                    )
                handle = await start_internet(spec.path, spec.internet)
                kind = "internet"
            else:
                if sum(u.kind == "mapping" for u in self._units.values()) >= 16:
                    raise OperationError(
                        ErrorCode.RESOURCE_LIMIT, "Mapping limit reached"
                    )
                handle = await start_forward(spec.path, spec.forward)
                kind = "mapping"
            path_facts = (
                await self._dds_path(spec, handle) if isinstance(spec, DdsSpec) else ()
            )
            async with self._lock:
                if (
                    not request.canceled.is_set()
                    and not self._stopping
                    and self._id == prepared.session_id
                ):
                    self._units[unit_id] = _Unit(
                        kind, handle, management, management_work, spec
                    )
                    self._units[unit_id].path_facts = path_facts
                    self._stop_locks[unit_id] = asyncio.Lock()
                    self._units[unit_id].monitor = asyncio.create_task(
                        self._monitor(unit_id)
                    )
                    return OpResult("Ready", request_id, self._id, unit_id)
            result = await handle.stop()
            if result.cleanup is not Cleanup.CONFIRMED:
                self._pending.append(result)
            return _failure(
                ErrorCode.CANCELED,
                "Late resource withdrawn",
                self._id,
                request_id,
                cleanup=result.cleanup,
            )
        except OperationError as exc:
            code, message = exc.code, str(exc)
            if handle is not None and unit_id not in self._units:
                rollback = await handle.stop()
                if rollback.cleanup is not Cleanup.CONFIRMED:
                    code = ErrorCode.CLEANUP_PENDING
                    message = "Native startup rollback unconfirmed"
            cleanup = (
                Cleanup.PENDING
                if code is ErrorCode.CLEANUP_PENDING
                else Cleanup.CONFIRMED
            )
            result = _failure(code, message, self._id, request_id, cleanup=cleanup)
            if cleanup is Cleanup.PENDING:
                self._pending.append(result)
            return result
        except BaseException:
            if handle is not None and unit_id not in self._units:
                result = await handle.stop()
                if result.cleanup is not Cleanup.CONFIRMED:
                    self._pending.append(result)
            raise
        finally:
            if unit_id not in self._units and management_work is not None:
                if management is not None:
                    result = await release_management(management)
                    if result.cleanup is not Cleanup.CONFIRMED:
                        self._pending.append(result)
                try:
                    management_work.rmdir()
                except OSError:
                    self._pending.append(
                        _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Management directory retained",
                            cleanup=Cleanup.PENDING,
                        )
                    )
            async with self._lock:
                if self._starting is owner:
                    self._starting = None
                    self._active_request = None
                if not owner.done():
                    owner.set_result(None)

    async def _dds_path(
        self, spec: DdsSpec, handle: DirectAccess | BridgedAccess
    ) -> tuple:
        """Observe only the interfaces and WAN routes of this live DDS generation."""
        local = await addresses()
        wanted = {"127.0.0.1"} if not spec.preview else set()
        if isinstance(handle, BridgedAccess):
            remote = await run_checked(
                handle.path,
                ("/usr/sbin/ip", "-j", "-4", "address", "show"),
                asyncio.get_running_loop().time() + 5,
            )
            remote_addresses = parse_addresses(remote.stdout)
            remote_wanted = {spec.policy.lan_interface}
            if not spec.preview:
                wanted.add(spec.policy.local_wan_ip)
                remote_wanted.add(spec.policy.bridge_wan_ip)
            if not remote_wanted <= {a.address for a in remote_addresses if a.up}:
                raise OperationError(
                    ErrorCode.PATH_UNKNOWN, "Bridge DDS interface lost"
                )
            facts = tuple(
                sorted(
                    (a.interface, a.address, a.prefix)
                    for a in remote_addresses
                    if a.up and a.address in remote_wanted
                )
            )
            if not spec.preview:
                route = await route_to(spec.policy.bridge_wan_ip)
                raw = await run_checked(
                    handle.path,
                    (
                        "/usr/sbin/ip",
                        "-j",
                        "-4",
                        "route",
                        "get",
                        spec.policy.local_wan_ip,
                    ),
                    asyncio.get_running_loop().time() + 5,
                )
                reverse = parse_route(raw.stdout, spec.policy.local_wan_ip)
                if (
                    route.source != spec.policy.local_wan_ip
                    or reverse.source != spec.policy.bridge_wan_ip
                ):
                    raise OperationError(
                        ErrorCode.PATH_UNKNOWN, "DDS WAN route changed"
                    )
                facts += (route, reverse)
        else:
            wanted.add(spec.policy.lan_interface)
            facts = ()
        if not wanted <= {a.address for a in local if a.up}:
            raise OperationError(ErrorCode.PATH_UNKNOWN, "Local DDS interface lost")
        return facts + tuple(
            sorted(
                (a.interface, a.address, a.prefix)
                for a in local
                if a.up and a.address in wanted
            )
        )

    async def _monitor(self, unit_id: str) -> None:
        """Withdraw a concrete unit when its native owner or Bridge lease fails."""
        next_path_check = asyncio.get_running_loop().time() + 5
        while True:
            await asyncio.sleep(1)
            unit = self._units.get(unit_id)
            if unit is None:
                return
            handle = unit.handle
            if isinstance(handle, InternetAccess):
                children = (handle.reverse.child,) + (
                    (handle.proxy,) if handle.proxy else ()
                )
            elif isinstance(handle, BridgedAccess):
                children = (handle.remote,) + (
                    (handle.local.child,) if handle.local else ()
                )
            else:
                children = (handle.child,)
            if (
                isinstance(unit.spec, DdsSpec)
                and asyncio.get_running_loop().time() >= next_path_check
            ):
                next_path_check = asyncio.get_running_loop().time() + 5
                try:
                    if await self._dds_path(unit.spec, handle) != unit.path_facts:
                        raise OperationError(ErrorCode.PATH_UNKNOWN, "DDS path changed")
                except OperationError as exc:
                    result = await self.stop(unit_id)
                    self._last_failure = replace(
                        result, state="Failed", error_code=exc.code, message=str(exc)
                    )
                    return
            if (
                isinstance(unit.spec, DdsSpec)
                and not unit.spec.preview
                and unit.spec.policy.reclaim
            ):
                allowed = frozenset(
                    (rule.name, rule.type) for rule in unit.spec.policy.allowlist
                )
                valid = volatile_scope(
                    handle.directory, allowed, frozenset({"lan", "local"})
                )
                if isinstance(handle, BridgedAccess) and handle.local is not None:
                    valid = valid and volatile_scope(
                        handle.local.directory, allowed, frozenset({"local"})
                    )
                if not valid:
                    result = await self.stop(unit_id)
                    self._last_failure = replace(
                        result,
                        state="Failed",
                        error_code=ErrorCode.ECHO_INCOMPLETE,
                        message="Reclaim stopped: observed QoS or discovery integrity violates the stable VOLATILE scope",
                    )
                    return
            if any(child.process.returncode is not None for child in children) or (
                isinstance(handle, BridgedAccess)
                and (
                    handle.heartbeat.done()
                    or (
                        unit.management
                        and unit.management.child.process.returncode is not None
                    )
                )
            ):
                result = await self.stop(unit_id)
                self._last_failure = replace(
                    result,
                    state="Failed",
                    error_code=ErrorCode.NATIVE_EXIT,
                    message="Owned native transport or lease exited unexpectedly",
                )
                return

    async def cancel(self, request_id: str) -> OpResult:
        async with self._lock:
            if self._request and self._request.prepared.request_id == request_id:
                self._clear_request()
            active = self._active_request
            if active and active.prepared.request_id == request_id:
                active.canceled.set()
            for entry in self._tasks.values():
                if entry.request_id == request_id:
                    entry.cancel()
            return OpResult("Canceled", request_id, self._id)

    async def stop(self, unit_id: str) -> OpResult:
        async with self._lock:
            lock = self._stop_locks.get(unit_id)
            unit = self._units.get(unit_id)
            if unit is not None:
                unit.stopping = True
            active = self._tasks.get(unit_id)
            if active is not None:
                active.cancel()
            dependents = tuple(
                entry
                for entry in self._tasks.values()
                if (
                    isinstance(entry.spec, RemoteShellRequest)
                    and entry.spec.internet_unit == unit_id
                )
                or (
                    isinstance(entry.spec, LocalShellRequest)
                    and entry.spec.dds_unit == unit_id
                )
            )
            for entry in dependents:
                entry.cancel()
        if active is not None:
            return await asyncio.shield(active.completion)
        if dependents:
            await asyncio.gather(
                *(asyncio.shield(entry.completion) for entry in dependents),
                return_exceptions=True,
            )
        if lock is None:
            pending = next(
                (result for result in self._pending if result.unit_id == unit_id), None
            )
            return pending or OpResult("Stopped", session_id=self._id, unit_id=unit_id)
        async with lock:
            unit = self._units.get(unit_id)
            if unit is None:
                return OpResult("Stopped", session_id=self._id, unit_id=unit_id)
            if unit.monitor is not None and unit.monitor is not asyncio.current_task():
                unit.monitor.cancel()
                await asyncio.gather(unit.monitor, return_exceptions=True)
            result = await unit.handle.stop()
            if result.cleanup is Cleanup.CONFIRMED and unit.management is not None:
                result = await release_management(unit.management)
                if (
                    result.cleanup is Cleanup.CONFIRMED
                    and unit.management_work is not None
                ):
                    try:
                        unit.management_work.rmdir()
                    except OSError:
                        result = _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Management directory retained",
                            cleanup=Cleanup.PENDING,
                        )
            result = replace(
                result,
                session_id=self._id,
                unit_id=unit_id,
                message=result.message
                or (
                    "Previously issued DDS environment is no longer valid"
                    if unit.kind == "dds"
                    else ""
                ),
            )
            async with self._lock:
                self._pending[:] = [
                    entry for entry in self._pending if entry.unit_id != unit_id
                ]
                if result.cleanup is Cleanup.CONFIRMED:
                    self._units.pop(unit_id, None)
                    self._stop_locks.pop(unit_id, None)
                else:
                    unit.stopping = False
                    self._pending.append(result)
            return result

    async def _discard_resume(self) -> None:
        partial, spec = self._resume.partial, self._resume_request
        if partial is None or spec is None:
            return
        try:
            work = Path(
                tempfile.mkdtemp(prefix="discard-", dir=spec.path.config.parent)
            )
        except OSError:
            return
        management = None
        confirmed = False
        try:
            management = await acquire_management(
                replace(spec.path, control=work / "ctl")
            )
            await discard_partial(management.path, self._resume, self._journal)
            confirmed = True
        except (OperationError, OSError):
            # Keep the original stage evidence and never infer a missing final path.
            confirmed = False
        finally:
            if management is not None:
                result = await release_management(management)
                confirmed = confirmed and result.cleanup is Cleanup.CONFIRMED
            try:
                work.rmdir()
            except OSError:
                confirmed = False
        if confirmed:
            self._pending[:] = [
                p for p in self._pending if p.unit_id != partial.unit_id
            ]
            self._resume_request = None

    async def disconnect(self) -> OpResult:
        async with self._lock:
            self._stopping = True
            self._clear_request()
            active = self._active_request
            if active:
                active.canceled.set()
            starting = self._starting
            tasks = tuple(self._tasks.values())
            for entry in tasks:
                entry.cancel()
        if tasks:
            await asyncio.gather(
                *(asyncio.shield(entry.completion) for entry in tasks),
                return_exceptions=True,
            )
        if starting is not None:
            await asyncio.shield(starting)
        await self._discard_resume()
        for uid in tuple(self._units):
            await self.stop(uid)
        async with self._lock:
            self._stopping = False
            if self._units or self._tasks or self._pending:
                return _failure(
                    ErrorCode.CLEANUP_PENDING,
                    "Resource cleanup not confirmed",
                    self._id,
                    cleanup=Cleanup.PENDING,
                )
            return OpResult("Stopped", session_id=self._id)

    def snapshot(self) -> SessionSnapshot:
        units = []
        for uid, unit in self._units.items():
            handle = unit.handle
            if isinstance(handle, InternetAccess):
                children = (handle.reverse.child,) + (
                    (handle.proxy,) if handle.proxy is not None else ()
                )
            elif isinstance(handle, BridgedAccess):
                children = (handle.remote,) + (
                    (handle.local.child,) if handle.local is not None else ()
                )
            else:
                children = (handle.child,)
            healthy = all(child.process.returncode is None for child in children)
            pending = any(entry.unit_id == uid for entry in self._pending)
            directory = (
                handle.directory
                if isinstance(handle, (DirectAccess, BridgedAccess))
                else None
            )
            endpoint = (
                handle.uri
                if isinstance(handle, InternetAccess)
                else (
                    f"127.0.0.1:{handle.spec.listen_port}"
                    if isinstance(handle, Forward)
                    else None
                )
            )
            units.append(
                UnitSnapshot(
                    uid,
                    unit.kind,
                    "Stopping"
                    if unit.stopping
                    else "Ready"
                    if healthy and not pending
                    else "Unknown",
                    Cleanup.CONFIRMED
                    if healthy and not pending and not unit.stopping
                    else Cleanup.PENDING,
                    directory.source_topics() if directory else (),
                    directory.incomplete if directory else None,
                    endpoint,
                )
            )

        for uid, entry in self._tasks.items():
            kind = (
                "files"
                if isinstance(entry.spec, (NativeFileRequest, ManagedFileRequest))
                else "shell"
            )
            units.append(
                UnitSnapshot(
                    uid,
                    kind,
                    "Running" if not entry.task.done() else "Finishing",
                    Cleanup.CONFIRMED,
                )
            )
        state = "Stopping" if self._stopping else "Active" if units else "Idle"
        return SessionSnapshot(
            self._id,
            self._profile,
            state,
            tuple(units),
            tuple(self._pending),
            self._last_failure,
        )
