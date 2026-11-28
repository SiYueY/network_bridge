"""Small operation coordinator; concrete native owners retain their resources."""

import asyncio
import logging
import os
import platform
import stat
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from uuid import uuid4

from network_bridge.config import validate, validate_dds
from network_bridge.dds.access import DirectAccess, start_direct, verify_artifact
from network_bridge.dds.bridge import (
    BridgedAccess,
    inspect_bridge_artifact,
    inspect_dds_path,
    start_bridged,
)
from network_bridge.dds.discovery import DiscoveryEvent, volatile_scope
from network_bridge.dds.environment import child_environment, write_environment
from network_bridge.files import (
    ResumeSlot,
    TransferSpec,
    discard_partial,
    open_native,
    run_managed_transfer,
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
    SessionState,
    UnitState,
)
from network_bridge.network import route_to
from network_bridge.recovery import RiskJournal, private_directory
from network_bridge.shell import open_local, open_remote
from network_bridge.ssh import (
    ManagementHandle,
    SshPath,
    acquire_management,
    release_management,
    resolve_address,
    ssh_identity_facts,
    write_config,
)
from network_bridge.tcp import Forward, ForwardSpec, start_forward
from network_bridge.terminal import Terminal

logger = logging.getLogger(__name__)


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
    interactive_auth: bool = False


@dataclass(frozen=True)
class MappingSpec:
    path: SshPath
    forward: ForwardSpec
    target: str
    interactive_auth: bool = False
    entry: SshPath | None = None


@dataclass(frozen=True)
class InternetRequest:
    path: SshPath
    internet: InternetSpec
    target: str
    interactive_auth: bool = False
    entry: SshPath | None = None


@dataclass(frozen=True)
class RemoteShellRequest:
    path: SshPath
    target: str
    internet_unit: str | None = None
    trust: bool = False
    interactive_auth: bool = False
    entry: SshPath | None = None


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
    trust: bool = False
    interactive_auth: bool = False
    entry: SshPath | None = None


@dataclass(frozen=True)
class ManagedFileRequest:
    path: SshPath
    target: str
    direction: str
    transfer: TransferSpec
    interactive_auth: bool = False
    entry: SshPath | None = None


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
    """Immutable observed view, with no resource ownership."""

    unit_id: str
    kind: str
    state: UnitState
    cleanup: Cleanup
    topics: tuple[tuple[str, str], ...] = ()
    discovery_incomplete: bool | None = None
    endpoint: str | None = None
    discovery: tuple[DiscoveryEvent, ...] = ()
    mode: str | None = None
    target: str | None = None
    dds_policy: DdsIntent | None = None


@dataclass(frozen=True)
class SessionSnapshot:
    session_id: str
    profile: Profile | None
    state: SessionState
    units: tuple[UnitSnapshot, ...]
    pending: tuple[OpResult, ...]
    last_failure: OpResult | None = None


@dataclass
class _Request:
    """One prepared confirmation owns only its temporary management transport."""

    prepared: PreparedOperation
    expiry: asyncio.TimerHandle
    canceled: asyncio.Event = field(default_factory=asyncio.Event)
    management: ManagementHandle | None = None
    management_work: Path | None = None
    actual_path: SshPath | None = None


@dataclass
class _Unit:
    """Committed or retained owner; stop is serialized by its unit lock."""

    kind: str
    handle: DirectAccess | BridgedAccess | Forward | InternetAccess
    management: ManagementHandle | None = None
    management_work: Path | None = None
    spec: OperationSpec | None = None
    monitor: asyncio.Task[None] | None = None
    stopping: bool = False
    path_facts: tuple[str, ...] = ()


@dataclass
class _ActiveTask:
    """Finite native task and completion independent of the calling worker."""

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
        self._retiring: asyncio.Task[OpResult] | None = None
        self._starting: asyncio.Future[None] | None = None
        self._active_request: _Request | None = None
        self._preparing_id: str | None = None
        self._prepare_canceled = False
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
        """Select validated intent without replacing live resource identities."""
        try:
            validated = validate(Config(1, (("selected", profile),))).profiles[0][1]
        except OperationError as exc:
            return _failure(exc.code, str(exc), self._id)
        async with self._lock:
            if self._starting or self._retiring or self._stopping or self._pending:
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

    @staticmethod
    def _remove_management_work(work: Path) -> None:
        config = work / "remote.conf"
        if config.exists() or config.is_symlink():
            info = config.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise OperationError(
                    ErrorCode.PATH_UNSAFE, "Unverified owned SSH config"
                )
            config.unlink()
        work.rmdir()

    async def _release_preparation(
        self,
        management: ManagementHandle | None,
        work: Path,
        session: str,
        request: str,
        *,
        record: bool = True,
    ) -> OpResult:
        cleanup = Cleanup.CONFIRMED
        try:
            if management is not None:
                cleanup = (await release_management(management)).cleanup
            if cleanup is Cleanup.CONFIRMED:
                self._remove_management_work(work)
        except Exception as exc:
            logger.error(
                "Prepared transport cleanup failed request=%s error=%s",
                request,
                type(exc).__name__,
            )
            cleanup = Cleanup.PENDING
        if cleanup is not Cleanup.CONFIRMED:
            result = replace(
                _failure(
                    ErrorCode.CLEANUP_PENDING,
                    "Prepared SSH transport cleanup unverified",
                    session,
                    request,
                    cleanup=Cleanup.PENDING,
                ),
                retained_artifacts=(str(work),),
            )
            if record:
                self._pending.append(result)
            return result
        return OpResult("Canceled", request, session)

    def _clear_request(self) -> None:
        if self._request:
            request = self._request
            request.canceled.set()
            request.expiry.cancel()
            self._request = None
            if request.management_work is not None:
                task = asyncio.create_task(
                    self._release_preparation(
                        request.management,
                        request.management_work,
                        request.prepared.session_id,
                        request.prepared.request_id,
                    )
                )
                self._retiring = task

                def retired(done: asyncio.Task[OpResult]) -> None:
                    if self._retiring is done:
                        self._retiring = None

                task.add_done_callback(retired)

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
        # A valid Host descriptor is not sufficient: bind the actual destination.
        if remote is not None and target != "bridge":
            allowed = {remote.address}
        else:
            allowed = {await resolve_address(expected)}
        if path.address not in allowed:
            raise OperationError(
                ErrorCode.IDENTITY_MISMATCH,
                "SSH destination differs from selected target",
            )
        facts = ssh_identity_facts(path)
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

    async def _facts(
        self, spec: OperationSpec, actual_path: SshPath | None = None
    ) -> tuple[str, ...]:
        """Inspect the effective scope through the appropriate concrete capability."""
        if isinstance(spec, DdsSpec):
            return await self._dds_facts(spec)
        if isinstance(spec, LocalShellRequest):
            return self._local_shell_facts(spec)
        return await self._ssh_operation_facts(spec, actual_path)

    async def _dds_facts(self, spec: DdsSpec) -> tuple[str, ...]:
        """Observe local or Bridge interface identity and the pinned artifacts."""
        validate_dds(spec.policy)
        if spec.policy.reclaim and not spec.preview and not spec.stable_volatile:
            raise OperationError(
                ErrorCode.CONFIRMATION_REQUIRED,
                "Reclaim requires confirmed stable volatile QoS",
            )
        if self._profile is None:
            raise OperationError(ErrorCode.INVALID_SCOPE, "Select a profile")
        if not spec.source_isolated or not spec.budget_confirmed:
            raise OperationError(
                ErrorCode.CONFIRMATION_REQUIRED, "Source and budget not confirmed"
            )
        digest = await asyncio.to_thread(
            verify_artifact, spec.artifact, platform.machine()
        )
        if self._profile.topology == "bridged":
            if (
                spec.bridge_path is None
                or spec.bridge_artifact is None
                or spec.bridge_path.jump is not None
            ):
                raise OperationError(
                    ErrorCode.INVALID_SCOPE, "Missing authenticated Bridge path"
                )
            identity = await self._ssh_facts(spec.bridge_path, "bridge")
            bridge_facts = await inspect_bridge_artifact(
                spec.bridge_path, spec.bridge_artifact
            )
            network_facts = await inspect_dds_path(
                spec.policy, spec.preview, spec.bridge_path
            )
            return (*identity, digest, *bridge_facts, *network_facts)
        if spec.bridge_path is not None or spec.bridge_artifact is not None:
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Direct profile must not use Bridge"
            )
        return (digest, *await inspect_dds_path(spec.policy, spec.preview))

    def _local_shell_facts(self, spec: LocalShellRequest) -> tuple[str, ...]:
        """Bind the shell executable and any live DDS environment."""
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

    async def _ssh_operation_facts(
        self,
        spec: MappingSpec
        | InternetRequest
        | RemoteShellRequest
        | NativeFileRequest
        | ManagedFileRequest,
        actual_path: SshPath | None,
    ) -> tuple[str, ...]:
        """Bind an SSH operation to its profile, transport and dependent unit."""
        if (
            self._profile is not None
            and self._profile.topology == "bridged"
            and spec.target != "bridge"
        ):
            if spec.entry is None or actual_path is None:
                raise OperationError(
                    ErrorCode.INVALID_SCOPE,
                    "Remote requires an explicit owned Bridge entry",
                )
        elif (
            spec.entry is not None
            or spec.path.entry_address != spec.path.address
            or spec.path.control is not None
            or spec.path.jump is not None
        ):
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Unexpected externally owned SSH entry"
            )
        facts = await self._ssh_facts(actual_path or spec.path, spec.target)
        if spec.entry is not None:
            facts += await self._ssh_facts(spec.entry, "bridge")
            facts += await self._ssh_facts(
                replace(spec.path, entry_address=spec.entry.address), spec.target
            )
        if isinstance(spec, RemoteShellRequest) and spec.internet_unit is not None:
            internet = self._units.get(spec.internet_unit)
            if (
                internet is None
                or internet.stopping
                or not isinstance(internet.spec, InternetRequest)
                or internet.spec.target != spec.target
                or internet.spec.path != spec.path
                or internet.spec.entry != spec.entry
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

    def _resuming(self, spec: OperationSpec) -> bool:
        partial = self._resume.partial
        return (
            partial is not None
            and spec == self._resume_request
            and len(self._pending) == 1
            and self._pending[0].unit_id == partial.unit_id
        )

    async def _entry_candidate(
        self,
        spec: MappingSpec
        | InternetRequest
        | RemoteShellRequest
        | NativeFileRequest
        | ManagedFileRequest,
    ) -> None:
        if (
            self._profile is None
            or self._profile.topology != "bridged"
            or spec.target == "bridge"
            or spec.entry.control is not None
            or spec.entry.jump is not None
            or spec.path.jump is not None
            or spec.entry.entry_address != spec.entry.address
            or spec.path.control is not None
            or spec.path.entry_address != spec.path.address
        ):
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Invalid owned Bridge entry intent"
            )
        await self._ssh_facts(spec.entry, "bridge")
        # Validate the Remote's pinned identity and its entry route, without connecting to it.
        await self._ssh_facts(
            replace(spec.path, entry_address=spec.entry.address), spec.target
        )

    async def prepare(self, spec: OperationSpec) -> PreparedOperation | OpResult:
        """Read the effective scope without starting any data-plane resource."""
        async with self._lock:
            if (
                self._profile is None
                or self._stopping
                or self._starting
                or self._retiring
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
            logger.info(
                "Preparing operation session=%s request=%s kind=%s",
                session,
                request,
                type(spec).__name__,
            )
            self._preparing_id = request
            self._prepare_canceled = False
            owner = asyncio.get_running_loop().create_future()
            self._starting = owner
        management = None
        work = None
        actual_path = None
        result = None
        try:
            actual = spec
            if isinstance(spec, DdsSpec) and (
                spec.bridge_path is not None or spec.interactive_auth
            ):
                if (
                    self._profile.topology != "bridged"
                    or spec.bridge_path is None
                    or spec.bridge_path.control is not None
                    or spec.bridge_path.jump is not None
                    or self._journal is None
                ):
                    raise OperationError(
                        ErrorCode.INVALID_SCOPE,
                        "Bridge preparation requires an owned path and journal",
                    )
                await self._ssh_facts(spec.bridge_path, "bridge")
                private_directory(spec.bridge_path.config.parent)
                work = Path(
                    tempfile.mkdtemp(prefix="m-", dir=spec.bridge_path.config.parent)
                )
                management = await acquire_management(
                    replace(spec.bridge_path, control=work / "ctl"),
                    self._terminal if spec.interactive_auth else None,
                )
                actual = replace(spec, bridge_path=management.path)
            elif (
                isinstance(
                    spec,
                    (
                        MappingSpec,
                        InternetRequest,
                        RemoteShellRequest,
                        NativeFileRequest,
                        ManagedFileRequest,
                    ),
                )
                and spec.entry is not None
            ):
                await self._entry_candidate(spec)
                private_directory(spec.entry.config.parent)
                work = Path(tempfile.mkdtemp(prefix="m-", dir=spec.entry.config.parent))
                management = await acquire_management(
                    replace(spec.entry, control=work / "ctl"),
                    self._terminal if spec.interactive_auth else None,
                )
                actual_path = write_config(
                    work / "remote.conf",
                    spec.path.alias,
                    spec.path.host,
                    spec.path.address,
                    spec.path.known_hosts,
                    management.path,
                )
            facts = await self._facts(actual, actual_path)
            prepared = PreparedOperation(request, session, EffectiveScope(spec, facts))
            async with self._lock:
                if self._id != session or self._stopping or self._prepare_canceled:
                    result = _failure(
                        ErrorCode.CANCELED, "Context changed", session, request
                    )
                else:
                    expiry = asyncio.get_running_loop().call_later(
                        120, self._expire, request
                    )
                    self._request = _Request(
                        prepared,
                        expiry,
                        management=management,
                        management_work=work,
                        actual_path=actual_path,
                    )
                    management = None
                    work = None
                    result = prepared
        except OperationError as exc:
            result = _failure(
                exc.code,
                str(exc),
                session,
                request,
                cleanup=Cleanup.PENDING
                if exc.code is ErrorCode.CLEANUP_PENDING
                else Cleanup.CONFIRMED,
            )
            if (
                result.cleanup is Cleanup.PENDING
                and management is None
                and work is not None
            ):
                result = replace(result, retained_artifacts=(str(work),))
                self._pending.append(result)
                work = None
        except OSError as exc:
            result = _failure(ErrorCode.PATH_UNSAFE, str(exc), session, request)
        except Exception as exc:
            logger.error(
                "Preparation failed request=%s error=%s", request, type(exc).__name__
            )
            result = _failure(
                ErrorCode.INTERNAL_ERROR,
                "Unexpected preparation failure",
                session,
                request,
                cleanup=Cleanup.PENDING if work is not None else Cleanup.CONFIRMED,
            )
            if work is not None and management is None:
                result = replace(result, retained_artifacts=(str(work),))
                self._pending.append(result)
                work = None
        finally:
            if work is not None:
                released = await self._release_preparation(
                    management, work, session, request
                )
                if released.cleanup is not Cleanup.CONFIRMED:
                    result = released
            async with self._lock:
                if self._starting is owner:
                    self._starting = None
                    self._preparing_id = None
                    self._prepare_canceled = False
                if not owner.done():
                    owner.set_result(None)
        if isinstance(result, OpResult):
            logger.warning(
                "Preparation failed request=%s code=%s cleanup=%s",
                request,
                result.error_code,
                result.cleanup.value,
            )
        else:
            logger.debug("Preparation complete request=%s", request)
        if result is None:
            raise RuntimeError("Preparation produced no result")
        return result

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
                status = await open_remote(
                    self._terminal, spec.path, port, trust=spec.trust
                )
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
                status = await open_native(
                    self._terminal, spec.path, spec.rate_kbit, trust=spec.trust
                )
            else:
                if self._journal is None or spec.path.control is not None:
                    raise OperationError(
                        ErrorCode.INVALID_SCOPE,
                        "Managed task needs its own transport and journal",
                    )
                result, transport_confirmed = await run_managed_transfer(
                    spec.path,
                    spec.transfer,
                    spec.direction,
                    journal=self._journal,
                    unit_id=unit_id,
                    resume_slot=self._resume if spec.transfer.resume else None,
                    terminal=self._terminal if spec.interactive_auth else None,
                )
                if spec.transfer.resume:
                    self._resume_request = (
                        spec
                        if transport_confirmed and self._resume.partial is not None
                        else None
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
            if (
                isinstance(spec, ManagedFileRequest)
                and cleanup is not Cleanup.CONFIRMED
            ):
                self._resume_request = None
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
            tty = not isinstance(spec, ManagedFileRequest) or spec.interactive_auth
            files = isinstance(spec, (NativeFileRequest, ManagedFileRequest))
            for active in self._tasks.values():
                if (
                    tty
                    and (
                        not isinstance(active.spec, ManagedFileRequest)
                        or active.spec.interactive_auth
                    )
                ) or (
                    files
                    and isinstance(active.spec, (NativeFileRequest, ManagedFileRequest))
                ):
                    return _failure(
                        ErrorCode.BUSY, "TTY or file transfer already active"
                    )
            actual_spec = (
                replace(spec, path=request.actual_path)
                if request.actual_path is not None
                else spec
            )
            task = asyncio.create_task(self._execute_task(actual_spec, unit_id))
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
            if request.management_work is not None:
                released = await self._release_preparation(
                    request.management,
                    request.management_work,
                    prepared.session_id,
                    prepared.request_id,
                    record=False,
                )
                request.management_work = None
                request.management = None
                if released.cleanup is not Cleanup.CONFIRMED:
                    result = replace(
                        result,
                        cleanup=Cleanup.PENDING,
                        retained_artifacts=result.retained_artifacts
                        + released.retained_artifacts,
                    )
                    self._resume_request = None
            if (
                isinstance(spec, ManagedFileRequest)
                and self._resume_request == actual_spec
            ):
                self._resume_request = spec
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
        kind = (
            "dds"
            if isinstance(spec, DdsSpec)
            else "internet"
            if isinstance(spec, InternetRequest)
            else "mapping"
        )
        handle = None
        outcome = None
        management = request.management
        management_work = request.management_work
        try:
            actual = (
                replace(spec, bridge_path=management.path)
                if isinstance(spec, DdsSpec) and management is not None
                else spec
            )
            if (
                management is not None
                and management.child.process.returncode is not None
            ):
                raise OperationError(ErrorCode.AUTH_FAILED, "Prepared SSH entry exited")
            if await self._facts(actual, request.actual_path) != prepared.scope.facts:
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
                outcome = await self._run_task(spec, request, unit_id)
            else:
                if isinstance(spec, DdsSpec):
                    handle = await self._start_dds_unit(spec, request, unit_id)
                else:
                    handle = await self._start_ssh_unit(
                        spec, request.actual_path or spec.path
                    )
                path_facts = (
                    await inspect_dds_path(
                        spec.policy,
                        spec.preview,
                        handle.path if isinstance(handle, BridgedAccess) else None,
                    )
                    if isinstance(spec, DdsSpec)
                    else ()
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
                        logger.info(
                            "Unit ready session=%s request=%s unit=%s kind=%s",
                            self._id,
                            request_id,
                            unit_id,
                            kind,
                        )
                        return OpResult("Ready", request_id, self._id, unit_id)
                raise OperationError(
                    ErrorCode.CANCELED, "Startup request no longer current"
                )
        except OperationError as exc:
            outcome = _failure(
                exc.code,
                str(exc),
                self._id,
                request_id,
                unit_id,
                Cleanup.PENDING
                if exc.code is ErrorCode.CLEANUP_PENDING
                else Cleanup.CONFIRMED,
            )
        except asyncio.CancelledError:
            outcome = _failure(
                ErrorCode.CANCELED, "Startup canceled", self._id, request_id, unit_id
            )
            raise
        except Exception as exc:
            logger.error(
                "Operation startup failed request=%s error=%s",
                request_id,
                type(exc).__name__,
            )
            outcome = _failure(
                ErrorCode.INTERNAL_ERROR,
                "Unexpected operation startup failure",
                self._id,
                request_id,
                unit_id,
                Cleanup.PENDING,
            )
        finally:
            try:
                # A native owner is either committed or withdrawn through the same stop contract.
                if (
                    handle is not None
                    and unit_id not in self._units
                    and outcome is not None
                ):
                    rollback = await self._rollback_unit(
                        unit_id, kind, handle, management, management_work, spec
                    )
                    management_work = None
                    if rollback.cleanup is not Cleanup.CONFIRMED:
                        outcome = replace(
                            outcome,
                            cleanup=rollback.cleanup,
                            retained_artifacts=rollback.retained_artifacts,
                            message="Startup withdrawal unconfirmed",
                        )
                    elif outcome.error_code is ErrorCode.INTERNAL_ERROR:
                        outcome = replace(outcome, cleanup=Cleanup.CONFIRMED)
                if request.actual_path is not None and request.management_work is None:
                    management_work = None  # A finite task retired its own entry.
                if unit_id not in self._units and management_work is not None:
                    released = await self._release_preparation(
                        management,
                        management_work,
                        prepared.session_id,
                        request_id,
                        record=outcome is None,
                    )
                    if (
                        released.cleanup is not Cleanup.CONFIRMED
                        and outcome is not None
                    ):
                        outcome = replace(
                            outcome,
                            cleanup=released.cleanup,
                            retained_artifacts=outcome.retained_artifacts
                            + released.retained_artifacts,
                        )
                if outcome is not None and outcome.cleanup is not Cleanup.CONFIRMED:
                    if outcome not in self._pending and not any(
                        p.unit_id == outcome.unit_id and outcome.unit_id is not None
                        for p in self._pending
                    ):
                        self._pending.append(outcome)
            finally:
                # Never strand a waiter if a cleanup operation itself raises.
                async with self._lock:
                    if self._starting is owner:
                        self._starting = None
                        self._active_request = None
                    if not owner.done():
                        owner.set_result(None)
        if outcome is None:
            raise RuntimeError("Operation produced no result")
        logger.log(
            logging.WARNING if outcome.error_code else logging.INFO,
            "Operation completed request=%s unit=%s state=%s code=%s cleanup=%s",
            request_id,
            unit_id,
            outcome.state,
            outcome.error_code,
            outcome.cleanup.value,
        )
        return outcome

    async def _start_dds_unit(
        self,
        spec: DdsSpec,
        request: _Request,
        unit_id: str,
    ) -> DirectAccess | BridgedAccess:
        """Replace a verified DDS generation; preparation retains the Bridge entry."""
        if self._journal is None:
            raise OperationError(
                ErrorCode.PATH_UNSAFE, "DDS requires a private risk journal"
            )
        previous = next(
            (uid for uid, unit in self._units.items() if unit.kind == "dds"), None
        )
        if previous is not None:
            result = await self.stop(previous)
            if result.cleanup is not Cleanup.CONFIRMED:
                raise OperationError(
                    ErrorCode.CLEANUP_PENDING, "Previous DDS unit not stopped"
                )
        if request.canceled.is_set() or self._stopping:
            raise OperationError(ErrorCode.CANCELED, "DDS request canceled")
        management = request.management
        actual = replace(spec, bridge_path=management.path) if management else spec
        if (
            previous is not None
            and await self._facts(actual) != request.prepared.scope.facts
        ):
            raise OperationError(
                ErrorCode.PATH_UNKNOWN, "DDS scope changed during replacement"
            )
        if request.canceled.is_set() or self._stopping:
            raise OperationError(ErrorCode.CANCELED, "DDS request canceled")
        options = dict(
            preview=spec.preview,
            source_isolated=spec.source_isolated,
            budget_confirmed=spec.budget_confirmed,
            stable_volatile=spec.stable_volatile,
            journal=self._journal,
            unit_id=unit_id,
        )
        if spec.bridge_path is not None:
            if management is None or spec.bridge_artifact is None:
                raise OperationError(
                    ErrorCode.INVALID_SCOPE, "Missing owned Bridge transport"
                )
            return await start_bridged(
                spec.policy,
                management.path,
                spec.artifact,
                spec.bridge_artifact,
                spec.runtime,
                **options,
            )
        return await start_direct(spec.policy, spec.artifact, spec.runtime, **options)

    async def _start_ssh_unit(
        self, spec: MappingSpec | InternetRequest, path: SshPath
    ) -> Forward | InternetAccess:
        """Check capability limits and start one concrete SSH-backed owner."""
        if isinstance(spec, InternetRequest):
            if any(unit.kind == "internet" for unit in self._units.values()):
                raise OperationError(ErrorCode.BUSY, "Stop the previous Internet unit")
            if spec.interactive_auth:
                return await start_internet(path, spec.internet, self._terminal)
            return await start_internet(path, spec.internet)
        if sum(unit.kind == "mapping" for unit in self._units.values()) >= 16:
            raise OperationError(ErrorCode.RESOURCE_LIMIT, "Mapping limit reached")
        if spec.interactive_auth:
            return await start_forward(path, spec.forward, self._terminal)
        return await start_forward(path, spec.forward)

    async def _rollback_unit(
        self,
        unit_id: str,
        kind: str,
        handle: DirectAccess | BridgedAccess | Forward | InternetAccess,
        management: ManagementHandle | None,
        work: Path | None,
        spec: OperationSpec,
    ) -> OpResult:
        """Retain the concrete owner and its transport if withdrawal cannot be proved."""
        pending = _failure(
            ErrorCode.CLEANUP_PENDING,
            "Startup withdrawal not yet confirmed",
            self._id,
            unit=unit_id,
            cleanup=Cleanup.PENDING,
        )
        self._units[unit_id] = _Unit(
            kind, handle, management, work, spec, stopping=True
        )
        self._stop_locks[unit_id] = asyncio.Lock()
        self._pending.append(pending)
        return await self.stop(unit_id)

    @staticmethod
    async def _stop_owner(
        handle: DirectAccess | BridgedAccess | Forward | InternetAccess,
    ) -> OpResult:
        """Translate unexpected owner failures without losing recovery state."""
        try:
            return await handle.stop()
        except Exception as exc:
            logger.error("Native resource cleanup failed: %s", type(exc).__name__)
            return _failure(
                ErrorCode.CLEANUP_PENDING,
                "Native resource cleanup failed",
                cleanup=Cleanup.PENDING,
            )

    @staticmethod
    def _unit_healthy(unit: _Unit) -> bool:
        """Use the same native liveness evidence in monitoring and presentation."""
        handle = unit.handle
        if isinstance(handle, InternetAccess):
            children = (handle.reverse.child,) + (
                (handle.proxy,) if handle.proxy else ()
            )
        elif isinstance(handle, BridgedAccess):
            if handle.heartbeat.done():
                return False
            children = (handle.remote,) + (
                (handle.local.child,) if handle.local else ()
            )
        else:
            children = (handle.child,)
        if unit.management is not None:
            children += (unit.management.child,)
        return all(
            c.process.returncode is None and not c.output_failed for c in children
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
            if (
                isinstance(unit.spec, DdsSpec)
                and asyncio.get_running_loop().time() >= next_path_check
            ):
                next_path_check = asyncio.get_running_loop().time() + 5
                try:
                    if (
                        await inspect_dds_path(
                            unit.spec.policy,
                            unit.spec.preview,
                            handle.path if isinstance(handle, BridgedAccess) else None,
                        )
                        != unit.path_facts
                    ):
                        raise OperationError(ErrorCode.PATH_UNKNOWN, "DDS path changed")
                except OperationError as exc:
                    logger.warning(
                        "DDS supervision failed unit=%s code=%s",
                        unit_id,
                        exc.code.value,
                    )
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
            if not self._unit_healthy(unit):
                logger.warning("Native liveness lost unit=%s", unit_id)
                result = await self.stop(unit_id)
                self._last_failure = replace(
                    result,
                    state="Failed",
                    error_code=ErrorCode.NATIVE_EXIT,
                    message="Owned native transport or lease exited unexpectedly",
                )
                return

    @property
    def preparing_request_id(self) -> str | None:
        """Expose the request identity while preparation is still awaiting facts."""
        return self._preparing_id

    async def cancel(self, request_id: str) -> OpResult:
        async with self._lock:
            preparing = self._preparing_id == request_id
            if preparing:
                self._prepare_canceled = True
            if self._request and self._request.prepared.request_id == request_id:
                self._clear_request()
            active = self._active_request
            if active and active.prepared.request_id == request_id:
                active.canceled.set()
            for entry in self._tasks.values():
                if entry.request_id == request_id:
                    entry.cancel()
            retiring = self._retiring
        if retiring is not None:
            result = await asyncio.shield(retiring)
            if result.cleanup is not Cleanup.CONFIRMED:
                return result
        logger.debug("Cancellation requested")
        return OpResult(
            "Canceled",
            request_id,
            self._id,
            message="Preparation cancellation requested; awaiting cleanup"
            if preparing
            else "",
        )

    async def stop(self, unit_id: str) -> OpResult:
        """Withdraw one concrete owner; retain it for retry if cleanup is uncertain."""
        async with self._lock:
            lock = self._stop_locks.get(unit_id)
            unit = self._units.get(unit_id)
            if unit is not None:
                unit.stopping = True
                if not any(p.unit_id == unit_id for p in self._pending):
                    self._pending.append(
                        _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Unit withdrawal not yet confirmed",
                            self._id,
                            unit=unit_id,
                            cleanup=Cleanup.PENDING,
                        )
                    )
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
            result = await self._stop_owner(unit.handle)
            if result.cleanup is Cleanup.CONFIRMED and unit.management is not None:
                try:
                    result = await release_management(unit.management)
                except Exception as exc:
                    logger.error(
                        "Management cleanup failed unit=%s error=%s",
                        unit_id,
                        type(exc).__name__,
                    )
                    result = _failure(
                        ErrorCode.CLEANUP_PENDING,
                        "Management cleanup unverified",
                        cleanup=Cleanup.PENDING,
                    )
                if (
                    result.cleanup is Cleanup.CONFIRMED
                    and unit.management_work is not None
                ):
                    try:
                        self._remove_management_work(unit.management_work)
                    except (OSError, OperationError):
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
            logger.log(
                logging.INFO if result.cleanup is Cleanup.CONFIRMED else logging.ERROR,
                "Unit stopped unit=%s cleanup=%s",
                unit_id,
                result.cleanup.value,
            )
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
            logger.warning("Cannot create private resume cleanup workspace")
            return
        management = None
        entry = None
        confirmed = False
        transport_confirmed = True
        try:
            path = spec.path
            if spec.entry is not None:
                await self._entry_candidate(spec)
                entry = await acquire_management(
                    replace(spec.entry, control=work / "entry")
                )
                path = write_config(
                    work / "remote.conf",
                    spec.path.alias,
                    spec.path.host,
                    spec.path.address,
                    spec.path.known_hosts,
                    entry.path,
                )
            management = await acquire_management(replace(path, control=work / "ctl"))
            await discard_partial(management.path, self._resume, self._journal)
            confirmed = True
        except (OperationError, OSError) as exc:
            if (
                isinstance(exc, OperationError)
                and exc.code is ErrorCode.CLEANUP_PENDING
            ):
                transport_confirmed = False
            # Keep the original stage evidence and never infer a missing final path.
            confirmed = False
        finally:
            if management is not None:
                result = await release_management(management)
                transport_confirmed = (
                    transport_confirmed and result.cleanup is Cleanup.CONFIRMED
                )
            if entry is not None:
                result = await release_management(entry)
                transport_confirmed = (
                    transport_confirmed and result.cleanup is Cleanup.CONFIRMED
                )
            if transport_confirmed:
                try:
                    self._remove_management_work(work)
                except (OSError, OperationError):
                    transport_confirmed = False
            if not transport_confirmed:
                self._pending.append(
                    replace(
                        _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Discard transport cleanup unverified",
                            cleanup=Cleanup.PENDING,
                        ),
                        retained_artifacts=(str(work),),
                    )
                )
        if confirmed and transport_confirmed:
            self._pending[:] = [
                p for p in self._pending if p.unit_id != partial.unit_id
            ]
            self._resume_request = None

    async def disconnect(self) -> OpResult:
        """Withdraw independent owners even when another owner's cleanup fails."""
        async with self._lock:
            if self._stopping:
                return _failure(
                    ErrorCode.BUSY,
                    "Disconnect already in progress",
                    self._id,
                    cleanup=Cleanup.PENDING,
                )
            self._stopping = True
            self._clear_request()
            active = self._active_request
            if active:
                active.canceled.set()
            starting = self._starting
            retiring = self._retiring
            tasks = tuple(self._tasks.values())
            for entry in tasks:
                entry.cancel()
        try:
            if tasks:
                await asyncio.gather(
                    *(asyncio.shield(entry.completion) for entry in tasks),
                    return_exceptions=True,
                )
            if starting is not None:
                await asyncio.shield(starting)
            if retiring is not None:
                try:
                    await asyncio.shield(retiring)
                except Exception as exc:
                    logger.error(
                        "Retiring request cleanup failed: %s", type(exc).__name__
                    )
                    self._pending.append(
                        _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Retiring request cleanup failed",
                            self._id,
                            cleanup=Cleanup.PENDING,
                        )
                    )
            try:
                await self._discard_resume()
            except Exception as exc:
                logger.error("Resume cleanup failed: %s", type(exc).__name__)
                self._pending.append(
                    _failure(
                        ErrorCode.CLEANUP_PENDING,
                        "Resume cleanup failed",
                        self._id,
                        cleanup=Cleanup.PENDING,
                    )
                )
            for uid in tuple(self._units):
                try:
                    await self.stop(uid)
                except Exception as exc:
                    logger.error(
                        "Unit cleanup failed unit=%s error=%s", uid, type(exc).__name__
                    )
                    self._pending.append(
                        _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Unit cleanup failed",
                            self._id,
                            unit=uid,
                            cleanup=Cleanup.PENDING,
                        )
                    )
        finally:
            async with self._lock:
                self._stopping = False
        async with self._lock:
            if self._units or self._tasks or self._pending:
                return _failure(
                    ErrorCode.CLEANUP_PENDING,
                    "Resource cleanup not confirmed",
                    self._id,
                    cleanup=Cleanup.PENDING,
                )
            return OpResult("Stopped", session_id=self._id)

    def snapshot(self) -> SessionSnapshot:
        """Return immutable observed state without exposing native handles."""
        units = []
        for uid, unit in self._units.items():
            handle = unit.handle
            pending = any(entry.unit_id == uid for entry in self._pending)
            healthy = not pending and self._unit_healthy(unit)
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
                    tuple(
                        event
                        for event in directory.endpoints.values()
                        if event.participant == "lan"
                    )
                    if directory
                    else (),
                    ("preview" if unit.spec.preview else "access")
                    if isinstance(unit.spec, DdsSpec)
                    else (
                        handle.spec.direction if isinstance(handle, Forward) else None
                    ),
                    unit.spec.target
                    if isinstance(unit.spec, (MappingSpec, InternetRequest))
                    else None,
                    unit.spec.policy if isinstance(unit.spec, DdsSpec) else None,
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
        state: SessionState = (
            "Stopping" if self._stopping else "Active" if units else "Idle"
        )
        return SessionSnapshot(
            self._id,
            self._profile,
            state,
            tuple(units),
            tuple(self._pending),
            self._last_failure,
        )
