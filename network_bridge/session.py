"""Small operation coordinator; concrete native owners retain their resources."""

import asyncio
import logging
import os
import platform
from dataclasses import dataclass, replace
from pathlib import Path
from uuid import uuid4

from network_bridge.config import validate, validate_dds
from network_bridge.dds.access import DirectAccess, start_direct, verify_artifact
from network_bridge.dds.bridge import (
    BridgedAccess,
    check_reclaim_scope,
    inspect_bridge_artifact,
    inspect_dds_path,
    start_bridged,
)
from network_bridge.dds.discovery import DiscoveryEvent
from network_bridge.dds.environment import child_environment, write_environment
from network_bridge.files import (
    PartialTransfer,
    ResumeSlot,
    TransferSpec,
    discard_managed_partial,
    open_native,
    run_managed_transfer,
    validate_transfer,
)
from network_bridge.internet import (
    InternetAccess,
    InternetSpec,
    start_internet,
    validate_internet,
)
from network_bridge.model import (
    Cleanup,
    Config,
    DdsIntent,
    ErrorCode,
    OperationError,
    OpResult,
    Profile,
    SessionState,
    StartupCleanupError,
    UnitState,
)
from network_bridge.network import route_to
from network_bridge.recovery import RiskJournal
from network_bridge.shell import open_local, open_remote
from network_bridge.ssh import (
    ManagementCleanupError,
    ManagementHandle,
    SshPath,
    acquire_management,
    release_management,
    resolve_address,
    ssh_identity_facts,
)
from network_bridge.tcp import Forward, ForwardSpec, start_forward, validate_forward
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

    request_id: str
    session_id: str
    spec: OperationSpec
    prepared: PreparedOperation | None = None
    expiry: asyncio.TimerHandle | None = None
    canceled: bool = False
    task: asyncio.Task[PreparedOperation | OpResult] | None = None
    management: ManagementHandle | None = None

    @property
    def actual_path(self) -> SshPath | None:
        return self.management.remote_path if self.management else None

    def take_management(self) -> ManagementHandle | None:
        """Transfer the entry exactly once, before awaiting the new owner."""
        management, self.management = self.management, None
        return management


@dataclass
class _Unit:
    """Committed or retained owner; callers join its single withdrawal task."""

    kind: str
    handle: DirectAccess | BridgedAccess | Forward | InternetAccess
    management: ManagementHandle | None = None
    spec: OperationSpec | None = None
    monitor: asyncio.Task[None] | None = None
    withdrawal: asyncio.Task[OpResult] | None = None
    native_stopped: bool = False
    path_facts: tuple[str, ...] = ()

    @property
    def stopping(self) -> bool:
        return self.withdrawal is not None and not self.withdrawal.done()


@dataclass
class _ActiveTask:
    """Finite native task and completion independent of the calling worker."""

    request_id: str
    spec: TaskSpec
    task: asyncio.Task[OpResult]
    completion: asyncio.Task[OpResult]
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
        self._units: dict[str, _Unit] = {}
        self._risks: list[OpResult] = []
        self._pending_entries: dict[str, ManagementHandle] = {}
        self._disconnect_task: asyncio.Task[OpResult] | None = None
        self._terminal = Terminal()
        self._tasks: dict[str, _ActiveTask] = {}
        self._last_failure: OpResult | None = None
        self._resume: tuple[ManagedFileRequest, PartialTransfer] | None = None

    @property
    def _pending(self) -> list[OpResult]:
        """Unknown evidence and concrete retained SSH owners are distinct facts."""
        historical = (
            [
                _failure(
                    ErrorCode.CLEANUP_PENDING,
                    "Historical risk or risk storage requires manual verification",
                    self._id,
                    cleanup=Cleanup.PENDING,
                )
            ]
            if self._journal is not None
            and (self._journal.historical or self._journal.faulted)
            else []
        )
        return (
            historical
            + self._risks
            + [
                replace(
                    _failure(
                        ErrorCode.CLEANUP_PENDING,
                        "SSH entry cleanup unverified",
                        self._id,
                        key,
                        unit=key.split(":", 1)[0] if ":" in key else None,
                        cleanup=Cleanup.PENDING,
                    ),
                    retained_artifacts=(str(owner.work),)
                    if owner.work is not None
                    else (),
                )
                for key, owner in self._pending_entries.items()
            ]
        )

    @property
    def _stopping(self) -> bool:
        return self._disconnect_task is not None and not self._disconnect_task.done()

    @property
    def _request_busy(self) -> bool:
        return self._request is not None and self._request.task is not None

    async def select(self, profile: Profile) -> OpResult:
        """Select validated intent without replacing live resource identities."""
        try:
            validated = validate(Config(1, (("selected", profile),))).profiles[0][1]
        except OperationError as exc:
            return _failure(exc.code, str(exc), self._id)
        async with self._lock:
            if self._request_busy or self._stopping or self._pending:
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

    async def _release_preparation(
        self,
        management: ManagementHandle,
        session: str,
        request: str,
    ) -> OpResult:
        """Retain a concrete failed entry for a later Disconnect retry."""
        try:
            result = await release_management(management)
        except Exception as exc:
            logger.error(
                "SSH entry cleanup failed request=%s error=%s",
                request,
                type(exc).__name__,
            )
            result = _failure(
                ErrorCode.CLEANUP_PENDING,
                "SSH entry cleanup unverified",
                cleanup=Cleanup.PENDING,
            )
        result = replace(result, session_id=session, request_id=request)
        if result.cleanup is Cleanup.CONFIRMED:
            self._pending_entries.pop(request, None)
        else:
            self._pending_entries[request] = management
        return result

    def _clear_request(self) -> None:
        request = self._request
        if request is None:
            return
        request.canceled = True
        if request.expiry is not None:
            request.expiry.cancel()
        if request.task is None:
            if request.management is None:
                self._request = None
            else:
                request.task = asyncio.create_task(self._retire_request(request))

    async def _retire_request(self, request: _Request) -> OpResult:
        result = OpResult("Canceled", request.request_id, request.session_id)
        try:
            if request.management is not None:
                result = await self._release_preparation(
                    request.management,
                    request.session_id,
                    request.request_id,
                )
            return (
                replace(result, state="Canceled")
                if result.cleanup is Cleanup.CONFIRMED
                else result
            )
        finally:
            async with self._lock:
                if self._request is request:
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
                or not self._unit_healthy(internet)
                or any(p.unit_id == spec.internet_unit for p in self._pending)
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
        return (
            self._resume is not None
            and spec == self._resume[0]
            and len(self._pending) == 1
            and self._pending[0].unit_id == self._resume[1].unit_id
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
                or self._request
                or (self._pending and not self._resuming(spec))
            ):
                return _failure(
                    ErrorCode.BUSY,
                    "Select a profile and finish the current request",
                    self._id,
                )
            request = _Request(uuid4().hex, self._id, spec)
            self._request = request
            task = asyncio.create_task(self._prepare_reserved(request))
            request.task = task
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            request.canceled = True
            await self.cancel(request.request_id)
            raise

    async def _prepare_reserved(self, owner: _Request) -> PreparedOperation | OpResult:
        """Publish or retire this single reserved request."""
        spec, session, request = owner.spec, owner.session_id, owner.request_id
        logger.info(
            "Preparing operation session=%s request=%s kind=%s",
            session,
            request,
            type(spec).__name__,
        )
        management = None
        actual_path = None
        result = None
        try:
            # Reject invalid immutable intent before acquiring an SSH entry.
            if isinstance(spec, MappingSpec):
                validate_forward(spec.forward)
            elif isinstance(spec, InternetRequest):
                validate_internet(spec.internet)
            elif isinstance(spec, ManagedFileRequest):
                validate_transfer(spec.transfer, spec.direction)
            actual = spec
            entry = await self._preparation_entry(spec)
            if entry is not None:
                management = await acquire_management(
                    entry,
                    self._terminal if spec.interactive_auth else None,
                    remote=None if isinstance(spec, DdsSpec) else spec.path,
                )
                if isinstance(spec, DdsSpec):
                    actual = replace(spec, bridge_path=management.path)
                else:
                    actual_path = management.remote_path
            facts = await self._facts(actual, actual_path)
            prepared = PreparedOperation(request, session, EffectiveScope(spec, facts))
            async with self._lock:
                if (
                    self._id != session
                    or self._stopping
                    or owner.canceled
                    or self._pending
                    and not self._resuming(spec)
                ):
                    result = _failure(
                        ErrorCode.CANCELED, "Context changed", session, request
                    )
                else:
                    expiry = asyncio.get_running_loop().call_later(
                        120, self._expire, request
                    )
                    owner.prepared = prepared
                    owner.expiry = expiry
                    owner.management = management
                    owner.task = None
                    management = None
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
            if isinstance(exc, ManagementCleanupError):
                management = exc.handle
            elif result.cleanup is Cleanup.PENDING:
                self._risks.append(result)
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
                cleanup=Cleanup.PENDING,
            )
            if management is None:
                self._risks.append(result)
        finally:
            try:
                if management is not None:
                    released = await self._release_preparation(
                        management, session, request
                    )
                    if released.cleanup is not Cleanup.CONFIRMED:
                        result = released
            finally:
                async with self._lock:
                    if self._request is owner and owner.prepared is None:
                        self._request = None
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

    async def _preparation_entry(self, spec: OperationSpec) -> SshPath | None:
        """Select and validate the optional management entry before acquiring it."""
        if isinstance(spec, DdsSpec):
            if spec.bridge_path is None and not spec.interactive_auth:
                return None
            path = spec.bridge_path
            if (
                self._profile.topology != "bridged"
                or path is None
                or path.control is not None
                or path.jump is not None
                or self._journal is None
            ):
                raise OperationError(
                    ErrorCode.INVALID_SCOPE,
                    "Bridge preparation requires an owned path and journal",
                )
            await self._ssh_facts(path, "bridge")
            return path
        if not isinstance(spec, LocalShellRequest) and spec.entry is not None:
            await self._entry_candidate(spec)
            return spec.entry
        return None

    def _expire(self, request_id: str) -> None:
        if self._request and self._request.request_id == request_id:
            self._clear_request()

    def _local_dds(self, unit_id: str) -> tuple[DirectAccess, DdsIntent]:
        unit = self._units.get(unit_id)
        if (
            unit is None
            or unit.stopping
            or any(entry.unit_id == unit_id for entry in self._pending)
            or not isinstance(unit.spec, DdsSpec)
            or unit.spec.preview
            or not self._unit_healthy(unit)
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

    async def _execute_task(
        self, spec: TaskSpec, unit_id: str, slot: ResumeSlot | None = None
    ) -> OpResult:
        try:
            if isinstance(spec, RemoteShellRequest):
                port = None
                if spec.internet_unit is not None:
                    unit = self._units.get(spec.internet_unit)
                    if (
                        unit is None
                        or unit.stopping
                        or not self._unit_healthy(unit)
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
                result, transport_cleanup, retained = await run_managed_transfer(
                    spec.path,
                    spec.transfer,
                    spec.direction,
                    journal=self._journal,
                    unit_id=unit_id,
                    resume_slot=slot,
                    terminal=self._terminal if spec.interactive_auth else None,
                )
                for index, owner in enumerate(retained):
                    self._pending_entries[f"{unit_id}:file:{index}"] = owner
                if transport_cleanup is not Cleanup.CONFIRMED:
                    if slot is not None:
                        slot.partial = None
                    if not retained:
                        result = replace(result, cleanup=Cleanup.PENDING)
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
            if slot is not None and cleanup is not Cleanup.CONFIRMED:
                slot.partial = None
            return _failure(exc.code, str(exc), cleanup=cleanup)

    async def _run_task(
        self, spec: TaskSpec, request: _Request, unit_id: str
    ) -> OpResult:
        prepared = request.prepared
        async with self._lock:
            if (
                request.canceled
                or self._stopping
                or self._id != prepared.session_id
                or (self._pending and not self._resuming(spec))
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
            slot = None
            if isinstance(spec, ManagedFileRequest) and spec.transfer.resume:
                slot = ResumeSlot(self._resume[1] if self._resume is not None else None)
                self._resume = None
            task = asyncio.create_task(self._execute_task(actual_spec, unit_id, slot))
            active = _ActiveTask(
                prepared.request_id, spec, task, asyncio.current_task()
            )
            self._tasks[unit_id] = active
            self._request = None
        return await self._finish_task(spec, request, unit_id, active, slot)

    async def _finish_task(
        self,
        spec: TaskSpec,
        request: _Request,
        unit_id: str,
        active: _ActiveTask,
        slot: ResumeSlot | None,
    ) -> OpResult:
        """Complete and publish once, independently of canceled UI waiters."""
        prepared = request.prepared
        try:
            result = await active.task
        except asyncio.CancelledError:
            result = _failure(ErrorCode.CANCELED, "Task canceled before execution")
        except Exception as exc:
            logger.error(
                "Native task failed unit=%s error=%s", unit_id, type(exc).__name__
            )
            result = _failure(
                ErrorCode.INTERNAL_ERROR,
                "Unexpected native task failure",
                cleanup=Cleanup.PENDING,
            )
            if slot is not None:
                slot.partial = None
        # The slot is task-local. A failed preflight may leave the old stage
        # untouched, so preserve its evidence independently of this attempt.
        if slot is not None and slot.partial is not None:
            result = replace(
                result,
                cleanup=Cleanup.PENDING,
                retained_artifacts=tuple(
                    dict.fromkeys((*result.retained_artifacts, slot.partial.stage_dir))
                ),
            )
        result = replace(
            result,
            request_id=prepared.request_id,
            session_id=prepared.session_id,
            unit_id=unit_id,
        )
        self._set_pending(unit_id, result)
        management = request.take_management()
        if management is not None:
            released = await self._release_preparation(
                management,
                prepared.session_id,
                prepared.request_id,
            )
            if released.cleanup is not Cleanup.CONFIRMED:
                result = replace(
                    result,
                    cleanup=released.cleanup,
                    retained_artifacts=result.retained_artifacts
                    + released.retained_artifacts,
                )
                if slot is not None:
                    slot.partial = None
        async with self._lock:
            if (
                isinstance(spec, ManagedFileRequest)
                and slot is not None
                and slot.partial is not None
            ):
                self._resume = (spec, slot.partial)
            if any(key.startswith(unit_id + ":file:") for key in self._pending_entries):
                result = replace(result, cleanup=Cleanup.PENDING)
            self._tasks.pop(unit_id, None)
        return result

    async def start(self, request_id: str, confirmation: Confirmation) -> OpResult:
        """Consume exactly one matching confirmation and commit only a live request."""
        async with self._lock:
            request = self._request
            if (
                request is None
                or request.canceled
                or self._stopping
                or request.task is not None
                or request.prepared is None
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
            request.expiry = None  # Confirmation consumed; not a prepared retirement.
            task = asyncio.create_task(self._start_reserved(request))
            request.task = task
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            request.canceled = True
            await self.cancel(request_id)
            result = await asyncio.shield(task)
            if result.state == "Ready" and result.unit_id is not None:
                await self.stop(result.unit_id)
            raise

    async def _start_reserved(self, request: _Request) -> OpResult:
        """Own startup through either publication or complete rollback."""
        prepared = request.prepared
        request_id = prepared.request_id
        spec = prepared.scope.spec
        unit_id = self._resume[1].unit_id if self._resuming(spec) else uuid4().hex
        kind = (
            "dds"
            if isinstance(spec, DdsSpec)
            else "internet"
            if isinstance(spec, InternetRequest)
            else "mapping"
        )
        handle = None
        outcome = None
        try:
            management = request.management
            actual = (
                replace(spec, bridge_path=management.path)
                if isinstance(spec, DdsSpec) and management is not None
                else spec
            )
            if management is not None and not management.is_alive():
                raise OperationError(ErrorCode.AUTH_FAILED, "Prepared SSH entry exited")
            if await self._facts(actual, request.actual_path) != prepared.scope.facts:
                raise OperationError(
                    ErrorCode.PATH_UNKNOWN, "Effective scope changed; prepare again"
                )
            if request.canceled or self._stopping:
                raise OperationError(ErrorCode.CANCELED, "Request canceled")
            if self._pending and not self._resuming(spec):
                raise OperationError(
                    ErrorCode.BUSY, "Existing resource cleanup is unconfirmed"
                )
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
                if self._request is not request:
                    result, outcome = outcome, None
                    return result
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
                        not request.canceled
                        and not self._stopping
                        and self._id == prepared.session_id
                        and not self._pending
                        and handle.is_alive()
                    ):
                        management = request.take_management()
                        self._units[unit_id] = _Unit(kind, handle, management, spec)
                        self._units[unit_id].path_facts = path_facts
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
            if isinstance(exc, ManagementCleanupError):
                self._pending_entries[request_id] = exc.handle
            if isinstance(exc, StartupCleanupError):
                handle = exc.owner
            outcome = _failure(
                exc.code,
                str(exc),
                self._id,
                request_id,
                unit_id,
                Cleanup.PENDING
                if exc.code is ErrorCode.CLEANUP_PENDING
                and not isinstance(exc, (ManagementCleanupError, StartupCleanupError))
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
                    management = request.take_management()
                    rollback = await self._rollback_unit(
                        unit_id,
                        kind,
                        handle,
                        management,
                        spec,
                    )
                    if rollback.cleanup is not Cleanup.CONFIRMED:
                        outcome = replace(
                            outcome,
                            cleanup=rollback.cleanup,
                            retained_artifacts=rollback.retained_artifacts,
                            message="Startup withdrawal unconfirmed",
                        )
                    elif outcome.error_code in {
                        ErrorCode.INTERNAL_ERROR,
                        ErrorCode.CLEANUP_PENDING,
                    }:
                        outcome = replace(
                            outcome,
                            cleanup=Cleanup.CONFIRMED,
                            error_code=ErrorCode.START_FAILED,
                            message="Startup failed; owned resources withdrawn",
                        )
                if outcome is not None and outcome.cleanup is not Cleanup.CONFIRMED:
                    if not any(p.unit_id == unit_id for p in self._risks):
                        self._risks.append(replace(outcome, unit_id=unit_id))
                if unit_id not in self._units and request.management is not None:
                    released = await self._release_preparation(
                        request.take_management(),
                        prepared.session_id,
                        request_id,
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
            finally:
                # Never strand a waiter if a cleanup operation itself raises.
                async with self._lock:
                    if self._request is request:
                        self._request = None
        if outcome is not None and request_id in self._pending_entries:
            outcome = replace(outcome, cleanup=Cleanup.PENDING)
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
        if request.canceled or self._stopping:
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
        if request.canceled or self._stopping:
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
        self._units[unit_id] = _Unit(kind, handle, management, spec)
        self._risks.append(pending)
        return await self.stop(unit_id)

    @staticmethod
    def _unit_healthy(unit: _Unit) -> bool:
        """Observe the concrete owner's liveness without inspecting native children."""
        return (
            not unit.native_stopped
            and (unit.monitor is None or not unit.monitor.done())
            and unit.handle.is_alive()
            and (unit.management is None or unit.management.is_alive())
        )

    async def _monitor(self, unit_id: str) -> None:
        """Schedule native observations; withdraw on any unconfirmed liveness."""
        next_path_check = asyncio.get_running_loop().time() + 5
        try:
            while True:
                await asyncio.sleep(1)
                unit = self._units.get(unit_id)
                if unit is None:
                    return
                handle = unit.handle
                if not self._unit_healthy(unit):
                    raise OperationError(
                        ErrorCode.NATIVE_EXIT,
                        "Owned native transport or lease exited unexpectedly",
                    )
                if isinstance(unit.spec, DdsSpec):
                    if asyncio.get_running_loop().time() >= next_path_check:
                        next_path_check = asyncio.get_running_loop().time() + 5
                        if (
                            await inspect_dds_path(
                                unit.spec.policy,
                                unit.spec.preview,
                                handle.path
                                if isinstance(handle, BridgedAccess)
                                else None,
                            )
                            != unit.path_facts
                        ):
                            raise OperationError(
                                ErrorCode.PATH_UNKNOWN, "DDS path changed"
                            )
                    if not unit.spec.preview and unit.spec.policy.reclaim:
                        check_reclaim_scope(handle, unit.spec.policy)
        except Exception as exc:
            code = (
                exc.code
                if isinstance(exc, OperationError)
                else ErrorCode.INTERNAL_ERROR
            )
            logger.warning(
                "Native supervision failed unit=%s code=%s", unit_id, code.value
            )
            result = await self.stop(unit_id)
            self._last_failure = replace(
                result,
                state="Failed",
                error_code=code,
                message=str(exc)
                if isinstance(exc, OperationError)
                else "Native supervision failed",
            )

    @property
    def preparing_request_id(self) -> str | None:
        request = self._request
        return request.request_id if request and request.prepared is None else None

    async def cancel(self, request_id: str) -> OpResult:
        async with self._lock:
            request = self._request
            retiring = None
            if request and request.request_id == request_id:
                self._clear_request()
                if request.expiry is not None:
                    retiring = request.task
            for entry in self._tasks.values():
                if entry.request_id == request_id:
                    entry.cancel()
        if retiring is not None:
            return await asyncio.shield(retiring)
        return OpResult("Canceled", request_id, self._id)

    async def stop(self, unit_id: str) -> OpResult:
        """Join the unit's withdrawal; canceling a waiter cannot cancel cleanup."""
        async with self._lock:
            active = self._tasks.get(unit_id)
            unit = self._units.get(unit_id)
            if active is not None:
                active.cancel()
                completion = active.completion
            elif unit is not None:
                if unit.withdrawal is None or unit.withdrawal.done():
                    self._set_pending(
                        unit_id,
                        _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Unit withdrawal not yet confirmed",
                            self._id,
                            unit=unit_id,
                            cleanup=Cleanup.PENDING,
                        ),
                    )
                    # A monitor may initiate withdrawal itself. It must not be
                    # canceled by the task whose result it is about to await.
                    if unit.monitor is asyncio.current_task():
                        unit.monitor = None
                    unit.withdrawal = asyncio.create_task(
                        self._withdraw_unit(unit_id, unit)
                    )
                completion = unit.withdrawal
            else:
                return next(
                    (p for p in self._pending if p.unit_id == unit_id),
                    OpResult("Stopped", session_id=self._id, unit_id=unit_id),
                )
        return await asyncio.shield(completion)

    def _set_pending(self, unit_id: str, result: OpResult) -> None:
        """Replace evidence for this unit only; independent owners are untouched."""
        self._risks[:] = [entry for entry in self._risks if entry.unit_id != unit_id]
        if result.cleanup is not Cleanup.CONFIRMED:
            self._risks.append(result)

    async def _withdraw_unit(self, unit_id: str, unit: _Unit) -> OpResult:
        """Release dependencies, native owner, then its management entry in order."""
        try:
            if unit.monitor is not None:
                unit.monitor.cancel()
                await asyncio.gather(unit.monitor, return_exceptions=True)
                unit.monitor = None
            dependents = tuple(
                (uid, entry)
                for uid, entry in self._tasks.items()
                if (
                    isinstance(entry.spec, RemoteShellRequest)
                    and entry.spec.internet_unit == unit_id
                )
                or (
                    isinstance(entry.spec, LocalShellRequest)
                    and entry.spec.dds_unit == unit_id
                )
            )
            for _, entry in dependents:
                entry.cancel()
            if dependents:
                await asyncio.gather(
                    *(asyncio.shield(entry.completion) for _, entry in dependents),
                    return_exceptions=True,
                )
            # A dependent's Pending evidence remains independent. Withdraw a
            # failed data plane even if its shell could not be reaped.
            result = await self._withdraw_native(unit)
        except Exception as exc:
            logger.error(
                "Unit withdrawal failed unit=%s error=%s", unit_id, type(exc).__name__
            )
            result = _failure(
                ErrorCode.CLEANUP_PENDING,
                "Unit withdrawal failed",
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
            self._set_pending(unit_id, result)
            if result.cleanup is Cleanup.CONFIRMED:
                self._units.pop(unit_id, None)
        logger.log(
            logging.INFO if result.cleanup is Cleanup.CONFIRMED else logging.ERROR,
            "Unit stopped unit=%s cleanup=%s",
            unit_id,
            result.cleanup.value,
        )
        return result

    async def _withdraw_native(self, unit: _Unit) -> OpResult:
        """Do not re-stop a confirmed native owner when only its entry remains."""
        if not unit.native_stopped:
            result = await unit.handle.stop()
            if result.cleanup is not Cleanup.CONFIRMED:
                return result
            unit.native_stopped = True
        if unit.management is not None:
            result = await release_management(unit.management)
            if result.cleanup is not Cleanup.CONFIRMED:
                return result
            unit.management = None
        return OpResult("Stopped")

    async def _discard_resume(self) -> None:
        if self._resume is None:
            return
        spec, partial = self._resume
        if partial.direction == "upload":
            if spec.entry is not None:
                await self._entry_candidate(spec)
            else:
                await self._ssh_facts(spec.path, spec.target)
        slot = ResumeSlot(partial)
        result, transport_cleanup, retained = await discard_managed_partial(
            spec.path,
            spec.entry,
            slot,
            self._journal,
        )
        for index, owner in enumerate(retained):
            self._pending_entries[f"{partial.unit_id}:discard:{index}"] = owner
        self._set_pending(
            partial.unit_id,
            replace(result, unit_id=partial.unit_id, session_id=self._id),
        )
        if slot.partial is None or transport_cleanup is not Cleanup.CONFIRMED:
            self._resume = None

    async def disconnect(self) -> OpResult:
        """Join one complete session withdrawal without canceling it on waiter exit."""
        async with self._lock:
            if self._disconnect_task is None or self._disconnect_task.done():
                self._clear_request()
                for entry in self._tasks.values():
                    entry.cancel()
                self._disconnect_task = asyncio.create_task(self._finish_disconnect())
            task = self._disconnect_task
        return await asyncio.shield(task)

    async def _finish_disconnect(self) -> OpResult:
        request = self._request
        tasks = tuple(self._tasks.values())
        try:
            if request is not None and request.task is not None:
                try:
                    await asyncio.shield(request.task)
                except Exception as exc:
                    logger.error("Request retirement failed: %s", type(exc).__name__)
                    self._risks.append(
                        _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Request retirement unconfirmed",
                            self._id,
                            cleanup=Cleanup.PENDING,
                        )
                    )
            if tasks:
                await asyncio.gather(
                    *(asyncio.shield(entry.completion) for entry in tasks),
                    return_exceptions=True,
                )
            for request_id, management in tuple(self._pending_entries.items()):
                await self._release_preparation(management, self._id, request_id)
            try:
                await self._discard_resume()
            except Exception as exc:
                logger.error("Resume cleanup failed: %s", type(exc).__name__)
                if self._resume is None:
                    self._risks.append(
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
                    self._risks.append(
                        _failure(
                            ErrorCode.CLEANUP_PENDING,
                            "Unit cleanup failed",
                            self._id,
                            unit=uid,
                            cleanup=Cleanup.PENDING,
                        )
                    )
        except Exception as exc:
            logger.error("Session withdrawal failed: %s", type(exc).__name__)
            self._risks.append(
                _failure(
                    ErrorCode.CLEANUP_PENDING,
                    "Session withdrawal failed",
                    self._id,
                    cleanup=Cleanup.PENDING,
                )
            )
        async with self._lock:
            if (
                self._units
                or self._tasks
                or self._pending
                or (self._journal is not None and self._journal.records)
            ):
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
