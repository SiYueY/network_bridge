"""Direct coordinator for concrete Network Bridge capabilities."""

from __future__ import annotations

import asyncio
import platform
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TypeVar
from uuid import uuid4

from network_bridge.config import validate
from network_bridge.dds.access import DirectAccess, artifact_path, start_direct
from network_bridge.dds.bridge import BridgedAccess, check_reclaim_scope, start_bridged
from network_bridge.dds.configuration import local_interfaces
from network_bridge.dds.environment import child_environment, write_environment
from network_bridge.files import open_native
from network_bridge.internet import InternetAccess, InternetSpec, start_internet
from network_bridge.model import (
    Cleanup,
    Config,
    DdsIntent,
    ErrorCode,
    Mapping,
    OperationError,
    OpResult,
    SessionState,
    StartupCleanupError,
)
from network_bridge.runtime import private_directory
from network_bridge.shell import open_local, open_remote, proxy_apt_example
from network_bridge.ssh import (
    ManagementCleanupError,
    ManagementHandle,
    SshPath,
    acquire_management,
    release_management,
    run_checked,
    target_paths,
)
from network_bridge.ssh import (
    external_shell_command as build_external_shell_command,
)
from network_bridge.tcp import Forward, ForwardSpec, start_forward
from network_bridge.terminal import Terminal

OwnedHandle = DirectAccess | BridgedAccess | Forward | InternetAccess
Persisted = TypeVar("Persisted")


@dataclass(frozen=True)
class UnitSnapshot:
    unit_id: str
    kind: str
    state: str
    cleanup: Cleanup
    target: str | None = None
    endpoint: str | None = None
    topics: tuple[tuple[str, str], ...] = ()
    discovery_incomplete: bool | None = None
    mode: str | None = None


@dataclass(frozen=True)
class SessionSnapshot:
    config: Config
    state: SessionState
    units: tuple[UnitSnapshot, ...]
    pending: tuple[OpResult, ...]
    last_failure: OpResult | None = None


@dataclass
class _Owned:
    kind: str
    handle: OwnedHandle
    target: str | None = None
    entry: ManagementHandle | None = None
    cleanup: Cleanup = Cleanup.CONFIRMED


def _failure(exc: OperationError) -> OpResult:
    return OpResult("Failed", error_code=exc.code, message=str(exc))


def _candidate_port() -> int:
    """Suggest an ephemeral loopback port; the native bind remains authoritative."""

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Session:
    """Coordinate concrete native owners without a request transaction layer."""

    def __init__(
        self,
        config: Config,
        runtime: Path,
        artifact_dir: Path,
        known_hosts: Path,
    ) -> None:
        self._config = validate(config)
        self._runtime = private_directory(runtime)
        self._artifact_dir = artifact_dir.absolute()
        self._known_hosts = known_hosts.absolute()
        self._terminal = Terminal()
        self._lock = asyncio.Lock()
        self._units: dict[str, _Owned] = {}
        self._starts: dict[str, asyncio.Task[_Owned]] = {}
        self._stops: dict[str, asyncio.Task[OpResult]] = {}
        self._tasks: set[asyncio.Task[int]] = set()
        self._task_kinds: dict[asyncio.Task[int], str] = {}
        self._pending: list[OpResult] = []
        self._pending_entries: list[ManagementHandle] = []
        self._reclaim_monitors: dict[str, asyncio.Task[None]] = {}
        self._last_failure: OpResult | None = None
        self._closing = False

    @property
    def config(self) -> Config:
        return self._config

    def snapshot(self) -> SessionSnapshot:
        units: list[UnitSnapshot] = []
        for unit_id, owned in self._units.items():
            alive = owned.handle.is_alive()
            state = (
                "Stopping"
                if unit_id in self._stops
                else "Ready"
                if alive and owned.cleanup is Cleanup.CONFIRMED
                else "Failed"
            )
            endpoint = None
            topics: tuple[tuple[str, str], ...] = ()
            incomplete: bool | None = None
            mode: str | None = None
            if isinstance(owned.handle, InternetAccess):
                endpoint = owned.handle.uri
            elif isinstance(owned.handle, Forward):
                endpoint = f"127.0.0.1:{owned.handle.spec.listen_port}"
            elif isinstance(owned.handle, (DirectAccess, BridgedAccess)):
                topics = owned.handle.directory.source_topics()
                incomplete = owned.handle.directory.incomplete
                if isinstance(owned.handle, DirectAccess):
                    mode = "Preview" if owned.handle.preview else "Access"
                else:
                    mode = "Preview" if owned.handle.local is None else "Access"
            units.append(
                UnitSnapshot(
                    unit_id,
                    owned.kind,
                    state,
                    owned.cleanup,
                    owned.target,
                    endpoint,
                    topics,
                    incomplete,
                    mode,
                )
            )
        if self._closing:
            state: SessionState = "Stopping"
        elif units or self._starts or self._stops or self._tasks:
            state = "Active"
        else:
            state = "Idle"
        return SessionSnapshot(
            self._config,
            state,
            tuple(units),
            tuple(self._pending),
            self._last_failure,
        )

    def _check_config_locked(self, candidate: Config) -> None:
        if self._closing or self._starts or self._stops:
            raise OperationError(ErrorCode.BUSY, "Session is changing state")
        kinds = {owned.kind for owned in self._units.values()}
        task_kinds = set(self._task_kinds.values())
        if "dds" in kinds and (
            candidate.network != self._config.network
            or candidate.dds != self._config.dds
        ):
            raise OperationError(ErrorCode.BUSY, "Stop DDS before changing its scope")
        if {"mapping", "transparent"} & kinds and (
            candidate.network != self._config.network
            or candidate.tcp != self._config.tcp
        ):
            raise OperationError(ErrorCode.BUSY, "Stop TCP before changing its scope")
        if "internet" in kinds and (
            candidate.network != self._config.network
            or candidate.internet != self._config.internet
        ):
            raise OperationError(
                ErrorCode.BUSY, "Stop Internet before changing its scope"
            )
        if task_kinds and candidate.network != self._config.network:
            raise OperationError(
                ErrorCode.BUSY,
                "Finish native terminal task before changing Network",
            )
        if "files" in task_kinds and candidate.files != self._config.files:
            raise OperationError(
                ErrorCode.BUSY, "Finish SFTP before changing file defaults"
            )

    async def check_config(self, config: Config) -> Config:
        """Validate a candidate and ensure current owners permit the change."""

        candidate = validate(config)
        async with self._lock:
            self._check_config_locked(candidate)
        return candidate

    async def update_config(
        self, config: Config, persist: Callable[[Config], Persisted]
    ) -> Persisted:
        """Persist and commit one candidate inside the same Session mutation interval."""

        candidate = validate(config)
        async with self._lock:
            self._check_config_locked(candidate)
            result = persist(candidate)
            self._config = candidate
            return result

    async def apply_config(self, config: Config) -> None:
        """Replace validated intent only when active resources are unaffected."""

        candidate = validate(config)
        async with self._lock:
            self._check_config_locked(candidate)
            self._config = candidate

    def _retain_entry(
        self, handle: ManagementHandle, result: OpResult | None = None
    ) -> None:
        """Keep one concrete SSH owner until a later release is confirmed."""

        if all(item is not handle for item in self._pending_entries):
            self._pending_entries.append(handle)
        if result is None:
            result = OpResult(
                "Unknown",
                error_code=ErrorCode.CLEANUP_PENDING,
                message="SSH management cleanup unconfirmed",
                cleanup=Cleanup.PENDING,
                retained_artifacts=(str(handle.work),)
                if handle.work is not None
                else (),
            )
        if result not in self._pending:
            self._pending.append(result)

    async def _release_entry(self, handle: ManagementHandle) -> OpResult:
        """Release a concrete SSH owner, retaining it only when cleanup is unknown."""

        retained = str(handle.work) if handle.work is not None else None
        try:
            result = await release_management(handle)
        except Exception:
            result = OpResult(
                "Unknown",
                error_code=ErrorCode.CLEANUP_PENDING,
                message="SSH management cleanup raised unexpectedly",
                cleanup=Cleanup.PENDING,
                retained_artifacts=(retained,) if retained is not None else (),
            )
        if result.cleanup is Cleanup.CONFIRMED:
            self._pending_entries = [
                item for item in self._pending_entries if item is not handle
            ]
            if retained is not None:
                self._pending = [
                    item
                    for item in self._pending
                    if retained not in item.retained_artifacts
                ]
        else:
            self._retain_entry(handle, result)
        return result

    async def _target(
        self, target: str, *, interactive: bool, trust: bool = False
    ) -> tuple[SshPath, ManagementHandle | None]:
        path, entry = await target_paths(
            self._config.network, target, self._runtime, self._known_hosts
        )
        if entry is None:
            return path, None
        try:
            management = await acquire_management(
                entry,
                self._terminal if interactive else None,
                remote=path,
                trust=trust,
            )
        except ManagementCleanupError as exc:
            self._retain_entry(exc.handle)
            raise
        if management.remote_path is None:
            await self._release_entry(management)
            raise OperationError(ErrorCode.START_FAILED, "Remote SSH path unavailable")
        return management.remote_path, management

    async def _withdraw(self, owned: _Owned) -> OpResult:
        try:
            result = await owned.handle.stop()
        except Exception:
            result = OpResult(
                "Unknown",
                error_code=ErrorCode.CLEANUP_PENDING,
                message=f"{owned.kind} cleanup raised unexpectedly",
                cleanup=Cleanup.PENDING,
            )
        if result.cleanup is Cleanup.CONFIRMED and owned.entry is not None:
            result = await self._release_entry(owned.entry)
            if result.cleanup is Cleanup.CONFIRMED:
                owned.entry = None
        owned.cleanup = result.cleanup
        return result

    async def _start(
        self,
        unit_id: str,
        factory: Callable[[], Awaitable[_Owned]],
    ) -> str:
        async with self._lock:
            if self._closing:
                raise OperationError(ErrorCode.BUSY, "Session is stopping")
            if unit_id in self._units or unit_id in self._starts:
                raise OperationError(ErrorCode.BUSY, "Capability is already starting")
            task = asyncio.create_task(factory())
            self._starts[unit_id] = task
        try:
            try:
                owned = await asyncio.shield(task)
            except asyncio.CancelledError:
                task.cancel()
                late = (await asyncio.gather(task, return_exceptions=True))[0]
                if isinstance(late, _Owned):
                    result = await self._withdraw(late)
                    if result.cleanup is not Cleanup.CONFIRMED:
                        result = replace(result, unit_id=unit_id)
                        async with self._lock:
                            self._units[unit_id] = late
                            self._pending.append(result)
                elif isinstance(late, StartupCleanupError):
                    owned = _Owned(
                        "mapping" if unit_id.startswith("mapping-") else unit_id,
                        late.owner,
                        cleanup=Cleanup.PENDING,
                    )
                    result = OpResult(
                        "Unknown",
                        unit_id=unit_id,
                        error_code=ErrorCode.CLEANUP_PENDING,
                        message=str(late),
                        cleanup=Cleanup.PENDING,
                    )
                    async with self._lock:
                        self._units[unit_id] = owned
                        if result not in self._pending:
                            self._pending.append(result)
                        self._last_failure = result
                raise
            async with self._lock:
                retire = self._closing or self._starts.get(unit_id) is not task
                self._starts.pop(unit_id, None)
                if not retire:
                    self._units[unit_id] = owned
                    return unit_id
            result = await self._withdraw(owned)
            if result.cleanup is not Cleanup.CONFIRMED:
                result = replace(result, unit_id=unit_id)
                async with self._lock:
                    self._units[unit_id] = owned
                    self._pending.append(result)
            raise OperationError(ErrorCode.CANCELED, "Start canceled")
        except StartupCleanupError as exc:
            owned = _Owned(
                "mapping" if unit_id.startswith("mapping-") else unit_id,
                exc.owner,
                cleanup=Cleanup.PENDING,
            )
            result = OpResult(
                "Unknown",
                unit_id=unit_id,
                error_code=ErrorCode.CLEANUP_PENDING,
                message=str(exc),
                cleanup=Cleanup.PENDING,
            )
            async with self._lock:
                self._starts.pop(unit_id, None)
                self._units[unit_id] = owned
                self._pending.append(result)
                self._last_failure = result
            raise
        except OperationError as exc:
            async with self._lock:
                self._starts.pop(unit_id, None)
                self._last_failure = _failure(exc)
            raise
        except BaseException:
            async with self._lock:
                self._starts.pop(unit_id, None)
            raise

    async def start_dds(
        self,
        *,
        preview: bool = False,
        source_isolated: bool,
        budget_confirmed: bool,
        stable_volatile: bool = False,
        interactive_auth: bool = False,
        trust: bool = False,
    ) -> str:
        policy = self._config.dds
        if policy is None:
            raise OperationError(ErrorCode.INVALID_SCOPE, "DDS is not configured")

        async def factory() -> _Owned:
            local_artifact = artifact_path(self._artifact_dir, platform.machine())
            if self._config.network.topology == "direct":
                handle = await start_direct(
                    policy,
                    local_artifact,
                    self._runtime,
                    preview=preview,
                    source_isolated=source_isolated,
                    budget_confirmed=budget_confirmed,
                    stable_volatile=stable_volatile,
                )
                return _Owned("dds", handle)
            path, entry = await self._target(
                "bridge", interactive=interactive_auth, trust=trust
            )
            management = entry
            if management is None:
                try:
                    management = await acquire_management(
                        path,
                        self._terminal if interactive_auth else None,
                        trust=trust,
                    )
                except ManagementCleanupError as exc:
                    self._retain_entry(exc.handle)
                    raise
            try:
                result = await run_checked(
                    management.path,
                    ("/usr/bin/uname", "-m"),
                    asyncio.get_running_loop().time() + 5,
                )
                machine = result.stdout.decode("utf-8", "strict").strip()
                bridge_artifact = artifact_path(self._artifact_dir, machine)
                handle = await start_bridged(
                    policy,
                    management.path,
                    local_artifact,
                    bridge_artifact,
                    self._runtime,
                    preview=preview,
                    source_isolated=source_isolated,
                    budget_confirmed=budget_confirmed,
                    stable_volatile=stable_volatile,
                )
                return _Owned("dds", handle, target="bridge", entry=management)
            except BaseException:
                await self._release_entry(management)
                raise

        unit_id = await self._start("dds", factory)
        if not preview and policy.reclaim:
            self._reclaim_monitors[unit_id] = asyncio.create_task(
                self._watch_reclaim(unit_id)
            )
        return unit_id

    def check_dds_reclaim(
        self, policy: DdsIntent | None = None
    ) -> DirectAccess | BridgedAccess:
        """Verify the active Preview's actual source Echo QoS before reclaim Access."""

        selected = policy or self._config.dds
        owned = self._units.get("dds")
        if (
            selected is None
            or not selected.reclaim
            or owned is None
            or not isinstance(owned.handle, (DirectAccess, BridgedAccess))
        ):
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Reclaim requires an active DDS Preview"
            )
        preview = (
            owned.handle.preview
            if isinstance(owned.handle, DirectAccess)
            else owned.handle.local is None
        )
        if not preview:
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Reclaim preflight requires Preview mode"
            )
        allowed = frozenset((rule.name, rule.type) for rule in selected.allowlist)
        owned.handle.directory.set_reclaim_guard(allowed, frozenset({"lan"}))
        check_reclaim_scope(owned.handle, selected)
        return owned.handle

    def verify_dds_reclaim_evidence(
        self, handle: DirectAccess | BridgedAccess, policy: DdsIntent
    ) -> None:
        """Recheck buffered Preview events after its native stdout has drained."""

        check_reclaim_scope(handle, policy, allow_eof=True)

    async def _watch_reclaim(self, unit_id: str) -> None:
        current = asyncio.current_task()
        try:
            while True:
                async with self._lock:
                    owned = self._units.get(unit_id)
                if owned is None:
                    return
                handle = owned.handle
                if not handle.is_alive():
                    return
                directories = (
                    [handle.directory]
                    if isinstance(handle, (DirectAccess, BridgedAccess))
                    else []
                )
                if isinstance(handle, BridgedAccess) and handle.local is not None:
                    directories.append(handle.local.directory)
                if any(
                    directory.incomplete or directory.reclaim_violation
                    for directory in directories
                ):
                    async with self._lock:
                        self._last_failure = OpResult(
                            "Failed",
                            unit_id=unit_id,
                            error_code=ErrorCode.ECHO_INCOMPLETE,
                            message=(
                                "DDS reclaim stopped because a related endpoint had "
                                "unknown or non-VOLATILE durability"
                            ),
                        )
                    await self._stop(unit_id, expected="dds")
                    return
                await asyncio.sleep(0.1)
        finally:
            if self._reclaim_monitors.get(unit_id) is current:
                self._reclaim_monitors.pop(unit_id, None)

    async def stop_dds(self) -> OpResult:
        task = self._reclaim_monitors.get("dds")
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self._reclaim_monitors.pop("dds", None)
        return await self._stop("dds")

    def dds_environment(self) -> Path:
        """Write and return the active Local DDS tool environment."""

        policy = self._config.dds
        owned = self._units.get("dds")
        if policy is None or owned is None:
            raise OperationError(ErrorCode.INVALID_SCOPE, "DDS Access is not active")
        handle = owned.handle
        local: DirectAccess | None
        if isinstance(handle, DirectAccess):
            local = None if handle.preview else handle
        elif isinstance(handle, BridgedAccess):
            local = handle.local
        else:
            local = None
        if local is None:
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "DDS Preview has no Local tool environment"
            )
        interfaces = local_interfaces(self._config.network.topology, policy)
        write_environment(
            local.work,
            policy.local_domain,
            loopback_only=interfaces == ("127.0.0.1",),
        )
        return local.work / "env.sh"

    async def open_dds_shell(self, shell: Path = Path("/bin/bash")) -> int:
        """Open a Local shell using the same environment as env.sh."""

        env_path = self.dds_environment()
        policy = self._config.dds
        if policy is None:
            raise OperationError(ErrorCode.INVALID_SCOPE, "DDS is not configured")
        interfaces = local_interfaces(self._config.network.topology, policy)
        environment, unset = child_environment(
            env_path.parent,
            policy.local_domain,
            loopback_only=interfaces == ("127.0.0.1",),
        )
        return await self._run_local_terminal(
            "dds-shell",
            lambda: open_local(self._terminal, shell, environment, unset=unset),
        )

    async def start_transparent(self) -> str:
        raise OperationError(
            ErrorCode.POLICY_UNVERIFIED,
            "Transparent TCP is unavailable until the ordinary-user sudo/NAT gate passes",
        )

    async def stop_transparent(self) -> OpResult:
        return OpResult("Stopped")

    async def add_mapping(
        self,
        mapping: Mapping,
        *,
        reverse_policy_confirmed: bool = False,
        interactive_auth: bool = False,
        trust: bool = False,
    ) -> str:
        listen_port = mapping.listen_port or _candidate_port()
        unit_id = "mapping-" + uuid4().hex

        async def factory() -> _Owned:
            path, entry = await self._target(
                mapping.ssh_target, interactive=interactive_auth, trust=trust
            )
            try:
                handle = await start_forward(
                    path,
                    ForwardSpec(
                        mapping.direction,
                        listen_port,
                        mapping.destination_host,
                        mapping.destination_port,
                        reverse_policy_confirmed,
                    ),
                    self._terminal if interactive_auth else None,
                    trust=trust,
                )
                return _Owned("mapping", handle, target=mapping.ssh_target, entry=entry)
            except BaseException:
                if entry is not None:
                    await self._release_entry(entry)
                raise

        return await self._start(unit_id, factory)

    async def remove_mapping(self, mapping_id: str) -> OpResult:
        return await self._stop(mapping_id, expected="mapping")

    async def start_internet(
        self,
        *,
        reverse_policy_confirmed: bool,
        scope_confirmed: bool,
        interactive_auth: bool = False,
        trust: bool = False,
    ) -> str:
        intent = self._config.internet
        if intent is None:
            raise OperationError(ErrorCode.INVALID_SCOPE, "Internet is not configured")

        async def factory() -> _Owned:
            path, entry = await self._target(
                intent.target, interactive=interactive_auth, trust=trust
            )
            reverse_port = intent.listen_port or _candidate_port()
            local_port = (
                _candidate_port() if intent.mode == "direct" else int(intent.proxy_port)
            )
            spec = InternetSpec(
                intent.mode,
                local_port,
                reverse_port,
                "127.0.0.1" if intent.mode == "direct" else str(intent.proxy_host),
                reverse_policy_confirmed,
                scope_confirmed,
            )
            try:
                handle = await start_internet(
                    path,
                    spec,
                    self._terminal if interactive_auth else None,
                    trust=trust,
                )
                return _Owned("internet", handle, target=intent.target, entry=entry)
            except BaseException:
                if entry is not None:
                    await self._release_entry(entry)
                raise

        return await self._start("internet", factory)

    async def stop_internet(self) -> OpResult:
        return await self._stop("internet")

    async def _run_local_terminal(
        self, kind: str, callback: Callable[[], Awaitable[int]]
    ) -> int:
        async with self._lock:
            if self._closing:
                raise OperationError(ErrorCode.BUSY, "Session is stopping")
            task = asyncio.create_task(callback())
            self._tasks.add(task)
            self._task_kinds[task] = kind
        try:
            return await task
        finally:
            async with self._lock:
                self._tasks.discard(task)
                self._task_kinds.pop(task, None)

    async def _run_terminal(
        self,
        kind: str,
        target: str,
        callback: Callable[[SshPath], Awaitable[int]],
        *,
        trust: bool = False,
    ) -> int:
        async def run() -> int:
            path, entry = await self._target(target, interactive=True, trust=trust)
            try:
                return await callback(path)
            finally:
                if entry is not None:
                    await self._release_entry(entry)

        async with self._lock:
            if self._closing:
                raise OperationError(ErrorCode.BUSY, "Session is stopping")
            task = asyncio.create_task(run())
            self._tasks.add(task)
            self._task_kinds[task] = kind
        try:
            return await task
        finally:
            async with self._lock:
                self._tasks.discard(task)
                self._task_kinds.pop(task, None)

    async def external_shell_command(self, target: str) -> str:
        """Return a copyable independent SSH command for a configured target."""

        path, bridge = await target_paths(
            self._config.network, target, self._runtime, self._known_hosts
        )
        return build_external_shell_command(
            path, bridge if target != "bridge" else None
        )

    def internet_apt_command(self) -> str:
        """Return an explicit per-command APT proxy example for the active endpoint."""

        owned = self._units.get("internet")
        if owned is None or not isinstance(owned.handle, InternetAccess):
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Internet access is not active"
            )
        if owned.handle.reverse is None:
            raise OperationError(
                ErrorCode.INVALID_SCOPE, "Internet endpoint unavailable"
            )
        return proxy_apt_example(owned.handle.reverse.spec.listen_port)

    async def open_shell(
        self, target: str, *, proxy: bool = False, trust: bool = False
    ) -> int:
        proxy_port = None
        if proxy:
            owned = self._units.get("internet")
            if (
                owned is None
                or owned.target != target
                or not isinstance(owned.handle, InternetAccess)
                or owned.handle.reverse is None
            ):
                raise OperationError(
                    ErrorCode.INVALID_SCOPE,
                    "Proxy shell requires Internet access for the same target",
                )
            proxy_port = owned.handle.reverse.spec.listen_port
        return await self._run_terminal(
            "shell",
            target,
            lambda path: open_remote(self._terminal, path, proxy_port, trust=trust),
            trust=trust,
        )

    async def open_files(
        self, target: str, rate_kbit: int | None = None, *, trust: bool = False
    ) -> int:
        if rate_kbit is None and self._config.files is not None:
            rate_kbit = self._config.files.rate_kbit
        return await self._run_terminal(
            "files",
            target,
            lambda path: open_native(self._terminal, path, rate_kbit, trust=trust),
            trust=trust,
        )

    async def _finish_stop(self, unit_id: str, owned: _Owned) -> OpResult:
        result = replace(await self._withdraw(owned), unit_id=unit_id)
        async with self._lock:
            if self._units.get(unit_id) is owned:
                if result.cleanup is Cleanup.CONFIRMED:
                    self._units.pop(unit_id, None)
                    self._pending = [
                        item for item in self._pending if item.unit_id != unit_id
                    ]
                elif result not in self._pending:
                    self._pending.append(result)
            self._stops.pop(unit_id, None)
        return result

    async def _stop(self, unit_id: str, *, expected: str | None = None) -> OpResult:
        async with self._lock:
            task = self._stops.get(unit_id)
            if task is None:
                owned = self._units.get(unit_id)
                if owned is None:
                    return OpResult("Stopped")
                if expected is not None and owned.kind != expected:
                    raise OperationError(ErrorCode.INVALID_SCOPE, "Wrong capability id")
                task = asyncio.create_task(self._finish_stop(unit_id, owned))
                self._stops[unit_id] = task
            elif expected is not None:
                owned = self._units.get(unit_id)
                if owned is not None and owned.kind != expected:
                    raise OperationError(ErrorCode.INVALID_SCOPE, "Wrong capability id")
        return await asyncio.shield(task)

    async def close(self) -> OpResult:
        async with self._lock:
            if self._closing:
                raise OperationError(ErrorCode.BUSY, "Session is already stopping")
            self._closing = True
            starts = tuple(self._starts.values())
            tasks = tuple(self._tasks)
            monitors = tuple(self._reclaim_monitors.values())
            self._reclaim_monitors.clear()
        for task in monitors:
            task.cancel()
        await asyncio.gather(*monitors, return_exceptions=True)
        for task in starts:
            task.cancel()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*starts, *tasks, return_exceptions=True)

        cleanup = Cleanup.CONFIRMED
        for unit_id in list(self._units):
            result = await self._stop(unit_id)
            if result.cleanup is not Cleanup.CONFIRMED:
                cleanup = Cleanup.PENDING
        for entry in tuple(self._pending_entries):
            result = await self._release_entry(entry)
            if result.cleanup is not Cleanup.CONFIRMED:
                cleanup = Cleanup.PENDING
        async with self._lock:
            self._closing = False
            if self._pending or self._pending_entries:
                cleanup = Cleanup.PENDING
            elif cleanup is Cleanup.CONFIRMED:
                self._pending.clear()
        return OpResult(
            "Stopped" if cleanup is Cleanup.CONFIRMED else "Unknown",
            error_code=None
            if cleanup is Cleanup.CONFIRMED
            else ErrorCode.CLEANUP_PENDING,
            cleanup=cleanup,
        )
