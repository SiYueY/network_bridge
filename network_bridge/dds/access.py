"""Owned DDS Router access. The caller supplies a confirmed, isolated scope."""

import asyncio
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from network_bridge.dds.configuration import generate_configs
from network_bridge.dds.discovery import Directory
from network_bridge.model import Cleanup, DdsIntent, ErrorCode, OperationError, OpResult
from network_bridge.network import addresses
from network_bridge.process import Child, run, spawn, terminate
from network_bridge.recovery import RiskJournal, atomic_private_write, private_directory

_ARTIFACTS = {
    "x86_64": (
        "ddsrouter-2.3.0-humble-amd64.AppImage",
        "beabaef0cf0e008aa34c199ba4304e7f495bdbd795a83db55368d09c08dfc2f4",
    ),
    "aarch64": (
        "ddsrouter-2.3.0-humble-arm64.AppImage",
        "66c2722ce906a016eb0458c3bf38f007df9bc1f21becea27b8604414886c80f1",
    ),
}


def artifact_path(directory: Path, machine: str | None = None) -> Path:
    """Select the pinned artifact for a local machine or explicit Bridge architecture."""
    machine = platform.machine() if machine is None else machine
    candidate = _ARTIFACTS.get(
        {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    )
    if candidate is None:
        raise OperationError(
            ErrorCode.UNSUPPORTED_PLATFORM, "Unsupported Router architecture"
        )
    return directory / candidate[0]


def verify_artifact(path: Path, machine: str) -> str:
    """Check the fixed, previously recorded candidate, not an arbitrary binary."""
    candidate = _ARTIFACTS.get(machine)
    if candidate is None or path.name != candidate[0] or not path.is_absolute():
        raise OperationError(ErrorCode.ARTIFACT_INVALID, "Unsupported Router artifact")
    try:
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or not info.st_mode & stat.S_IXUSR:
                raise OperationError(
                    ErrorCode.ARTIFACT_INVALID, "Router is not executable"
                )
            digest = hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    except OSError as exc:
        raise OperationError(
            ErrorCode.ARTIFACT_INVALID, "Router artifact unavailable"
        ) from exc
    if digest.hexdigest() != candidate[1]:
        raise OperationError(ErrorCode.ARTIFACT_INVALID, "Router digest mismatch")
    return candidate[1]


def _group_pids(group: int) -> set[int]:
    pids = set()
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
            if int(fields[2]) == group:
                pids.add(int(path.name))
        except (OSError, ValueError, IndexError):
            continue
    return pids


def socket_addresses(raw: bytes, pids: set[int]) -> set[tuple[str, int]]:
    result = set()
    for line in raw.decode("utf-8", "strict").splitlines():
        if not pids.intersection(int(p) for p in re.findall(r"pid=(\d+)", line)):
            continue
        parts = line.split()
        if len(parts) < 5:
            raise OperationError(ErrorCode.PATH_UNKNOWN, "Malformed socket facts")
        address, port = parts[3].rsplit(":", 1)
        if port.isdecimal():
            result.add((address, int(port)))
    return result


def bindings_match(raw: bytes, pids: set[int], configuration: str) -> bool:
    sockets = socket_addresses(raw, pids)
    if not sockets:
        return False
    participants = json.loads(configuration)["participants"]
    allowed = {ip for p in participants for ip in p.get("whitelist-interfaces", [])}
    # Fast DDS 2.x also binds the native multicast receive address.
    if any(ip not in allowed | {"239.255.0.1"} for ip, _ in sockets):
        return False
    for participant in participants:
        if participant["kind"] == "local":
            base = 7400 + 250 * participant["domain"]
            ip = participant["whitelist-interfaces"][0]
            if not any(a == ip and base <= port < base + 250 for a, port in sockets):
                return False
        elif participant["kind"] == "wan":
            for listener in participant["listening-addresses"]:
                if (listener["ip"], listener["port"]) not in sockets:
                    return False
    return True


def _clean_work(work: Path) -> None:
    # Only after group shutdown: AppImage can leave its private extraction tree.
    tmp = work / "tmp"
    if work.is_symlink() or tmp.is_symlink():
        raise OSError("Unexpected symlink in owned work directory")
    for item in tmp.iterdir() if tmp.exists() else ():
        if (
            not re.fullmatch(r"appimage_extracted_[a-f0-9]+", item.name)
            or item.is_symlink()
            or not item.is_dir()
            or item.stat().st_uid != os.getuid()
        ):
            raise OSError("Unexpected entry in Router extraction directory")
        shutil.rmtree(item)
    if tmp.exists():
        tmp.rmdir()
    (work / "router.yaml").unlink(missing_ok=True)
    for name in ("env.sh", "udp.xml"):
        (work / name).unlink(missing_ok=True)
    work.rmdir()


@dataclass
class DirectAccess:
    """Own a local Router group, discovery directory and private runtime files."""

    child: Child
    directory: Directory
    work: Path
    preview: bool
    cleaned: bool = False
    journal: RiskJournal | None = None
    unit_id: str = ""

    def is_alive(self) -> bool:
        return not self.cleaned and self.child.is_alive()

    async def stop(self) -> OpResult:
        """Revoke the native Router before its AppImage wrapper when possible."""
        if self.cleaned:
            return OpResult("Stopped")
        loop = asyncio.get_running_loop()
        process = self.child.process
        if process.returncode is None and hasattr(os, "pidfd_open"):
            for pid in _group_pids(process.pid):
                fd = None
                try:
                    fd = os.pidfd_open(pid)
                    exe = Path(os.readlink(f"/proc/{pid}/exe"))
                    if exe.name != "ddsrouter" or not exe.is_relative_to(
                        self.work / "tmp"
                    ):
                        continue
                    if os.getpgid(pid) != process.pid:
                        continue
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                    try:
                        await asyncio.wait_for(process.wait(), 5)
                    except asyncio.TimeoutError:
                        pass
                    break
                except (
                    ProcessLookupError,
                    FileNotFoundError,
                    PermissionError,
                    OSError,
                ):
                    continue
                finally:
                    if fd is not None:
                        os.close(fd)
        result = await terminate(self.child, loop.time() + 7)
        if result.cleanup is not Cleanup.CONFIRMED:
            return result
        try:
            if self.work.exists() or self.work.is_symlink():
                _clean_work(self.work)
            if self.journal is not None:
                self.journal.finish(self.unit_id, "process")
            self.cleaned = True
        except (OSError, OperationError):
            return OpResult(
                "Unknown",
                error_code=ErrorCode.CLEANUP_PENDING,
                cleanup=Cleanup.PENDING,
                retained_artifacts=(str(self.work),),
            )
        return result


async def start_direct(
    policy: DdsIntent,
    artifact: Path,
    runtime: Path,
    *,
    preview: bool,
    source_isolated: bool,
    budget_confirmed: bool,
    stable_volatile: bool = False,
    journal: RiskJournal | None = None,
    unit_id: str = "",
) -> DirectAccess:
    """Start the direct Router only after explicit external scope confirmation."""
    if not source_isolated or not budget_confirmed:
        raise OperationError(
            ErrorCode.CONFIRMATION_REQUIRED, "Confirm source isolation and budget"
        )
    # Reclaim requires a live verified QoS contract, not a persisted checkbox.
    configs = generate_configs(
        "direct", policy, preview=preview, stable_volatile=stable_volatile
    )
    configuration = configs.local
    if configuration is None:
        raise OperationError(ErrorCode.INVALID_SCOPE, "Missing direct config")
    return await start_local_config(
        configuration, artifact, runtime, preview, journal=journal, unit_id=unit_id
    )


async def start_local_config(
    configuration: str,
    artifact: Path,
    runtime: Path,
    preview: bool,
    *,
    journal: RiskJournal | None = None,
    unit_id: str = "",
) -> DirectAccess:
    """Start a generated local Router and verify its actual configured bindings."""
    participants = json.loads(configuration)["participants"]
    ips = {a.address for a in await addresses() if a.up}
    required = {ip for p in participants for ip in p.get("whitelist-interfaces", [])}
    if not required <= ips:
        raise OperationError(ErrorCode.PATH_UNKNOWN, "Required interface is not active")
    digest = await asyncio.to_thread(verify_artifact, artifact, platform.machine())
    private_directory(runtime)
    work = Path(tempfile.mkdtemp(prefix="dds-", dir=runtime))
    try:
        (work / "tmp").mkdir(mode=0o700)
        atomic_private_write(work / "router.yaml", configuration.encode())
    except OSError as exc:
        try:
            _clean_work(work)
        except OSError:
            raise OperationError(
                ErrorCode.CLEANUP_PENDING, "Local staging retained: " + str(work)
            ) from exc
        raise OperationError(
            ErrorCode.START_FAILED, "Local Router configuration unavailable"
        ) from exc
    directory = Directory(
        work.name, frozenset(p["name"] for p in participants if p["kind"] != "echo")
    )
    env = {**os.environ, "APPIMAGE_EXTRACT_AND_RUN": "1", "TMPDIR": str(work / "tmp")}
    child = None
    loop = asyncio.get_running_loop()
    recorded = False
    try:
        if journal is not None:
            journal.begin(
                unit_id,
                "process",
                {"work": str(work), "artifact_sha256": digest},
                "Local",
            )
            recorded = True
        child = await spawn(
            (str(artifact), "-c", str(work / "router.yaml")),
            env,
            stdout_consumer=directory.feed,
        )
        handle = DirectAccess(
            child, directory, work, preview, journal=journal, unit_id=unit_id
        )
        deadline = loop.time() + 15
        while loop.time() < deadline and child.process.returncode is None:
            if b"DDS Router running." in child.stdout:
                facts = await run(
                    ("/usr/bin/ss", "-H", "-u", "-a", "-n", "-p"),
                    min(deadline, loop.time() + 3),
                )
                if (
                    not facts.timeout
                    and not facts.truncated
                    and facts.returncode == 0
                    and bindings_match(
                        facts.stdout, _group_pids(child.process.pid), configuration
                    )
                ):
                    if journal is not None:
                        group = child.process.pid
                        leader = (
                            Path(f"/proc/{group}/stat")
                            .read_text()
                            .rsplit(")", 1)[1]
                            .split()
                        )
                        native = []
                        for pid in _group_pids(group):
                            try:
                                exe = Path(os.readlink(f"/proc/{pid}/exe"))
                                if exe.name == "ddsrouter" and exe.is_relative_to(
                                    work / "tmp"
                                ):
                                    start = (
                                        Path(f"/proc/{pid}/stat")
                                        .read_text()
                                        .rsplit(")", 1)[1]
                                        .split()[19]
                                    )
                                    native.append(
                                        {
                                            "pid": pid,
                                            "starttime": start,
                                            "executable": str(exe),
                                        }
                                    )
                            except OSError:
                                continue
                        if len(native) != 1:
                            raise OperationError(
                                ErrorCode.PATH_UNKNOWN,
                                "Router native identity unavailable",
                            )
                        journal.owned(
                            unit_id,
                            "process",
                            {
                                "work": str(work),
                                "uid": os.getuid(),
                                "pid": group,
                                "starttime": leader[19],
                                "boot_id": journal.boot_id,
                                "executable": str(artifact),
                                "artifact_sha256": digest,
                                "native": native[0],
                            },
                        )
                    return handle
            await asyncio.sleep(0.1)
        raise OperationError(
            ErrorCode.START_FAILED, "Router startup or binding not verified"
        )
    except BaseException:
        if child is not None:
            result = await DirectAccess(
                child,
                directory,
                work,
                preview,
                journal=journal if recorded else None,
                unit_id=unit_id,
            ).stop()
            if result.cleanup is not Cleanup.CONFIRMED:
                raise OperationError(
                    ErrorCode.CLEANUP_PENDING,
                    "Router cleanup not confirmed: " + str(work),
                ) from None
        else:
            _clean_work(work)
            if recorded:
                journal.finish(unit_id, "process")
        raise
