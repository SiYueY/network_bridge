"""Immutable persisted intent and operation results."""

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Literal


class ErrorCode(str, Enum):
    BUSY = "BUSY"
    INVALID_CONFIG = "INVALID_CONFIG"
    UNSUPPORTED_PLATFORM = "UNSUPPORTED_PLATFORM"
    MISSING_DEPENDENCY = "MISSING_DEPENDENCY"
    INVALID_SCOPE = "INVALID_SCOPE"
    CONFIRMATION_REQUIRED = "CONFIRMATION_REQUIRED"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    HOST_KEY_UNTRUSTED = "HOST_KEY_UNTRUSTED"
    AUTH_FAILED = "AUTH_FAILED"
    PATH_UNREACHABLE = "PATH_UNREACHABLE"
    PATH_UNKNOWN = "PATH_UNKNOWN"
    NETWORK_CONFLICT = "NETWORK_CONFLICT"
    PORT_IN_USE = "PORT_IN_USE"
    POLICY_UNVERIFIED = "POLICY_UNVERIFIED"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    ARTIFACT_INVALID = "ARTIFACT_INVALID"
    START_FAILED = "START_FAILED"
    NATIVE_EXIT = "NATIVE_EXIT"
    TIMEOUT = "TIMEOUT"
    SSH_LOST = "SSH_LOST"
    ECHO_INCOMPLETE = "ECHO_INCOMPLETE"
    PATH_UNSAFE = "PATH_UNSAFE"
    SPACE_UNVERIFIED = "SPACE_UNVERIFIED"
    VERIFY_FAILED = "VERIFY_FAILED"
    COMMIT_UNSUPPORTED = "COMMIT_UNSUPPORTED"
    COMMIT_UNKNOWN = "COMMIT_UNKNOWN"
    CANCELED = "CANCELED"
    CLEANUP_PENDING = "CLEANUP_PENDING"
    CLEANUP_CONFLICT = "CLEANUP_CONFLICT"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class Cleanup(str, Enum):
    CONFIRMED = "Confirmed"
    PENDING = "Pending"
    CONFLICT = "Conflict"


class OperationError(Exception):
    """Expected failure at an actual operation boundary."""

    def __init__(self, code: ErrorCode, message: str, phase: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.phase = phase


if TYPE_CHECKING:
    from network_bridge.dds.access import DirectAccess
    from network_bridge.dds.bridge import BridgedAccess
    from network_bridge.internet import InternetAccess
    from network_bridge.tcp import Forward


class StartupCleanupError(OperationError):
    """A failed native startup still has a concrete owner for withdrawal."""

    def __init__(
        self, owner: "DirectAccess | BridgedAccess | Forward | InternetAccess"
    ) -> None:
        super().__init__(
            ErrorCode.CLEANUP_PENDING, "Native startup withdrawal unconfirmed"
        )
        self.owner = owner


OperationState = Literal[
    "Ready",
    "Selected",
    "Stopped",
    "Failed",
    "Canceled",
    "Exited",
    "Committed",
    "Unknown",
]
UnitState = Literal[
    "Starting",
    "Ready",
    "Stopping",
    "Stopped",
    "Failed",
    "Unknown",
    "Running",
    "Finishing",
]
SessionState = Literal["Idle", "Active", "Stopping"]
CommitState = Literal["not_committed", "committed", "unknown"]
VerificationState = Literal["not_verified", "verified", "mismatch"]


@dataclass(frozen=True)
class OpResult:
    """Operation outcome; business success and cleanup evidence are independent."""

    state: OperationState
    request_id: str = ""
    session_id: str = ""
    unit_id: str | None = None
    error_code: ErrorCode | None = None
    message: str = ""
    evidence: tuple[str, ...] = ()
    cleanup: Cleanup = Cleanup.CONFIRMED
    retained_artifacts: tuple[str, ...] = ()
    commit: CommitState | None = None
    verification: VerificationState | None = None


@dataclass(frozen=True)
class Host:
    """SSH identity and port, distinct from the selected network address."""

    host: str
    user: str
    port: int = 22
    identity_file: str | None = None


@dataclass(frozen=True)
class Remote:
    """A target network address with optional SSH access identity."""

    address: str
    ssh: Host | None = None


@dataclass(frozen=True)
class TopicRule:
    """Native raw DDS topic and optional type match."""

    name: str
    type: str | None = None


@dataclass(frozen=True)
class Builtin:
    """Explicit static DDS topic and QoS contract."""

    name: str
    type: str
    reliability: str
    durability: str
    history_depth: int
    keyed: bool | None = None
    partitions: bool | None = None
    ownership: bool | None = None


@dataclass(frozen=True)
class DdsIntent:
    """Persisted DDS policy; never implies permission to start traffic."""

    lan_domain: int
    lan_interface: str
    loopback_domain: int = 42
    bridge_wan_ip: str | None = None
    local_wan_ip: str | None = None
    bridge_wan_port: int = 11666
    local_wan_port: int = 11777
    filtering: str = "all"
    allowlist: tuple[TopicRule, ...] = ()
    blocklist: tuple[TopicRule, ...] = ()
    trigger: str = "reader"
    reclaim: bool = False
    builtin_topics: tuple[Builtin, ...] = ()
    history_depth: int | None = None
    threads: int | None = None


@dataclass(frozen=True)
class Range:
    """IPv4 CIDR and optional inclusive TCP port range."""

    cidr: str
    first_port: int | None = None
    last_port: int | None = None


@dataclass(frozen=True)
class Mapping:
    """Persisted directional TCP mapping intent."""

    direction: str
    ssh_target: str
    destination_host: str
    destination_port: int
    listen_port: int | None = None


@dataclass(frozen=True)
class TcpIntent:
    """Persisted transparent scope and independent mappings."""

    ssh_target: str | None = None
    ranges: tuple[Range, ...] = ()
    mappings: tuple[Mapping, ...] = ()


@dataclass(frozen=True)
class InternetIntent:
    """Persisted HTTP proxy intent."""

    target: str
    mode: str
    listen_port: int | None = None
    proxy_host: str | None = None
    proxy_port: int | None = None


@dataclass(frozen=True)
class FileIntent:
    """Persisted transfer rate and target defaults."""

    rate_kbit: int
    target: str | None = None


@dataclass(frozen=True)
class Profile:
    """Named topology data; live resources do not belong here."""

    topology: str
    remotes: tuple[tuple[str, Remote], ...]
    bridge: Host | None = None
    dds: DdsIntent | None = None
    tcp: TcpIntent | None = None
    internet: InternetIntent | None = None
    files: FileIntent | None = None


@dataclass(frozen=True)
class Config:
    """Versioned immutable configuration; mapping order is retained."""

    schema_version: int
    profiles: tuple[tuple[str, Profile], ...]
    last_profile: str | None = None
