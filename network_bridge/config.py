"""Single YAML configuration with strict schema validation and atomic saves."""

from __future__ import annotations

import copy
import hashlib
import os
import re
import stat
import tempfile
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass, fields, is_dataclass
from fnmatch import fnmatchcase
from ipaddress import IPv4Address
from pathlib import Path
from types import UnionType
from typing import TypeVar, cast, get_args, get_origin, get_type_hints

from ruamel.yaml import YAML
from ruamel.yaml.events import DocumentStartEvent

from network_bridge.model import (
    Builtin,
    Config,
    DdsIntent,
    ErrorCode,
    FileIntent,
    Host,
    InternetIntent,
    NetworkConfig,
    OperationError,
    TcpIntent,
    TopicRule,
)
from network_bridge.transparent import scope_bounds

MAX_BYTES = 1024 * 1024
MAX_DEPTH = 32
T = TypeVar("T")


@dataclass(frozen=True)
class FileStamp:
    """Observed file identity plus the round-trip document used for safe saves."""

    path: Path
    device: int
    inode: int
    mtime_ns: int
    size: int
    digest: str
    document: object


def default_path() -> Path:
    root = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
    return root / "network-bridge" / "config.yaml"


def _invalid(message: str) -> OperationError:
    return OperationError(ErrorCode.INVALID_CONFIG, message, "config")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise _invalid(message)


def _yaml() -> YAML:
    yaml = YAML(typ="rt", pure=True)
    yaml.allow_duplicate_keys = False
    yaml.preserve_quotes = True
    yaml.width = 100
    return yaml


def _scan_yaml(text: str) -> None:
    """Reject unsupported YAML graph features before object construction."""

    try:
        events = list(_yaml().parse(text))
    except Exception as exc:
        raise _invalid("Cannot parse YAML configuration") from exc
    documents = 0
    for event in events:
        if isinstance(event, DocumentStartEvent):
            documents += 1
            if event.version is not None and tuple(event.version) != (1, 2):
                raise _invalid("Only YAML 1.2 is supported")
        if getattr(event, "anchor", None) is not None:
            raise _invalid("YAML anchors and aliases are not supported")
        if getattr(event, "tag", None) is not None:
            raise _invalid("Explicit YAML tags are not supported")
        if type(event).__name__ == "AliasEvent":
            raise _invalid("YAML anchors and aliases are not supported")
    _require(documents == 1, "Exactly one YAML document is required")


def _plain(value: object, depth: int = 0) -> object:
    _require(depth <= MAX_DEPTH, "Configuration nesting is too deep")
    if value is None or type(value) in {str, int, bool}:
        return value
    if isinstance(value, MappingABC):
        result: dict[str, object] = {}
        for key, item in value.items():
            _require(type(key) is str, "Configuration keys must be strings")
            _require(key not in result, "Duplicate YAML key")
            result[key] = _plain(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_plain(item, depth + 1) for item in value]
    raise _invalid("Unsupported YAML value type")


def _decode(kind: type[T], value: object, name: str) -> T:
    origin, args = get_origin(kind), get_args(kind)
    if origin is UnionType:
        if value is None and type(None) in args:
            return cast(T, None)
        choices = [item for item in args if item is not type(None)]
        _require(len(choices) == 1, f"Unsupported schema union: {name}")
        return _decode(choices[0], value, name)
    if origin is tuple:
        if get_origin(args[0]) is tuple:
            _require(type(value) is dict, f"Expected mapping: {name}")
            entry_args = get_args(args[0])
            return cast(
                T,
                tuple(
                    (_name(key), _decode(entry_args[1], item, name))
                    for key, item in value.items()
                ),
            )
        _require(type(value) is list, f"Expected list: {name}")
        return cast(T, tuple(_decode(args[0], item, name) for item in value))
    if is_dataclass(kind):
        _require(type(value) is dict, f"Expected object: {name}")
        hints = get_type_hints(kind)
        schema = {field.name: hints[field.name] for field in fields(kind)}
        _require(not (value.keys() - schema.keys()), f"Unknown field in {name}")
        try:
            return kind(
                **{key: _decode(schema[key], item, key) for key, item in value.items()}
            )
        except TypeError as exc:
            raise _invalid(f"Missing field in {name}") from exc
    _require(type(value) is kind, f"Invalid type: {name}")
    if kind is str:
        _require(_string(value), f"Invalid string: {name}")
    return cast(T, value)


def _name(value: str) -> str:
    _require(
        type(value) is str and 1 <= len(value) <= 64 and _string(value), "Invalid name"
    )
    return value


def _string(value: str) -> bool:
    return bool(value) and all(
        ord(char) >= 32 and not 127 <= ord(char) <= 159 for char in value
    )


def _encode(value: object) -> object:
    if is_dataclass(value):
        result = {
            field.name: _encode(getattr(value, field.name)) for field in fields(value)
        }
        if isinstance(value, NetworkConfig):
            result["remotes"] = {
                name: _encode(remote) for name, remote in value.remotes
            }
        return result
    if isinstance(value, tuple):
        return [_encode(item) for item in value]
    return value


def _document(config: Config) -> dict[str, object]:
    return cast(dict[str, object], _encode(config))


def _port(value: int | None) -> None:
    _require(
        value is None or (type(value) is int and 1 <= value <= 65535), "Invalid port"
    )


def _ip(value: str | None) -> None:
    if value is None:
        return
    try:
        IPv4Address(value)
    except ValueError as exc:
        raise _invalid("Invalid IPv4 address") from exc


def _host(host: Host | None) -> None:
    if host is None:
        return
    _require(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host.host) is not None
        and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", host.user) is not None,
        "Invalid SSH host/user",
    )
    _port(host.port)
    _require(
        host.identity_file is None or Path(host.identity_file).is_absolute(),
        "Identity path must be absolute",
    )


def _exact(rule: TopicRule | Builtin) -> bool:
    return (
        type(rule.name) is str
        and type(rule.type) is str
        and _string(rule.name)
        and _string(rule.type)
        and not any(char in rule.name + rule.type for char in "*?[]")
    )


def _topic_rule(rule: TopicRule) -> None:
    _require(type(rule.name) is str and _string(rule.name), "Invalid DDS topic rule")
    _require(
        rule.type is None or (type(rule.type) is str and _string(rule.type)),
        "Invalid DDS topic type",
    )


def _matches(rule: TopicRule, builtin: Builtin) -> bool:
    return fnmatchcase(builtin.name, rule.name) and (
        rule.type is None or fnmatchcase(builtin.type, rule.type)
    )


def validate_dds(intent: DdsIntent) -> None:
    _require(
        type(intent.lan_domain) is int
        and type(intent.loopback_domain) is int
        and 0 <= intent.lan_domain <= 232
        and 0 <= intent.loopback_domain <= 232
        and intent.lan_domain != intent.loopback_domain,
        "Invalid DDS domains",
    )
    for ip in (intent.lan_interface, intent.bridge_wan_ip, intent.local_wan_ip):
        _ip(ip)
    _port(intent.bridge_wan_port)
    _port(intent.local_wan_port)
    _require(intent.filtering in {"all", "allowlist", "blocklist"}, "Invalid filtering")
    _require(intent.trigger in {"reader", "any"}, "Invalid discovery trigger")
    for rule in (*intent.allowlist, *intent.blocklist):
        _topic_rule(rule)
    _require(
        (intent.filtering == "all" and not intent.allowlist and not intent.blocklist)
        or (intent.filtering == "allowlist" and bool(intent.allowlist))
        or (
            intent.filtering == "blocklist"
            and not intent.allowlist
            and bool(intent.blocklist)
        ),
        "Inconsistent DDS rules",
    )
    _require(
        intent.history_depth is None
        or (type(intent.history_depth) is int and intent.history_depth > 0),
        "Invalid history depth",
    )
    _require(
        intent.threads is None or (type(intent.threads) is int and intent.threads > 0),
        "Invalid threads",
    )
    _require(
        not intent.reclaim
        or (
            intent.trigger == "reader"
            and intent.filtering == "allowlist"
            and not intent.builtin_topics
            and all(_exact(rule) for rule in intent.allowlist)
        ),
        "Invalid reclaim scope",
    )
    for builtin in intent.builtin_topics:
        _require(
            _exact(builtin)
            and builtin.reliability in {"reliable", "best_effort"}
            and builtin.durability in {"volatile", "transient_local"}
            and type(builtin.history_depth) is int
            and builtin.history_depth > 0
            and all(
                value is None or type(value) is bool
                for value in (builtin.keyed, builtin.partitions, builtin.ownership)
            ),
            "Invalid Builtin QoS",
        )
        allowed = (
            intent.filtering == "all"
            or (
                intent.filtering == "allowlist"
                and any(_matches(rule, builtin) for rule in intent.allowlist)
            )
            or (
                intent.filtering == "blocklist"
                and not any(_matches(rule, builtin) for rule in intent.blocklist)
            )
        )
        blocked = any(_matches(rule, builtin) for rule in intent.blocklist)
        _require(
            allowed and not blocked, "Builtin topic is outside the authorized scope"
        )


def _target(
    network: NetworkConfig, name: str | None, *, require_ssh: bool = False
) -> None:
    if name is None:
        return
    remotes = dict(network.remotes)
    if name == "bridge":
        _require(
            network.topology == "bridged" and network.bridge is not None,
            "Unknown target",
        )
        return
    _require(name in remotes, "Unknown target")
    if require_ssh:
        _require(remotes[name].ssh is not None, "Target has no SSH endpoint")


def _validate_config(config: Config) -> None:
    _require(config.schema_version == 1, "Unsupported schema version")
    network = config.network
    _require(network.topology in {"direct", "bridged"}, "Invalid topology")
    _require(
        (network.topology == "bridged") == (network.bridge is not None),
        "Bridge/topology mismatch",
    )
    _host(network.bridge)
    _require(
        len(dict(network.remotes)) == len(network.remotes), "Duplicate Remote name"
    )
    remotes = dict(network.remotes)
    _require(not (remotes.keys() & {"bridge", "local"}), "Reserved Remote name")
    for remote in remotes.values():
        _ip(remote.address)
        _host(remote.ssh)

    if config.dds is not None:
        validate_dds(config.dds)
    if config.tcp is not None:
        tcp: TcpIntent = config.tcp
        _target(network, tcp.ssh_target, require_ssh=True)
        if network.topology == "bridged":
            _require(tcp.ssh_target in {None, "bridge"}, "Invalid transparent entry")
        elif tcp.ranges:
            _require(
                tcp.ssh_target not in {None, "bridge"},
                "Direct transparent entry required",
            )
        for scope in tcp.ranges:
            try:
                scope_bounds(scope)
            except OperationError as exc:
                raise _invalid("Unsupported transparent range") from exc
        for mapping in tcp.mappings:
            _target(network, mapping.ssh_target, require_ssh=True)
            _require(
                mapping.direction in {"local", "reverse"}, "Invalid mapping direction"
            )
            _ip(mapping.destination_host)
            _port(mapping.destination_port)
            _port(mapping.listen_port)
    if config.internet is not None:
        internet: InternetIntent = config.internet
        _target(network, internet.target, require_ssh=True)
        _require(internet.mode in {"direct", "proxy"}, "Invalid Internet mode")
        _require(
            (
                internet.mode == "direct"
                and internet.proxy_host is None
                and internet.proxy_port is None
            )
            or (
                internet.mode == "proxy"
                and internet.proxy_host is not None
                and internet.proxy_port is not None
            ),
            "Invalid proxy address",
        )
        _ip(internet.proxy_host)
        _port(internet.proxy_port)
        _port(internet.listen_port)
    if config.files is not None:
        files: FileIntent = config.files
        _target(network, files.target, require_ssh=True)
        _require(files.rate_kbit is None or files.rate_kbit > 0, "Invalid file rate")


def _parse(raw: object) -> Config:
    config = _decode(Config, raw, "root")
    _validate_config(config)
    return config


def validate(config: Config) -> Config:
    """Validate a programmatic Config with the same strict schema as YAML input."""

    parsed = _parse(_document(config))
    _require(parsed == config, "Configuration normalization changed its value")
    return config


def _check_no_symlink_ancestors(path: Path) -> None:
    for parent in path.parents:
        if parent == Path("/"):
            break
        if parent.is_symlink():
            raise _invalid("Unsafe config directory")


def _check_parent(path: Path) -> None:
    _require(path.is_absolute(), "Configuration path must be absolute")
    parent = path.parent
    _check_no_symlink_ancestors(path)
    try:
        info = parent.lstat()
    except OSError as exc:
        raise _invalid("Config directory unavailable") from exc
    _require(
        stat.S_ISDIR(info.st_mode)
        and not stat.S_ISLNK(info.st_mode)
        and info.st_uid in {0, os.getuid()}
        and not info.st_mode & 0o022,
        "Unsafe config directory",
    )


def _ensure_default_parent(path: Path) -> None:
    if path != default_path().expanduser().absolute():
        return
    parent = path.parent
    if parent.exists() or parent.is_symlink():
        return
    missing: list[Path] = []
    current = parent
    while not current.exists() and not current.is_symlink():
        missing.append(current)
        current = current.parent
    if current.is_symlink():
        raise _invalid("Unsafe config directory")
    for directory in reversed(missing):
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        try:
            info = directory.lstat()
        except OSError as exc:
            raise _invalid("Cannot create private config directory") from exc
        _require(
            stat.S_ISDIR(info.st_mode)
            and not stat.S_ISLNK(info.st_mode)
            and info.st_uid == os.getuid()
            and not info.st_mode & 0o077,
            "Unsafe private config directory",
        )


def _read(path: Path) -> tuple[bytes, os.stat_result]:
    _check_parent(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            _require(
                stat.S_ISREG(info.st_mode)
                and info.st_uid in {0, os.getuid()}
                and not info.st_mode & 0o022
                and info.st_nlink == 1,
                "Unsafe config file",
            )
            data = stream.read(MAX_BYTES + 1)
    except (OSError, OperationError) as exc:
        if isinstance(exc, OperationError):
            raise
        raise _invalid("Cannot read configuration") from exc
    _require(len(data) <= MAX_BYTES, "Config too large")
    return data, info


def _stamp(
    path: Path, data: bytes, info: os.stat_result, document: object
) -> FileStamp:
    return FileStamp(
        path=path,
        device=info.st_dev,
        inode=info.st_ino,
        mtime_ns=info.st_mtime_ns,
        size=info.st_size,
        digest=hashlib.sha256(data).hexdigest(),
        document=document,
    )


def load(path: Path) -> tuple[Config, FileStamp]:
    """Read one YAML file without changing it."""

    path = path.expanduser().absolute()
    data, info = _read(path)
    try:
        text = data.decode("utf-8")
        _scan_yaml(text)
        document = _yaml().load(text)
        raw = _plain(document)
        config = _parse(raw)
    except (UnicodeError, RecursionError, OperationError):
        raise
    except Exception as exc:
        raise _invalid("Cannot read valid configuration") from exc
    return config, _stamp(path, data, info, document)


def _same_file(path: Path, baseline: FileStamp) -> bool:
    if path != baseline.path:
        return False
    try:
        data, info = _read(path)
    except OperationError:
        return False
    return (
        info.st_dev == baseline.device
        and info.st_ino == baseline.inode
        and info.st_mtime_ns == baseline.mtime_ns
        and info.st_size == baseline.size
        and hashlib.sha256(data).hexdigest() == baseline.digest
    )


def _merge_document(target: object, source: object) -> object:
    if isinstance(target, MappingABC) and type(source) is dict:
        for key in list(target.keys()):
            if key not in source:
                del target[key]
        for key, value in source.items():
            if key in target:
                target[key] = _merge_document(target[key], value)
            else:
                target[key] = copy.deepcopy(value)
        return target
    if isinstance(target, list) and type(source) is list:
        target[:] = copy.deepcopy(source)
        return target
    return copy.deepcopy(source)


def _render(config: Config, baseline: FileStamp | None) -> bytes:
    plain = _document(validate(config))
    document = (
        _merge_document(copy.deepcopy(baseline.document), plain)
        if baseline is not None
        else plain
    )
    from io import StringIO

    buffer = StringIO()
    _yaml().dump(document, buffer)
    data = buffer.getvalue().encode("utf-8")
    _require(len(data) <= MAX_BYTES, "Config too large")
    return data


def _atomic_write(path: Path, data: bytes) -> bool:
    """Replace one config file; return whether directory durability was confirmed."""

    _ensure_default_parent(path)
    _check_parent(path)
    fd = -1
    temporary = ""
    replaced = False
    try:
        fd, temporary = tempfile.mkstemp(prefix=".network-bridge-", dir=path.parent)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            fd = -1
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        replaced = True
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return True
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        if temporary:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        if replaced:
            return False
        raise _invalid("Cannot persist configuration") from exc


def save(
    path: Path,
    config: Config,
    *,
    baseline: FileStamp | None = None,
    source: FileStamp | None = None,
) -> FileStamp:
    """Save or Save As with source round-trip data and target conflict protection."""

    path = path.expanduser().absolute()
    _ensure_default_parent(path)
    source_stamp = source
    if source_stamp is None and baseline is not None and baseline.path == path:
        source_stamp = baseline
    if source_stamp is not None:
        _require(
            _same_file(source_stamp.path, source_stamp), "Source configuration changed"
        )

    exists = path.exists() or path.is_symlink()
    if exists:
        _require(
            baseline is not None
            and baseline.path == path
            and _same_file(path, baseline),
            "Configuration changed or target already exists",
        )
    else:
        _require(baseline is None, "Configuration target changed")

    data = _render(config, source_stamp)
    durable = _atomic_write(path, data)
    try:
        saved, stamp = load(path)
    except OperationError as exc:
        if not durable:
            raise OperationError(
                ErrorCode.PERSISTENCE_UNCERTAIN,
                "Configuration replacement occurred but final disk state is unreadable",
                "config",
            ) from exc
        raise
    expected = validate(config)
    if saved != expected:
        if not durable:
            raise OperationError(
                ErrorCode.PERSISTENCE_UNCERTAIN,
                "Configuration replacement occurred but final disk content differs",
                "config",
            )
        raise _invalid("Saved configuration verification failed")
    if not durable:
        raise OperationError(
            ErrorCode.PERSISTENCE_UNCERTAIN,
            "Configuration content is present but directory durability is unconfirmed",
            "config",
        )
    return stamp
