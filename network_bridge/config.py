"""Strict JSON v1 persisted intent; no authorization or network side effects."""

import json
import os
import re
import stat
import tempfile
from dataclasses import fields, is_dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from types import UnionType
from typing import get_args, get_origin

from network_bridge.model import (
    Builtin,
    Config,
    DdsIntent,
    ErrorCode,
    Host,
    InternetIntent,
    OperationError,
    Profile,
    TopicRule,
)

MAX_BYTES = 1024 * 1024


def _invalid(message: str) -> OperationError:
    return OperationError(ErrorCode.INVALID_CONFIG, message, "config")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise _invalid(message)


def _pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        _require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def _constant(value: str) -> None:
    raise _invalid("Non-finite JSON number")


def _string(value: str, limit: int = 1024) -> bool:
    return (
        bool(value)
        and len(value.encode("utf-8")) <= limit
        and all(ord(c) >= 32 and not 127 <= ord(c) <= 159 for c in value)
    )


def _decode(kind: type, value: object, name: str):
    origin, args = get_origin(kind), get_args(kind)
    if origin is UnionType:
        if value is None and type(None) in args:
            return None
        return _decode(next(t for t in args if t is not type(None)), value, name)
    if origin is tuple:
        if get_origin(args[0]) is tuple:
            _require(type(value) is dict and len(value) <= 64, f"Invalid {name}")
            return tuple(
                (_name(k), _decode(get_args(args[0])[1], v, name))
                for k, v in value.items()
            )
        limit = {
            "allowlist": 1024,
            "blocklist": 1024,
            "builtin_topics": 256,
            "ranges": 256,
            "mappings": 16,
        }[name]
        _require(type(value) is list and len(value) <= limit, f"Invalid {name}")
        return tuple(_decode(args[0], item, name) for item in value)
    if is_dataclass(kind):
        _require(type(value) is dict, f"Expected object: {name}")
        schema = {f.name: f.type for f in fields(kind)}
        _require(not (value.keys() - schema.keys()), f"Unknown field in {name}")
        try:
            return kind(**{k: _decode(schema[k], v, k) for k, v in value.items()})
        except TypeError as exc:
            raise _invalid(f"Missing field in {name}") from exc
    _require(type(value) is kind, f"Invalid type: {name}")
    if kind is str:
        limit = 4096 if name in {"name", "type", "identity_file"} else 1024
        _require(_string(value, limit), f"Invalid string: {name}")
    return value


def _name(value: str) -> str:
    _require(type(value) is str and len(value) <= 64 and _string(value), "Invalid name")
    return value


def _encode(value):
    if is_dataclass(value):
        return {f.name: _encode(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, tuple):
        return [_encode(item) for item in value]
    return value


def _document(config: Config) -> dict:
    result = _encode(config)
    _require(
        len(dict(config.profiles)) == len(config.profiles), "Duplicate Profile name"
    )
    for _, profile in config.profiles:
        _require(
            len(dict(profile.remotes)) == len(profile.remotes), "Duplicate Remote name"
        )
    result["profiles"] = {
        name: {**_encode(profile), "remotes": dict(_encode(profile.remotes))}
        for name, profile in config.profiles
    }
    return result


def _port(value: int | None) -> None:
    _require(value is None or 1 <= value <= 65535, "Invalid port")


def _ip(value: str | None) -> None:
    if value is not None:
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
    return rule.type is not None and not any(c in rule.name + rule.type for c in "*?[]")


def validate_dds(d: DdsIntent) -> None:
    """Validate DDS intent independently from runtime facts."""
    d = _decode(DdsIntent, _encode(d), "dds")
    _require(
        0 <= d.lan_domain <= 232
        and 0 <= d.loopback_domain <= 232
        and d.lan_domain != d.loopback_domain,
        "Invalid DDS domains",
    )
    for ip in (d.lan_interface, d.bridge_wan_ip, d.local_wan_ip):
        _ip(ip)
    _port(d.bridge_wan_port)
    _port(d.local_wan_port)
    _require(d.filtering in {"all", "allowlist", "blocklist"}, "Invalid filtering")
    _require(d.trigger in {"reader", "any"}, "Invalid discovery trigger")
    _require(
        (d.filtering == "all" and not d.allowlist and not d.blocklist)
        or (d.filtering == "allowlist" and bool(d.allowlist))
        or (d.filtering == "blocklist" and not d.allowlist and bool(d.blocklist)),
        "Inconsistent DDS rules",
    )
    _require(
        d.history_depth is None or 1 <= d.history_depth <= 5000, "Invalid history depth"
    )
    _require(d.threads is None or 1 <= d.threads <= 16, "Invalid threads")
    _require(
        not d.reclaim
        or (
            d.trigger == "reader"
            and d.filtering == "allowlist"
            and not d.builtin_topics
            and all(_exact(r) for r in d.allowlist)
        ),
        "Invalid reclaim scope",
    )
    for b in d.builtin_topics:
        _require(
            _exact(b)
            and b.reliability in {"reliable", "best_effort"}
            and b.durability in {"volatile", "transient_local"}
            and 1 <= b.history_depth <= 5000,
            "Invalid Builtin QoS",
        )


def _profile(p: Profile) -> None:
    _require(p.topology in {"direct", "bridged"}, "Invalid topology")
    _require(
        (p.topology == "bridged") == (p.bridge is not None), "Bridge/topology mismatch"
    )
    _host(p.bridge)
    remotes = dict(p.remotes)
    _require(not (remotes.keys() & {"bridge", "local"}), "Reserved Remote name")
    for r in remotes.values():
        _ip(r.address)
        _host(r.ssh)
    targets = set(remotes)
    if p.bridge:
        targets.add("bridge")

    def target(name: str | None, ssh: bool = False) -> None:
        if name is not None:
            _require(name in targets, "Unknown target")
            if ssh and name != "bridge":
                _require(remotes[name].ssh is not None, "Target has no SSH endpoint")

    if p.dds:
        validate_dds(p.dds)
    if p.tcp:
        target(p.tcp.ssh_target, True)
        if p.bridge:
            _require(p.tcp.ssh_target in {None, "bridge"}, "Invalid transparent entry")
        elif p.tcp.ssh_target is not None:
            _require(p.tcp.ssh_target != "bridge", "Invalid Direct entry")
        for r in p.tcp.ranges:
            try:
                net = IPv4Network(r.cidr, strict=True)
            except ValueError as exc:
                raise _invalid("Invalid canonical IPv4 network") from exc
            _require(
                net.prefixlen > 0
                and not net.overlaps(IPv4Network("224.0.0.0/4"))
                and not net.overlaps(IPv4Network("255.255.255.255/32")),
                "Unsupported range",
            )
            _port(r.first_port)
            _port(r.last_port)
            _require(
                (r.first_port is None and r.last_port is None)
                or (
                    r.first_port is not None
                    and r.last_port is not None
                    and r.first_port <= r.last_port
                ),
                "Invalid port range",
            )
        for m in p.tcp.mappings:
            target(m.ssh_target, True)
            _require(m.direction in {"local", "reverse"}, "Invalid mapping direction")
            _ip(m.destination_host)
            _port(m.destination_port)
            _port(m.listen_port)
    if p.internet:
        i: InternetIntent = p.internet
        target(i.target, True)
        _require(i.mode in {"direct", "proxy"}, "Invalid Internet mode")
        _require(
            (i.mode == "direct" and i.proxy_host is None and i.proxy_port is None)
            or (
                i.mode == "proxy"
                and i.proxy_host is not None
                and i.proxy_port is not None
            ),
            "Invalid proxy address",
        )
        _ip(i.proxy_host)
        _port(i.proxy_port)
        _port(i.listen_port)
    if p.files:
        target(p.files.target, True)
        _require(p.files.rate_kbit > 0, "Invalid file rate")


def _parse(raw: dict) -> Config:
    config = _decode(Config, raw, "root")
    _require(config.schema_version == 1, "Unsupported schema version")
    _require(
        config.last_profile is None or config.last_profile in dict(config.profiles),
        "Unknown last profile",
    )
    for _, profile in config.profiles:
        _profile(profile)
    return config


def validate(config: Config) -> Config:
    """Validate programmatic intent with the same rules as persisted JSON."""
    return _parse(_document(config))


def _private_directory(path: Path) -> None:
    # Reject symlink components, but do not require ancestors such as /tmp to be private.
    _require(path.is_absolute(), "Config path must be absolute")
    for ancestor in reversed(path.parents):
        if ancestor.exists() or ancestor.is_symlink():
            _require(not ancestor.is_symlink(), "Symlink in config path")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.lstat()
    _require(
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == os.getuid()
        and not st.st_mode & 0o077,
        "Config directory must be private",
    )


def _check_file(path: Path) -> None:
    if path.exists() or path.is_symlink():
        st = path.lstat()
        _require(
            stat.S_ISREG(st.st_mode)
            and st.st_uid == os.getuid()
            and not st.st_mode & 0o077,
            "Config file must be private",
        )


def load(path: Path) -> Config:
    """Read a private configuration without creating or changing it."""
    _private_directory_existing(path.parent)
    _check_file(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            _require(
                stat.S_ISREG(st.st_mode)
                and st.st_uid == os.getuid()
                and not st.st_mode & 0o077,
                "Unsafe config file",
            )
            data = stream.read(MAX_BYTES + 1)
        _require(len(data) <= MAX_BYTES, "Config too large")
        return _parse(
            json.loads(
                data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant
            )
        )
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        raise _invalid("Cannot read valid configuration") from exc


def _private_directory_existing(path: Path) -> None:
    _require(
        path.is_absolute() and not any(p.is_symlink() for p in (path, *path.parents)),
        "Unsafe configuration path",
    )
    try:
        st = path.lstat()
    except OSError as exc:
        raise _invalid("Config directory unavailable") from exc
    _require(
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == os.getuid()
        and not st.st_mode & 0o077,
        "Config directory must be private",
    )


def save(path: Path, config: Config) -> None:
    """Validate, then atomically replace intent using a private temporary file."""
    data = (
        json.dumps(_document(validate(config)), indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    _require(len(data) <= MAX_BYTES, "Config too large")
    _private_directory(path.parent)
    _check_file(path)
    fd, temp = tempfile.mkstemp(prefix=".config-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
