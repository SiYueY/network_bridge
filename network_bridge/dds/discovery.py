"""Version-specific bounded DDS Router Echo directory."""

import logging
import re
from dataclasses import dataclass
from time import monotonic

from network_bridge.model import ErrorCode, OperationError

logger = logging.getLogger(__name__)

MAX_LINE = 64 * 1024
MAX_ENDPOINTS = 10000
_GUID = re.compile(
    r"(?:[0-9a-fA-F]{1,2}\.){11}[0-9a-fA-F]{1,2}\|(?:[0-9a-fA-F]{1,2}\.){3}[0-9a-fA-F]{1,2}"
)
_QOS = re.compile(r"([a-zA-Z_]+)\(Fuzzy\{Level\(([A-Z_]+)\) ([^{};]+)\}\)")


@dataclass(frozen=True)
class DiscoveryEvent:
    """One validated native endpoint observation, including raw topic and QoS."""

    added: bool
    guid: str
    kind: str
    name: str
    type: str
    participant: str
    qos: tuple[tuple[str, str, str], ...]
    specific_qos: str


def _invalid() -> OperationError:
    return OperationError(ErrorCode.ECHO_INCOMPLETE, "Unrecognized Echo event")


def _fields(value: str) -> list[str]:
    fields, stack, start = [], [], 0
    for index, char in enumerate(value):
        if char in "{(":
            stack.append(char)
        elif char in "})":
            if not stack or stack.pop() != {"}": "{", ")": "("}[char]:
                raise _invalid()
        elif char == ";" and not stack:
            fields.append(value[start:index])
            start = index + 1
    if stack:
        raise _invalid()
    return fields + [value[start:]]


def parse_line(line: bytes) -> DiscoveryEvent | None:
    """Parse only known native event prefixes, rejecting ambiguous fields."""
    prefix = b"New endpoint discovered: "
    removed = b"Endpoint removed: "
    if not line.startswith((prefix, removed)):
        return None
    if len(line) > MAX_LINE:
        raise _invalid()
    try:
        text = line.decode("utf-8", errors="strict").rstrip("\r\n")
    except UnicodeError as exc:
        raise _invalid() from exc
    if any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in text):
        raise _invalid()
    added = line.startswith(prefix)
    body = text[len(prefix if added else removed) :]
    if not body.startswith("Endpoint{") or not body.endswith("}."):
        raise _invalid()
    fields = _fields(body[len("Endpoint{") : -2])
    if len(fields) != 6:
        raise _invalid()
    guid, kind, topic, specific, state, participant = fields
    if (
        not _GUID.fullmatch(guid)
        or kind not in {"reader", "writer"}
        or state != ("Active" if added else "Inactive")
        or not participant
        or not topic.startswith("Topic{")
        or not topic.endswith("}")
        or not specific.startswith("SpecificEndpointQoS{")
        or not specific.endswith("}")
    ):
        raise _invalid()
    parts = _fields(topic[6:-1])
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise _invalid()
    name, type_name, data = parts
    if any(c in name + type_name for c in "{}();"):
        raise _invalid()
    match = re.fullmatch(r"TopicQoS\{(.*)\}\(payload::[^()]+\)", data)
    if match is None:
        raise _invalid()
    qos = []
    for item in _fields(match[1]):
        field = _QOS.fullmatch(item)
        if field:
            key, level, value = field.groups()
            qos.append(
                (key, value, level if level in {"SET", "DEFAULT"} else "UNKNOWN")
            )
        else:
            qos.append(("unknown", item, "UNKNOWN"))
    return DiscoveryEvent(
        added, guid, kind, name, type_name, participant, tuple(qos), specific
    )


class Directory:
    """Consume stdout without routing discovery events through a lossy log ring."""

    def __init__(
        self,
        generation: str,
        participants: frozenset[str],
        *,
        reclaim_allowed: frozenset[tuple[str, str]] | None = None,
        reclaim_participants: frozenset[str] = frozenset(),
    ) -> None:
        self.generation = generation
        self.participants = participants
        self.endpoints: dict[tuple[str, str], DiscoveryEvent] = {}
        self.non_volatile_seen: set[tuple[str, str, str]] = set()
        self.incomplete = False
        self.protocol_incomplete = False
        self.reclaim_violation = False
        self._reclaim_allowed = reclaim_allowed
        self._reclaim_participants = reclaim_participants
        self.last_event: float | None = None
        self._buffer = bytearray()
        self._discard = False

    def set_reclaim_guard(
        self,
        allowed: frozenset[tuple[str, str]],
        participants: frozenset[str],
    ) -> None:
        """Bind the selected exact rule set to all observed and future QoS events."""

        self._reclaim_allowed = allowed
        self._reclaim_participants = participants
        self.reclaim_violation = any(
            participant in participants and (name, type_name) in allowed
            for participant, name, type_name in self.non_volatile_seen
        ) or any(
            event.participant in participants
            and (event.name, event.type) in allowed
            and ("durability", "VOLATILE", "SET") not in event.qos
            for event in self.endpoints.values()
        )

    def _mark_incomplete(self) -> None:
        if not self.incomplete:
            logger.warning("DDS discovery integrity lost")
            self.incomplete = True
        self.protocol_incomplete = True

    def feed(self, data: bytes) -> None:
        """Consume every complete LF-delimited record; EOF invalidates the directory."""
        if not data:
            self.incomplete = True  # Normal EOF also invalidates prior observations.
            return
        for piece in data.splitlines(keepends=True):
            # splitlines recognizes non-LF separators; only LF ends a native record.
            self._append(piece)

    def _append(self, piece: bytes) -> None:
        end = piece.endswith(b"\n")
        if not self._discard:
            if len(self._buffer) + len(piece) > MAX_LINE:
                self._buffer.clear()
                self._discard = True
                self._mark_incomplete()
            else:
                self._buffer.extend(piece)
        if end:
            if not self._discard:
                self._apply(bytes(self._buffer))
            self._buffer.clear()
            self._discard = False

    def _apply(self, line: bytes) -> None:
        try:
            event = parse_line(line)
            if event is None:
                return
            if event.participant not in self.participants:
                raise _invalid()
            key = (event.participant, event.guid)
            if event.added:
                if key not in self.endpoints and len(self.endpoints) >= MAX_ENDPOINTS:
                    raise _invalid()
                self.endpoints[key] = event
                if ("durability", "VOLATILE", "SET") not in event.qos:
                    observed = (event.participant, event.name, event.type)
                    if observed not in self.non_volatile_seen:
                        if len(self.non_volatile_seen) >= MAX_ENDPOINTS:
                            self._mark_incomplete()
                            return
                        self.non_volatile_seen.add(observed)
                    if (
                        self._reclaim_allowed is not None
                        and event.participant in self._reclaim_participants
                        and (event.name, event.type) in self._reclaim_allowed
                    ):
                        self.reclaim_violation = True
            elif self.endpoints.pop(key, None) is None:
                raise _invalid()
            self.last_event = monotonic()
        except OperationError:
            self._mark_incomplete()

    def source_topics(self) -> tuple[tuple[str, str], ...]:
        return tuple(
            sorted(
                {
                    (e.name, e.type)
                    for e in self.endpoints.values()
                    if e.participant == "lan"
                }
            )
        )


def volatile_scope(
    directory: Directory,
    allowed: frozenset[tuple[str, str]],
    participants: frozenset[str],
    *,
    require_all: bool = False,
    allow_eof: bool = False,
) -> bool:
    """Require explicit SET VOLATILE QoS for every relevant observed endpoint."""
    if (
        directory.protocol_incomplete
        or (directory.incomplete and not allow_eof)
        or directory.reclaim_violation
        or not allowed
    ):
        return False
    if any(
        participant in participants and (name, type_name) in allowed
        for participant, name, type_name in directory.non_volatile_seen
    ):
        return False
    observed: set[tuple[str, str]] = set()
    for event in directory.endpoints.values():
        topic = (event.name, event.type)
        if event.participant in participants and topic in allowed:
            observed.add(topic)
            if ("durability", "VOLATILE", "SET") not in event.qos:
                return False
    return not require_all or observed == allowed
