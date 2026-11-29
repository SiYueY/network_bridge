"""Small keyboard-accessible forms and explicit confirmation dialogs."""

import shlex
from dataclasses import replace
from ipaddress import IPv4Address
from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, SelectionList, Static

from network_bridge.config import validate, validate_dds
from network_bridge.files import TransferSpec, validate_transfer
from network_bridge.internet import InternetSpec, validate_internet
from network_bridge.model import (
    Config,
    DdsIntent,
    ErrorCode,
    Host,
    OperationError,
    Profile,
    Remote,
    TopicRule,
)
from network_bridge.session import UnitSnapshot
from network_bridge.tcp import ForwardSpec, validate_forward


class Form(ModalScreen[dict[str, str] | None]):
    """Collect only fields required by the current operation."""

    BINDINGS = [("escape", "dismiss(None)", "Cancel")]

    def __init__(
        self,
        title: str,
        fields: tuple[tuple[str, str, str], ...],
        note: str = "",
    ) -> None:
        super().__init__()
        self.heading, self.fields, self.note = title, fields, note

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Label(self.heading, classes="dialog-title")
            if self.note:
                yield Static(self.note, markup=False)
            for index, (_, label, value) in enumerate(self.fields):
                yield Label(label, markup=False)
                yield Input(value, id=f"field-{index}")
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Continue", id="accept", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self.app.screen is not self:
            return
        if event.button.id == "cancel":
            self.dismiss(None)
        elif event.button.id == "accept":
            self.submit()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        if self.app.screen is self:
            self.submit()

    def submit(self) -> None:
        values = {
            key: self.query_one(f"#field-{i}", Input).value.strip()
            for i, (key, _, _) in enumerate(self.fields)
        }
        self.dismiss(values)


class Confirm(ModalScreen[bool]):
    """Require an explicit affirmative response; Escape always rejects."""

    BINDINGS = [("escape", "dismiss(False)", "Cancel")]

    def __init__(self, heading: str, details: str) -> None:
        super().__init__()
        self.heading, self.details = heading, details

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Label(self.heading, classes="dialog-title")
            yield Static(self.details, markup=False)
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Confirm", id="accept", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self.app.screen is not self:
            return
        self.dismiss(event.button.id == "accept")


class Details(ModalScreen[None]):
    """Read-only presentation of actual scope or status."""

    BINDINGS = [("escape", "dismiss(None)", "Close")]

    def __init__(self, heading: str, details: str) -> None:
        super().__init__()
        self.heading, self.details = heading, details

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Label(self.heading, classes="dialog-title")
            yield Static(self.details, markup=False)
            yield Button("Close", id="close")

    def on_button_pressed(self) -> None:
        self.dismiss(None)


class Topics(ModalScreen[tuple[tuple[str, str], ...] | None]):
    """Select exact observed name/type pairs; never infer endpoint identity from names."""

    BINDINGS = [("escape", "dismiss(None)", "Close")]

    def __init__(self, unit: UnitSnapshot) -> None:
        super().__init__()
        self.unit = unit
        self.chosen = set()
        self.events = {}
        for event in unit.discovery:
            self.events.setdefault((event.name, event.type), []).append(event)

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Label("Observed LAN topics")
            yield Static(
                "Discovery incomplete; observations may be missing."
                if self.unit.discovery_incomplete
                else "LAN observations, not a source-IP guarantee.",
                markup=False,
            )
            yield Input(placeholder="Filter raw topic / type", id="topic-search")
            yield SelectionList(id="topics-list")
            with Horizontal(classes="actions"):
                yield Button("Close", id="cancel")
                yield Button("Use selected", id="accept", variant="primary")

    def on_mount(self) -> None:
        self.filter("")

    def filter(self, search: str) -> None:
        items = self.query_one(SelectionList)
        items.clear_options()
        for index, pair in enumerate(self.unit.topics):
            if search.casefold() not in " ".join(pair).casefold():
                continue
            events = self.events.get(pair, ())
            readers = sum(e.kind == "reader" for e in events)
            writers = sum(e.kind == "writer" for e in events)
            qos = sorted(
                {
                    f"{k}={v}({level})"
                    for e in events
                    for k, v, level in e.qos
                    if k in {"reliability", "durability"}
                }
            )

            items.add_option(
                (
                    Text(
                        f"{pair[0]} | {pair[1]} | R:{readers} W:{writers} | LAN | {' '.join(qos)}"
                    ),
                    index,
                    index in self.chosen,
                )
            )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "topic-search":
            self.filter(event.value)

    def on_selection_list_selection_toggled(
        self, event: SelectionList.SelectionToggled
    ) -> None:
        value = event.selection.value
        if value in self.chosen:
            self.chosen.remove(value)
        else:
            self.chosen.add(value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self.app.screen is not self:
            return
        if event.button.id == "accept":
            if not self.chosen:
                self.notify("Select at least one topic.", severity="warning")
                return
            self.dismiss(tuple(self.unit.topics[i] for i in sorted(self.chosen)))
        else:
            self.dismiss(None)


def profile_fields(name: str, profile: Profile | None) -> list[tuple[str, str, str]]:
    """Render persisted intent without losing SSH identity-file quoting."""
    bridge = profile.bridge if profile else None
    entries = []
    if profile:
        for target, remote in profile.remotes:
            ssh = remote.ssh
            row = [
                target,
                remote.address,
                ssh.user if ssh else "-",
                str(ssh.port if ssh else 22),
            ]
            if ssh and ssh.identity_file:
                row.append(ssh.identity_file)
            entries.append(shlex.join(row))
    return [
        ("name", "Profile name", name),
        (
            "topology",
            "Topology: direct / bridged",
            profile.topology if profile else "direct",
        ),
        ("bridge", "Bridge IPv4", bridge.host if bridge else ""),
        ("user", "Bridge SSH user", bridge.user if bridge else ""),
        ("port", "Bridge SSH port", str(bridge.port) if bridge else "22"),
        (
            "key",
            "Bridge identity file (optional)",
            (bridge.identity_file or "") if bridge else "",
        ),
        (
            "remotes",
            "Remote entries: name IPv4 user port [identity]; separate by ; (user - = DDS only)",
            "; ".join(entries),
        ),
    ]


def profile_candidate(
    config: Config, previous: Profile | None, fields: dict[str, str]
) -> Config:
    """Parse the existing compact UI form; preserve unrelated persisted intent."""
    lexer = shlex.shlex(fields["remotes"], posix=True, punctuation_chars=";")
    lexer.whitespace_split = True
    lexer.commenters = ""
    entries: list[list[str]] = [[]]
    for token in lexer:
        if token == ";" and len(entries[-1]) >= 4:
            entries.append([])
        else:
            entries[-1].append(token)
    old_remotes = dict(previous.remotes) if previous else {}
    remotes: list[tuple[str, Remote]] = []
    for row in entries:
        if not row:
            continue
        if not 4 <= len(row) <= 5:
            raise ValueError(
                "Each Remote needs name, IPv4, user, port and optional quoted identity."
            )
        name, address, user, port, *identity = row
        address = str(IPv4Address(address))
        old = old_remotes.get(name)
        host = None
        if user != "-":
            trust_name = (
                old.ssh.host if old and old.address == address and old.ssh else address
            )
            host = Host(trust_name, user, int(port), identity[0] if identity else None)
        remotes.append((name, Remote(address, host)))
    bridge = None
    if fields["topology"] == "bridged":
        bridge = Host(
            fields["bridge"], fields["user"], int(fields["port"]), fields["key"] or None
        )
    profile = replace(
        previous or Profile("direct", ()),
        topology=fields["topology"],
        bridge=bridge,
        remotes=tuple(remotes),
    )
    profiles = dict(config.profiles)
    profiles[fields["name"]] = profile
    return validate(Config(1, tuple(profiles.items()), fields["name"]))


def choice(value: str, *allowed: str) -> str:
    """Validate a displayed finite choice without interpreting arbitrary strings."""
    if value not in allowed:
        raise ValueError("Choose " + " / ".join(allowed))
    return value


def yes(value: str) -> bool:
    return choice(value, "yes", "no") == "yes"


def _rule_text(rules: tuple[TopicRule, ...]) -> str:
    return "; ".join(
        shlex.join([rule.name] + ([rule.type] if rule.type else [])) for rule in rules
    )


def _rules(text: str) -> tuple[TopicRule, ...]:
    result = []
    for row in text.split(";"):
        words = shlex.split(row)
        if not words:
            continue
        if len(words) > 2:
            raise ValueError("Each rule needs a raw topic and optional type.")
        result.append(TopicRule(*words))
    return tuple(result)


def dds_fields(policy: DdsIntent | None, bridged: bool) -> list[tuple[str, str, str]]:
    """Keep the original form; show extra exclusions only for combined scope."""
    mixed = bool(policy and policy.allowlist and policy.blocklist)
    rules = (policy.allowlist or policy.blocklist) if policy else ()
    return [
        ("domain", "LAN Domain", str(policy.lan_domain) if policy else ""),
        ("lan", "LAN interface IPv4", policy.lan_interface if policy else ""),
        (
            "loopback",
            "Loopback Domain",
            str(policy.loopback_domain) if policy else "42",
        ),
        (
            "bwan",
            "Bridge WAN IPv4 (Bridged)",
            (policy.bridge_wan_ip or "") if policy else "",
        ),
        (
            "lwan",
            "Local WAN IPv4 (Bridged)",
            (policy.local_wan_ip or "") if policy else "",
        ),
        ("arch", "Bridge architecture: amd64 / arm64", ""),
        (
            "filter",
            "Filtering: all / allowlist / blocklist",
            policy.filtering if policy else "",
        ),
        ("rules", "Rules: raw topic [type]; separate by ;", _rule_text(rules)),
        *(
            [
                (
                    "blocked",
                    "Block rules: raw topic [type]; separate by ;",
                    _rule_text(policy.blocklist),
                )
            ]
            if mixed
            else []
        ),
        ("trigger", "reader / any", policy.trigger if policy else "reader"),
        (
            "reclaim",
            "Enable reclaim only for confirmed stable VOLATILE exact rules? yes/no",
            "no",
        ),
        ("isolated", "Confirmed isolated source and traffic budget? type yes", ""),
    ]


def dds_candidate(
    previous: DdsIntent | None, fields: dict[str, str], *, preview: bool, bridged: bool
) -> DdsIntent:
    """Convert the UI's edited intent, preserving untouched DDS QoS and limits."""
    if fields["isolated"] != "yes":
        raise ValueError("Isolation and traffic budget must be confirmed.")
    mode = fields["filter"] or ("all" if preview else "")
    choice(mode, "all", "allowlist", "blocklist")
    if bridged:
        choice(fields["arch"], "amd64", "arm64")
    rules = _rules(fields["rules"])
    exclusions = _rules(fields.get("blocked", ""))
    if mode == "allowlist" and "blocked" not in fields and previous is not None:
        # Switching a previously blocked scope to allowlist must not silently
        # discard the original exclusions. The effective scope confirmation
        # presents the retained rules before any operation is started.
        exclusions = previous.blocklist
    if mode == "blocklist":
        exclusions = tuple(dict.fromkeys((*rules, *exclusions)))
    if mode == "all" and (rules or exclusions):
        raise OperationError(
            ErrorCode.INVALID_CONFIG, "Clear all rules before selecting all"
        )
    policy = replace(
        previous or DdsIntent(int(fields["domain"]), fields["lan"]),
        lan_domain=int(fields["domain"]),
        lan_interface=fields["lan"],
        loopback_domain=int(fields["loopback"]),
        bridge_wan_ip=fields["bwan"] or None,
        local_wan_ip=fields["lwan"] or None,
        filtering=mode,
        allowlist=rules if mode == "allowlist" else (),
        blocklist=exclusions,
        trigger=fields["trigger"],
        reclaim=not preview and yes(fields["reclaim"]),
    )
    validate_dds(policy)
    return policy


def forwarding_candidate(fields: dict[str, str]) -> ForwardSpec:
    yes(fields["auth"])
    spec = ForwardSpec(
        fields["direction"],
        int(fields["listen"]),
        fields["dest"],
        int(fields["port"]),
        fields["reverse"] == "yes",
    )
    validate_forward(spec)
    return spec


def internet_candidate(fields: dict[str, str]) -> InternetSpec:
    yes(fields["auth"])
    confirmed = fields["policy"] == "yes"
    spec = InternetSpec(
        fields["mode"],
        int(fields["port"]),
        int(fields["reverse"]),
        fields["host"],
        confirmed,
        confirmed,
    )
    validate_internet(spec)
    return spec


def transfer_candidate(fields: dict[str, str], direction: str) -> TransferSpec:
    """Convert form input and reuse the backend's static intent contract."""
    yes(fields["auth"])
    spec = TransferSpec(
        Path(fields["local"]),
        fields["remote"],
        int(fields["rate"]),
        int(fields["size"]),
        int(fields["space"]),
        fields["stable"] == "yes",
        overwrite=yes(fields["overwrite"]),
        hardlink_confirmed=fields["link"] == "yes",
        resume=yes(fields["resume"]),
    )
    validate_transfer(spec, direction)
    return spec
