"""Small explicit dialogs for the production TUI.

These widgets edit concrete Config fields and return user choices. They do not
create a second configuration model or perform native operations.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    Input,
    Label,
    OptionList,
    Select,
    Static,
    TabbedContent,
    TabPane,
    TextArea,
)

from network_bridge.model import (
    Config,
    DdsIntent,
    FileIntent,
    Host,
    InternetIntent,
    Mapping,
    NetworkConfig,
    Range,
    Remote,
    TcpIntent,
    TopicRule,
)


@dataclass(frozen=True)
class ConfirmResult:
    confirmed: bool
    trust: bool = False


@dataclass(frozen=True)
class TargetResult:
    target: str
    trust: bool


@dataclass(frozen=True)
class MappingResult:
    index: int
    confirm_reverse: bool
    trust: bool
    mapping: Mapping | None = None


@dataclass(frozen=True)
class SettingsResult:
    action: str
    path: Path
    config: Config | None = None
    replace_target: bool = False


def _integer(value: str, name: str, *, optional: bool = False) -> int | None:
    value = value.strip()
    if optional and not value:
        return None
    try:
        number = int(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    return number


def _render_host(host: Host | None) -> tuple[str, str, str, str]:
    if host is None:
        return "", "", "22", ""
    return host.host, host.user, str(host.port), host.identity_file or ""


def _host(host: str, user: str, port: str, identity: str) -> Host:
    return Host(
        host.strip(),
        user.strip(),
        int(_integer(port, "SSH port")),
        identity.strip() or None,
    )


def _render_rules(rules: tuple[TopicRule, ...]) -> str:
    return "\n".join(
        rule.name if rule.type is None else f"{rule.name} | {rule.type}"
        for rule in rules
    )


def _parse_rules(text: str) -> tuple[TopicRule, ...]:
    rules = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        fields = [item.strip() for item in raw.split("|", 1)]
        rules.append(
            TopicRule(fields[0], fields[1] if len(fields) == 2 and fields[1] else None)
        )
    return tuple(rules)


def _render_ranges(ranges: tuple[Range, ...]) -> str:
    return "\n".join(
        " | ".join(
            (
                item.cidr,
                "" if item.first_port is None else str(item.first_port),
                "" if item.last_port is None else str(item.last_port),
            )
        )
        for item in ranges
    )


def _parse_ranges(text: str) -> tuple[Range, ...]:
    result = []
    for line_number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        fields = [item.strip() for item in raw.split("|")]
        if len(fields) != 3:
            raise ValueError(f"TCP range line {line_number} needs CIDR | first | last.")
        result.append(
            Range(
                fields[0],
                _integer(fields[1], "first port", optional=True),
                _integer(fields[2], "last port", optional=True),
            )
        )
    return tuple(result)


def _render_mappings(mappings: tuple[Mapping, ...]) -> str:
    return "\n".join(
        " | ".join(
            (
                item.direction,
                item.ssh_target,
                item.destination_host,
                str(item.destination_port),
                "" if item.listen_port is None else str(item.listen_port),
            )
        )
        for item in mappings
    )


def _parse_mappings(text: str) -> tuple[Mapping, ...]:
    result = []
    for line_number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        fields = [item.strip() for item in raw.split("|")]
        if len(fields) != 5:
            raise ValueError(
                f"Mapping line {line_number} needs direction | target | "
                "destination IPv4 | destination port | listen port."
            )
        result.append(
            Mapping(
                fields[0],
                fields[1],
                fields[2],
                int(_integer(fields[3], "destination port")),
                _integer(fields[4], "listen port", optional=True),
            )
        )
    return tuple(result)


class ConfirmDialog(ModalScreen[ConfirmResult]):
    def __init__(
        self,
        title: str,
        message: str,
        *,
        confirm_label: str = "Confirm",
        trust: bool = False,
    ) -> None:
        super().__init__()
        self.title_text = title
        self.message = message
        self.confirm_label = confirm_label
        self.show_trust = trust

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.title_text, classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                yield Static(self.message, classes="dialog-message")
                yield Checkbox(
                    "Allow native OpenSSH to ask about a new Host Key",
                    id="confirm-trust",
                    value=False,
                    classes="" if self.show_trust else "hidden",
                )
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button(self.confirm_label, id="confirm")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(ConfirmResult(False))
        elif event.button.id == "confirm":
            trust = (
                self.query_one("#confirm-trust", Checkbox).value
                if self.show_trust
                else False
            )
            self.dismiss(ConfirmResult(True, trust))


class ChoiceDialog(ModalScreen[str | None]):
    def __init__(self, title: str, choices: tuple[tuple[str, str], ...]) -> None:
        super().__init__()
        self.title_text = title
        self.choices = choices

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.title_text, classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                yield OptionList(
                    *(label for label, _ in self.choices), id="choice-list"
                )
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Select", id="select")

    def _selected(self) -> str | None:
        index = self.query_one("#choice-list", OptionList).highlighted
        if index is None or not 0 <= index < len(self.choices):
            return None
        return self.choices[index][1]

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        elif event.button.id == "select":
            self.dismiss(self._selected())

    def on_option_list_option_selected(self, _event: OptionList.OptionSelected) -> None:
        self.dismiss(self._selected())


class TopicListDialog(ModalScreen[None]):
    def __init__(
        self, topics: tuple[tuple[str, str], ...], *, incomplete: bool
    ) -> None:
        super().__init__()
        self.topics = topics
        self.incomplete = incomplete

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static("Discovered DDS Topics", classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                yield Static(
                    "Discovery incomplete; this list is not authoritative."
                    if self.incomplete
                    else f"{len(self.topics)} source Topic/Type pair(s)."
                )
                for name, type_name in self.topics:
                    yield Static(f"{name}  |  {type_name}", classes="dialog-message")
            with Horizontal(classes="actions"):
                yield Button("Close", id="close")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "close":
            self.dismiss(None)


class TopicSelectionDialog(ModalScreen[tuple[TopicRule, ...] | None]):
    def __init__(
        self,
        topics: tuple[tuple[str, str], ...],
        selected: tuple[TopicRule, ...] = (),
        *,
        incomplete: bool = False,
    ) -> None:
        super().__init__()
        self.topics = topics
        self.selected = {(item.name, item.type) for item in selected}
        self.incomplete = incomplete

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static("Select DDS Topics", classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                yield Static(
                    "Choose exact Topic/Type pairs. This replaces existing DDS rules."
                )
                if self.incomplete:
                    yield Static(
                        "Discovery is incomplete; this list cannot be used to build Access."
                    )
                elif not self.topics:
                    yield Static("No source Topics discovered yet.")
                for index, (name, type_name) in enumerate(self.topics):
                    yield Checkbox(
                        f"{name}  |  {type_name}",
                        value=(name, type_name) in self.selected,
                        id=f"topic-{index}",
                    )
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button(
                    "Use Selected",
                    id="use",
                    disabled=self.incomplete or not self.topics,
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        elif event.button.id == "use":
            selected = tuple(
                TopicRule(name, type_name)
                for index, (name, type_name) in enumerate(self.topics)
                if self.query_one(f"#topic-{index}", Checkbox).value
            )
            self.dismiss(selected)


class TargetDialog(ModalScreen[TargetResult | None]):
    def __init__(self, title: str, targets: tuple[str, ...]) -> None:
        super().__init__()
        self.title_text = title
        self.targets = targets

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.title_text, classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                yield Select(
                    ((name, name) for name in self.targets),
                    allow_blank=False,
                    value=self.targets[0] if self.targets else Select.NULL,
                    id="target-select",
                )
                yield Checkbox(
                    "First use: let native OpenSSH ask about a new Host Key",
                    id="target-trust",
                )
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Open", id="open")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        if event.button.id == "open":
            value = self.query_one("#target-select", Select).value
            if value is Select.NULL:
                return
            self.dismiss(
                TargetResult(
                    str(value),
                    self.query_one("#target-trust", Checkbox).value,
                )
            )


class MappingDialog(ModalScreen[MappingResult | None]):
    def __init__(self, mappings: tuple[Mapping, ...]) -> None:
        super().__init__()
        self.mappings = mappings

    def compose(self) -> ComposeResult:
        options = []
        for index, mapping in enumerate(self.mappings, 1):
            listen = "auto" if mapping.listen_port is None else str(mapping.listen_port)
            options.append(
                (
                    f"{index}. {mapping.direction} {listen} → "
                    f"{mapping.destination_host}:{mapping.destination_port} via "
                    f"{mapping.ssh_target}",
                    index,
                )
            )
        with Vertical(classes="dialog"):
            yield Static("TCP Port Mapping", classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                yield Select(
                    options,
                    allow_blank=False,
                    value=1 if options else Select.NULL,
                    id="mapping-select",
                )
                yield Checkbox(
                    "Confirm trusted remote loopback policy for reverse mapping",
                    id="mapping-reverse",
                )
                yield Checkbox(
                    "First use: let native OpenSSH ask about a new Host Key",
                    id="mapping-trust",
                )
                yield Static(
                    "Transparent TCP remains unavailable until the ordinary-user "
                    "sudo/NAT gate passes."
                )
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Start", id="start")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        if event.button.id == "start":
            value = self.query_one("#mapping-select", Select).value
            if value is Select.NULL:
                return
            self.dismiss(
                MappingResult(
                    int(value),
                    self.query_one("#mapping-reverse", Checkbox).value,
                    self.query_one("#mapping-trust", Checkbox).value,
                )
            )


class HostDialog(ModalScreen[Host | None]):
    def __init__(
        self,
        title: str,
        host: Host | None = None,
        *,
        editable: bool = True,
        details: str = "",
    ) -> None:
        super().__init__()
        self.title_text = title
        self.host = host
        self.editable = editable
        self.details = details

    def compose(self) -> ComposeResult:
        host, user, port, identity = _render_host(self.host)
        with Vertical(classes="dialog"):
            yield Static(self.title_text, classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                if self.editable:
                    yield Label("SSH host")
                    yield Input(host, placeholder="hostname or IPv4", id="host-name")
                    yield Label("SSH user")
                    yield Input(user, placeholder="user", id="host-user")
                    yield Label("SSH port")
                    yield Input(port, placeholder="22", id="host-port")
                    yield Label("Identity file (optional)")
                    yield Input(
                        identity, placeholder="/absolute/key", id="host-identity"
                    )
                else:
                    yield Static(self.details, classes="dialog-message")
            yield Static("", id="host-error")
            with Horizontal(classes="actions"):
                yield Button("Cancel" if self.editable else "Close", id="cancel")
                if self.editable:
                    yield Button("Save", id="save")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        elif event.button.id == "save":
            try:
                self.dismiss(
                    _host(
                        self.query_one("#host-name", Input).value,
                        self.query_one("#host-user", Input).value,
                        self.query_one("#host-port", Input).value,
                        self.query_one("#host-identity", Input).value,
                    )
                )
            except ValueError as exc:
                self.query_one("#host-error", Static).update(str(exc))


class RemoteDialog(ModalScreen[tuple[tuple[str, Remote], ...] | None]):
    NEW = "__new__"

    def __init__(
        self,
        network: NetworkConfig,
        selected_name: str | None = None,
    ) -> None:
        super().__init__()
        self.remotes = dict(network.remotes)
        self.selected_name = (
            selected_name
            if selected_name in self.remotes
            else next(iter(self.remotes), self.NEW)
        )

    def _fields(self, name: str) -> tuple[str, str, str, str, str, str]:
        remote = self.remotes.get(name)
        if remote is None:
            return "", "", "", "", "22", ""
        host, user, port, identity = _render_host(remote.ssh)
        return name, remote.address, host, user, port, identity

    def compose(self) -> ComposeResult:
        names = tuple(self.remotes)
        selected = self.selected_name
        options = [(name, name) for name in names] + [("New Remote", self.NEW)]
        name, address, ssh_host, ssh_user, ssh_port, identity = self._fields(selected)
        with Vertical(classes="dialog"):
            yield Static("Remote Target", classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                yield Label("Select an existing Remote or create a new one")
                yield Select(
                    options, value=selected, allow_blank=False, id="remote-select"
                )
                yield Label("Remote name")
                yield Input(name, placeholder="robot", id="remote-name")
                yield Label("Business IPv4 address")
                yield Input(address, placeholder="192.0.2.20", id="remote-address")
                yield Label("SSH host / user / port / identity (optional)")
                yield Input(ssh_host, placeholder="SSH host", id="remote-ssh-host")
                yield Input(ssh_user, placeholder="SSH user", id="remote-ssh-user")
                yield Input(ssh_port, placeholder="22", id="remote-ssh-port")
                yield Input(
                    identity,
                    placeholder="/absolute/key (optional)",
                    id="remote-identity",
                )
                yield Static(
                    "Leave all SSH fields blank when this Remote has no SSH endpoint."
                )
            yield Static("", id="remote-error")
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Delete", id="delete")
                yield Button("Save Remote", id="save-remote")

    def _load_selected(self, name: str) -> None:
        remote = self.remotes.get(name)
        self.query_one("#remote-name", Input).value = "" if remote is None else name
        self.query_one("#remote-address", Input).value = (
            "" if remote is None else remote.address
        )
        host, user, port, identity = _render_host(
            None if remote is None else remote.ssh
        )
        self.query_one("#remote-ssh-host", Input).value = host
        self.query_one("#remote-ssh-user", Input).value = user
        self.query_one("#remote-ssh-port", Input).value = port
        self.query_one("#remote-identity", Input).value = identity

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "remote-select":
            self.selected_name = str(event.value)
            self._load_selected(self.selected_name)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        action = event.button.id
        if action == "cancel":
            self.dismiss(None)
            return
        if action == "delete":
            if self.selected_name == self.NEW or self.selected_name not in self.remotes:
                self.query_one("#remote-error", Static).update(
                    "Select an existing Remote."
                )
                return
            self.remotes.pop(self.selected_name)
            self.dismiss(tuple(self.remotes.items()))
            return
        if action == "save-remote":
            name = self.query_one("#remote-name", Input).value.strip()
            address = self.query_one("#remote-address", Input).value.strip()
            ssh_host = self.query_one("#remote-ssh-host", Input).value.strip()
            ssh_user = self.query_one("#remote-ssh-user", Input).value.strip()
            ssh_port = self.query_one("#remote-ssh-port", Input).value.strip()
            identity = self.query_one("#remote-identity", Input).value.strip()
            try:
                if not name or not address:
                    raise ValueError(
                        "Remote name and business IPv4 address are required."
                    )
                ssh = None
                if any((ssh_host, ssh_user, identity)) or ssh_port not in {"", "22"}:
                    if not ssh_host or not ssh_user:
                        raise ValueError(
                            "SSH host and user are both required when SSH is configured."
                        )
                    ssh = _host(ssh_host, ssh_user, ssh_port or "22", identity)
                if self.selected_name != self.NEW and self.selected_name != name:
                    self.remotes.pop(self.selected_name, None)
                self.remotes[name] = Remote(address, ssh)
                self.dismiss(tuple(self.remotes.items()))
            except ValueError as exc:
                self.query_one("#remote-error", Static).update(str(exc))


class TemporaryMappingDialog(ModalScreen[MappingResult | None]):
    def __init__(self, targets: tuple[str, ...]) -> None:
        super().__init__()
        self.targets = targets

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static("Temporary TCP Mapping", classes="dialog-title")
            with VerticalScroll(classes="dialog-body"):
                yield Static(
                    "Temporary only: this mapping is not written to the YAML configuration."
                )
                yield Label("Direction")
                yield Select(
                    (
                        ("Local forward (-L)", "local"),
                        ("Reverse forward (-R)", "reverse"),
                    ),
                    value="local",
                    allow_blank=False,
                    id="temporary-direction",
                )
                yield Label("SSH target")
                yield Select(
                    ((target, target) for target in self.targets),
                    value=self.targets[0] if self.targets else Select.NULL,
                    allow_blank=False,
                    id="temporary-target",
                )
                yield Label("Destination IPv4")
                yield Input(placeholder="127.0.0.1", id="temporary-destination")
                yield Label("Destination port")
                yield Input(placeholder="e.g. 8080", id="temporary-destination-port")
                yield Label("Local listen port (optional; auto if empty)")
                yield Input(placeholder="auto", id="temporary-listen-port")
                yield Checkbox(
                    "Confirm trusted remote loopback policy for reverse mapping",
                    id="temporary-reverse",
                )
                yield Checkbox(
                    "First use: let native OpenSSH ask about a new Host Key",
                    id="temporary-trust",
                )
            yield Static("", id="temporary-error")
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Start", id="start")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        if event.button.id != "start":
            return
        try:
            direction = str(self.query_one("#temporary-direction", Select).value)
            target = self.query_one("#temporary-target", Select).value
            if target is Select.NULL:
                raise ValueError("Select an SSH target.")
            destination = self.query_one("#temporary-destination", Input).value.strip()
            destination_port = _integer(
                self.query_one("#temporary-destination-port", Input).value,
                "Destination port",
            )
            listen_port = _integer(
                self.query_one("#temporary-listen-port", Input).value,
                "Listen port",
                optional=True,
            )
            mapping = Mapping(
                direction,
                str(target),
                destination,
                int(destination_port),
                listen_port,
            )
            self.dismiss(
                MappingResult(
                    0,
                    self.query_one("#temporary-reverse", Checkbox).value,
                    self.query_one("#temporary-trust", Checkbox).value,
                    mapping,
                )
            )
        except (ValueError, TypeError) as exc:
            self.query_one("#temporary-error", Static).update(str(exc))


class SettingsDialog(ModalScreen[SettingsResult | None]):
    def __init__(
        self,
        path: Path,
        config: Config,
        *,
        initial_tab: str = "general",
        local_ips: tuple[str, ...] = (),
    ) -> None:
        super().__init__()
        self.path = path
        self.config = config
        self.network = config.network
        self.initial_tab = initial_tab
        self.local_ips = local_ips
        self._filtering = config.dds.filtering if config.dds else "all"

    def compose(self) -> ComposeResult:
        network = self.network
        dds = self.config.dds
        tcp = self.config.tcp
        internet = self.config.internet
        files = self.config.files

        with Vertical(classes="dialog settings-dialog"):
            yield Static("Settings", classes="dialog-title")
            with TabbedContent(initial=self.initial_tab, classes="dialog-body"):
                with TabPane("General", id="general"):
                    with VerticalScroll(classes="settings-scroll"):
                        yield Label("Configuration file")
                        yield Input(str(self.path), id="settings-path")
                        yield Checkbox(
                            "Replace an existing valid target for Save As",
                            id="settings-replace",
                        )
                        yield Static(
                            "Load/Reload never connects. Save validates the complete Config "
                            "before replacing the file."
                        )
                with TabPane("Network", id="network-settings"):
                    with VerticalScroll(classes="settings-scroll"):
                        yield Label("Topology")
                        yield Select(
                            (("Direct", "direct"), ("Bridged", "bridged")),
                            value=network.topology,
                            allow_blank=False,
                            id="topology",
                        )
                        yield Label("Local")
                        yield Button("View Local (read-only)", id="network-local")
                        yield Button(
                            "Edit Bridge SSH",
                            id="network-bridge",
                            classes="" if network.topology == "bridged" else "hidden",
                        )
                        yield Button("Manage Remote targets", id="network-remotes")
                        yield Checkbox(
                            "Confirm removing Bridge configuration when switching to Direct",
                            id="confirm-direct",
                            classes=("" if network.topology == "bridged" else "hidden"),
                        )
                with TabPane("Bridge", id="bridge-settings"):
                    with VerticalScroll(classes="settings-scroll"):
                        yield Label("DDS")
                        yield Checkbox(
                            "Configured", value=dds is not None, id="dds-enabled"
                        )
                        yield Input(
                            str(dds.lan_domain if dds else 90),
                            placeholder="LAN domain",
                            id="dds-lan-domain",
                        )
                        yield Input(
                            dds.lan_interface if dds else "",
                            placeholder="LAN interface IPv4",
                            id="dds-lan-interface",
                        )
                        yield Input(
                            str(dds.local_domain if dds else 42),
                            placeholder="Local domain",
                            id="dds-local-domain",
                        )
                        yield Input(
                            dds.local_interface or "" if dds else "",
                            placeholder=(
                                "Local DDS IPv4 (blank=auto; 127.0.0.1=loopback-only)"
                            ),
                            id="dds-local-interface",
                        )
                        with Vertical(
                            id="dds-bridged-fields",
                            classes="" if network.topology == "bridged" else "hidden",
                        ):
                            yield Label("Bridged WAN")
                            yield Input(
                                dds.bridge_wan_ip or "" if dds else "",
                                placeholder="Bridge WAN IPv4",
                                id="dds-bridge-wan-ip",
                            )
                            yield Input(
                                dds.local_wan_ip or "" if dds else "",
                                placeholder="Local WAN IPv4",
                                id="dds-local-wan-ip",
                            )
                            yield Input(
                                str(dds.bridge_wan_port if dds else 11666),
                                placeholder="Bridge WAN port",
                                id="dds-bridge-wan-port",
                            )
                            yield Input(
                                str(dds.local_wan_port if dds else 11777),
                                placeholder="Local WAN port",
                                id="dds-local-wan-port",
                            )
                        yield Select(
                            (
                                ("All", "all"),
                                ("Allowlist", "allowlist"),
                                ("Blocklist", "blocklist"),
                            ),
                            value=dds.filtering if dds else "all",
                            allow_blank=False,
                            id="dds-filtering",
                        )
                        yield Select(
                            (("Reader", "reader"), ("Any", "any")),
                            value=dds.trigger if dds else "reader",
                            allow_blank=False,
                            id="dds-trigger",
                        )
                        yield Checkbox(
                            "Reclaim unused entities",
                            value=dds.reclaim if dds else False,
                            id="dds-reclaim",
                        )
                        yield Input(
                            ""
                            if dds is None or dds.history_depth is None
                            else str(dds.history_depth),
                            placeholder="history depth (optional)",
                            id="dds-history-depth",
                        )
                        yield Input(
                            ""
                            if dds is None or dds.threads is None
                            else str(dds.threads),
                            placeholder="threads (optional)",
                            id="dds-threads",
                        )
                        yield Label("Allowlist: name | optional type")
                        yield TextArea(
                            _render_rules(dds.allowlist) if dds else "",
                            id="dds-allowlist",
                        )
                        yield Label("Blocklist: name | optional type")
                        yield TextArea(
                            _render_rules(dds.blocklist) if dds else "",
                            id="dds-blocklist",
                        )
                        yield Static(
                            "Explicit Built-in Topic QoS remains preserved from YAML and is "
                            "not expanded into another editor."
                        )

                        yield Label("TCP")
                        yield Checkbox(
                            "Configured", value=tcp is not None, id="tcp-enabled"
                        )
                        yield Input(
                            tcp.ssh_target or "" if tcp else "",
                            placeholder="transparent SSH target (optional)",
                            id="tcp-ssh-target",
                        )
                        yield Label("Ranges: CIDR | first_port | last_port")
                        yield TextArea(
                            _render_ranges(tcp.ranges) if tcp else "", id="tcp-ranges"
                        )
                        yield Label(
                            "Mappings: direction | target | destination IPv4 | "
                            "destination port | listen port"
                        )
                        yield TextArea(
                            _render_mappings(tcp.mappings) if tcp else "",
                            id="tcp-mappings",
                        )

                        yield Label("Internet")
                        yield Checkbox(
                            "Configured",
                            value=internet is not None,
                            id="internet-enabled",
                        )
                        yield Input(
                            internet.target if internet else "",
                            placeholder="target",
                            id="internet-target",
                        )
                        yield Select(
                            (("Direct", "direct"), ("Existing proxy", "proxy")),
                            value=internet.mode if internet else "direct",
                            allow_blank=False,
                            id="internet-mode",
                        )
                        yield Input(
                            ""
                            if internet is None or internet.listen_port is None
                            else str(internet.listen_port),
                            placeholder="remote loopback port (auto if empty)",
                            id="internet-listen-port",
                        )
                        yield Input(
                            internet.proxy_host or "" if internet else "",
                            placeholder="existing proxy IPv4",
                            id="internet-proxy-host",
                        )
                        yield Input(
                            ""
                            if internet is None or internet.proxy_port is None
                            else str(internet.proxy_port),
                            placeholder="existing proxy port",
                            id="internet-proxy-port",
                        )

                        yield Label("Files")
                        yield Checkbox(
                            "Configured", value=files is not None, id="files-enabled"
                        )
                        yield Input(
                            files.target or "" if files else "",
                            placeholder="default target (optional)",
                            id="files-target",
                        )
                        yield Input(
                            ""
                            if files is None or files.rate_kbit is None
                            else str(files.rate_kbit),
                            placeholder="rate kbit/s (optional)",
                            id="files-rate",
                        )
                        yield Static(
                            "Shell has no separate persisted settings; it uses Network SSH targets."
                        )
            yield Static("", id="settings-error")
            with Horizontal(classes="actions"):
                yield Button("Load", id="settings-load")
                yield Button("Reload", id="settings-reload")
                yield Button("Save", id="settings-save")
                yield Button("Save As", id="settings-save-as")
                yield Button("Cancel", id="settings-cancel")

    def _candidate(self) -> Config:
        topology = str(self.query_one("#topology", Select).value)
        network = self.network
        bridge = network.bridge if topology == "bridged" else None
        if topology == "bridged" and bridge is None:
            raise ValueError(
                "Configure the Bridge SSH endpoint before selecting Bridged."
            )
        if (
            network.topology == "bridged"
            and topology == "direct"
            and not self.query_one("#confirm-direct", Checkbox).value
        ):
            raise ValueError("Confirm Bridge removal before switching to Direct.")
        candidate_network = NetworkConfig(topology, network.remotes, bridge)

        dds = None
        if self.query_one("#dds-enabled", Checkbox).value:
            original = self.config.dds
            base = original or DdsIntent(
                int(
                    _integer(
                        self.query_one("#dds-lan-domain", Input).value, "LAN domain"
                    )
                ),
                self.query_one("#dds-lan-interface", Input).value.strip(),
            )
            dds = replace(
                base,
                lan_domain=int(
                    _integer(
                        self.query_one("#dds-lan-domain", Input).value, "LAN domain"
                    )
                ),
                lan_interface=self.query_one("#dds-lan-interface", Input).value.strip(),
                local_domain=int(
                    _integer(
                        self.query_one("#dds-local-domain", Input).value,
                        "Local domain",
                    )
                ),
                local_interface=self.query_one(
                    "#dds-local-interface", Input
                ).value.strip()
                or None,
                bridge_wan_ip=self.query_one("#dds-bridge-wan-ip", Input).value.strip()
                or None,
                local_wan_ip=self.query_one("#dds-local-wan-ip", Input).value.strip()
                or None,
                bridge_wan_port=int(
                    _integer(
                        self.query_one("#dds-bridge-wan-port", Input).value,
                        "Bridge WAN port",
                    )
                ),
                local_wan_port=int(
                    _integer(
                        self.query_one("#dds-local-wan-port", Input).value,
                        "Local WAN port",
                    )
                ),
                filtering=str(self.query_one("#dds-filtering", Select).value),
                allowlist=_parse_rules(self.query_one("#dds-allowlist", TextArea).text),
                blocklist=_parse_rules(self.query_one("#dds-blocklist", TextArea).text),
                trigger=str(self.query_one("#dds-trigger", Select).value),
                reclaim=self.query_one("#dds-reclaim", Checkbox).value,
                history_depth=_integer(
                    self.query_one("#dds-history-depth", Input).value,
                    "history depth",
                    optional=True,
                ),
                threads=_integer(
                    self.query_one("#dds-threads", Input).value,
                    "threads",
                    optional=True,
                ),
            )

        tcp = None
        if self.query_one("#tcp-enabled", Checkbox).value:
            tcp = TcpIntent(
                self.query_one("#tcp-ssh-target", Input).value.strip() or None,
                _parse_ranges(self.query_one("#tcp-ranges", TextArea).text),
                _parse_mappings(self.query_one("#tcp-mappings", TextArea).text),
            )

        internet = None
        if self.query_one("#internet-enabled", Checkbox).value:
            mode = str(self.query_one("#internet-mode", Select).value)
            internet = InternetIntent(
                self.query_one("#internet-target", Input).value.strip(),
                mode,
                _integer(
                    self.query_one("#internet-listen-port", Input).value,
                    "Internet listen port",
                    optional=True,
                ),
                self.query_one("#internet-proxy-host", Input).value.strip() or None,
                _integer(
                    self.query_one("#internet-proxy-port", Input).value,
                    "Internet proxy port",
                    optional=True,
                ),
            )

        files = None
        if self.query_one("#files-enabled", Checkbox).value:
            files = FileIntent(
                _integer(
                    self.query_one("#files-rate", Input).value,
                    "SFTP rate",
                    optional=True,
                ),
                self.query_one("#files-target", Input).value.strip() or None,
            )
        return Config(
            self.config.schema_version, candidate_network, dds, tcp, internet, files
        )

    def _finish_filtering_change(
        self, selected: str, result: ConfirmResult | None
    ) -> None:
        if result is None or not result.confirmed:
            self.query_one("#dds-filtering", Select).value = self._filtering
            return
        allowlist = self.query_one("#dds-allowlist", TextArea)
        blocklist = self.query_one("#dds-blocklist", TextArea)
        if selected in {"all", "blocklist"}:
            allowlist.text = ""
        if selected in {"all", "allowlist"}:
            blocklist.text = ""
        self._filtering = selected
        self.query_one("#dds-filtering", Select).value = selected

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "topology":
            bridged = event.value == "bridged"
            self.query_one("#network-bridge", Button).display = bridged
            self.query_one("#confirm-direct", Checkbox).display = (
                not bridged and self.network.topology == "bridged"
            )
            self.query_one("#dds-bridged-fields").display = bridged
        elif event.select.id == "dds-filtering":
            selected = str(event.value)
            allowlist = self.query_one("#dds-allowlist", TextArea)
            blocklist = self.query_one("#dds-blocklist", TextArea)
            incompatible = (
                bool(allowlist.text.strip()) and selected in {"all", "blocklist"}
            ) or (bool(blocklist.text.strip()) and selected in {"all", "allowlist"})
            if incompatible:
                event.select.value = self._filtering
                self.app.push_screen(
                    ConfirmDialog(
                        "Change DDS Filtering",
                        "The selected mode cannot keep the current incompatible rules. "
                        "Confirm to clear only those rules.",
                        confirm_label="Clear incompatible rules",
                    ),
                    callback=lambda result: self._finish_filtering_change(
                        selected, result
                    ),
                )
            else:
                self._filtering = selected

    def _bridge_result(self, host: Host | None) -> None:
        if host is not None:
            self.network = NetworkConfig(
                self.network.topology, self.network.remotes, host
            )

    def _remote_result(self, remotes: tuple[tuple[str, Remote], ...] | None) -> None:
        if remotes is not None:
            self.network = NetworkConfig(
                self.network.topology, remotes, self.network.bridge
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        action = event.button.id or ""
        if action == "network-local":
            details = "Local is read-only.\n" + (
                "\n".join(self.local_ips)
                if self.local_ips
                else "IPv4 addresses unavailable."
            )
            self.app.push_screen(
                HostDialog("Local Host", editable=False, details=details)
            )
            return
        if action == "network-bridge":
            self.app.push_screen(
                HostDialog("Bridge SSH", self.network.bridge),
                callback=self._bridge_result,
            )
            return
        if action == "network-remotes":
            self.app.push_screen(
                RemoteDialog(self.network), callback=self._remote_result
            )
            return
        if action == "settings-cancel":
            self.dismiss(None)
            return
        path = (
            Path(self.query_one("#settings-path", Input).value).expanduser().absolute()
        )
        if action in {"settings-load", "settings-reload"}:
            self.dismiss(
                SettingsResult(
                    "load" if action == "settings-load" else "reload",
                    path if action == "settings-load" else self.path,
                )
            )
            return
        if action in {"settings-save", "settings-save-as"}:
            try:
                candidate = self._candidate()
            except ValueError as exc:
                self.query_one("#settings-error", Static).update(str(exc))
                return
            self.dismiss(
                SettingsResult(
                    "save" if action == "settings-save" else "save-as",
                    self.path if action == "settings-save" else path,
                    candidate,
                    self.query_one("#settings-replace", Checkbox).value,
                )
            )
