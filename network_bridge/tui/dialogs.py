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


def _render_remotes(network: NetworkConfig) -> str:
    rows = []
    for name, remote in network.remotes:
        ssh = remote.ssh
        rows.append(
            " | ".join(
                (
                    name,
                    remote.address,
                    ssh.host if ssh else "",
                    ssh.user if ssh else "",
                    str(ssh.port) if ssh else "",
                    ssh.identity_file or "" if ssh else "",
                )
            )
        )
    return "\n".join(rows)


def _parse_remotes(text: str) -> tuple[tuple[str, Remote], ...]:
    result = []
    for line_number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        fields = [item.strip() for item in raw.split("|")]
        if len(fields) != 6:
            raise ValueError(
                f"Remote line {line_number} needs: name | address | ssh_host | "
                "ssh_user | ssh_port | identity_file."
            )
        name, address, ssh_host, ssh_user, ssh_port, identity = fields
        ssh = None
        if any((ssh_host, ssh_user, ssh_port, identity)):
            if not ssh_host or not ssh_user:
                raise ValueError(
                    f"Remote line {line_number} has incomplete SSH fields."
                )
            ssh = _host(ssh_host, ssh_user, ssh_port or "22", identity)
        result.append((name, Remote(address, ssh)))
    return tuple(result)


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


class SettingsDialog(ModalScreen[SettingsResult | None]):
    def __init__(self, path: Path, config: Config) -> None:
        super().__init__()
        self.path = path
        self.config = config

    def compose(self) -> ComposeResult:
        network = self.config.network
        bridge_host, bridge_user, bridge_port, bridge_identity = _render_host(
            network.bridge
        )
        dds = self.config.dds
        tcp = self.config.tcp
        internet = self.config.internet
        files = self.config.files

        with Vertical(classes="dialog settings-dialog"):
            yield Static("Settings", classes="dialog-title")
            with TabbedContent(initial="general", classes="dialog-body"):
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
                        yield Label("Bridge SSH: host / user / port / identity file")
                        yield Input(
                            bridge_host, placeholder="bridge host", id="bridge-host"
                        )
                        yield Input(
                            bridge_user, placeholder="bridge user", id="bridge-user"
                        )
                        yield Input(bridge_port, placeholder="22", id="bridge-port")
                        yield Input(
                            bridge_identity,
                            placeholder="/absolute/key (optional)",
                            id="bridge-identity",
                        )
                        yield Checkbox(
                            "Confirm removing Bridge configuration when switching to Direct",
                            id="confirm-direct",
                        )
                        yield Label(
                            "Remotes: name | address | ssh_host | ssh_user | ssh_port | "
                            "identity_file"
                        )
                        yield TextArea(_render_remotes(network), id="remotes")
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
                            str(dds.loopback_domain if dds else 42),
                            placeholder="Loopback domain",
                            id="dds-loopback-domain",
                        )
                        yield Input(
                            dds.bridge_wan_ip or "" if dds else "",
                            placeholder="Bridge WAN IPv4 (Bridged)",
                            id="dds-bridge-wan-ip",
                        )
                        yield Input(
                            dds.local_wan_ip or "" if dds else "",
                            placeholder="Local WAN IPv4 (Bridged)",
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
        network = self.config.network
        bridge = None
        if topology == "bridged":
            bridge = _host(
                self.query_one("#bridge-host", Input).value,
                self.query_one("#bridge-user", Input).value,
                self.query_one("#bridge-port", Input).value,
                self.query_one("#bridge-identity", Input).value,
            )
        elif (
            network.topology == "bridged"
            and not self.query_one("#confirm-direct", Checkbox).value
        ):
            raise ValueError("Confirm Bridge removal before switching to Direct.")
        remotes = _parse_remotes(self.query_one("#remotes", TextArea).text)
        candidate_network = NetworkConfig(topology, remotes, bridge)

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
                loopback_domain=int(
                    _integer(
                        self.query_one("#dds-loopback-domain", Input).value,
                        "Loopback domain",
                    )
                ),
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

    def on_button_pressed(self, event: Button.Pressed) -> None:
        action = event.button.id or ""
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
