"""Small keyboard-accessible forms and explicit confirmation dialogs."""

import shlex
from collections.abc import Callable
from dataclasses import replace
from ipaddress import IPv4Address
from pathlib import Path
from typing import TypeVar

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    Input,
    Label,
    Select,
    SelectionList,
    Static,
)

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

T = TypeVar("T")


class Dialog(ModalScreen[T]):
    """Common fixed modal geometry and native control behavior."""

    BINDINGS = [
        ("pageup", "page_up", "Page up"),
        ("pagedown", "page_down", "Page down"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._restore_focus: str | None = None

    def compose(self) -> ComposeResult:
        yield Static("Resize terminal to at least 80 × 24", classes="dialog-resize")
        yield from self.compose_dialog()

    def compose_dialog(self) -> ComposeResult:
        raise NotImplementedError

    def on_mount(self) -> None:
        for button in self.query(Button):
            button.styles.line_pad = 0
        self.call_after_refresh(self.on_resize)

    def on_resize(self) -> None:
        if not self.is_mounted or not self.query(".dialog"):
            return
        panel = self.query_one(".dialog")
        small = self.size.width < 80 or self.size.height < 24
        if small and panel.display:
            self._restore_focus = self.focused.id if self.focused else None
        panel.display = not small
        self.query_one(".dialog-resize").display = small
        if not small and self._restore_focus:
            self.query_one("#" + self._restore_focus).focus()
            self._restore_focus = None

    def action_page_up(self) -> None:
        self.query_one(".dialog-body", VerticalScroll).scroll_page_up(animate=False)

    def action_page_down(self) -> None:
        self.query_one(".dialog-body", VerticalScroll).scroll_page_down(animate=False)


_CHOICES = {
    "topology": ("direct", "bridged"),
    "arch": ("amd64", "arm64"),
    "filter": ("all", "allowlist", "blocklist"),
    "trigger": ("reader", "any"),
    "direction": ("local", "reverse"),
    "mode": ("direct", "proxy"),
    "ros": ("humble", "jazzy"),
}


_CHECK_FIELDS = frozenset(
    {
        "isolated",
        "reclaim",
        "auth",
        "reverse",
        "policy",
        "trust",
        "stable",
        "link",
        "overwrite",
        "resume",
    }
)


def _section(key: str, title: str) -> str:
    if key in _CHECK_FIELDS:
        return "Confirmation"
    if title.startswith("DDS "):
        return (
            "Filtering"
            if key in {"filter", "rules"}
            else "Network"
            if key != "trigger"
            else "Filtering"
        )
    if title == "Network configuration":
        return (
            "Profile"
            if key in {"name", "topology"}
            else "Remote"
            if key.startswith("remote_")
            else "Bridge"
        )
    return "Configuration"


class Form(Dialog[dict[str, str] | None]):
    """Collect task inputs in native controls and preserve explicit confirmation."""

    BINDINGS = [("escape", "dismiss(None)", "Cancel")]

    def __init__(
        self,
        title: str,
        fields: tuple[tuple[str, str, str], ...],
        note: str = "",
        choices: dict[str, tuple[str, ...]] | None = None,
        validator: Callable[[dict[str, str]], object] | None = None,
    ) -> None:
        super().__init__()
        self.heading, self.fields, self.note = title, fields, note
        self.choices = choices or {}
        self.validator = validator

    def compose_dialog(self) -> ComposeResult:
        with Vertical(classes="dialog") as panel:
            panel.border_title = Text(self.heading)
            with VerticalScroll(classes="dialog-body"):
                groups: dict[str, list[tuple[int, str, str, str]]] = {}
                for index, (key, label, value) in enumerate(self.fields):
                    groups.setdefault(_section(key, self.heading), []).append(
                        (index, key, label, value)
                    )
                for title, fields in groups.items():
                    with Vertical(classes="dialog-group") as group:
                        group.border_title = title
                        for index, key, label, value in fields:
                            ident = f"field-{index}"
                            if key in _CHECK_FIELDS:
                                yield Checkbox(
                                    label, value=value == "yes", compact=True, id=ident
                                )
                            else:
                                with Horizontal(classes="field-row"):
                                    yield Label(
                                        label, classes="field-label", markup=False
                                    )
                                    yield Static("", classes="field-gap")
                                    options = self.choices.get(
                                        key, _CHOICES.get(key, ())
                                    )
                                    if options:
                                        yield Select(
                                            [(Text(v), v) for v in options],
                                            value=value
                                            if value in options
                                            else Select.NULL,
                                            allow_blank=True,
                                            compact=True,
                                            id=ident,
                                        )
                                    else:
                                        yield Input(
                                            value,
                                            id=ident,
                                            compact=True,
                                            select_on_focus=False,
                                            disabled=key in self.choices
                                            and not options,
                                        )
                yield Static("", id="form-error", markup=False)
                if self.note:
                    with Vertical(classes="dialog-group") as group:
                        group.border_title = "Information"
                        yield Static(self.note, classes="muted", markup=False)
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Continue", id="accept", variant="primary")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#field-0" if self.fields else "#accept").focus()
        self._update_topology()

    def _update_topology(self) -> None:
        controls = {
            key: self.query_one(f"#field-{i}")
            for i, (key, _, _) in enumerate(self.fields)
        }
        topology = controls.get("topology")
        if isinstance(topology, Select):
            for key in ("bridge", "user", "port"):
                if key in controls:
                    controls[key].disabled = topology.value != "bridged"

    def on_select_changed(self, event: Select.Changed) -> None:
        self._update_topology()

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
            index = int(event.input.id.removeprefix("field-"))
            for next_index in range(index + 1, len(self.fields)):
                widget = self.query_one(f"#field-{next_index}")
                if not widget.disabled:
                    widget.focus()
                    return
            self.query_one("#accept").focus()

    def submit(self) -> None:
        values = {}
        for i, (key, _, _) in enumerate(self.fields):
            widget = self.query_one(f"#field-{i}")
            if isinstance(widget, Checkbox):
                value = "yes" if widget.value else "no"
            elif isinstance(widget, Select):
                value = "" if widget.value is Select.NULL else str(widget.value)
            elif isinstance(widget, Input):
                value = widget.value.strip()
            else:
                raise TypeError("Unexpected form control")
            values[key] = value
        try:
            for key, options in self.choices.items():
                if options and not values.get(key) and key not in {"dds", "proxy"}:
                    raise ValueError("Select a value before continuing.")
            if self.validator:
                self.validator(values)
        except (OperationError, ValueError, OSError) as exc:
            error = self.query_one("#form-error", Static)
            error.update(str(exc))
            error.display = True
            error.scroll_visible(animate=False)
            return
        self.dismiss(values)


class Confirm(Dialog[bool]):
    """Require an explicit affirmative response; Escape always rejects."""

    BINDINGS = [("escape", "dismiss(False)", "Cancel")]

    def __init__(self, heading: str, details: str) -> None:
        super().__init__()
        self.heading, self.details = heading, details

    def compose_dialog(self) -> ComposeResult:
        with Vertical(classes="dialog") as panel:
            panel.border_title = Text(self.heading)
            with VerticalScroll(classes="dialog-body"):
                yield Static(self.details, markup=False)
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Confirm", id="accept", variant="primary")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one("#cancel").focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self.app.screen is not self:
            return
        self.dismiss(event.button.id == "accept")


class Details(Dialog[None]):
    """Read-only presentation of actual scope or status."""

    BINDINGS = [("escape", "dismiss(None)", "Close")]

    def __init__(self, heading: str, details: str) -> None:
        super().__init__()
        self.heading, self.details = heading, details

    def compose_dialog(self) -> ComposeResult:
        with Vertical(classes="dialog") as panel:
            panel.border_title = Text(self.heading)
            with VerticalScroll(classes="dialog-body"):
                yield Static(self.details, markup=False)
            with Horizontal(classes="actions"):
                yield Button("Close", id="close")

    def on_mount(self) -> None:
        super().on_mount()
        self.query_one(".dialog-body").focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self.app.screen is self:
            self.dismiss(None)


class Topics(Dialog[tuple[tuple[str, str], ...] | None]):
    """Select exact observed name/type pairs; never infer endpoint identity from names."""

    BINDINGS = [("escape", "dismiss(None)", "Close")]

    def __init__(self, unit: UnitSnapshot) -> None:
        super().__init__()
        self.unit = unit
        self.chosen = set()
        self.events = {}
        for event in unit.discovery:
            self.events.setdefault((event.name, event.type), []).append(event)

    def compose_dialog(self) -> ComposeResult:
        with Vertical(classes="dialog") as panel:
            panel.border_title = "Observed LAN topics"
            with VerticalScroll(classes="dialog-body"):
                yield Static(
                    "Discovery incomplete; observations may be missing."
                    if self.unit.discovery_incomplete
                    else "LAN observations, not a source-IP guarantee.",
                    classes="muted",
                    markup=False,
                )
                yield Input(placeholder="Filter raw topic / type", id="topic-search")
                yield SelectionList(id="topics-list")
            with Horizontal(classes="actions"):
                yield Button("Close", id="cancel")
                yield Button("Use selected", id="accept", variant="primary")
            yield Static(
                "Tab · ↑/↓ · Space select · Enter · Esc",
                classes="dialog-hint",
                markup=False,
            )

    def on_mount(self) -> None:
        super().on_mount()
        self.filter("")
        self.query_one("#topic-search").focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.query_one("#topics-list").focus()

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

        if items.option_count and items.highlighted is None:
            items.highlighted = 0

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
    """Expose a basic topology and at most one Remote; preserve complex profiles."""
    bridge = profile.bridge if profile else None
    fields = [
        ("name", "Profile name", name),
        ("topology", "Topology", profile.topology if profile else "direct"),
        ("bridge", "Bridge SSH host", bridge.host if bridge else ""),
        ("user", "Bridge SSH user", bridge.user if bridge else ""),
        ("port", "Bridge SSH port", str(bridge.port if bridge else 22)),
    ]
    if profile is None or len(profile.remotes) <= 1:
        target, remote = (
            profile.remotes[0] if profile and profile.remotes else ("", None)
        )
        ssh = remote.ssh if remote else None
        fields.extend(
            [
                ("remote_name", "Remote name", target),
                ("remote_addr", "Remote IPv4", remote.address if remote else ""),
                ("remote_user", "Remote SSH user", ssh.user if ssh else ""),
                ("remote_port", "Remote SSH port", str(ssh.port if ssh else 22)),
            ]
        )
    return fields


def _basic_remotes(
    previous: Profile | None, fields: dict[str, str]
) -> tuple[tuple[str, Remote], ...]:
    old = previous.remotes if previous else ()
    if len(old) > 1:
        return old
    name, address, user = (
        fields[key] for key in ("remote_name", "remote_addr", "remote_user")
    )
    if not name and not address and not user:
        if old:
            raise ValueError(
                "Remove an existing Remote explicitly in the configuration file."
            )
        return ()
    if not name or not address:
        raise ValueError("Remote name and address are both required.")
    address = str(IPv4Address(address))
    port = int(fields["remote_port"])
    old_name, remote = old[0] if old else ("", None)
    old_host = remote.ssh if remote else None
    unchanged = remote and (name, address, user, port) == (
        old_name,
        remote.address,
        old_host.user if old_host else "",
        old_host.port if old_host else 22,
    )
    if unchanged:
        return old
    if old_host and (old_host.identity_file or old_host.host != remote.address):
        raise ValueError(
            "Edit this Remote's advanced SSH identity in the configuration file."
        )
    return ((name, Remote(address, Host(address, user, port) if user else None)),)


def profile_candidate(
    config: Config, previous: Profile | None, fields: dict[str, str]
) -> Config:
    """Update only basic topology fields, preserving unrelated persisted intent."""
    bridge = None
    old_bridge = previous.bridge if previous else None
    if fields["topology"] == "bridged":
        host, user, port = fields["bridge"], fields["user"], int(fields["port"])
        unchanged = old_bridge and (host, user, port) == (
            old_bridge.host,
            old_bridge.user,
            old_bridge.port,
        )
        bridge = old_bridge if unchanged else Host(host, user, port)
    if old_bridge and old_bridge.identity_file and bridge != old_bridge:
        raise ValueError("Edit the advanced Bridge identity in the configuration file.")
    profile = replace(
        previous or Profile("direct", ()),
        topology=fields["topology"],
        bridge=bridge,
        remotes=_basic_remotes(previous, fields),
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
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";")
    lexer.whitespace_split = True
    lexer.commenters = ""
    words: list[str] = []
    for token in lexer:
        if token == ";":
            if words:
                if len(words) > 2:
                    raise ValueError("Each rule needs a raw topic and optional type.")
                result.append(TopicRule(*words))
                words = []
        else:
            words.append(token)
    if words:
        if len(words) > 2:
            raise ValueError("Each rule needs a raw topic and optional type.")
        result.append(TopicRule(*words))
    return tuple(result)


def dds_fields(
    policy: DdsIntent | None,
    bridged: bool,
    *,
    configure: bool = False,
    preview: bool = False,
) -> list[tuple[str, str, str]]:
    """Expose basic intent, keeping advanced DDS settings in JSON."""
    rules = (policy.allowlist or policy.blocklist) if policy else ()
    fields = [
        ("domain", "LAN Domain", str(policy.lan_domain) if policy else ""),
        ("lan", "LAN interface IPv4", policy.lan_interface if policy else ""),
        (
            "loopback",
            "Loopback Domain",
            str(policy.loopback_domain) if policy else "42",
        ),
    ]
    if bridged and not preview:
        fields.extend(
            [
                (
                    "bwan",
                    "Bridge WAN IPv4",
                    (policy.bridge_wan_ip or "") if policy else "",
                ),
                (
                    "lwan",
                    "Local WAN IPv4",
                    (policy.local_wan_ip or "") if policy else "",
                ),
            ]
        )
    if bridged and not configure:
        fields.append(("arch", "Bridge architecture", ""))
    if not preview and not (policy and policy.allowlist and policy.blocklist):
        fields.extend(
            [
                ("filter", "Filtering", policy.filtering if policy else ""),
                ("rules", "Raw topic [type]; use ;", _rule_text(rules)),
            ]
        )
    if not preview:
        fields.append(("trigger", "Trigger", policy.trigger if policy else "reader"))
    if not configure:
        if policy and policy.reclaim and not preview:
            fields.append(
                (
                    "reclaim",
                    "Confirm stable VOLATILE exact rules for configured reclaim",
                    "no",
                )
            )
        fields.append(("isolated", "Confirm isolated source and traffic budget", "no"))
    return fields


def dds_candidate(
    previous: DdsIntent | None,
    fields: dict[str, str],
    *,
    preview: bool,
    bridged: bool,
    configure: bool = False,
) -> DdsIntent:
    """Edit basic fields without silently changing advanced DDS intent."""
    if not configure and fields["isolated"] != "yes":
        raise ValueError("Isolation and traffic budget must be confirmed.")
    mode = fields.get(
        "filter", previous.filtering if previous else "all" if preview else ""
    )
    choice(mode, "all", "allowlist", "blocklist")
    if bridged and not configure:
        choice(fields["arch"], "amd64", "arm64")
        if not preview and (not fields["bwan"] or not fields["lwan"]):
            raise ValueError("Bridged DDS requires both WAN interface addresses.")
    if (
        previous
        and previous.allowlist
        and previous.blocklist
        and mode != previous.filtering
    ):
        raise OperationError(
            ErrorCode.INVALID_CONFIG,
            "Change mixed filtering mode in the configuration file.",
        )
    original_rules = (previous.allowlist or previous.blocklist) if previous else ()
    rules = (
        original_rules
        if "rules" not in fields or fields["rules"] == _rule_text(original_rules)
        else _rules(fields["rules"])
    )
    exclusions = previous.blocklist if previous and mode == "allowlist" else ()
    if mode == "blocklist":
        exclusions = rules
    if mode == "all" and (rules or exclusions):
        raise OperationError(
            ErrorCode.INVALID_CONFIG, "Clear all rules before selecting all"
        )
    reclaim = previous.reclaim if previous else False
    if reclaim and not preview and not configure and fields.get("reclaim") != "yes":
        raise ValueError(
            "Configured reclaim needs explicit confirmation; disable it in JSON if not wanted."
        )
    base = previous or DdsIntent(int(fields["domain"]), fields["lan"])
    policy = replace(
        base,
        lan_domain=int(fields["domain"]),
        lan_interface=fields["lan"],
        loopback_domain=int(fields["loopback"]),
        bridge_wan_ip=(fields["bwan"] or None)
        if bridged and not preview
        else base.bridge_wan_ip,
        local_wan_ip=(fields["lwan"] or None)
        if bridged and not preview
        else base.local_wan_ip,
        filtering=mode,
        allowlist=rules if mode == "allowlist" else (),
        blocklist=exclusions,
        trigger=fields.get("trigger", base.trigger),
        reclaim=reclaim and not preview,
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
        int(fields["reverse_port"]),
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
        overwrite=yes(fields.get("overwrite", "no")),
        hardlink_confirmed=fields.get("link") == "yes",
        resume=yes(fields["resume"]),
    )
    validate_transfer(spec, direction)
    return spec
