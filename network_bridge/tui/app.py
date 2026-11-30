"""Textual front end for the real Session; no native business owner in UI."""

import logging
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path
from typing import TypeVar

from rich.cells import cell_len
from rich.text import Text
from textual.app import App, ComposeResult, SuspendNotSupported
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.events import Blur, DescendantFocus, Enter, Focus, Key, Leave, Resize
from textual.geometry import Size
from textual.widgets import Button, Input, OptionList, Static

from network_bridge.config import load, save, validate
from network_bridge.dds.access import artifact_path
from network_bridge.model import (
    Cleanup,
    Config,
    DdsIntent,
    OperationError,
    OpResult,
    TopicRule,
)
from network_bridge.network import addresses
from network_bridge.recovery import RiskJournal
from network_bridge.session import (
    Confirmation,
    DdsSpec,
    InternetRequest,
    LocalShellRequest,
    ManagedFileRequest,
    MappingSpec,
    NativeFileRequest,
    OperationSpec,
    PreparedOperation,
    RemoteShellRequest,
    Session,
)
from network_bridge.ssh import SshPath, external_shell_command, target_paths
from network_bridge.tui.commands import COMMANDS, parse, suggestions
from network_bridge.tui.screens import (
    Confirm,
    Details,
    Form,
    Topics,
    dds_candidate,
    dds_fields,
    forwarding_candidate,
    internet_candidate,
    profile_candidate,
    profile_fields,
    transfer_candidate,
    yes,
)

logger = logging.getLogger(__name__)
T = TypeVar("T")

FEATURES = (
    ("dds", "⇄  DDS"),
    ("mapping", "⇆  TCP"),
    ("internet", "🌍 Internet"),
    ("shell", "▸  Shell"),
    ("files", "📁 Files"),
)
TRANSPARENT = "Transparent TCP unavailable: native sudo/NAT qualification pending."


def _cell(value: str, width: int, style: str = "", align: str = "left") -> Text:
    """Fit a column by terminal cells, including wide Unicode icons."""
    text = Text(value, style=style, no_wrap=True)
    text.truncate(width, overflow="ellipsis")
    gap = max(0, width - cell_len(text.plain))
    left = gap // 2 if align == "center" else gap if align == "right" else 0
    return Text(" " * left, no_wrap=True).append_text(text).append(" " * (gap - left))


def _node(icon: str, role: str, address: str) -> Text:
    return Text.assemble(
        _cell("Unknown", 16, "#929ca6", "center"),
        "\n",
        _cell(icon, 16, align="center"),
        "\n",
        _cell(role, 16, "bold", "center"),
        "\n",
        _cell(address, 16, "#929ca6", "center"),
        no_wrap=True,
    )


class IconButton(Button):
    """Fixed-width native button with visible ASCII focus markers."""

    def __init__(self, glyph: str, *, id: str, tooltip: str) -> None:
        self.glyph = glyph
        super().__init__(glyph, id=id, classes="icon-control", tooltip=tooltip)

    def render(self) -> Content:
        active = self.has_focus or self.mouse_hover or self.has_class("-active")
        return Content(f"[{self.glyph}]" if active else f" {self.glyph} ")

    def on_focus(self, event: Focus) -> None:
        self.refresh()

    def on_blur(self, event: Blur) -> None:
        self.refresh()

    def on_enter(self, event: Enter) -> None:
        self.refresh()

    def on_leave(self, event: Leave) -> None:
        self.refresh()


class BridgeApp(App):
    """Render actual snapshots and issue confirmed Session operations."""

    CSS_PATH = Path(__file__).with_name("app.tcss")
    BINDINGS = [
        ("ctrl+q", "safe_exit", "Exit"),
        ("ctrl+c", "cancel_operation", "Cancel"),
        ("f1", "show_help", "Help"),
        ("f2", "network_config", "Network"),
        ("f3", "connection", "Connect"),
        ("ctrl+l", "focus_command", "Command"),
    ]

    def __init__(
        self,
        config_path: Path,
        runtime: Path,
        journal: RiskJournal,
        artifact_dir: Path,
        initial: str | None = None,
    ) -> None:
        super().__init__()
        self.config_path, self.runtime, self.journal = config_path, runtime, journal
        self.artifact_dir, self.initial = artifact_dir, initial
        self.session = Session(journal)
        self.config, self.config_revision = self.read_config()
        self.profile_name = None
        self.local_ips: tuple[str, ...] = ()
        self.topic_selection = ()
        self.topic_generation = None
        self.request_id = None
        self.operation_phase = ""
        self.busy = False
        self.exit_cleanup = Cleanup.PENDING
        self.known_hosts = config_path.parent / "known_hosts"
        self.command_suggestions: tuple[str, ...] = ()
        self.selected_target: str | None = None
        self.resize_focus: str | None = None

    def compose(self) -> ComposeResult:
        yield Static("Resize terminal to at least 80 × 24", id="resize-message")
        with Vertical(id="workspace"):
            with Horizontal(id="header"):
                yield Static("Network Bridge", id="heading", markup=False)
                yield Static("", id="global-status", markup=False)
                yield Static("No profile", id="profile", markup=False)
                yield Static("", classes="gap1")
                yield IconButton(
                    "🌐", id="network-button", tooltip="Network configuration"
                )
            with Horizontal(id="network") as panel:
                panel.border_title = "Network"
                yield Button("", id="local", classes="host")
                yield Static("", id="wifi", classes="edge", markup=False)
                yield Button("", id="middle", classes="host")
                yield Static("", id="wire", classes="edge", markup=False)
                yield Button("", id="remote", classes="host")
            with Vertical(id="bridge") as panel:
                panel.border_title = "Bridge"
                for key, label in FEATURES:
                    yield Button(label, id=f"feature-{key}", classes="feature")
                yield Static("", id="bridge-spacer")
            with Horizontal(id="bar"):
                yield IconButton("⚙︎", id="settings", tooltip="Settings / help")
                yield Static("", classes="gap1")
                yield Input(
                    placeholder="Type a command...", id="command", select_on_focus=False
                )
                yield Static("", classes="gap1")
                yield IconButton("🔌", id="connect", tooltip="Connect / disconnect")
            yield OptionList(id="suggestions")

    async def on_mount(self) -> None:
        for button in self.query(Button):
            button.styles.line_pad = 0
        self.snapshot_timer = self.set_interval(0.5, self.refresh_snapshot)
        try:
            facts = await addresses()
            self.local_ips = tuple(
                a.address for a in facts if a.up and a.address != "127.0.0.1"
            )
        except OperationError:
            self.local_ips = ()
        if self.initial:
            try:
                self.report(await self.select_profile(self.initial))
            except ValueError as exc:
                self.notify(str(exc), severity="error")
        self.refresh_snapshot()
        self.query_one("#command", Input).focus()
        self._resize_layout()

    def on_resize(self, event: Resize) -> None:
        if self.is_mounted and self.screen_stack[0].query("#workspace"):
            self._resize_layout(event.size)
            self.call_after_refresh(self.refresh_snapshot)

    def _resize_layout(self, size: Size | None = None) -> None:
        base = self.screen_stack[0]
        workspace = base.query_one("#workspace")
        size = self.size if size is None else size
        small = size.width < 80 or size.height < 24
        if small and workspace.display:
            self.resize_focus = base.focused.id if base.focused else None
            self._hide_suggestions()
        workspace.display = not small
        base.query_one("#resize-message").display = small
        if not small and self.resize_focus:
            base.query_one("#" + self.resize_focus).focus()
            self.resize_focus = None

    def refresh_snapshot(self) -> None:
        # Only actual Session snapshots drive status; the V3 study is a layout
        # reference, never a source of demo addresses or simulated readiness.
        if not self.screen_stack:
            return
        base = self.screen_stack[0]
        if not base.query("#profile"):
            return
        snapshot = self.session.snapshot()
        profile = snapshot.profile
        pending = bool(snapshot.pending or self.journal.historical)
        profile_label = base.query_one("#profile", Static)
        profile_label.update(
            _cell(self.profile_name or "No profile", 29, align="right")
        )
        profile_label.tooltip = self.profile_name or "No profile"
        bridged = bool(profile and profile.bridge)
        # An unconfigured profile is not a selected Direct topology.
        show_bridge = profile is None or bridged
        base.query_one("#middle").display = show_bridge
        base.query_one("#wifi").display = show_bridge
        local = base.query_one("#local", Button)
        # In the compact node show one observed address; keep all in its tooltip.
        local.label = _node(
            "💻", "Local", self.local_ips[0] if self.local_ips else "Unknown"
        )
        local.tooltip = "\n".join(self.local_ips) or "No observed IPv4"
        base.query_one("#middle", Button).label = _node(
            "🖥", "Bridge", profile.bridge.host if bridged else "Not selected"
        )
        remotes = profile.remotes if profile else ()
        remote = base.query_one("#remote", Button)
        remote.label = _node(
            "🤖",
            "Remote",
            remotes[0][1].address
            if len(remotes) == 1
            else dict(remotes)[self.selected_target].address
            if self.selected_target in dict(remotes)
            else f"{len(remotes)} targets"
            if remotes
            else "Not selected",
        )
        remote.tooltip = (
            "\n".join(f"{name}: {entry.address}" for name, entry in remotes)
            or "Not selected"
        )
        # Topology labels describe the configured path, not measured traffic.
        for name, title, line in (
            ("wifi", "Unknown", "· · · · · · "),
            (
                "wire",
                "Unknown" if show_bridge else "Direct",
                "╶──────────╴",
            ),
        ):
            base.query_one("#" + name, Static).update(
                Text.assemble(
                    _cell(title, 12, "#929ca6", "center"),
                    "\n",
                    _cell(line, 12, "#535d67" if profile is None else "#89a7c1"),
                    "\n\n",
                    no_wrap=True,
                )
            )
        for kind, label in FEATURES:
            units = [u for u in snapshot.units if u.kind == kind]
            state = (
                "Idle"
                if not units
                else (
                    units[0].state
                    if all(u.state == units[0].state for u in units)
                    else "Mixed"
                )
            )
            summary = "—"
            if kind == "dds" and units:
                unit = units[0]
                policy = unit.dds_policy
                summary = (
                    f"D{policy.loopback_domain} ↔ D{policy.lan_domain} · "
                    if policy
                    else ""
                ) + f"{len(unit.topics)} topics"
                if unit.discovery_incomplete:
                    summary += " · unknown"
                if unit.mode == "preview":
                    state = "Preview" if state == "Ready" else state
            elif kind == "mapping":
                summary = (
                    f"{len(units)} mappings · " if units else ""
                ) + "Transparent unavailable"
            elif units:
                summary = ", ".join(u.endpoint or u.target or u.state for u in units)
            icon, title = label.split(maxsplit=1)
            color = (
                "#b0d8bf"
                if state == "Ready"
                else "#dfbf8c"
                if state in {"Unknown", "Failed", "Mixed"}
                else "#929ca6"
            )
            row = Text.assemble(
                " ",
                _cell(icon, 2, color, "center"),
                "  ",
                _cell(title, 8),
                "  ",
                _cell(summary, 42, "#929ca6"),
                "  ",
                _cell(state, 8, color, "right"),
                "  ",
                "›",
                no_wrap=True,
            )
            base.query_one(f"#feature-{kind}", Button).label = row
        base.query_one("#global-status", Static).update(
            "⚠ Cleanup pending"
            if pending
            else "Preparing request"
            if self.session.preparing_request_id
            else self.operation_phase
            if self.request_id
            else ""
        )
        if not base.query_one("#workspace").display:
            base.query_one("#resize-message", Static).update(
                "Resize terminal to at least 80 × 24"
                + (" · Cleanup pending" if pending else "")
            )
        if self.screen is not base and self.screen.query(".dialog-resize"):
            self.screen.query_one(".dialog-resize", Static).update(
                "Resize terminal to at least 80 × 24"
                + (" · Cleanup pending" if pending else "")
            )
        base.query_one("#connect", Button).tooltip = (
            "Disconnect / recovery" if snapshot.units or pending else "Connect"
        )

    def report(self, result: OpResult) -> None:
        message = f"{result.state}: {result.error_code.value if result.error_code else ''} {result.message}".strip()
        if result.commit:
            message += (
                f" | Commit: {result.commit} · Verification: {result.verification}"
            )
        if result.cleanup is not Cleanup.CONFIRMED:
            message += " | CLEANUP PENDING"
        self.notify(
            message,
            severity="error"
            if result.error_code or result.cleanup is not Cleanup.CONFIRMED
            else "information",
            timeout=8,
        )
        self.refresh_snapshot()

    def on_descendant_focus(self, event: DescendantFocus) -> None:
        if (
            self.command_suggestions
            and event.widget.id not in {"command", "suggestions"}
            and self.screen_stack[0].query("#suggestions")
        ):
            self._hide_suggestions()

    def _hide_suggestions(self) -> None:
        base = self.screen_stack[0]
        base.query_one("#suggestions", OptionList).display = False
        self.command_suggestions = ()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "command":
            return
        profile = self.session.snapshot().profile
        targets = tuple(n for n, r in profile.remotes if r.ssh) if profile else ()
        if profile and profile.bridge:
            targets = ("bridge", *targets)
        values = suggestions(event.value, tuple(dict(self.config.profiles)), targets)
        options = self.screen_stack[0].query_one("#suggestions", OptionList)
        self.command_suggestions = values
        options.clear_options()
        options.add_options(Text(value) for value in values)
        options.display = bool(values)
        if values:
            options.highlighted = 0
            options.styles.height = min(6, len(values)) + 2
            options.styles.offset = (5, 15 - min(6, len(values)) - 2)

    def _accept_suggestion(self, index: int) -> None:
        field = self.screen_stack[0].query_one("#command", Input)
        value = self.command_suggestions[index]
        field.value = value
        field.cursor_position = len(value)
        self._hide_suggestions()
        field.focus()

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_list.id == "suggestions" and self.command_suggestions:
            self._accept_suggestion(event.option_index)
            event.stop()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "command":
            event.stop()
            if self.command_suggestions:
                options = self.query_one("#suggestions", OptionList)
                self._accept_suggestion(options.highlighted or 0)
                return
            event.input.value = ""
            self._hide_suggestions()
            self.dispatch(event.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        key = event.button.id
        commands = {
            "network-button": "/config",
            "settings": "/help",
            "feature-dds": "/dds",
            "feature-mapping": "/tcp",
            "feature-internet": "/internet",
            "feature-shell": "/shell",
            "feature-files": "/files",
        }
        if key in {"local", "middle", "remote"}:
            if not self.busy:
                self.busy = True
                self._hide_suggestions()
                self.run_worker(self.show_host(key), exit_on_error=False)
        elif key == "connect":
            self.dispatch(
                "/status"
                if self.session.snapshot().pending or self.journal.historical
                else "/disconnect"
                if self.session.snapshot().units
                else "/connect"
            )
        elif key in commands:
            self.dispatch(commands[key])

    def dispatch(self, command: str) -> None:
        if (self.size.width < 80 or self.size.height < 24) and command not in {
            "/disconnect",
            "/exit",
        }:
            self.notify(
                "Resize terminal before starting another operation.", severity="warning"
            )
            return
        if self.busy:
            self.notify(
                "Operation in progress; Ctrl+C cancels the active request.",
                severity="warning",
            )
            return
        self._hide_suggestions()
        self.busy = True
        self.run_worker(self.execute(command), exit_on_error=False)

    async def show_host(self, role: str) -> None:
        try:
            profile = self.session.snapshot().profile
            if role == "local":
                await self.details(
                    "Local",
                    "Observed IPv4: " + (", ".join(self.local_ips) or "Unknown"),
                )
            elif role == "middle":
                host = profile.bridge if profile else None
                await self.details(
                    "Bridge",
                    f"Configured SSH: {host.user}@{host.host}:{host.port}\nPath: not independently verified"
                    if host
                    else "Not selected",
                )
            elif profile and profile.remotes:
                selected = await self.menu(
                    "Remote",
                    tuple(dict(profile.remotes)),
                    self.selected_target
                    or (profile.remotes[0][0] if len(profile.remotes) == 1 else ""),
                    label="Target",
                )
                if selected is not None:
                    self.selected_target = selected
                    remote = dict(profile.remotes)[self.selected_target]
                    await self.details(
                        "Remote",
                        f"Configured address: {remote.address}\nSSH: {remote.ssh.user}@{remote.ssh.host}:{remote.ssh.port}"
                        if remote.ssh
                        else f"Configured address: {remote.address}\nDDS only",
                    )
            else:
                await self.details("Remote", "Not selected")
        finally:
            self.busy = False
            self.refresh_snapshot()

    async def form(
        self,
        title: str,
        fields: list[tuple[str, str, str]],
        note: str = "",
        *,
        choices: dict[str, tuple[str, ...]] | None = None,
        validator: Callable[[dict[str, str]], object] | None = None,
    ) -> dict[str, str] | None:
        choices = dict(choices or {})
        if any(key == "target" for key, _, _ in fields) and "target" not in choices:
            choices["target"] = self.ssh_targets()
        return await self.push_screen_wait(
            Form(title, tuple(fields), note, choices, validator)
        )

    async def menu(
        self,
        title: str,
        options: tuple[str, ...],
        default: str = "",
        note: str = "",
        label: str = "Action",
    ) -> str | None:
        result = await self.form(
            title, [("selection", label, default)], note, choices={"selection": options}
        )
        return result["selection"] or None if result else None

    async def confirm(self, title: str, details: str) -> bool:
        return await self.push_screen_wait(Confirm(title, details))

    async def details(self, title: str, details: str) -> None:
        await self.push_screen_wait(Details(title, details))

    async def select_profile(self, name: str) -> OpResult:
        profile = dict(self.config.profiles).get(name)
        if profile is None:
            raise ValueError("Unknown profile: " + name)
        old_profile = self.session.snapshot().profile
        result = await self.session.select(profile)
        if not result.error_code:
            if self.profile_name != name or profile != old_profile:
                self.topic_selection = ()
                self.topic_generation = None
                self.selected_target = None
            self.profile_name = name
        return result

    def config_stamp(self) -> tuple[int, ...] | None:
        try:
            info = self.config_path.lstat()
        except FileNotFoundError:
            return None
        return (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    def read_config(self) -> tuple[Config, tuple[int, ...] | None]:
        stamp = self.config_stamp()
        candidate = load(self.config_path) if stamp is not None else Config(1, ())
        if self.config_stamp() != stamp:
            raise ValueError("Configuration changed while reading. Load again.")
        return candidate, stamp

    def reload_config(self) -> None:
        """Explicitly read validated persisted intent without changing live resources."""
        self.config, self.config_revision = self.read_config()

    def persist_config(self, candidate: Config) -> None:
        """Refuse to overwrite external changes since the last successful read."""
        if self.read_config() != (self.config, self.config_revision):
            raise ValueError(
                "Configuration changed on disk. Load the profile again before saving."
            )
        save(self.config_path, candidate)
        self.reload_config()

    async def configure(self, args: tuple[str, ...]) -> None:
        action = (
            args[0]
            if args
            else await self.menu(
                "Profiles",
                ("list", "load", "save", "delete"),
                "load" if self.config.profiles else "save",
                f"Configuration file: {self.config_path}\nAdvanced settings: edit JSON externally, then load.",
            )
        )
        if not action:
            return
        if action == "list":
            await self.details(
                "Profiles",
                "\n".join(name for name, _ in self.config.profiles)
                or "No saved profiles. Use /config save.",
            )
        elif action == "load":
            await self.choose_profile(args[1:])
        elif action == "delete":
            name = (
                args[1]
                if len(args) == 2
                else await self.menu(
                    "Delete profile", tuple(dict(self.config.profiles)), label="Profile"
                )
            )
            if (
                name
                and name in dict(self.config.profiles)
                and await self.confirm(
                    "Delete profile",
                    f"Delete saved profile {name}? Active resources are unchanged.",
                )
            ):
                candidate = replace(
                    self.config,
                    profiles=tuple(
                        (n, p) for n, p in self.config.profiles if n != name
                    ),
                    last_profile=None
                    if self.config.last_profile == name
                    else self.config.last_profile,
                )
                self.persist_config(candidate)
                self.notify("Saved profile deleted; active resources unchanged.")
        elif action == "save":
            current = self.session.snapshot().profile
            name = args[1] if len(args) == 2 else self.profile_name or ""
            old = dict(self.config.profiles).get(name) or current

            def candidate_for(values: dict[str, str]) -> Config:
                if values["name"] != name and values["name"] in dict(
                    self.config.profiles
                ):
                    raise ValueError(
                        "Select that existing profile explicitly before editing it."
                    )
                return profile_candidate(self.config, old, values)

            fields = await self.form(
                "Network configuration",
                profile_fields(name, old),
                "Leave Remote SSH user empty for DDS-only access. Advanced identities and multiple Remotes are edited in the configuration file."
                + (
                    f" Existing Remotes: {', '.join(dict(old.remotes))} (file-managed)."
                    if old and len(old.remotes) > 1
                    else ""
                ),
                validator=candidate_for,
            )
            if fields is None:
                return
            candidate = candidate_for(fields)
            if fields["name"] in dict(self.config.profiles) and not await self.confirm(
                "Save profile", "Replace the saved profile?"
            ):
                return
            self.persist_config(candidate)
            self.notify("Profile saved.")
            if await self.confirm(
                "Select profile", f"Select saved profile {fields['name']}?"
            ):
                self.report(await self.select_profile(fields["name"]))
        else:
            raise ValueError("Use /config list|save|load|delete")

    async def choose_profile(self, args: tuple[str, ...]) -> None:
        self.reload_config()
        if not args and not self.config.profiles:
            await self.configure(("save",))
            return
        name = (
            args[0]
            if args
            else await self.menu(
                "Select profile",
                tuple(dict(self.config.profiles)),
                self.config.last_profile or "",
                label="Profile",
            )
        )
        if name:
            self.report(await self.select_profile(name))

    async def paths(self, target: str) -> tuple[SshPath, SshPath | None]:
        profile = self.session.snapshot().profile
        if profile is None:
            raise ValueError("Select a profile first.")
        return await target_paths(profile, target, self.runtime, self.known_hosts)

    def ssh_targets(self) -> tuple[str, ...]:
        profile = self.session.snapshot().profile
        if profile is None:
            return ()
        return (("bridge",) if profile.bridge else ()) + tuple(
            n for n, r in profile.remotes if r.ssh
        )

    def target_field(self) -> tuple[str, str, str]:
        names = self.ssh_targets()
        if not names:
            raise ValueError("No SSH-capable target in this profile.")
        return (
            "target",
            "SSH target",
            self.selected_target
            if self.selected_target in names
            else names[0]
            if len(names) == 1
            else "",
        )

    async def native(self, operation: Callable[[], Awaitable[T]]) -> T:
        # Textual 8.2.8 resumes only if the suspend context exits normally.
        # Preserve exceptions, including cancellation, until terminal restoration.
        error = None
        result = None
        try:
            with self.suspend():
                try:
                    result = await operation()
                except BaseException as exc:
                    error = exc
        except SuspendNotSupported as exc:
            raise ValueError(
                "A native terminal is required for this operation."
            ) from exc
        if error is not None:
            raise error
        return result

    async def operate(self, spec: OperationSpec, tty: bool = False) -> OpResult | None:
        # Native authentication and shell use the real foreground TTY, not a simulated prompt.
        if self.journal.historical:
            raise ValueError("Historical cleanup pending: no new access may start.")
        if (
            tty
            and getattr(spec, "interactive_auth", False)
            and (getattr(spec, "entry", None) is not None or isinstance(spec, DdsSpec))
        ):
            prepared = await self.native(lambda: self.session.prepare(spec))
        else:
            prepared = await self.session.prepare(spec)
        if not isinstance(prepared, PreparedOperation):
            self.report(prepared)
            return
        self.request_id = prepared.request_id
        self.operation_phase = "Confirming scope"
        try:
            ordinary = (
                isinstance(
                    spec, (LocalShellRequest, NativeFileRequest, RemoteShellRequest)
                )
                and not getattr(spec, "trust", False)
                and not getattr(spec, "internet_unit", None)
            )
            replacing = isinstance(spec, DdsSpec) and any(
                u.kind == "dds" for u in self.session.snapshot().units
            )
            if not ordinary and not await self.confirm(
                "Confirm effective scope",
                (
                    "Existing DDS access will be stopped and replaced.\n\n"
                    if replacing
                    else ""
                )
                + "\n".join(
                    f"{name}: {value}"
                    for name, value in vars(prepared.scope.spec).items()
                )
                + "\n\nObserved facts:\n"
                + "\n".join(prepared.scope.facts),
            ):
                self.report(await self.session.cancel(prepared.request_id))
                return
            confirmation = Confirmation(
                prepared.request_id, prepared.session_id, prepared.scope
            )
            self.operation_phase = "Executing request"
            self.refresh_snapshot()
            if tty:
                result = await self.native(
                    lambda: self.session.start(prepared.request_id, confirmation)
                )
            else:
                result = await self.session.start(prepared.request_id, confirmation)
            self.report(result)
            return result
        finally:
            await self.session.cancel(prepared.request_id)
            self.request_id = None
            self.operation_phase = ""

    async def stop_kind(self, kind: str, uid: str | None = None) -> None:
        units = [u for u in self.session.snapshot().units if u.kind == kind]
        if uid:
            units = [u for u in units if u.unit_id == uid]
        if not units:
            self.notify("No matching live unit.")
            return
        if await self.confirm(
            "Stop", "\n".join(u.unit_id + " " + (u.endpoint or u.kind) for u in units)
        ):
            for unit in units:
                self.report(await self.session.stop(unit.unit_id))

    async def connect(self, args: tuple[str, ...]) -> None:
        if args or self.session.snapshot().profile is None:
            await self.choose_profile(args)
            return
        if (
            self.session.snapshot().units
            or self.session.snapshot().pending
            or self.journal.historical
        ):
            await self.status()
            return
        action = await self.menu(
            "Connect",
            ("dds", "tcp", "internet", "shell", "files"),
            "dds",
            "Choose one capability. Other capabilities remain independent.",
        )
        if action:
            if action == "dds":
                await self.dds(())
            elif action == "tcp":
                await self.tcp(())
            elif action == "internet":
                await self.internet(())
            elif action in ("shell", "files"):
                await self.shell_files("/" + action, ())

    async def configure_dds(self) -> None:
        profile = dict(self.config.profiles).get(self.profile_name)
        if profile is None:
            raise ValueError("Select a saved profile first.")
        fields = await self.form(
            "DDS configuration",
            dds_fields(profile.dds, profile.bridge is not None, configure=True),
            "Save basic intent only. Advanced rules, QoS, ports and reclaim: edit the configuration file."
            + (
                " Existing mixed rules are preserved and file-managed."
                if profile.dds and profile.dds.allowlist and profile.dds.blocklist
                else ""
            ),
            validator=lambda values: dds_candidate(
                profile.dds,
                values,
                preview=False,
                bridged=profile.bridge is not None,
                configure=True,
            ),
        )
        if fields is None:
            return
        policy = dds_candidate(
            profile.dds,
            fields,
            preview=False,
            bridged=profile.bridge is not None,
            configure=True,
        )
        if not await self.confirm(
            "Save DDS configuration",
            "Save intent for future use? Running resources are unchanged. Load the profile after stopping affected access.",
        ):
            return
        profiles = dict(self.config.profiles)
        profiles[self.profile_name] = replace(profile, dds=policy)
        self.persist_config(
            validate(Config(1, tuple(profiles.items()), self.profile_name))
        )
        self.notify("DDS intent saved; load the profile to use it.")

    async def dds(self, args: tuple[str, ...]) -> None:
        action = (
            args[0]
            if args
            else await self.menu(
                "DDS Access",
                ("preview", "start", "stop", "topics", "env", "config"),
                "preview",
            )
        )
        if not action:
            return
        if action == "config":
            await self.configure_dds()
            return
        units = [u for u in self.session.snapshot().units if u.kind == "dds"]
        if action == "stop":
            await self.stop_kind("dds")
            return
        if action == "topics":
            if not units:
                raise ValueError("Start Preview or Access first.")
            selected = await self.push_screen_wait(Topics(units[0]))
            if selected:
                self.topic_selection = selected
                self.topic_generation = units[0].unit_id
                self.notify("Exact rules selected. Use /dds start to confirm access.")
            return
        if action == "env":
            if not units:
                raise ValueError("No DDS Access.")
            f = await self.form(
                "ROS environment", [("ros", "humble / jazzy", "humble")]
            )
            if f:
                path = self.session.local_environment(units[0].unit_id, f["ros"])
                await self.details(
                    "Environment (valid only while Access is active)",
                    "source " + shlex.quote(str(path)),
                )
            return
        if action not in {"preview", "start"}:
            raise ValueError("Unknown DDS action.")
        profile = self.session.snapshot().profile
        if profile is None:
            raise ValueError("Select a profile first.")
        policy = units[0].dds_policy if units else profile.dds
        if policy and units and units[0].mode == "preview" and profile.dds:
            policy = replace(policy, reclaim=profile.dds.reclaim)
        if (
            self.topic_selection
            and action == "start"
            and (not units or self.topic_generation != units[0].unit_id)
        ):
            self.topic_selection = ()
            self.topic_generation = None
            raise ValueError("Selected topic generation expired; choose rules again.")
        if (
            self.topic_selection
            and units
            and self.topic_generation == units[0].unit_id
            and action == "start"
        ):
            policy = replace(
                policy,
                filtering="allowlist",
                allowlist=tuple(TopicRule(*pair) for pair in self.topic_selection),
            )
        preview = action == "preview"
        bridged = profile.bridge is not None

        def candidate(values: dict[str, str]) -> DdsIntent:
            return dds_candidate(policy, values, preview=preview, bridged=bridged)

        fields = await self.form(
            "DDS " + action,
            dds_fields(policy, bridged, preview=preview),
            "Preview has no cross-domain data path. Reader without reclaim may continue traffic after the last reader exits. Any may forward continuously."
            + (
                " Existing exclusions remain in effect; edit mixed rules in JSON."
                if policy and policy.allowlist and policy.blocklist
                else ""
            ),
            validator=candidate,
        )
        if fields is None:
            return
        if (
            self.topic_selection
            and not preview
            and not any(
                unit.unit_id == self.topic_generation and unit.state == "Ready"
                for unit in self.session.snapshot().units
            )
        ):
            self.topic_selection = ()
            self.topic_generation = None
            raise ValueError("Selected topic generation expired; choose rules again.")
        policy = candidate(fields)
        bridge = (await self.paths("bridge"))[0] if bridged else None
        result = await self.operate(
            DdsSpec(
                policy,
                artifact_path(self.artifact_dir),
                self.runtime,
                preview,
                True,
                True,
                bridge,
                artifact_path(self.artifact_dir, fields["arch"]) if bridge else None,
                stable_volatile=policy.reclaim,
                interactive_auth=bool(bridge),
            ),
            tty=bool(bridge),
        )
        if result and result.state == "Ready":
            self.topic_selection = ()
            self.topic_generation = None
        if result and result.state == "Ready" and action == "start":
            saved = dict(self.config.profiles).get(self.profile_name)
            if saved and saved.dds != profile.dds:
                self.notify(
                    "Access started; saved DDS intent differs. Load the saved profile before editing it.",
                    severity="warning",
                )
                return
        if (
            result
            and result.state == "Ready"
            and action == "start"
            and self.profile_name in dict(self.config.profiles)
            and await self.confirm(
                "Save DDS rules", "Save confirmed DDS intent for the next session?"
            )
        ):
            profiles = dict(self.config.profiles)
            profiles[self.profile_name] = replace(
                profiles[self.profile_name], dds=policy
            )
            candidate = validate(Config(1, tuple(profiles.items()), self.profile_name))
            try:
                self.persist_config(candidate)
            except (OperationError, ValueError, OSError) as exc:
                self.notify(
                    f"Access started; intent not saved: {exc}", severity="warning"
                )

    async def tcp(self, args: tuple[str, ...]) -> None:
        action = (
            args[0]
            if args
            else await self.menu(
                "TCP Access",
                ("add", "remove", "list", "stop", "start"),
                "add",
                TRANSPARENT,
            )
        )
        if action == "start":
            await self.details("Unavailable", TRANSPARENT)
        elif action == "list":
            await self.status()
        elif action in {"remove", "stop"}:
            units = [u for u in self.session.snapshot().units if u.kind == "mapping"]
            if action == "stop" and len(args) == 1:
                await self.stop_kind("mapping")
            elif len(args) == 2:
                await self.stop_kind("mapping", args[1])
            elif units:
                uid = await self.menu(
                    "Remove mapping",
                    tuple(u.unit_id for u in units),
                    units[0].unit_id,
                    label="Mapping ID",
                )
                if uid:
                    await self.stop_kind("mapping", uid)
            else:
                self.notify("No active mappings.")
        elif action == "add":
            profile = self.session.snapshot().profile
            saved = profile.tcp.mappings if profile and profile.tcp else ()
            mapping = None
            if saved:
                options = ("Custom",) + tuple(
                    f"{i + 1}. {m.direction}: {m.ssh_target} → {m.destination_host}:{m.destination_port}"
                    for i, m in enumerate(saved)
                )
                selected = await self.menu(
                    "TCP mapping",
                    options,
                    "Custom",
                    "Select a saved mapping or enter one manually.",
                )
                if selected is None:
                    return
                if selected != "Custom":
                    mapping = saved[options.index(selected) - 1]
            target = self.target_field()
            if mapping:
                target = (target[0], target[1], mapping.ssh_target)
            f = await self.form(
                "TCP mapping",
                [
                    target,
                    (
                        "direction",
                        "Direction",
                        mapping.direction if mapping else "local",
                    ),
                    (
                        "listen",
                        "Listen port",
                        str(mapping.listen_port or "") if mapping else "",
                    ),
                    (
                        "dest",
                        "Destination IPv4",
                        mapping.destination_host if mapping else "127.0.0.1",
                    ),
                    (
                        "port",
                        "Destination port",
                        str(mapping.destination_port) if mapping else "",
                    ),
                    ("auth", "Interactive native authentication", "no"),
                    ("reverse", "Confirm remote loopback policy (reverse)", "no"),
                ],
                validator=forwarding_candidate,
            )
            if f:
                forward = forwarding_candidate(f)
                path, entry = await self.paths(f["target"])
                await self.operate(
                    MappingSpec(
                        path,
                        forward,
                        f["target"],
                        f["auth"] == "yes",
                        entry,
                    ),
                    tty=f["auth"] == "yes",
                )

        elif action:
            raise ValueError("Unknown TCP action")

    async def internet(self, args: tuple[str, ...]) -> None:
        action = (
            args[0]
            if args
            else await self.menu("Internet Access", ("start", "stop", "uri"), "start")
        )
        if action == "stop":
            await self.stop_kind("internet")
        elif action == "uri":
            await self.details(
                "Proxy URI",
                "\n".join(
                    u.endpoint or "Unknown"
                    for u in self.session.snapshot().units
                    if u.kind == "internet"
                )
                or "Not active",
            )
        elif action == "start":
            profile = self.session.snapshot().profile
            intent = profile.internet if profile else None
            target = self.target_field()
            if intent:
                target = (target[0], target[1], intent.target)
            f = await self.form(
                "Internet access",
                [
                    target,
                    ("mode", "Mode", intent.mode if intent else "direct"),
                    (
                        "host",
                        "Local proxy IPv4",
                        intent.proxy_host or "127.0.0.1" if intent else "127.0.0.1",
                    ),
                    (
                        "port",
                        "Local proxy port",
                        str(intent.proxy_port or "") if intent else "",
                    ),
                    (
                        "reverse_port",
                        "Remote loopback port",
                        str(intent.listen_port or "") if intent else "",
                    ),
                    ("policy", "Confirm reverse loopback policy and scope", ""),
                    ("auth", "Interactive native authentication", "no"),
                ],
                validator=internet_candidate,
            )
            if f:
                internet = internet_candidate(f)
                path, entry = await self.paths(f["target"])
                await self.operate(
                    InternetRequest(
                        path,
                        internet,
                        f["target"],
                        f["auth"] == "yes",
                        entry,
                    ),
                    tty=f["auth"] == "yes",
                )

        elif action:
            raise ValueError("Unknown Internet action")

    async def shell_files(self, command: str, args: tuple[str, ...]) -> None:
        if not args:
            if command == "/shell":
                action = await self.menu(
                    "Shell", ("remote", "local", "external"), "remote"
                )
                if action is None:
                    return
                args = (action,) if action != "remote" else ()
            else:
                action = await self.menu(
                    "Files", ("native", "upload", "download"), "native"
                )
                if action is None:
                    return
                if action != "native":
                    await self.transfer(action)
                    return
        if command == "/shell" and args and args[0] == "external":
            f = await self.form("Independent external SSH", [self.target_field()])
            if f:
                path, entry = await self.paths(f["target"])
                await self.details(
                    "Independent native SSH command",
                    external_shell_command(path, entry),
                )
            return
        if command == "/shell" and args and args[0] == "local":
            f = await self.form(
                "Local shell",
                [
                    ("dds", "DDS environment (optional)", ""),
                    ("ros", "ROS distribution", "humble"),
                ],
                "Exit the native shell to return to Network Bridge.",
                choices={
                    "dds": tuple(
                        u.unit_id
                        for u in self.session.snapshot().units
                        if u.kind == "dds" and u.mode == "access" and u.state == "Ready"
                    )
                },
            )
            if f:
                await self.operate(
                    LocalShellRequest(Path("/bin/bash"), f["dds"] or None, f["ros"]),
                    tty=True,
                )
            return
        fields = [
            self.target_field(),
            (
                "trust",
                "Verify new host fingerprint in native prompt",
                "no",
            ),
        ]
        if command == "/files":
            profile = self.session.snapshot().profile
            intent = profile.files if profile else None
            if intent and intent.target:
                fields[0] = (fields[0][0], fields[0][1], intent.target)
            fields.append(
                ("rate", "Rate kbit/s", str(intent.rate_kbit if intent else 4096))
            )
        else:
            fields.append(("proxy", "Active Internet Unit ID (optional)", ""))
        if args:
            if args[0] not in self.ssh_targets():
                raise ValueError("Unknown SSH target: " + args[0])
            fields[0] = (fields[0][0], fields[0][1], args[0])
        f = await self.form(
            "Native " + command[1:],
            fields,
            "Verify new host fingerprints independently. Exit the native terminal to return.",
            choices={
                "proxy": tuple(
                    u.unit_id
                    for u in self.session.snapshot().units
                    if u.kind == "internet" and u.state == "Ready"
                )
            },
        )
        if f:
            path, entry = await self.paths(f["target"])
            spec = (
                NativeFileRequest(
                    path,
                    f["target"],
                    int(f["rate"]),
                    yes(f["trust"]),
                    bool(entry),
                    entry,
                )
                if command == "/files"
                else RemoteShellRequest(
                    path,
                    f["target"],
                    f["proxy"] or None,
                    yes(f["trust"]),
                    bool(entry),
                    entry,
                )
            )
            await self.operate(spec, tty=True)

    async def transfer(self, direction: str) -> None:
        profile = self.session.snapshot().profile
        intent = profile.files if profile else None
        target = self.target_field()
        if intent and intent.target:
            target = (target[0], target[1], intent.target)
        fields = [
            target,
            ("local", "Absolute local file", ""),
            ("remote", "Absolute remote file", ""),
            ("size", "Expected size bytes", ""),
            ("space", "Confirmed target free bytes", ""),
            ("rate", "Rate kbit/s", str(intent.rate_kbit if intent else 4096)),
            ("auth", "Interactive native authentication", "no"),
            ("stable", "Confirm stable trusted source and destination", "no"),
        ]
        fields.append(
            ("link", "Confirm remote hardlink capability", "no")
            if direction == "upload"
            else ("overwrite", "Allow explicit local overwrite", "no")
        )
        fields.append(("resume", "Keep verified partial for same Session resume", "no"))
        f = await self.form(
            "Managed " + direction,
            fields,
            validator=lambda values: transfer_candidate(values, direction),
        )
        if f:
            spec = transfer_candidate(f, direction)
            path, entry = await self.paths(f["target"])
            await self.operate(
                ManagedFileRequest(
                    path, f["target"], direction, spec, f["auth"] == "yes", entry
                ),
                tty=f["auth"] == "yes",
            )

    async def status(self) -> None:
        s = self.session.snapshot()
        lines = [f"Session: {s.state}", TRANSPARENT]
        lines.extend(
            f"{u.kind} {u.mode or ''} {u.target or ''}: {u.state} | {u.endpoint or ''} | {u.unit_id}"
            for u in s.units
        )
        for unit in s.units:
            if unit.kind == "dds" and unit.dds_policy:
                policy = unit.dds_policy
                lines.append(
                    f"DDS {unit.mode}: LAN D{policy.lan_domain}, Loopback D{policy.loopback_domain}; {policy.filtering}; trigger {policy.trigger}; reclaim {'on' if policy.reclaim else 'off'}; observed topics {len(unit.topics)}; data flow not independently verified"
                )
        lines.extend(
            f"CLEANUP {p.cleanup.value}: {p.message} {p.retained_artifacts}"
            for p in s.pending
        )
        if s.last_failure:
            lines.append(f"Last failure: {s.last_failure.message}")
        if self.journal.historical:
            lines.append(f"Historical unresolved risk journal: {self.journal.path}")
        await self.details("Actual status", "\n".join(lines))

    async def execute(self, command: str) -> None:
        try:
            args = parse(command)
            cmd, rest = args[0], args[1:]
            if (
                cmd
                in {
                    "/dds",
                    "/tcp",
                    "/internet",
                    "/shell",
                    "/files",
                    "/upload",
                    "/download",
                }
                and self.session.snapshot().profile is None
            ):
                # Unavailable TCP is explanatory even without a profile.
                if not (cmd == "/tcp" and rest == ("start",)):
                    await self.choose_profile(())
                    if self.session.snapshot().profile is None:
                        return
            if cmd == "/connect":
                await self.connect(rest)
            elif cmd == "/config":
                await self.configure(rest)
            elif cmd == "/dds":
                await self.dds(rest)
            elif cmd == "/tcp":
                await self.tcp(rest)
            elif cmd == "/internet":
                await self.internet(rest)
            elif cmd in {"/shell", "/files"}:
                await self.shell_files(cmd, rest)
            elif cmd in {"/upload", "/download"}:
                await self.transfer(cmd[1:])
            elif cmd == "/status":
                await self.status()
            elif cmd == "/help":
                await self.details(
                    "Commands",
                    "\n".join(f"{k:14} {v}" for k, v in COMMANDS.items())
                    + "\n\n"
                    + TRANSPARENT
                    + f"\n\nConfiguration file: {self.config_path}\nEdit advanced settings externally; load the profile again."
                    + "\n\nKeyboard: Tab / Shift+Tab focus · ↑/↓ feature rows · Enter activate"
                    + "\nF1 help · F2 network · F3 connect/disconnect · Ctrl+L command"
                    + "\nEsc close dialog · Ctrl+C cancel request · Ctrl+Q exit",
                )
            elif cmd in {"/disconnect", "/exit"}:
                if await self.confirm(
                    "Disconnect" if cmd == "/disconnect" else "Exit",
                    "Stop all owned resources. Previously issued DDS environments become invalid.",
                ):
                    result = await self.session.disconnect()
                    self.report(result)
                    if (
                        cmd == "/exit"
                        and result.cleanup is Cleanup.CONFIRMED
                        and not self.journal.historical
                    ):
                        self.exit_cleanup = Cleanup.CONFIRMED
                        self.exit()
                    elif (
                        cmd == "/exit"
                        and self.journal.historical
                        and not self.session.snapshot().units
                        and await self.confirm(
                            "Unresolved recovery",
                            "Exit without resolving historical risk? Evidence is retained.",
                        )
                    ):
                        self.exit()
        except (OperationError, ValueError, OSError) as exc:
            self.notify(str(exc), severity="error", timeout=8)
        except Exception as exc:
            logger.error("UI operation failed: %s", type(exc).__name__)
            self.notify(
                "Internal error; inspect the application log.",
                severity="error",
                timeout=8,
            )
        finally:
            self.busy = False
            self.refresh_snapshot()

    def action_show_help(self) -> None:
        if len(self.screen_stack) == 1:
            self.dispatch("/help")

    def action_network_config(self) -> None:
        if len(self.screen_stack) == 1:
            self.dispatch("/config")

    def action_connection(self) -> None:
        if len(self.screen_stack) == 1:
            self.query_one("#connect", Button).press()

    def action_focus_command(self) -> None:
        if len(self.screen_stack) == 1:
            self.query_one("#command", Input).focus()

    def action_safe_exit(self) -> None:
        self.dispatch("/exit")

    def action_cancel_operation(self) -> None:
        request_id = self.request_id or self.session.preparing_request_id
        if request_id:
            self.run_worker(self.session.cancel(request_id), exit_on_error=False)
        else:
            self.notify("No active request. Ctrl+Q exits.")

    def on_key(self, event: Key) -> None:
        if len(self.screen_stack) != 1:
            return
        focused = self.focused
        if (
            focused
            and focused.id
            and focused.id.startswith("feature-")
            and event.key in {"up", "down"}
        ):
            keys = [key for key, _ in FEATURES]
            index = keys.index(focused.id.removeprefix("feature-"))
            self.query_one(
                f"#feature-{keys[(index + (-1 if event.key == 'up' else 1)) % len(keys)]}"
            ).focus()
            event.prevent_default()
            event.stop()
            return
        field = self.query_one("#command", Input)
        if field.has_focus and event.key in {"up", "down"} and not field.value:
            self.query_one(
                "#feature-files" if event.key == "up" else "#feature-dds"
            ).focus()
            event.prevent_default()
            event.stop()
            return
        if field.has_focus and self.command_suggestions:
            options = self.query_one("#suggestions", OptionList)
            if event.key in {"up", "down"}:
                current = options.highlighted or 0
                options.highlighted = (
                    current + (1 if event.key == "down" else -1)
                ) % len(self.command_suggestions)
            elif event.key == "tab":
                self._accept_suggestion(options.highlighted or 0)
            elif event.key == "escape":
                self._hide_suggestions()
            else:
                return
            event.prevent_default()
            event.stop()
