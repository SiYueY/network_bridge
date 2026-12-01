"""Minimal Textual front end for the PS-03 direct Session model."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path

from rich.cells import cell_len
from rich.text import Text
from textual.app import App, ComposeResult, SuspendNotSupported
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.events import Blur, Enter, Focus, Leave, Resize
from textual.geometry import Size
from textual.widgets import Button, Input, OptionList, Static

from network_bridge.config import FileStamp, load
from network_bridge.model import Cleanup, Config, OperationError
from network_bridge.network import addresses
from network_bridge.session import Session
from network_bridge.tui.commands import COMMANDS, parse, suggestions

FEATURES = (
    ("dds", "⇄", "DDS"),
    ("tcp", "⇆", "TCP"),
    ("internet", "🌍", "Internet"),
    ("shell", "▸", "Shell"),
    ("files", "📁", "Files"),
)


def _cell(value: str, width: int, style: str = "", align: str = "left") -> Text:
    text = Text(value, style=style, no_wrap=True)
    text.truncate(width, overflow="ellipsis")
    gap = max(0, width - cell_len(text.plain))
    left = gap // 2 if align == "center" else gap if align == "right" else 0
    return Text(" " * left).append_text(text).append(" " * (gap - left))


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
    def __init__(self, glyph: str, *, id: str, tooltip: str) -> None:
        self.glyph = glyph
        super().__init__(glyph, id=id, classes="icon-control", tooltip=tooltip)

    def render(self) -> Content:
        active = self.has_focus or self.mouse_hover or self.has_class("-active")
        return Content(f"[{self.glyph}]" if active else f" {self.glyph} ")

    def on_focus(self, _event: Focus) -> None:
        self.refresh()

    def on_blur(self, _event: Blur) -> None:
        self.refresh()

    def on_enter(self, _event: Enter) -> None:
        self.refresh()

    def on_leave(self, _event: Leave) -> None:
        self.refresh()


class BridgeApp(App):
    """Current-model TUI; full configuration forms are intentionally PS-04."""

    CSS_PATH = Path(__file__).with_name("app.tcss")
    BINDINGS = [
        ("ctrl+q", "safe_exit", "Exit"),
        ("ctrl+c", "cancel_worker", "Cancel"),
        ("f1", "show_help", "Help"),
        ("ctrl+l", "focus_command", "Command"),
    ]

    def __init__(
        self,
        config_path: Path,
        config: Config,
        stamp: FileStamp | None,
        runtime: Path,
        artifact_dir: Path,
        known_hosts: Path,
    ) -> None:
        super().__init__()
        self.config_path = config_path
        self.config_stamp = stamp
        self.session = Session(config, runtime, artifact_dir, known_hosts)
        self.local_ips: tuple[str, ...] = ()
        self.command_suggestions: tuple[str, ...] = ()
        self.exit_cleanup = Cleanup.CONFIRMED

    def compose(self) -> ComposeResult:
        yield Static("Resize terminal to at least 80 × 24", id="resize-message")
        with Vertical(id="workspace"):
            with Horizontal(id="header"):
                yield Static("Network Bridge", id="heading")
                yield Static("", id="global-status")
                yield Static(self.config_path.name, id="config-name")
                yield IconButton("🌐", id="network-button", tooltip="Current network")
            with Horizontal(id="network") as panel:
                panel.border_title = "Network"
                yield Button("", id="local", classes="host")
                yield Static("", id="left-edge", classes="edge")
                yield Button("", id="middle", classes="host")
                yield Static("", id="right-edge", classes="edge")
                yield Button("", id="remote", classes="host")
            with Vertical(id="bridge") as panel:
                panel.border_title = "Bridge"
                for key, icon, title in FEATURES:
                    yield Button(
                        f"{icon}  {title}", id=f"feature-{key}", classes="feature"
                    )
            with Horizontal(id="bar"):
                yield IconButton("⚙︎", id="settings", tooltip="Help")
                yield Input(
                    placeholder="Type a command...", id="command", select_on_focus=False
                )
                yield IconButton("🔌", id="connect", tooltip="Status / disconnect")
            yield OptionList(id="suggestions")

    async def on_mount(self) -> None:
        for button in self.query(Button):
            button.styles.line_pad = 0
        self.set_interval(0.5, self.refresh_snapshot)
        try:
            facts = await addresses()
            self.local_ips = tuple(
                item.address
                for item in facts
                if item.up and item.address != "127.0.0.1"
            )
        except OperationError:
            self.local_ips = ()
        self.refresh_snapshot()
        self.query_one("#command", Input).focus()
        self._resize_layout()

    def on_resize(self, event: Resize) -> None:
        self._resize_layout(event.size)

    def _resize_layout(self, size: Size | None = None) -> None:
        size = self.size if size is None else size
        small = size.width < 80 or size.height < 24
        self.query_one("#workspace").display = not small
        self.query_one("#resize-message").display = small

    def _targets(self) -> tuple[str, ...]:
        network = self.session.config.network
        values = [name for name, remote in network.remotes if remote.ssh is not None]
        if network.bridge is not None:
            values.insert(0, "bridge")
        return tuple(values)

    def refresh_snapshot(self) -> None:
        if not self.is_mounted:
            return
        snapshot = self.session.snapshot()
        network = snapshot.config.network
        bridged = network.topology == "bridged"
        self.query_one("#config-name", Static).update(
            _cell(self.config_path.name, 24, "#929ca6", "right")
        )
        self.query_one("#local", Button).label = _node(
            "💻", "Local", self.local_ips[0] if self.local_ips else "Unknown"
        )
        middle = self.query_one("#middle", Button)
        left = self.query_one("#left-edge", Static)
        middle.display = bridged
        left.display = bridged
        middle.label = _node(
            "🖥",
            "Bridge",
            network.bridge.host if network.bridge is not None else "Not configured",
        )
        remotes = network.remotes
        remote_text = (
            remotes[0][1].address
            if len(remotes) == 1
            else f"{len(remotes)} targets"
            if remotes
            else "Not configured"
        )
        self.query_one("#remote", Button).label = _node("🤖", "Remote", remote_text)
        self.query_one("#right-edge", Static).update(
            _cell("╶──────────╴", 12, "#89a7c1", "center")
        )
        left.update(_cell("· · · · · ·", 12, "#89a7c1", "center"))

        for key, icon, title in FEATURES:
            kind = "mapping" if key == "tcp" else key
            units = tuple(unit for unit in snapshot.units if unit.kind == kind)
            if key == "tcp":
                summary = (
                    f"{len(units)} mapping(s)" if units else "Transparent unavailable"
                )
            elif units:
                summary = ", ".join(
                    unit.endpoint or unit.target or unit.state for unit in units
                )
            elif key in {"shell", "files"}:
                summary = "Native terminal"
            else:
                summary = "—"
            state = (
                units[0].state
                if units and all(item.state == units[0].state for item in units)
                else "Mixed"
                if units
                else "Idle"
            )
            color = (
                "#b0d8bf"
                if state == "Ready"
                else "#dfbf8c"
                if state in {"Failed", "Unknown", "Mixed"}
                else "#929ca6"
            )
            row = Text.assemble(
                " ",
                _cell(icon, 2, color, "center"),
                "  ",
                _cell(title, 8),
                "  ",
                _cell(summary, 38, "#929ca6"),
                "  ",
                _cell(state, 8, color, "right"),
                "  ›",
            )
            self.query_one(f"#feature-{key}", Button).label = row

        self.query_one("#global-status", Static).update(
            "⚠ Cleanup pending"
            if snapshot.pending
            else "Stopping"
            if snapshot.state == "Stopping"
            else ""
        )
        self.query_one("#connect", Button).tooltip = (
            "Disconnect owned resources" if snapshot.units else "Show status"
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "command":
            return
        values = suggestions(event.value, self._targets())
        options = self.query_one("#suggestions", OptionList)
        self.command_suggestions = values
        options.clear_options()
        options.add_options(Text(value) for value in values)
        options.display = bool(values)
        if values:
            options.highlighted = 0

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_list.id != "suggestions" or not self.command_suggestions:
            return
        value = self.command_suggestions[event.option_index]
        field = self.query_one("#command", Input)
        field.value = value
        field.cursor_position = len(value)
        event.option_list.display = False
        self.command_suggestions = ()
        field.focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "command":
            return
        value = event.value
        event.input.value = ""
        self.query_one("#suggestions", OptionList).display = False
        self.command_suggestions = ()
        self.run_worker(self.execute(value), exclusive=True, exit_on_error=False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        key = event.button.id
        if key in {"settings"}:
            self.action_show_help()
        elif key == "connect":
            command = "/disconnect" if self.session.snapshot().units else "/status"
            self.run_worker(self.execute(command), exclusive=True, exit_on_error=False)
        elif key == "feature-dds":
            self.run_worker(
                self.execute("/dds status"), exclusive=True, exit_on_error=False
            )
        elif key == "feature-tcp":
            self.run_worker(
                self.execute("/tcp status"), exclusive=True, exit_on_error=False
            )
        elif key == "feature-internet":
            self.run_worker(
                self.execute("/internet status"), exclusive=True, exit_on_error=False
            )
        elif key in {"feature-shell", "feature-files"}:
            self.notify(f"Use /{key.removeprefix('feature-')} TARGET.")
        elif key == "network-button":
            self.notify(
                f"{self.session.config.network.topology.title()} · {self.config_path}"
            )

    async def _native(self, operation: Callable[[], Awaitable[int]]) -> int:
        error = None
        result = 1
        try:
            with self.suspend():
                try:
                    result = await operation()
                except BaseException as exc:
                    error = exc
        except SuspendNotSupported as exc:
            raise ValueError("A native terminal is required.") from exc
        if error is not None:
            raise error
        return result

    def _notify_error(self, exc: BaseException) -> None:
        self.notify(
            f"{type(exc).__name__}: {exc}",
            severity="error",
            timeout=8,
        )

    async def execute(self, text: str) -> None:
        try:
            args = parse(text)
            command, rest = args[0], args[1:]
            if command == "/help":
                self.action_show_help()
            elif command in {"/status", "/connect"}:
                snapshot = self.session.snapshot()
                detail = (
                    ", ".join(f"{item.kind}:{item.state}" for item in snapshot.units)
                    or "no active capabilities"
                )
                self.notify(
                    f"{snapshot.state} · {detail} · config={self.config_path.name}",
                    timeout=8,
                )
            elif command == "/config":
                config, stamp = load(self.config_path)
                await self.session.apply_config(config)
                self.config_stamp = stamp
                self.notify("Configuration reloaded.")
            elif command == "/dds":
                if rest and rest[0] == "stop":
                    result = await self.session.stop_dds()
                    self.notify(f"DDS {result.state}.")
                else:
                    self.notify("DDS start/preview interaction resumes in PS-04.")
            elif command == "/tcp":
                self.notify(
                    "Transparent TCP unavailable until ordinary-user sudo/NAT qualification; "
                    "Port Mapping integration resumes in PS-04."
                )
            elif command == "/internet":
                if rest and rest[0] == "stop":
                    result = await self.session.stop_internet()
                    self.notify(f"Internet {result.state}.")
                else:
                    self.notify("Internet start interaction resumes in PS-04.")
            elif command == "/shell":
                status = await self._native(lambda: self.session.open_shell(rest[0]))
                self.notify(f"SSH exited with status {status}.")
            elif command == "/files":
                status = await self._native(lambda: self.session.open_files(rest[0]))
                self.notify(f"SFTP exited with status {status}.")
            elif command == "/disconnect":
                result = await self.session.close()
                self.exit_cleanup = result.cleanup
                self.notify(
                    "Owned resources stopped."
                    if result.cleanup is Cleanup.CONFIRMED
                    else "Cleanup not confirmed.",
                    severity="information"
                    if result.cleanup is Cleanup.CONFIRMED
                    else "error",
                )
            elif command == "/exit":
                await self.action_safe_exit()
        except (OperationError, ValueError, OSError) as exc:
            self._notify_error(exc)
        finally:
            self.refresh_snapshot()

    async def action_safe_exit(self) -> None:
        try:
            result = await self.session.close()
            self.exit_cleanup = result.cleanup
        except OperationError as exc:
            self._notify_error(exc)
            self.exit_cleanup = Cleanup.PENDING
        self.exit(0 if self.exit_cleanup is Cleanup.CONFIRMED else 1)

    def action_cancel_worker(self) -> None:
        for worker in self.workers:
            if worker.is_running:
                worker.cancel()
                self.notify("Current UI operation canceled.")
                return

    def action_show_help(self) -> None:
        self.notify(
            " · ".join(
                f"{name} — {description}" for name, description in COMMANDS.items()
            ),
            timeout=12,
        )

    def action_focus_command(self) -> None:
        self.query_one("#command", Input).focus()
