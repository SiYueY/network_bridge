"""Production Textual front end for concrete Network Bridge operations."""

from __future__ import annotations

import shlex
from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path

from rich.cells import cell_len
from rich.text import Text
from textual.app import App, ComposeResult, SuspendNotSupported
from textual.containers import Horizontal, Vertical
from textual.content import Content
from textual.css.query import NoMatches
from textual.events import Blur, Enter, Focus, Leave, Resize
from textual.geometry import Size
from textual.widgets import Button, Input, OptionList, Static

from network_bridge.config import FileStamp, load, save
from network_bridge.model import Cleanup, Config, ErrorCode, OperationError
from network_bridge.network import addresses
from network_bridge.session import Session
from network_bridge.tui.commands import COMMANDS, parse, suggestions
from network_bridge.tui.dialogs import (
    ChoiceDialog,
    ConfirmDialog,
    HostDialog,
    MappingDialog,
    RemoteDialog,
    SettingsDialog,
    SettingsResult,
    TargetDialog,
    TemporaryMappingDialog,
    TopicListDialog,
    TopicSelectionDialog,
)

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
    """Single-session production TUI backed only by real Session state."""

    CSS_PATH = Path(__file__).with_name("app.tcss")
    BINDINGS = [
        ("ctrl+q", "safe_exit", "Exit"),
        ("ctrl+c", "cancel_worker", "Cancel"),
        ("f1", "open_settings", "Settings"),
        ("f2", "open_network", "Network"),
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
                yield IconButton("🌐", id="network-button", tooltip="Network")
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
                yield IconButton("⚙︎", id="settings", tooltip="Settings")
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
        workspace = self.query_one("#workspace")
        workspace.display = not small
        workspace.set_class(not small and size.width >= 120, "expanded")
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
        # Query the root dashboard explicitly. Modal screens are overlays and
        # may leave App.screen pointing at the default screen while its children
        # are not yet composed; skip until the dashboard widgets are available.
        if not self.screen_stack:
            return
        dashboard = self.screen_stack[0]
        if not dashboard.is_mounted:
            return
        try:
            config_name = dashboard.query_one("#config-name", Static)
        except NoMatches:
            return
        snapshot = self.session.snapshot()
        network = snapshot.config.network
        bridged = network.topology == "bridged"
        config_name.update(_cell(self.config_path.name, 24, "#929ca6", "right"))
        dashboard.query_one("#local", Button).label = _node(
            "💻", "Local", self.local_ips[0] if self.local_ips else "Unknown"
        )
        middle = dashboard.query_one("#middle", Button)
        left = dashboard.query_one("#left-edge", Static)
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
        dashboard.query_one("#remote", Button).label = _node(
            "🤖", "Remote", remote_text
        )
        dashboard.query_one("#right-edge", Static).update(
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
            dashboard.query_one(f"#feature-{key}", Button).label = row

        reclaim_failed = (
            snapshot.last_failure is not None
            and snapshot.last_failure.error_code is ErrorCode.ECHO_INCOMPLETE
            and not any(item.kind == "dds" for item in snapshot.units)
        )
        dashboard.query_one("#global-status", Static).update(
            "⚠ Cleanup pending"
            if snapshot.pending
            else "⚠ DDS reclaim stopped"
            if reclaim_failed
            else "Stopping"
            if snapshot.state == "Stopping"
            else ""
        )
        dashboard.query_one("#connect", Button).tooltip = (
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
        if key == "settings":
            self.run_worker(self._settings(), exclusive=True, exit_on_error=False)
        elif key == "network-button":
            self.run_worker(
                self._settings("network-settings"), exclusive=True, exit_on_error=False
            )
        elif key in {"local", "middle", "remote"}:
            role = {"local": "local", "middle": "bridge", "remote": "remote"}[key]
            self.run_worker(
                self._host_details(role), exclusive=True, exit_on_error=False
            )
        elif key == "connect":
            self.run_worker(self._connect(), exclusive=True, exit_on_error=False)
        elif key == "feature-dds":
            self.run_worker(self._dds_dialog(), exclusive=True, exit_on_error=False)
        elif key == "feature-tcp":
            self.run_worker(self._tcp_dialog(), exclusive=True, exit_on_error=False)
        elif key == "feature-internet":
            self.run_worker(
                self._internet_dialog(), exclusive=True, exit_on_error=False
            )
        elif key == "feature-shell":
            self.run_worker(
                self._target_dialog("shell"), exclusive=True, exit_on_error=False
            )
        elif key == "feature-files":
            self.run_worker(
                self._target_dialog("files"), exclusive=True, exit_on_error=False
            )

    async def _settings(self, initial_tab: str = "general") -> None:
        try:
            result = await self.push_screen_wait(
                SettingsDialog(
                    self.config_path,
                    self.session.config,
                    initial_tab=initial_tab,
                    local_ips=self.local_ips,
                )
            )
            if result is None:
                return
            await self._apply_settings(result)
        except (OperationError, ValueError, OSError) as exc:
            self._notify_error(exc)
        finally:
            self.refresh_snapshot()

    @staticmethod
    def _save_verified(
        path: Path,
        candidate: Config,
        *,
        baseline: FileStamp | None,
        source: FileStamp | None,
    ) -> tuple[FileStamp, bool]:
        try:
            return save(path, candidate, baseline=baseline, source=source), True
        except OperationError as exc:
            if exc.code is not ErrorCode.PERSISTENCE_UNCERTAIN:
                raise
            disk, stamp = load(path)
            if disk != candidate:
                raise
            return stamp, False

    async def _persist_config(self, candidate: Config) -> None:
        stamp, durable = await self.session.update_config(
            candidate,
            lambda value: self._save_verified(
                self.config_path,
                value,
                baseline=self.config_stamp,
                source=self.config_stamp,
            ),
        )
        self.config_stamp = stamp
        if not durable:
            self.notify(
                "Configuration content is present, but directory durability was not "
                "confirmed. Do not treat this save as durable.",
                severity="warning",
                timeout=10,
            )

    async def _promote_dds_preview(
        self, candidate: Config | None = None, *, all_confirmed: bool = False
    ) -> None:
        current = self.session.config
        selected = current if candidate is None else candidate
        policy = selected.dds
        if policy is None:
            raise ValueError("DDS is not configured.")
        if candidate is None and policy.filtering == "all" and not all_confirmed:
            confirm = await self.push_screen_wait(
                ConfirmDialog(
                    "Start Unfiltered DDS Access",
                    "This explicitly starts bidirectional All access for the selected "
                    "source/network scope.",
                    confirm_label="Start All Access",
                )
            )
            if not confirm.confirmed:
                return
        evidence = self.session.check_dds_reclaim(policy) if policy.reclaim else None
        stopped = await self.session.stop_dds()
        if stopped.cleanup is not Cleanup.CONFIRMED:
            raise OperationError(
                ErrorCode.CLEANUP_PENDING,
                "DDS Preview cleanup is not confirmed; Access was not started",
            )
        if evidence is not None:
            self.session.verify_dds_reclaim_evidence(evidence, policy)
        if selected != current:
            await self._persist_config(selected)
        await self.session.start_dds(
            source_isolated=True,
            budget_confirmed=True,
            stable_volatile=policy.reclaim,
            interactive_auth=True,
        )
        self.notify("DDS Access started.")

    async def _apply_settings(self, result: SettingsResult) -> None:
        if result.action in {"load", "reload"}:
            config, stamp = load(result.path)
            await self.session.apply_config(config)
            self.config_path = result.path
            self.config_stamp = stamp
            self.notify(f"Configuration {result.action}ed: {result.path}")
            return
        if result.config is None:
            raise ValueError("Settings did not return a configuration.")
        candidate = result.config
        target_stamp = self.config_stamp if result.action == "save" else None
        if result.action == "save-as" and result.replace_target:
            _, target_stamp = load(result.path)
        stamp, durable = await self.session.update_config(
            candidate,
            lambda value: self._save_verified(
                result.path,
                value,
                baseline=target_stamp,
                source=self.config_stamp,
            ),
        )
        self.config_path = result.path
        self.config_stamp = stamp
        if durable:
            self.notify(f"Configuration saved: {result.path}")
        else:
            self.notify(
                "Configuration content is present, but directory durability was not "
                "confirmed. Do not treat this save as durable.",
                severity="warning",
                timeout=10,
            )

    async def _host_details(self, role: str) -> None:
        try:
            network = self.session.config.network
            if role == "local":
                details = "Local is read-only.\n" + (
                    "\n".join(self.local_ips)
                    if self.local_ips
                    else "IPv4 addresses unavailable."
                )
                await self.push_screen_wait(
                    HostDialog("Local Host", editable=False, details=details)
                )
                return
            if role == "bridge":
                if network.topology != "bridged":
                    return
                host = await self.push_screen_wait(
                    HostDialog("Bridge SSH", network.bridge)
                )
                if host is None:
                    return
                updated = replace(network, bridge=host)
            elif role == "remote":
                remotes = await self.push_screen_wait(RemoteDialog(network))
                if remotes is None:
                    return
                updated = replace(network, remotes=remotes)
            else:
                raise ValueError("Unknown Network host role.")
            candidate = replace(self.session.config, network=updated)
            await self._apply_settings(
                SettingsResult("save", self.config_path, candidate)
            )
        except (OperationError, OSError, ValueError) as exc:
            self.notify(str(exc), severity="error", timeout=10)

    async def _connect(self) -> None:
        if self.session.snapshot().units:
            choice = await self.push_screen_wait(
                ChoiceDialog(
                    "Connect / Disconnect",
                    (
                        ("Open DDS controls", "dds"),
                        ("Open TCP controls", "tcp"),
                        ("Open Internet controls", "internet"),
                        ("Disconnect all owned resources", "disconnect"),
                    ),
                )
            )
        else:
            choice = await self.push_screen_wait(
                ChoiceDialog(
                    "Connect",
                    (
                        ("DDS Access", "dds"),
                        ("TCP Port Mapping", "tcp"),
                        ("Internet Access", "internet"),
                    ),
                )
            )
        if choice == "dds":
            await self._dds_dialog()
        elif choice == "tcp":
            await self._tcp_dialog()
        elif choice == "internet":
            await self._internet_dialog()
        elif choice == "disconnect":
            await self.execute("/disconnect")

    async def _dds_dialog(self) -> None:
        unit = next(
            (item for item in self.session.snapshot().units if item.kind == "dds"),
            None,
        )
        policy = self.session.config.dds
        if policy is None:
            raise ValueError("DDS is not configured.")

        if unit is None:
            choices = [("Preview source discovery", "preview")]
            if not policy.reclaim:
                choices.append(("Start saved/manual Access scope", "start"))
            choice = await self.push_screen_wait(
                ChoiceDialog("DDS Access", tuple(choices))
            )
            if choice not in {"preview", "start"}:
                return
            all_scope = choice == "start" and policy.filtering == "all"
            message = (
                f"LAN domain {policy.lan_domain} on {policy.lan_interface}; "
                f"Loopback domain {policy.loopback_domain}. "
                "Confirm the selected source/network isolation and traffic budget."
            )
            if all_scope:
                message += (
                    " This explicitly starts unfiltered bidirectional All access."
                )
            confirm = await self.push_screen_wait(
                ConfirmDialog(
                    "DDS Preview" if choice == "preview" else "DDS Access",
                    message,
                    confirm_label="Preview" if choice == "preview" else "Start",
                    trust=self.session.config.network.topology == "bridged",
                )
            )
            if not confirm.confirmed:
                return
            await self.session.start_dds(
                preview=choice == "preview",
                source_isolated=True,
                budget_confirmed=True,
                interactive_auth=True,
                trust=confirm.trust,
            )
            self.notify(
                "DDS Preview started." if choice == "preview" else "DDS Access started."
            )
            return

        if unit.mode == "Preview":
            choices = [(f"Select discovered Topics ({len(unit.topics)})", "topics")]
            if not policy.reclaim or policy.allowlist:
                choices.append(("Start Access with saved/manual rules", "start"))
            choices.append(("Stop DDS Preview", "stop"))
            choice = await self.push_screen_wait(
                ChoiceDialog("DDS Preview", tuple(choices))
            )
            if choice == "topics":
                selected = await self.push_screen_wait(
                    TopicSelectionDialog(
                        unit.topics,
                        policy.allowlist,
                        incomplete=bool(unit.discovery_incomplete),
                    )
                )
                if selected is None:
                    return
                if not selected:
                    raise ValueError("Select at least one discovered Topic.")
                candidate_policy = replace(
                    policy,
                    filtering="allowlist",
                    allowlist=selected,
                    blocklist=(),
                )
                candidate = replace(self.session.config, dds=candidate_policy)
                await self._promote_dds_preview(candidate)
            elif choice == "start":
                await self._promote_dds_preview()
            elif choice == "stop":
                result = await self.session.stop_dds()
                self.notify(f"DDS Preview {result.state}.")
            return

        choices = [
            (f"Show discovered Topics ({len(unit.topics)})", "topics"),
            ("Stop DDS Access", "stop"),
            ("Show Humble environment", "env-humble"),
            ("Show Jazzy environment", "env-jazzy"),
            ("Open Humble Local shell", "shell-humble"),
            ("Open Jazzy Local shell", "shell-jazzy"),
        ]
        choice = await self.push_screen_wait(ChoiceDialog("DDS Access", tuple(choices)))
        if choice == "topics":
            await self.push_screen_wait(
                TopicListDialog(unit.topics, incomplete=bool(unit.discovery_incomplete))
            )
        elif choice == "stop":
            result = await self.session.stop_dds()
            self.notify(f"DDS {result.state}.")
        elif choice and choice.startswith("env-"):
            profile = choice.removeprefix("env-")
            env = self.session.dds_environment(profile)
            self.notify("source " + shlex.quote(str(env)), timeout=12)
        elif choice and choice.startswith("shell-"):
            profile = choice.removeprefix("shell-")
            status = await self._native(lambda: self.session.open_dds_shell(profile))
            self.notify(f"DDS Local shell exited with status {status}.")

    async def _tcp_dialog(self) -> None:
        active = [
            item for item in self.session.snapshot().units if item.kind == "mapping"
        ]
        choices: list[tuple[str, str]] = []
        intent = self.session.config.tcp
        if intent is not None and intent.mappings:
            choices.append(("Start a configured mapping", "start"))
        if self._targets():
            choices.append(("Add temporary mapping", "temporary"))
        choices.extend(
            (f"Stop {item.unit_id} ({item.endpoint or item.state})", item.unit_id)
            for item in active
        )
        choices.append(("Transparent TCP status", "transparent"))
        choice = await self.push_screen_wait(ChoiceDialog("TCP Access", tuple(choices)))
        if choice in {"start", "temporary"}:
            if choice == "temporary":
                mapping = await self.push_screen_wait(
                    TemporaryMappingDialog(self._targets())
                )
                if mapping is None or mapping.mapping is None:
                    return
                selected = mapping.mapping
            else:
                mapping = await self.push_screen_wait(
                    MappingDialog(intent.mappings if intent is not None else ())
                )
                if mapping is None:
                    return
                selected = intent.mappings[mapping.index - 1]
            if selected.direction == "reverse" and not mapping.confirm_reverse:
                raise ValueError(
                    "Reverse mapping requires explicit loopback-policy confirmation."
                )
            unit_id = await self.session.add_mapping(
                selected,
                reverse_policy_confirmed=mapping.confirm_reverse,
                interactive_auth=True,
                trust=mapping.trust,
            )
            unit = next(
                item
                for item in self.session.snapshot().units
                if item.unit_id == unit_id
            )
            self.notify(f"Mapping {unit_id} ready at {unit.endpoint}.")
        elif choice == "transparent":
            self.notify(
                "Transparent TCP is unavailable until the ordinary-user sudo/NAT "
                "qualification gate passes.",
                severity="warning",
                timeout=10,
            )
        elif choice:
            result = await self.session.remove_mapping(choice)
            self.notify(f"Mapping {choice} {result.state}.")

    async def _internet_dialog(self) -> None:
        active = next(
            (item for item in self.session.snapshot().units if item.kind == "internet"),
            None,
        )
        if active is not None:
            choice = await self.push_screen_wait(
                ChoiceDialog(
                    "Internet Access",
                    (
                        (f"Current endpoint: {active.endpoint}", "status"),
                        ("Copy proxy URI", "uri"),
                        ("Open Proxy Shell", "shell"),
                        ("Copy per-command APT example", "apt"),
                        ("Stop Internet Access", "stop"),
                    ),
                )
            )
            if choice == "uri":
                if not active.endpoint:
                    raise ValueError("Internet endpoint is unavailable.")
                self.copy_to_clipboard(active.endpoint)
                self.notify(f"Copied proxy URI: {active.endpoint}", timeout=8)
            elif choice == "shell":
                if active.target is None:
                    raise ValueError("Internet target is unavailable.")
                status = await self._native(
                    lambda: self.session.open_shell(active.target, proxy=True)
                )
                self.notify(f"Proxy Shell exited with status {status}.")
            elif choice == "apt":
                self.copy_to_clipboard(self.session.internet_apt_command())
                self.notify("Copied per-command APT proxy example.", timeout=8)
            elif choice == "stop":
                result = await self.session.stop_internet()
                self.notify(f"Internet {result.state}.")
            elif choice == "status":
                self.notify(f"Internet endpoint: {active.endpoint}", timeout=10)
            return
        intent = self.session.config.internet
        if intent is None:
            raise ValueError("Internet Access is not configured.")
        confirm = await self.push_screen_wait(
            ConfirmDialog(
                "Internet Access",
                f"Target {intent.target}; mode {intent.mode}. Confirm the target "
                "loopback exposure and reverse-forward policy.",
                confirm_label="Start",
                trust=True,
            )
        )
        if confirm.confirmed:
            await self.session.start_internet(
                reverse_policy_confirmed=True,
                scope_confirmed=True,
                interactive_auth=True,
                trust=confirm.trust,
            )
            unit = next(
                item
                for item in self.session.snapshot().units
                if item.kind == "internet"
            )
            self.notify(f"Internet ready: {unit.endpoint}", timeout=10)

    async def _target_dialog(self, kind: str) -> None:
        targets = self._targets()
        if not targets:
            raise ValueError("No configured SSH target.")
        choice = await self.push_screen_wait(
            TargetDialog(
                "Remote Shell" if kind == "shell" else "File Transfer", targets
            )
        )
        if choice is None:
            return
        if kind == "shell":
            status = await self._native(
                lambda: self.session.open_shell(choice.target, trust=choice.trust)
            )
            self.notify(f"SSH exited with status {status}.")
        else:
            rate = (
                self.session.config.files.rate_kbit
                if self.session.config.files is not None
                else None
            )
            status = await self._native(
                lambda: self.session.open_files(choice.target, rate, trust=choice.trust)
            )
            self.notify(f"SFTP exited with status {status}.")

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
            elif command == "/connect":
                await self._connect()
            elif command == "/status":
                snapshot = self.session.snapshot()
                detail = (
                    ", ".join(
                        f"{item.kind}:{item.mode or item.state}"
                        for item in snapshot.units
                    )
                    or "no active capabilities"
                )
                self.notify(
                    f"{snapshot.state} · {detail} · config={self.config_path.name}",
                    timeout=8,
                )
            elif command == "/config":
                action = rest[0] if rest else "status"
                if action == "status":
                    self.notify(str(self.config_path), timeout=8)
                elif action == "reload":
                    config, stamp = load(self.config_path)
                    await self.session.apply_config(config)
                    self.config_stamp = stamp
                    self.notify("Configuration reloaded.")
                elif action == "load":
                    path = Path(rest[1]).expanduser().absolute()
                    config, stamp = load(path)
                    await self.session.apply_config(config)
                    self.config_path = path
                    self.config_stamp = stamp
                    self.notify(f"Configuration loaded: {path}")
                elif action == "save":
                    stamp, durable = await self.session.update_config(
                        self.session.config,
                        lambda value: self._save_verified(
                            self.config_path,
                            value,
                            baseline=self.config_stamp,
                            source=self.config_stamp,
                        ),
                    )
                    self.config_stamp = stamp
                    if durable:
                        self.notify(f"Configuration saved: {self.config_path}")
                    else:
                        self.notify(
                            "Configuration content is present, but directory durability "
                            "was not confirmed. Do not treat this save as durable.",
                            severity="warning",
                            timeout=10,
                        )
                elif action == "save-as":
                    path = Path(rest[1]).expanduser().absolute()
                    target_stamp = None
                    if len(rest) == 3:
                        _, target_stamp = load(path)
                    stamp, durable = await self.session.update_config(
                        self.session.config,
                        lambda value: self._save_verified(
                            path,
                            value,
                            baseline=target_stamp,
                            source=self.config_stamp,
                        ),
                    )
                    self.config_stamp = stamp
                    self.config_path = path
                    if durable:
                        self.notify(f"Configuration saved as: {path}")
                    else:
                        self.notify(
                            "Save As content is present, but directory durability was "
                            "not confirmed. Do not treat this save as durable.",
                            severity="warning",
                            timeout=10,
                        )
            elif command == "/dds":
                action = rest[0] if rest else "status"
                if action == "status":
                    units = [
                        u for u in self.session.snapshot().units if u.kind == "dds"
                    ]
                    if not units:
                        self.notify("DDS Idle.")
                    else:
                        unit = units[0]
                        count = len(unit.topics)
                        suffix = (
                            " · discovery incomplete"
                            if unit.discovery_incomplete
                            else ""
                        )
                        self.notify(
                            f"DDS {unit.mode or unit.state} · {count} topic(s){suffix}",
                            timeout=8,
                        )
                elif action in {"preview", "start"}:
                    trust = "trust" in rest[1:]
                    active = next(
                        (
                            item
                            for item in self.session.snapshot().units
                            if item.kind == "dds"
                        ),
                        None,
                    )
                    if (
                        action == "start"
                        and active is not None
                        and active.mode == "Preview"
                    ):
                        await self._promote_dds_preview(all_confirmed=True)
                    else:
                        unit_id = await self.session.start_dds(
                            preview=action == "preview",
                            source_isolated=True,
                            budget_confirmed=True,
                            interactive_auth=True,
                            trust=trust,
                        )
                        self.notify(
                            f"DDS {'Preview' if action == 'preview' else 'Access'} started ({unit_id})."
                        )
                elif action == "stop":
                    result = await self.session.stop_dds()
                    self.notify(f"DDS {result.state}.")
                elif action == "env":
                    env = self.session.dds_environment(rest[1])
                    self.notify("source " + shlex.quote(str(env)), timeout=12)
                elif action == "shell":
                    status = await self._native(
                        lambda: self.session.open_dds_shell(rest[1])
                    )
                    self.notify(f"DDS Local shell exited with status {status}.")
            elif command == "/tcp":
                action = rest[0] if rest else "status"
                if action == "status":
                    mappings = [
                        item
                        for item in self.session.snapshot().units
                        if item.kind == "mapping"
                    ]
                    saved = (
                        len(self.session.config.tcp.mappings)
                        if self.session.config.tcp is not None
                        else 0
                    )
                    self.notify(
                        f"{len(mappings)} active mapping(s), {saved} configured; "
                        "Transparent TCP unavailable pending sudo/NAT qualification.",
                        timeout=10,
                    )
                elif action == "start":
                    intent = self.session.config.tcp
                    if intent is None:
                        raise ValueError("TCP is not configured.")
                    index = int(rest[1]) - 1
                    if not 0 <= index < len(intent.mappings):
                        raise ValueError("Configured mapping index is out of range.")
                    mapping = intent.mappings[index]
                    if (
                        mapping.direction == "reverse"
                        and "confirm-reverse" not in rest[2:]
                    ):
                        raise ValueError(
                            "Reverse mapping requires the confirm-reverse option."
                        )
                    unit_id = await self.session.add_mapping(
                        mapping,
                        reverse_policy_confirmed="confirm-reverse" in rest[2:],
                        interactive_auth=True,
                        trust="trust" in rest[2:],
                    )
                    unit = next(
                        item
                        for item in self.session.snapshot().units
                        if item.unit_id == unit_id
                    )
                    self.notify(f"Mapping {unit_id} ready at {unit.endpoint}.")
                elif action == "stop":
                    result = await self.session.remove_mapping(rest[1])
                    self.notify(f"Mapping {rest[1]} {result.state}.")
            elif command == "/internet":
                action = rest[0] if rest else "status"
                if action in {"uri", "apt", "shell"}:
                    active = next(
                        (
                            item
                            for item in self.session.snapshot().units
                            if item.kind == "internet"
                        ),
                        None,
                    )
                    if active is None or active.target is None:
                        raise ValueError("Internet access is not active.")
                    if action == "uri":
                        if not active.endpoint:
                            raise ValueError("Internet endpoint is unavailable.")
                        self.copy_to_clipboard(active.endpoint)
                        self.notify(f"Copied proxy URI: {active.endpoint}", timeout=8)
                    elif action == "apt":
                        command_text = self.session.internet_apt_command()
                        self.copy_to_clipboard(command_text)
                        self.notify("Copied per-command APT proxy example.", timeout=8)
                    else:
                        status = await self._native(
                            lambda: self.session.open_shell(active.target, proxy=True)
                        )
                        self.notify(f"Proxy Shell exited with status {status}.")
                elif action == "status":
                    units = [
                        item
                        for item in self.session.snapshot().units
                        if item.kind == "internet"
                    ]
                    self.notify(
                        f"Internet {units[0].state} · {units[0].endpoint}"
                        if units
                        else "Internet Idle."
                    )
                elif action == "start":
                    unit_id = await self.session.start_internet(
                        reverse_policy_confirmed=True,
                        scope_confirmed=True,
                        interactive_auth=True,
                        trust="trust" in rest[1:],
                    )
                    unit = next(
                        item
                        for item in self.session.snapshot().units
                        if item.unit_id == unit_id
                    )
                    self.notify(f"Internet ready: {unit.endpoint}", timeout=10)
                elif action == "stop":
                    result = await self.session.stop_internet()
                    self.notify(f"Internet {result.state}.")
            elif command == "/shell":
                target = rest[0]
                if len(rest) == 2 and rest[1] == "command":
                    command_text = await self.session.external_shell_command(target)
                    self.copy_to_clipboard(command_text)
                    self.notify("Copied independent OpenSSH command.", timeout=8)
                    return
                status = await self._native(
                    lambda: self.session.open_shell(
                        target, trust=len(rest) == 2 and rest[1] == "trust"
                    )
                )
                self.notify(f"SSH exited with status {status}.")
            elif command == "/files":
                target = rest[0]
                status = await self._native(
                    lambda: self.session.open_files(
                        target, trust=len(rest) == 2 and rest[1] == "trust"
                    )
                )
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

    def action_open_settings(self) -> None:
        self.run_worker(self._settings(), exclusive=True, exit_on_error=False)

    def action_open_network(self) -> None:
        self.run_worker(
            self._settings("network-settings"), exclusive=True, exit_on_error=False
        )

    def action_show_help(self) -> None:
        self.notify(
            " · ".join(
                f"{name} — {description}" for name, description in COMMANDS.items()
            ),
            timeout=12,
        )

    def action_focus_command(self) -> None:
        self.query_one("#command", Input).focus()
